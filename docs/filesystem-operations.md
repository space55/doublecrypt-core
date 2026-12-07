# Filesystem operations

`FilesystemCore` (in `src/fs.rs`) implements the filesystem. This document explains how each operation works, what it costs, and what's guaranteed if it's interrupted.

## Creating a `FilesystemCore`

```rust
use std::sync::Arc;
use doublecrypt_core::block_store::MemoryBlockStore;
use doublecrypt_core::crypto::ChaChaEngine;
use doublecrypt_core::fs::FilesystemCore;

let store = Arc::new(MemoryBlockStore::new(65536, 1024));
let crypto = Arc::new(ChaChaEngine::new(&master_key)?);
let mut fs = FilesystemCore::new(store, crypto);
fs.init_filesystem()?; // a new filesystem, or:
fs.open()?;            // an existing one
```

Every other operation fails with `NotInitialized` until one of these succeeds.

## Paths

- Paths are `/`-separated and relative to the root. Leading and trailing slashes are ignored, so `"a/b"`, `"/a/b"` and `"a/b/"` are the same. `""` or `"/"` is the root directory.
- Parent directories must exist. Only `create_file` and `create_directory` create anything, and only the last component.
- Names are 1 to 255 bytes of UTF-8 without `/` or NUL, compared byte for byte (case-sensitive).
- There are no `.` or `..` entries, no symbolic or hard links, and no permissions or owners.

## Copy-on-write

Nothing that a committed tree references is ever overwritten. To change something, the filesystem:

1. Writes a new copy of the changed object to a newly allocated block.
2. Writes a new copy of its parent, pointing at the new copy, and so on up to the root directory's inode.
3. Writes a new superblock and allocation map.
4. Points a root pointer at the new superblock. This single block write is the commit point.
5. Frees the blocks the old tree used and the new one doesn't.

For example, creating `docs/report.txt` writes:

| Block | Why |
| --- | --- |
| New extent map (empty) | The file's |
| New inode | The file's |
| New directory page for `docs` | Gains the entry |
| New inode for `docs` | Points at the new page |
| New root directory page | Points at the new `docs` inode |
| New root inode | Points at the new page |
| New allocation map chunk(s) | Records the new state |
| New superblock | Points at the new root inode and map |
| Root pointer (slot A or B) | Points at the new superblock |

and then frees the old `docs` page and inode, the old root page and inode, the old superblock, and the old map.

## Commits

Every operation that changes metadata commits immediately: `create_file`, `create_directory`, `remove_file`, `rename`, and flushing a file's buffered writes. There's no way to group several operations into one commit yet.

A commit takes **two round trips**:

1. **One batch with every new block.** While an operation runs, each block it writes is encrypted and *staged* in `FilesystemCore::staged` instead of being sent. `commit_superblock` then allocates the superblock and allocation map blocks, builds the map, stages those too, and sends everything with one `write_blocks` call.
2. **The root pointer**, with one `write_block` call, only after the batch has been acknowledged.

The order matters: the root pointer must only reach the store once everything it refers to has. If the batch fails, the root pointer isn't written, nothing changes on disk, and the blocks the operation allocated stay marked as used in memory.

Reads during an operation see staged blocks: `fetch_blocks` checks the staging area before asking the store. Objects written with `write_obj` are also put straight into the object cache, so the next operation doesn't read them back.

After the batch and root pointer succeed, the stale blocks are freed in the allocator, and the new superblock becomes current. Commits don't call `store.sync()`; durability on the server is requested by `sync()`.

## Write buffering

`write_file` doesn't touch the store except to read chunks it only partly overwrites. It keeps a `DirtyFile` per path in `write_buffer`:

- The file's inode and extent map at the time buffering started.
- A map from chunk index to the chunk's full new contents.
- The file's current size.

Each write copies its data into the chunks it covers. A chunk the write covers completely is created from zeros; a chunk it covers partly, and which exists on disk, is read first. All such reads for one `write_file` call go in a single `read_blocks` request, and a write never needs more than two (its first and last chunks).

Reads, `stat`, and `list_directory` see buffered data and sizes.

Buffered data is written when:

- `flush()` or `sync()` is called (the macOS extension calls `sync()` when FSKit asks it to synchronize, and when unmounting);
- any metadata operation runs (`create_file`, `create_directory`, `remove_file`, `rename`), which flushes every buffered file first.

Flushing one file (`flush_file`):

1. Encrypts each dirty chunk into a newly allocated block, and marks the chunk's old block (if any) stale.
2. Writes a new extent map and inode, marking the old ones stale.
3. Commits through `commit_cow_chain`, so the chunks, extent map, inode, directory chain, superblock, and map go out in one batch, followed by the root pointer.

Each buffered file is flushed with its own commit. Buffered data lives only in memory until it's flushed, so it's lost if the process exits first. The whole of a file's unflushed data is held in memory, so callers writing large files should `flush()` periodically.

## Reading

`read_file(path, offset, len)`:

1. If the file has buffered writes, serve from the buffer, fetching any on-disk chunks the buffer doesn't cover in one request.
2. Otherwise resolve the path (root inode and page, then each directory's inode and page), read the file's inode and extent map, and fetch every chunk overlapping the range in **one** `read_blocks` call.
3. Holes (chunks with no extent entry) read as zeros. Reads past the end of the file are truncated; a read starting at or past the end returns nothing.

### Read-ahead

`FilesystemCore` remembers the path and end offset of the last read. When a read starts exactly where the previous read of the same file ended, it's sequential. If a sequential read has to go to the store anyway (some chunk it needs isn't cached), it also fetches the next 32 chunks (`READ_AHEAD_CHUNKS`, 2 MiB with 64 KiB blocks) in the same request. The extra chunks go into the chunk cache, so the following reads are served from memory.

Read-ahead only triggers on a miss, so the window moves forward in steps of 2 MiB rather than one chunk per read. Reading a 4 MB file in 128 KiB pieces takes about three requests.

### Caches

| Cache | Holds | Capacity | Filled by | Invalidated |
| --- | --- | --- | --- | --- |
| `obj_cache` | Decrypted metadata plaintext (inodes, pages, extent maps, map chunks) by block number | 256 objects | Reads and `write_obj` | When a block is staged with new contents |
| `chunk_cache` | Decrypted file data by block number | 512 chunks (`CHUNK_CACHE_CAPACITY`), 32 MiB at 64 KiB | Reads and read-ahead | When a block is staged with new contents |

Both are keyed by block number. Because of copy-on-write, a block's contents only change when it's freed and reused, and reuse always goes through staging, which evicts the stale entry. So the caches never need to be invalidated on commit.

## Directories

- `create_directory(path)` creates an empty directory page and an inode for it, and adds the entry to the parent.
- `list_directory(path)` resolves the directory, then reads every entry's inode in **one** request to report sizes. Sizes of files with buffered writes come from the buffer.
- `stat(path)` resolves the parent and reads one inode.
- `remove_file(path)` removes a file or an **empty** directory (`DirectoryNotEmpty` otherwise). A removed file's inode, extent map, and data blocks are freed when the commit lands. Any buffered writes to it are discarded first.

## Renaming

`rename(old, new)`:

- Within one directory, the entry's name changes, and the directory chain is rewritten and committed.
- Across directories, the move is a single commit too. The filesystem finds the deepest directory the source and destination share, rewrites the source branch (entry removed) and the destination branch (entry added) below it, merges both into one new page for the shared directory, and rewrites the chain from there to the root.
- It fails with `FileAlreadyExists` if the destination exists. Moving a directory into itself or its own subtree is refused.

## Mounting

`open()`:

1. Reads blocks 0, 1, and 2 in **one** request: the storage header and both root pointers.
2. Checks the header's magic and version.
3. Tries the root pointers in order of generation, newest first. For each, it reads the superblock, decrypts it, and checks it against the root pointer's checksum. The first that verifies wins. A failed read is treated as an I/O error and stops the mount, rather than falling back.
4. Parses the superblock in the current layout, or the old `SuperblockV1` layout.
5. Rebuilds the allocator:
   - If the superblock has an allocation map, reads its chunks in one request and marks every set bit as used. Takes the next inode ID from the superblock.
   - Otherwise, walks the tree one level at a time: each level's inodes in one request, then their directory pages and extent maps in another. Each level costs two round trips, however many files it has.
6. Sets the transaction manager to the recovered generation, so the next commit writes the *other* slot.

With an allocation map, a mount takes three round trips: reserved blocks, superblock, map.

If neither root pointer verifies, the error from the newest one is returned. A wrong password shows up as `Decryption` (`CryptoError`).

## Crash safety

The commit point is the root pointer write. Consider what can be interrupted:

| Interrupted during | Result on the next mount |
| --- | --- |
| An operation, before its commit | The previous commit. Nothing was sent. |
| The commit's batch | The previous commit. Whatever blocks did arrive are unreferenced, and the allocation map from the previous commit doesn't mark them as used. |
| The root pointer write | Either the previous commit (the write didn't land, or landed torn and fails to parse or verify, so the other slot is used) or the new one. |
| After the root pointer | The new commit. |

This relies on the store applying the batch before the root pointer, which holds when the root pointer is sent only after the batch is acknowledged and the store doesn't reorder acknowledged writes. See [Limitations](limitations.md) for how the write-back cache weakens this.

Unflushed buffered writes are lost in a crash. Commits aren't synced to stable storage until `sync()`.

### Leaked blocks

Blocks can be marked as used without anything referring to them. That happens when an operation allocates blocks and then fails, including when its commit fails, because the allocator doesn't roll back. Once the next commit succeeds, its allocation map records those blocks as used, and they stay that way. A leak is always the safe direction: a block that's in use is never marked free. Mounting the vault doesn't recover leaked blocks, because the allocator comes from the map; nothing reclaims them yet.

## Free space

`space_info()` returns:

- `bytes_per_block`: file data per block (`block_size − 200`).
- `total_blocks`: the store's size in blocks.
- `available_blocks`: free blocks in the allocator, minus one per chunk held in the write buffer, minus a reserve of 64 blocks (`COMMIT_RESERVE_BLOCKS`) for the metadata each commit rewrites.

The macOS extension multiplies these out to report bytes to FSKit, which Finder uses to decide whether a copy fits.

## Scrubbing free space

`scrub_free_blocks()` flushes buffered writes, then writes random data to every free block, 64 blocks per request, and syncs. `scrub_free_blocks_with_progress(callback)` does the same, calling `callback(done, total)` before the first batch and after each one; returning `ControlFlow::Break` stops early, leaving the filesystem valid and the remaining blocks as they were.

Formatting a vault in the macOS app runs this right after `init_filesystem`, so that used and unused blocks look alike. On a network vault that means uploading the whole volume.

## Formatting

`init_filesystem()` stages the storage header, a zeroed slot B, an empty root directory page and inode, and commits: one batch and the root pointer in slot A. It assumes a fresh `FilesystemCore`. Formatting a store that already holds a filesystem replaces it: the old root pointer in slot B is cleared so it can't outrank the new one.

## Operation reference

| Method | Store requests (warm caches) | Commits |
| --- | --- | --- |
| `init_filesystem()` | 2 writes | 1 |
| `open()` | 3 reads (map), or 2 + 2 per tree level (no map) | 0 |
| `create_file(path)` | 2 writes, plus any buffered flushes | 1 |
| `create_directory(path)` | 2 writes, plus any buffered flushes | 1 |
| `write_file(path, off, data)` | 0, or 1 read for partly overwritten chunks | 0 |
| `read_file(path, off, len)` | 1 read for the data (plus 1 for the extent map if not cached) | 0 |
| `list_directory(path)` | 1 read for all entries' inodes | 0 |
| `stat(path)` | 0 or 1 read | 0 |
| `remove_file(path)` | 2 writes | 1 |
| `rename(old, new)` | 2 writes | 1 |
| `flush()` | 2 writes per buffered file | 1 per file |
| `sync()` | as `flush()`, then 1 sync | 1 per file |
| `scrub_free_blocks()` | 1 write per 64 free blocks, then 1 sync | 0 |
| `space_info()` | 0 | 0 |

With cold caches, add one read per object on the path that isn't cached: two per directory level (inode and page).
