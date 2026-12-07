# Limitations and known issues

## Limits

### File size: about 536 MB

Each file has one extent map, and it must fit in one block. With 64 KiB blocks, an extent map holds about 8,200 entries, so a file can be at most about 536 MB in an 8 GiB vault, and about 476 MB in a 1 TiB vault, where block numbers take more bytes.

Writing past the limit succeeds (the data is buffered), but flushing the file fails with `DataTooLarge` (`NoSpace` through the C ABI, which the macOS extension reports as "not enough space"). Because `flush_file` takes the file's buffered data out of the write buffer before it starts, **the unflushed writes to that file are lost** when this happens. The file keeps its last committed contents.

Fixing this needs extent maps that span several blocks (for example a tree of extent pages).

### Directory size: about 2,000 entries

Each directory has one page, and it must fit in one block. With 64 KiB blocks that's about 3,400 entries with 12-byte names, 2,100 with 24-byte names, or 900 with 64-byte names. Adding an entry past the limit fails with `DataTooLarge`.

### No metadata beyond names and sizes

There are no permissions, owners, extended attributes, symbolic or hard links, or access times. Inodes store creation and modification times in seconds, but the macOS extension keeps its own modification times in memory instead.

### One mount at a time

The server attaches a vault's volume to one connection at a time, so a vault can't be mounted from two places at once. A second connection waits up to 20 seconds for the volume to free up before it's refused. The library itself has no locking either: two `FilesystemCore` instances on the same store would overwrite each other's commits.

### Unix-only local stores

`DiskBlockStore` and `DeviceBlockStore` use Unix positioned I/O. Windows would need its own implementation.

## Known issues

### The write-back cache breaks commit ordering

`fs_create_network` (and so the macOS app) always puts a `CachedBlockStore` in front of the network store, and `cache_blocks = 0` means 256 blocks, not "no cache". That cache holds writes until `sync()` and then sends them all in one batch, or writes a dirty block on its own when it's evicted. Either way, a commit's root pointer can reach the server together with, or before, the blocks it refers to, and the server writes a batch's blocks concurrently.

Normally everything arrives and nothing goes wrong. But if the connection drops or the server stops partway through such a batch, the vault can be left with a root pointer whose tree is incomplete. Mounting then fails, or falls back to the other root pointer slot, whose tree may already have been partly reused.

The filesystem's own caches make the block cache unnecessary for reads, so the fix is to stop deferring writes: make `CachedBlockStore` write through, or have `fs_create_network` not use it when `cache_blocks` is 0.

### Leaked blocks are never reclaimed

When an operation fails after allocating blocks (for example because its commit failed on the network), those blocks stay marked as used, and the next commit's allocation map records them that way. Mounting doesn't recover them, because the allocator is loaded from the map. Each failure leaks a handful of blocks. A repair operation that walks the tree and rewrites the map would reclaim them.

### Large writes are held in memory

A file's unflushed writes are kept in memory in full until a flush. Copying a 500 MB file holds 500 MB in the process until the copy is synced. The macOS extension only flushes when FSKit asks it to synchronize, or when a metadata operation happens.

### Reformatted vaults from older builds

App builds 7 and 8 filled a vault with random data when formatting, but didn't clear root pointer slot B. A vault that had been used before and was then reformatted by those builds kept its old, higher-generation root pointer in slot B, pointing at a block the fill had overwritten. Mounting failed with "not found" until the core gained the [fallback to the other slot](filesystem-operations.md#mounting). Current builds clear slot B when formatting and recover such vaults on mount.

### Older clients can't mount upgraded vaults

The first commit by a client with the allocation map rewrites the superblock in the new layout. Clients from before that change then fail to mount the vault. See [Compatibility](on-disk-format.md#format-versions-and-compatibility).

### Writing empty data from Swift

`DoubleCryptFS.writeFile` can throw `invalidArgument` when given empty `Data`, because there may be no pointer to zero bytes to pass on. Writing nothing is a no-op in the core, so callers should skip empty writes.

### Server-side trust

The server can't read a vault, but it can refuse service, or serve an older copy of the vault's blocks (a rollback), and the client wouldn't notice. See [What isn't authenticated](cryptography.md#what-isnt-authenticated).
