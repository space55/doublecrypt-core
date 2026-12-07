# On-disk format

This describes exactly what doublecrypt-core stores in each block. It applies to every backend: a disk image, a raw device, and an EBS volume served by `doublecrypt-server` all hold the same bytes.

## Blocks

The store is an array of `total_blocks` blocks of `block_size` bytes, numbered from 0. The default block size is 64 KiB (`DEFAULT_BLOCK_SIZE = 65536`); the network backend uses whatever the server reports.

| Block | Contents | Encrypted |
| --- | --- | --- |
| 0 | Storage header | No |
| 1 | Root pointer, slot A | No |
| 2 | Root pointer, slot B | No |
| 3 and up | Objects (superblock, allocation map, inodes, directory pages, extent maps, file data), or random bytes when free | Yes |

`FIRST_DATA_BLOCK = 3` is the first block the allocator hands out. Blocks 0 to 2 are never allocated or freed.

### Framing

Every block that holds something uses the same frame:

```
offset   size        contents
0        4           u32, little-endian: n, the length of the payload
4        n           payload: a postcard-serialized structure
4 + n    the rest    random bytes
```

A length of 0, or a length that doesn't fit in the block, means "nothing here". The padding is random rather than zero so that a block's used length isn't visible to someone looking for zeros, and so that every block looks alike.

Free blocks hold random bytes, written when the store is created or by `scrub_free_blocks`. A block that has been freed keeps its old ciphertext until it's reused, which is indistinguishable from random to anyone without the key.

### Serialization

Payloads use [postcard](https://docs.rs/postcard) with serde derives. Postcard isn't self-describing, which matters for compatibility:

- Integers (`u32`, `u64`) are unsigned LEB128 varints: 1 byte below 128, 3 bytes for the block numbers and lengths of a typical 8 GiB vault.
- Structs are their fields in declaration order, with no names or tags.
- `Vec<T>` and `String` are a varint length followed by the elements or UTF-8 bytes.
- Fixed arrays (`[u8; 12]`, `[u8; 32]`) are the bytes with no length.
- Enums are the variant's **index** as a varint, not the `#[repr(u8)]` discriminant written in `model.rs`. So `ObjectKind::Superblock` is serialized as 0 although its discriminant is 1, and `InodeKind::File` as 0 although its discriminant is 1.

Adding, removing, or reordering fields or variants changes the format. See [Compatibility](#format-versions-and-compatibility).

## Block 0: storage header

Unencrypted. Written once by `init_filesystem`.

```rust
struct StorageHeader {
    magic: [u8; 8],      // b"DBLCRYPT"
    version: u32,        // 1
    block_size: u32,
    total_blocks: u64,
}
```

`open` rejects a header whose magic or version doesn't match with `InvalidSuperblock`. The header reveals that the store holds a DoubleCrypt filesystem and its geometry, which the server knows anyway.

## Blocks 1 and 2: root pointers

Unencrypted, so they can be found without the key. Each commit writes one slot, alternating A, B, A, B.

```rust
struct RootPointer {
    generation: u64,           // increases by one per commit
    superblock_ref: ObjectRef, // block holding the superblock
    checksum: [u8; 32],        // BLAKE3 of the superblock's plaintext
}
```

Formatting writes slot A and fills slot B with zeros (an empty frame), so a root pointer left by an earlier filesystem on the same store can't outrank the new one.

On mount, both slots are parsed. The one with the higher generation is tried first; if its superblock doesn't decrypt or doesn't match the checksum, the other slot is tried. See [Mounting](filesystem-operations.md#mounting).

The checksum covers the superblock's postcard bytes before encryption. It guards against a root pointer and superblock that don't belong together, for example after a commit that was cut short.

## Encrypted objects (blocks 3 and up)

Every other block's payload is an encrypted envelope:

```rust
struct EncryptedObject {
    kind: ObjectKind,      // what the plaintext is
    version: u32,          // 1
    nonce: [u8; 12],       // random per encryption
    ciphertext: Vec<u8>,   // ChaCha20-Poly1305 output, including the 16-byte tag
}
```

`kind` and `version` are stored in the clear and are not authenticated by the AEAD; the reader doesn't rely on them. What a block holds is determined by the reference that led to it, and the plaintext is parsed as that type. See [Cryptography](cryptography.md).

`ObjectKind` values, by serialized index:

| Index | Variant | Plaintext |
| --- | --- | --- |
| 0 | `Superblock` | `Superblock` |
| 1 | `RootPointer` | Unused for encrypted objects |
| 2 | `Inode` | `Inode` |
| 3 | `DirectoryPage` | `DirectoryPage` |
| 4 | `ExtentMap` | `ExtentMap` |
| 5 | `FileDataChunk` | Raw file bytes |
| 6 | `AllocationMap` | `AllocationMapChunk` |

The envelope plus its 4-byte length prefix must fit in one block; otherwise the write fails with `DataTooLarge`. With 64 KiB blocks the envelope overhead is at most a few dozen bytes. The library budgets 200 bytes (`max_chunk_payload(block_size) = block_size - 200`), so one block holds 65,336 bytes of file data.

### References

```rust
struct ObjectRef { block_id: u64 }
```

`ObjectRef::null()` is `u64::MAX` and means "none".

### Superblock

The root of the object tree. Each commit writes a new one to a freshly allocated block.

```rust
struct Superblock {
    generation: u64,
    root_inode_ref: ObjectRef,       // the root directory's inode
    allocation_map: Vec<ObjectRef>,  // blocks holding the allocation bitmap, in order
    next_inode_id: u64,              // next inode ID to hand out
}
```

Superblocks written before the allocation map existed have only the first two fields (`SuperblockV1`). See [Compatibility](#format-versions-and-compatibility).

### Allocation map

A bitmap of the blocks in use as of the commit that wrote it, so mounting doesn't have to walk the whole tree.

```rust
struct AllocationMapChunk { bits: Vec<u8> }
```

- Chunk *i* covers blocks `i × B` to `(i + 1) × B − 1`, where `B = (block_size − 200 − 8) × 8` bits. With 64 KiB blocks, `B = 522,624`, so an 8 GiB vault (131,072 blocks) needs one chunk and a 1 TiB vault 33.
- Bit *j* of the chunk is byte `j / 8`, bit `j % 8` with the least significant bit first. A set bit means the block is in use.
- The last chunk is only as long as it needs to be: `ceil(bits / 8)` bytes.
- Bits for blocks 0 to 2 are never set; those blocks are reserved, not allocated.

The map written with a commit records the state *after* that commit: it includes the new superblock and the map's own blocks, and excludes the blocks the commit made stale (the previous superblock and map, and replaced inodes, pages, extent maps, and data). Every commit rewrites every chunk to newly allocated blocks.

### Inode

```rust
struct Inode {
    id: u64,                       // unique, never reused within a filesystem
    kind: InodeKind,               // File (0) or Directory (1)
    size: u64,                     // file size in bytes; 0 for directories
    directory_page_ref: ObjectRef, // directories: their page; files: null
    extent_map_ref: ObjectRef,     // files: their extent map; directories: null
    created_at: u64,               // Unix seconds
    modified_at: u64,              // Unix seconds
}
```

Inodes don't store a name or a parent; the directory entry that points at an inode holds its name. There are no permissions, owners, or link counts.

### Directory page

```rust
struct DirectoryPage { entries: Vec<DirectoryEntry> }

struct DirectoryEntry {
    name: String,          // UTF-8, 1 to 255 bytes, no '/' or NUL
    inode_ref: ObjectRef,  // block holding the entry's inode
    inode_id: u64,         // copy of the inode's ID
    kind: InodeKind,       // copy of the inode's kind
}
```

Each directory has exactly one page, so all of its entries must fit in one block. With 64 KiB blocks that's about 3,400 entries with 12-byte names, 2,100 with 24-byte names, or 900 with 64-byte names. Entries are kept in insertion order, and names are compared byte for byte (case-sensitive).

### Extent map

```rust
struct ExtentMap { entries: Vec<ExtentEntry> }

struct ExtentEntry {
    chunk_index: u64,      // which chunk of the file: byte offset / chunk size
    data_ref: ObjectRef,   // block holding the chunk
    plaintext_len: u32,    // bytes of file data in the chunk
}
```

Entries are sorted by `chunk_index`. A chunk with no entry is a hole and reads as zeros. Each file has exactly one extent map, which limits a file to about 8,200 chunks: roughly 536 MB in an 8 GiB vault, and slightly less in larger vaults because block numbers take more bytes.

### File data chunk

The plaintext is the file's bytes for that chunk: up to `block_size − 200` bytes, starting at byte `chunk_index × (block_size − 200)` of the file. The last chunk is usually shorter; `plaintext_len` in the extent entry gives the length.

## Example: a vault with one file

After formatting and writing a 100,000-byte file `notes.txt` (64 KiB blocks), the store holds:

| What | Count |
| --- | --- |
| Header, root pointers A and B | 3 |
| Superblock | 1 |
| Allocation map chunk | 1 |
| Root directory inode and page | 2 |
| `notes.txt` inode and extent map | 2 |
| Data chunks (65,336 + 34,664 bytes) | 2 |

Everything else is random. Each further commit writes new copies of the changed objects and frees the old ones.

## Format versions and compatibility

There is no explicit format version beyond the header's `version: 1` and the envelope's `version: 1`. Changes so far have been handled by trying layouts in order:

| Change | Readers before it | Readers after it |
| --- | --- | --- |
| Superblock gained `allocation_map` and `next_inode_id` (December 2026) | Fail to mount a filesystem with the new superblock: they parse it as the old layout and re-serialize it to check the checksum, which no longer matches. | Parse the new layout first, then fall back to `SuperblockV1`. With no allocation map, they walk the tree to rebuild the allocator, and the next commit writes the new layout. |

So a vault is upgraded the first time a newer client commits to it, after which older clients can't mount it.

When changing a persisted type:

1. Keep a copy of the old layout (like `SuperblockV1`) and fall back to it when parsing fails.
2. Make sure the old layout can't accidentally parse as the new one. Postcard fails on unexpected end of input, so appending fields is safe; reordering is not.
3. Add a test that writes the old layout and mounts it (see `rewrite_superblock_as_v1` in `src/tests.rs`).
4. Update this document and the [compatibility table](#format-versions-and-compatibility).
