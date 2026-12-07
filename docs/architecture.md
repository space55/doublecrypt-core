# Architecture

## Goals

- **The store learns nothing.** Every byte the store holds is either ciphertext or random. Free space looks like used space, and all metadata (names, sizes, directory structure) is encrypted.
- **Encryption happens on the client.** The server stores and returns blocks; it never sees the password or the encryption key.
- **Crash safety without a journal.** Changes are copy-on-write. A commit becomes visible with a single block write, so a crash leaves either the old state or the new one.
- **Few round trips.** Most operations need only a handful of requests to the store, because each network request costs tens of milliseconds.
- **Embeddable.** A plain Rust API, plus a C ABI and a Swift package, with no async runtime.

## Layers

Each layer uses only the layers below it.

```
┌──────────────────────────────────────────────────────────┐
│ ffi.rs           C ABI: opaque handle, integer errors     │
│ swift/           DoubleCryptCore Swift wrapper            │
├──────────────────────────────────────────────────────────┤
│ fs.rs            FilesystemCore: paths, files, dirs,      │
│                  write buffer, caches, staging, commits   │
├───────────────────────┬──────────────────────────────────┤
│ transaction.rs        │ allocator.rs                      │
│ A/B root pointers     │ random free-block allocation      │
├───────────────────────┴──────────────────────────────────┤
│ codec.rs         serialize (postcard) + encrypt + pad     │
├──────────────────────────────────────────────────────────┤
│ crypto.rs        ChaCha20-Poly1305, HKDF, Argon2id        │
├──────────────────────────────────────────────────────────┤
│ cached_store.rs  optional write-back LRU block cache      │
├──────────────────────────────────────────────────────────┤
│ block_store.rs   BlockStore trait; memory, disk, device   │
│ network_store.rs NetworkBlockStore (TLS or WebSocket)     │
│ proto.rs         wire protocol messages (prost)           │
├──────────────────────────────────────────────────────────┤
│ model.rs         persisted types    error.rs  errors      │
└──────────────────────────────────────────────────────────┘
```

| Module | Responsibility |
| --- | --- |
| `model` | Every persisted type (`StorageHeader`, `RootPointer`, `Superblock`, `AllocationMapChunk`, `Inode`, `DirectoryPage`, `ExtentMap`, `EncryptedObject`) and the reserved block numbers. |
| `error` | `FsError`, `FsResult`, and the integer `FsErrorCode` used by the C ABI. |
| `block_store` | The `BlockStore` trait and the memory, disk-image, and raw-device backends. |
| `network_store` | `NetworkBlockStore`, a client for `doublecrypt-server` over TLS or WebSocket. |
| `cached_store` | `CachedBlockStore`, a write-back LRU cache in front of any store. |
| `proto` | Hand-written prost types for the wire protocol, shared with the server. |
| `crypto` | The `CryptoEngine` trait, `ChaChaEngine`, vault key generation, and master key derivation. |
| `codec` | Turning objects into block-sized buffers and back: serialize, encrypt, frame, pad. |
| `allocator` | `BitmapAllocator`, which tracks free blocks and hands out a random one. |
| `transaction` | `TransactionManager`, which writes the A/B root pointers and recovers the latest one. |
| `fs` | `FilesystemCore`, the filesystem itself. |
| `ffi` | The exported C functions. |

## The object tree

The filesystem is a tree of encrypted objects, each in its own block:

```
block 1 or 2: RootPointer ──► Superblock ──┬─► AllocationMapChunk …
                                           └─► Inode (root directory)
                                                 └─► DirectoryPage
                                                       ├─► Inode (file) ─► ExtentMap ─┬─► data chunk
                                                       │                              └─► data chunk …
                                                       └─► Inode (directory) ─► DirectoryPage ─► …
```

Objects are never modified in place. Changing anything writes new copies of the changed object and of every object on the path above it, up to a new superblock, and then a root pointer is written to point at that superblock. See [Filesystem operations](filesystem-operations.md).

## How a call flows

Writing a file and syncing, from the FSKit extension:

1. Swift calls `DoubleCryptFS.writeFile`, which calls `fs_write_file`.
2. `FilesystemCore::write_file` copies the data into the file's in-memory write buffer, split into chunks. Nothing is sent yet. If the write only partly covers an existing chunk, that chunk is read first, in one batched request for the whole write.
3. Later, `sync()` flushes the buffer. `flush_file` encrypts each dirty chunk into a newly allocated block, writes a new extent map and inode, and calls `commit_cow_chain`, which writes new directory pages and inodes up to the root.
4. All those blocks are *staged* in memory. `commit_superblock` adds a fresh allocation map and a new superblock, sends every staged block to the store in one `write_blocks` call, and then writes the root pointer in a second call.
5. Blocks the old tree used are freed in the allocator.
6. `store.sync()` asks the store to make the writes durable (an `fsync` on the server).

Reads take the same path in reverse: path resolution reads inodes and directory pages (usually from the object cache), and file data is fetched with one `read_blocks` call per read, plus read-ahead when reads are sequential.

## Threading model

- `FilesystemCore` is not `Sync`: mutations take `&mut self`, and the caches use `RefCell`. Callers serialise access to one instance. The FSKit extension does this with a Swift actor; the C handle must not be used from two threads at once.
- Block stores are `Send + Sync`. `NetworkBlockStore` holds one connection behind a mutex, so concurrent calls on the same store queue up.
- There is no async runtime. Network I/O is blocking with timeouts; batching (`read_blocks` and `write_blocks`) provides the concurrency on the wire.

## Where state lives

| State | Where | Lifetime |
| --- | --- | --- |
| Persisted filesystem | The block store | Permanent |
| Current superblock | `FilesystemCore::superblock` | Until the next commit |
| Free/used blocks | `BitmapAllocator`, persisted as the allocation map at each commit | Rebuilt at mount |
| Unflushed file writes | `FilesystemCore::write_buffer` | Until `flush`/`sync` or a metadata operation |
| Blocks written but not yet sent | `FilesystemCore::staged` | Until the end of the current commit |
| Decrypted metadata | `obj_cache` (256 objects) | LRU |
| Decrypted file data | `chunk_cache` (512 chunks, 32 MiB at 64 KiB) | LRU |
| Raw blocks (optional) | `CachedBlockStore` | LRU, dirty blocks until `sync` |
