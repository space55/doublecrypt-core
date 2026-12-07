# Block stores

Everything the filesystem persists goes through the `BlockStore` trait (`src/block_store.rs`), so the same filesystem runs on memory, a disk image, a raw device, or a remote server.

## The trait

```rust
pub trait BlockStore: Send + Sync {
    fn block_size(&self) -> usize;
    fn total_blocks(&self) -> u64;
    fn read_block(&self, block_id: u64) -> FsResult<Vec<u8>>;
    fn write_block(&self, block_id: u64, data: &[u8]) -> FsResult<()>;
    fn sync(&self) -> FsResult<()> { Ok(()) }
    fn read_blocks(&self, block_ids: &[u64]) -> FsResult<Vec<Vec<u8>>>;       // default: one at a time
    fn write_blocks(&self, blocks: &[(u64, &[u8])]) -> FsResult<()>;          // default: one at a time
}
```

Contract:

- Blocks are all `block_size()` bytes. `read_block` returns exactly that many; `write_block` is given exactly that many.
- `read_blocks` returns the blocks in the order requested. Requests may contain any IDs in any order; the filesystem doesn't send duplicates.
- When `write_blocks` returns `Ok`, every block in it has been written. The filesystem relies on this to order a commit: it writes the root pointer only after the batch containing everything it refers to has returned. A store must not let a later write overtake an earlier one that has already returned.
- `sync` makes everything written so far durable.
- Implementations are `Send + Sync`; the filesystem holds them in an `Arc<dyn BlockStore>`.

The batch methods matter: the filesystem always asks for everything it needs at once, so a store with per-request latency should override them. The defaults call `read_block` and `write_block` in a loop.

## MemoryBlockStore

A `HashMap` behind a mutex. Unwritten blocks read as zeros. Used by the tests; also counts writes (`write_count`) for benchmarks.

```rust
let store = MemoryBlockStore::new(65536, 1024);
```

## DiskBlockStore

A regular file used as a block device, with positioned I/O (`pread`/`pwrite`), so concurrent reads don't contend on a file offset. `sync` calls `fsync`.

```rust
// Create a new image, filled with random bytes; fails if the file exists.
let store = DiskBlockStore::create("vault.dcfs", 65536, 1024)?;
// Open an existing image; pass 0 blocks to infer the count from the file size.
let store = DiskBlockStore::open("vault.dcfs", 65536, 0)?;
```

## DeviceBlockStore

A raw block device such as `/dev/xvdf` or `/dev/nvme1n1`. Like `DiskBlockStore`, but it finds the device's size with `lseek(SEEK_END)`, because `stat` reports 0 bytes for block devices.

```rust
let store = DeviceBlockStore::open("/dev/xvdf", 65536, 0)?;       // existing
let store = DeviceBlockStore::initialize("/dev/xvdf", 65536, 0)?; // fill with random data first
```

`initialize` writes random data to every block, which takes a long time on large devices. The process needs read and write access to the device node (root, or the `disk` group on Linux).

Both file-based stores are Unix-only (`std::os::unix::fs::FileExt`).

## NetworkBlockStore

A client for `doublecrypt-server` (`src/network_store.rs`). See [Network protocol](network-protocol.md) for the wire format.

```rust
use doublecrypt_core::network_store::{NetworkBlockStore, NetworkBlockStoreConfig};

let store = NetworkBlockStore::from_config(
    NetworkBlockStoreConfig::new("wss://storagecdn.doublecrypt.dev/", "", vault_key)
        .connect_timeout(Duration::from_secs(10))
        .io_timeout(Duration::from_secs(30)),
)?;
```

| Setting | Meaning | Default |
| --- | --- | --- |
| `addr` | `"host:port"` for TLS over TCP; `"wss://host[:port][/path]"` for WebSocket over TLS; `"ws://…"` for WebSocket without TLS | (required) |
| `server_name` | TLS server name (SNI) and certificate name. Empty means the URL's host, for WebSocket addresses. | (required) |
| `ca_cert` | PEM file of CA certificates to trust. Empty means the system's trusted roots. | empty |
| `vault_key` | 32 bytes sent to authenticate | (required) |
| `connect_timeout` | TCP connect timeout | 10 s |
| `io_timeout` | Read and write timeout on the socket | 30 s |

Connecting opens the connection, authenticates, and asks the server for the block size and count (`GetInfo`). From then on:

- **One connection**, behind a mutex. Calls from several threads queue on it.
- **Batches are pipelined.** `read_blocks` and `write_blocks` send up to 64 requests (`PIPELINE_BATCH`), flush them together, then read the 64 responses, and repeat. A batch of N blocks costs about `ceil(N / 64)` round trips.
- **One retry.** If an operation fails for any reason, including an error response from the server, the store reconnects (and re-authenticates) and runs the whole operation once more. Reads and writes are idempotent, so retrying a batch is safe.
- The vault key is zeroized when the config is dropped.

## CachedBlockStore

A write-back LRU cache in front of any store (`src/cached_store.rs`):

```rust
let store = CachedBlockStore::new(inner, 1024); // capacity in blocks, at least 16
```

- Reads are served from the cache when possible. Misses are fetched from the inner store (in one batch for `read_blocks`) and cached.
- Writes go into the cache, marked dirty, and **aren't sent** until `sync()`, which writes every dirty block in one `write_blocks` call, or until a dirty block is evicted to make room, which writes it immediately.

Because writes are deferred and then sent together, the cache doesn't preserve the order in which they were made. In particular, a commit's root pointer can reach the inner store in the same batch as, or before, the blocks it points to. With a network store underneath, that batch is processed concurrently by the server. Until the batch completes, the vault on the server may have a root pointer whose tree isn't fully written, so an interruption at that moment can leave it inconsistent. See [Limitations](limitations.md#the-write-back-cache-breaks-commit-ordering).

`FilesystemCore` has its own caches of decrypted objects and file data (see [Filesystem operations](filesystem-operations.md#caches)), so `CachedBlockStore` isn't needed for read performance.

The C function `fs_create_network` always puts a `CachedBlockStore` in front of the network store: its `cache_blocks` argument sets the capacity, and 0 means 256 blocks, not "no cache". The macOS app passes 0.

## Writing a new backend

Implement `BlockStore`. Override `read_blocks` and `write_blocks` if requests have latency. Make sure `write_blocks` doesn't return until its writes are applied, so that commits stay ordered. Then pass it to `FilesystemCore::new` as an `Arc<dyn BlockStore>`; nothing else needs to change.

For tests that need to count round trips, see `CountingStore` in `src/tests.rs`, which wraps `MemoryBlockStore` and counts calls.
