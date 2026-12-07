# Performance

Over the network, latency dominates everything else. A round trip to `storagecdn.doublecrypt.dev` through Cloudflare takes about 48 ms, while encrypting a 64 KiB block takes microseconds. So the design goal is to need as few requests to the store as possible, and to make each one carry as much as possible.

## Where time goes

| Cost | Typical size | Notes |
| --- | --- | --- |
| Round trip to the server | 20 to 50 ms | Per request, or per batch of up to 64 pipelined requests |
| Transferring a 64 KiB block | about 10 ms at 50 Mbit/s | Every object occupies a whole block, however small |
| Argon2id key derivation | about 70 ms | Once per mount or format |
| Encrypting or decrypting a block | well under 1 ms | ChaCha20-Poly1305 |
| Choosing a free block | constant time | `BitmapAllocator` keeps a dense array of free blocks |

## Round trips per operation

Pinned by `test_operations_use_few_round_trips` and `test_sequential_reads_are_read_ahead` in `src/tests.rs`:

| Operation | Store requests |
| --- | --- |
| Create a file or directory, rename, delete | 2: one batch with every new block, then the root pointer |
| Overwrite part of a file and sync | 4: read the partly overwritten chunk, the batch, the root pointer, the sync |
| Mount | 3: header and both root pointers, the superblock, the allocation map |
| List a directory | 1 for every entry's inode, plus 2 per directory level not already cached |
| Read a file | 1 for all its data, plus 1 for the extent map if not cached |
| Read a 4 MB file sequentially in 128 KiB pieces | 3 or fewer, thanks to read-ahead |

## Measurements

A local `doublecrypt-server` behind a proxy that adds 24 ms in each direction (48 ms round trips, like the production server), with no bandwidth limit, comparing the code before and after request batching (December 2026):

| Operation | Before | After |
| --- | --- | --- |
| Format | 0.26 s | 0.10 s |
| Create a directory and 50 empty files | 31.5 s | 5.4 s |
| Write a 20 MB file and sync | 1.5 s | 0.65 s |
| Mount | 5.8 s | 0.15 s |
| List the 50-file directory | 0.00 s (cached by the old mount's tree walk) | 0.27 s |
| Read the 20 MB file in 128 KiB pieces | 24.1 s | 0.8 s |
| Rename and delete a file | 0.8 s | 0.26 s |

With a real connection, bandwidth becomes the limit for large transfers: at 50 Mbit/s down, reading 20 MB takes at least 3.4 s however few requests it needs.

The scratch benchmark used for these numbers formatted a vault, created files, wrote and synced, then mounted again with a new `FilesystemCore` and timed listing and reading. To reproduce it, run `doublecrypt-server serve --no-tls --transport websocket --device <file> --auth-token-hash <hash>` locally, put a latency-adding TCP proxy in front of it, and point a small program using `NetworkBlockStore::from_config` at `ws://127.0.0.1:<proxy port>/`.

## Tuning constants

| Constant | Where | Value | Effect |
| --- | --- | --- | --- |
| `DEFAULT_BLOCK_SIZE` | `model.rs` | 65536 | Block size for local stores; the server sets its own. Larger blocks mean fewer, bigger requests, and more waste for small objects. |
| `READ_AHEAD_CHUNKS` | `fs.rs` | 32 | Chunks fetched past a sequential read: 2 MiB. |
| `CHUNK_CACHE_CAPACITY` | `fs.rs` | 512 | Decrypted data chunks kept: 32 MiB. |
| Object cache | `fs.rs` | 256 | Decrypted metadata objects kept. |
| `COMMIT_RESERVE_BLOCKS` | `fs.rs` | 64 | Blocks held back from the reported free space. |
| `PIPELINE_BATCH` | `network_store.rs` | 64 | Requests in flight per round trip on the client. |
| `MAX_PIPELINE_BATCH` | server `server.rs` | 64 | Requests the server runs concurrently per batch. |
| Scrub batch | `fs.rs` | 64 | Blocks per request when filling free space. |

With 64-request batches of 64 KiB blocks and a 48 ms round trip, one connection tops out at roughly 85 MB/s, because each batch waits for its responses before the next is sent.

## Ideas not yet done

- **Group commits.** Every metadata operation commits on its own, so creating 50 files is 100 round trips. Deferring commits until `sync` (or a timer) would make bulk creates nearly free.
- **Flush several files in one commit.** `flush_all` commits once per buffered file.
- **Keep the pipeline full.** Both ends send 64 requests and wait. A sliding window (and a server that reads continuously instead of in batches) would raise the throughput ceiling on fast connections.
- **Rewrite only changed allocation map chunks.** Every commit rewrites the whole map: one block for vaults up to about 32 GiB, but 33 blocks for 1 TiB.
- **Smaller metadata reads.** Every object fills a 64 KiB block, so a walk of the tree downloads 64 KiB per inode. Reading only the used part would cut bandwidth, at the cost of revealing object sizes to the server.
- **Concurrent requests.** One connection serves one request at a time from the filesystem's point of view, so a large read delays a directory listing.
