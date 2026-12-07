# Testing and development

## Layout

```
doublecrypt-core/
├── AGENTS.md              instructions for coding agents (keep docs current)
├── Cargo.toml
├── build-swift.sh         release build + C header
├── cbindgen.toml          header generation settings
├── docs/                  this documentation
├── examples/              runnable examples
├── include/               generated C header (not committed)
├── proto/blockstore.proto reference copy of the wire protocol
├── src/
│   ├── lib.rs             module list
│   ├── model.rs           persisted types
│   ├── error.rs           errors and C error codes
│   ├── block_store.rs     BlockStore trait; memory, disk, device stores
│   ├── network_store.rs   doublecrypt-server client
│   ├── cached_store.rs    write-back LRU cache
│   ├── proto.rs           wire protocol types
│   ├── crypto.rs          encryption and key derivation
│   ├── codec.rs           object framing and encryption
│   ├── allocator.rs       block allocator
│   ├── transaction.rs     root pointers
│   ├── fs.rs              the filesystem
│   ├── ffi.rs             C ABI
│   ├── tests.rs           integration tests
│   ├── edge_tests.rs      edge cases
│   └── bench_tests.rs     benchmarks
└── swift/                 DoubleCryptCore Swift package
```

## Building

```bash
cargo build                 # debug
cargo build --release       # optimized, including the static library
./build-swift.sh            # release build + include/doublecrypt_core.h
cd swift && swift build     # check the Swift wrapper
cargo doc --open            # API documentation from doc comments
```

There are no Cargo features; the network client and protocol types are always built.

## Tests

```bash
cargo test                  # everything, about 15 seconds
cargo test --lib scrub      # tests with "scrub" in the name
```

| Suite | What it covers |
| --- | --- |
| Unit tests in `allocator.rs`, `block_store.rs`, `cached_store.rs`, `codec.rs`, `crypto.rs` | Each module on its own. |
| `src/tests.rs` | The filesystem end to end on a `MemoryBlockStore`: files, directories, renames across directories, persistence across remounts, key derivation vectors, the wire protocol, scrubbing, space reporting, round-trip counts, read-ahead, mounting from the allocation map and from old superblocks, reformatting, and root pointer fallback. |
| `src/edge_tests.rs` | Edge cases: name validation and limits, Unicode names, name collisions, gaps and reads past the end, chunk boundaries, many files and commits, running out of space, wrong keys, the C ABI with null pointers, and the disk-image and device backends (using a regular file as a fake device). |
| `src/bench_tests.rs` | Benchmarks (they also run as tests); see below. |
| Doc tests | Examples in doc comments compile; network ones are `no_run`. |

Useful helpers in `src/tests.rs`:

- `make_fs()`: a formatted filesystem on a 1024-block memory store, with its store and engine, so a test can remount with `FilesystemCore::new(store, crypto)` and `open()`.
- `CountingStore`: wraps a memory store and counts calls (each is a round trip on a network store). Use `take_calls()` to read and reset the count. Add a check with it whenever you change how an operation reads or writes.
- `rewrite_superblock_as_v1`: rewrites the current superblock in the pre-allocation-map layout, to test compatibility.

There are no automated tests against a real server. To check one by hand, run `doublecrypt-server` in static mode (`serve --device <file> --auth-token-hash <hash> --no-tls --transport websocket`) and use the `network_mount` example or a small program with `ws://127.0.0.1:<port>/`.

## Benchmarks

```bash
cargo test --release bench_ -- --nocapture
```

They measure in-memory throughput: sequential and random reads, writes, syncs, `stat` against `list_directory`, file creation, listing as directories grow, and write amplification. They don't include network latency, which dominates in practice; see [Performance](performance.md).

## Examples

| Example | What it does |
| --- | --- |
| `cargo run --example create_image` | Creates a small disk image with some files and prints its path. |
| `cargo run --example network_mount -- --addr <addr> --server-name <sni> --ca <pem> --vault-key <hex> --password <pw> [--init]` | Connects to a server, optionally formats, and does some file operations. |
| `cargo run --example derive_key -- "<passphrase>"` | Derives a 32-byte key from a passphrase with BLAKE3 key derivation. This is not how the apps derive master keys (they use Argon2id with the vault key); it's for experiments. |
| `cargo run --example hash -- "<text>"` | Prints a BLAKE3 hash. |

## Making changes

- Read [AGENTS.md](../AGENTS.md). Documentation changes go in the same commit as the code they describe.
- Format the files you touched with `rustfmt --edition 2021 <files>`. Some older files aren't fully formatted; don't reformat unrelated code in the same change.
- Keep request counts low. If a change adds a request to a common operation, the round-trip tests will fail; that's deliberate.
- Anything persisted must stay readable. Follow the steps in [On-disk format](on-disk-format.md#format-versions-and-compatibility).
- Code reachable from the C ABI must not panic. Return an error instead.
- After changing the C ABI or the Swift wrapper, run `./build-swift.sh` and `swift build`, then build the macOS app.

## Releasing to the macOS app

The app (`doublecrypt-macos`) links the static library through the Swift package. To ship a core change:

1. Commit and push the core.
2. Run `./build-swift.sh` so `target/release/libdoublecrypt_core.a` is current.
3. Build, archive, and upload the app from its repository.

If the change affects the on-disk format, older app builds may not be able to mount vaults that newer builds have written to. Say so in the release notes.
