# Agent guide for doublecrypt-core

doublecrypt-core is the Rust library behind DoubleCrypt: an encrypted, copy-on-write filesystem that stores fixed-size ciphertext blocks on a local file, a raw device, or a remote `doublecrypt-server`. It exposes a C ABI and a Swift package for the macOS app.

## Keep the documentation up to date

Documentation is part of every change. When you change this repository, update every document the change affects in the same commit:

- `README.md`: the overview, quick start, and module summaries.
- `docs/`: the detailed documentation (see `docs/README.md` for the index). In particular:
  - Changes to anything persisted (block layout, `model.rs` types, the superblock, the allocation map, root pointers) go in `docs/on-disk-format.md`, including how older formats are still read.
  - Changes to keys, key derivation, or encryption go in `docs/cryptography.md`. Changing a KDF parameter, salt context, or HKDF label changes every derived key, so say so explicitly.
  - Changes to the wire protocol (`proto/blockstore.proto`, `src/proto.rs`, `src/network_store.rs`) go in `docs/network-protocol.md`, and must stay compatible with `doublecrypt-server` or be released together with it.
  - Changes to the C ABI (`src/ffi.rs`) or the Swift wrapper (`swift/Sources/DoubleCryptCore`) go in `docs/ffi-and-swift.md` and `swift/DOUBLECRYPT.md`.
  - Changes to how operations read, write, cache, or commit go in `docs/filesystem-operations.md` and, if they change round trips, `docs/performance.md`.
  - New limitations or known issues, or fixes for listed ones, go in `docs/limitations.md`.
- Doc comments in the code, which `cargo doc` publishes.

If a change makes a document wrong, fix the document; don't leave it for later. If you find documentation that is already wrong, correct it as part of your change. New public items need doc comments.

## Working in this repo

- Build and test: `cargo test` (about 15 seconds). Benchmarks: `cargo test --release bench_ -- --nocapture`.
- After changing `src/ffi.rs` or anything the Swift package uses, run `./build-swift.sh`, then `cd swift && swift build`. The generated header in `include/` is not committed.
- Format with `rustfmt --edition 2021` on the files you touched.
- Request counts matter more than CPU time: over the network each store call is a round trip of tens of milliseconds. `src/tests.rs` pins the number of store calls for common operations (`test_operations_use_few_round_trips`); keep those counts, or update the test and `docs/performance.md` deliberately.
- Formats on disk are long-lived. Existing vaults must keep mounting: when you change a persisted type, keep reading the old layout (see `SuperblockV1` for the pattern) and add a test that mounts the old layout.
- Never log or print key material, passwords, or vault keys.
