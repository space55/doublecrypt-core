# doublecrypt-core

An encrypted, copy-on-write filesystem in Rust. Everything is encrypted on the client with ChaCha20-Poly1305, so the store holds only ciphertext and random padding: it can't see file names, sizes, contents, directory structure, or how full the vault is.

The filesystem runs on any store of fixed-size blocks: memory, a disk image, a raw block device such as an EBS volume, or a remote [`doublecrypt-server`](https://github.com/space55/doublecrypt-server) over TLS or WebSockets. It's embedded in the DoubleCrypt macOS app through a C ABI and a Swift package.

**Full documentation is in [`docs/`](docs/README.md).**

## Quick start

```rust
use std::sync::Arc;
use doublecrypt_core::block_store::MemoryBlockStore;
use doublecrypt_core::crypto::ChaChaEngine;
use doublecrypt_core::fs::FilesystemCore;
use doublecrypt_core::model::DEFAULT_BLOCK_SIZE;

let store = Arc::new(MemoryBlockStore::new(DEFAULT_BLOCK_SIZE, 64));
let crypto = Arc::new(ChaChaEngine::new(&[0xAA; 32]).unwrap());

let mut fs = FilesystemCore::new(store, crypto);
fs.init_filesystem().unwrap();

fs.create_directory("docs").unwrap();
fs.create_file("docs/hello.txt").unwrap();
fs.write_file("docs/hello.txt", 0, b"Hello, encrypted world!").unwrap();
fs.sync().unwrap();

assert_eq!(fs.read_file("docs/hello.txt", 0, 4096).unwrap(), b"Hello, encrypted world!");
for entry in fs.list_directory("docs").unwrap() {
    println!("{} {:?} {} bytes", entry.name, entry.kind, entry.size);
}
```

### A network vault

A vault on `doublecrypt-server` has two secrets: a random **vault key**, which the server uses to find and attach the vault's volume, and a **password**, which never leaves the client and is turned into the encryption key with Argon2id.

```rust
use std::sync::Arc;
use doublecrypt_core::crypto::{derive_master_key, generate_vault_key, ChaChaEngine};
use doublecrypt_core::fs::FilesystemCore;
use doublecrypt_core::network_store::{NetworkBlockStore, NetworkBlockStoreConfig};

let vault_key = generate_vault_key(); // tag the server volume with BLAKE3(vault_key)
let master_key = derive_master_key(b"correct horse battery staple", &vault_key)?;

let store = NetworkBlockStore::from_config(
    NetworkBlockStoreConfig::new("wss://storagecdn.doublecrypt.dev/", "", vault_key),
)?;
let mut fs = FilesystemCore::new(Arc::new(store), Arc::new(ChaChaEngine::new(&master_key)?));
fs.open()?; // or init_filesystem() for a new vault
```

## Features

- **Client-side encryption**: ChaCha20-Poly1305 with a random nonce per object; HKDF-SHA256 from a master key; Argon2id (64 MiB, 3 passes) from the password, salted by the vault key. See [Cryptography](docs/cryptography.md).
- **Nothing leaks through the layout**: every object fills a whole block with random padding, free blocks are random, and blocks are allocated at random.
- **Crash-safe commits**: copy-on-write with alternating A/B root pointers; a commit becomes visible with one block write, and mounting falls back to the other slot if the newest is bad.
- **Few round trips**: reads fetch everything they need in one request, commits send all their blocks in one batch then the root pointer, sequential reads fetch 2 MiB ahead, and mounting reads a stored allocation bitmap instead of walking the tree. See [Performance](docs/performance.md).
- **Backends**: memory, disk image, raw device, and network (TLS over TCP, or WebSocket for Cloudflare and load balancers), plus an optional write-back block cache.
- **Embeddable**: a C ABI with a generated header, and the `DoubleCryptCore` Swift package.

## Documentation

| Page | Covers |
| --- | --- |
| [Architecture](docs/architecture.md) | Layers, call flow, threading |
| [On-disk format](docs/on-disk-format.md) | Every block type, byte by byte, and compatibility |
| [Cryptography](docs/cryptography.md) | Keys, derivation, encryption, threat model |
| [Filesystem operations](docs/filesystem-operations.md) | Commits, buffering, caches, mounting, crash safety |
| [Block stores](docs/block-stores.md) | The backends and the block cache |
| [Network protocol](docs/network-protocol.md) | The wire protocol to `doublecrypt-server` |
| [C ABI and Swift](docs/ffi-and-swift.md) | Every exported function and the Swift wrapper |
| [Performance](docs/performance.md) | Round trips, measurements, tuning |
| [Testing and development](docs/testing-and-development.md) | Building, tests, examples |
| [Limitations](docs/limitations.md) | Limits and known issues |

## Building

```bash
cargo test                 # run the tests
cargo build --release      # static and dynamic libraries in target/release/
./build-swift.sh           # release build + C header in include/
cd swift && swift build    # the Swift package
```

See [`swift/DOUBLECRYPT.md`](swift/DOUBLECRYPT.md) for using the Swift package.

## Limits

With 64 KiB blocks, a file can be at most about 536 MB and a directory can hold about 2,000 entries, because each file's extent map and each directory's page must fit in one block. See [Limitations](docs/limitations.md).

## Contributing

Keep the documentation current: any change to behaviour, formats, the protocol, or the C ABI updates the matching pages in `docs/` in the same commit. See [AGENTS.md](AGENTS.md).

## License

MIT
