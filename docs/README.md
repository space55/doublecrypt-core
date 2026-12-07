# doublecrypt-core documentation

doublecrypt-core is an encrypted filesystem library. It turns any store of fixed-size blocks (a file, a raw disk, or a remote server) into a filesystem with files and directories, and encrypts everything on the client, so the store only ever holds ciphertext and random padding.

It is the engine behind DoubleCrypt: the macOS app and its FSKit extension call it through a C ABI and a Swift wrapper, and `doublecrypt-server` serves the raw blocks it reads and writes.

## Contents

| Document | What it covers |
| --- | --- |
| [Architecture](architecture.md) | The layers of the crate, how a call flows through them, and the threading model. |
| [On-disk format](on-disk-format.md) | Every block type, byte by byte: header, root pointers, superblock, allocation map, inodes, directories, extent maps, data chunks. Format versions and compatibility. |
| [Cryptography](cryptography.md) | Vault keys, passwords, Argon2id, HKDF, ChaCha20-Poly1305, nonces, padding, and what an observer can and can't learn. |
| [Filesystem operations](filesystem-operations.md) | Paths, copy-on-write, the commit protocol, write buffering, reads and read-ahead, caches, mounting, crash recovery, free-space reporting, and scrubbing. |
| [Block stores](block-stores.md) | The `BlockStore` trait and its backends: memory, disk image, raw device, network, and the write-back cache. |
| [Network protocol](network-protocol.md) | The wire protocol to `doublecrypt-server`: transports, framing, messages, authentication, pipelining, reconnection. |
| [C ABI and Swift](ffi-and-swift.md) | Every exported C function, error codes, memory ownership, and the `DoubleCryptCore` Swift package. |
| [Performance](performance.md) | Round trips per operation, measurements, and the tuning constants. |
| [Testing and development](testing-and-development.md) | Building, the test suites, benchmarks, examples, and conventions for changes. |
| [Limitations and known issues](limitations.md) | What the library doesn't do yet and the sharp edges to know about. |

## Glossary

- **Block**: a fixed-size unit of storage, 64 KiB by default. Blocks are numbered from 0.
- **Block store**: anything implementing the `BlockStore` trait: it reads and writes whole blocks by number.
- **Object**: a serialized, encrypted structure stored in one block, such as an inode or a directory page.
- **Chunk**: a piece of file data stored in one block. With 64 KiB blocks a chunk holds up to 65,336 bytes.
- **Vault**: one filesystem on one store. Over the network, a vault is one EBS volume.
- **Vault key**: 32 random bytes that identify a vault to the server and authorize access. It can't decrypt anything.
- **Password**: chosen by the user; turned into the master key on the client. Never sent anywhere.
- **Master key**: 32 bytes derived from the password and vault key with Argon2id. The encryption key is derived from it with HKDF.
- **Commit**: making a set of changes durable and visible by writing a new superblock and pointing a root pointer at it.
- **Generation**: a counter that increases with every commit.
- **Round trip**: one request to the store and its response. Over the network this costs tens of milliseconds, so the library is designed to minimise them.
