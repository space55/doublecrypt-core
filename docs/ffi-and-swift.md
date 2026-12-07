# C ABI and Swift

The crate builds as a static library (`libdoublecrypt_core.a`), a dynamic library, and a Rust library. The C ABI is in `src/ffi.rs`; the header `include/doublecrypt_core.h` is generated from it by cbindgen and isn't committed. The `swift/` directory is a Swift package, `DoubleCryptCore`, that wraps the C ABI.

## Building

```bash
cargo install cbindgen     # once
./build-swift.sh           # cargo build --release, then regenerate include/doublecrypt_core.h
cd swift && swift build    # check the Swift package compiles
```

The Swift package force-loads `target/release/libdoublecrypt_core.a` by absolute path (see `swift/Package.swift`), so build the Rust library before building anything that depends on the package. The macOS app references the package as `../../doublecrypt-core/swift`.

## Conventions

- **Handles.** A filesystem is an opaque `FsHandle *`, created by one of the `fs_create*` functions and freed with `fs_destroy`. A handle isn't thread-safe: use it from one thread at a time.
- **Return values.** Functions return `int32_t`: `0` on success or a negative `FsErrorCode`. Constructors return a handle, or `NULL` on any failure (the reason isn't reported).
- **Strings.** Paths and names are NUL-terminated UTF-8. Invalid UTF-8 is `InvalidArgument`.
- **Buffers in.** Data passed to Rust is borrowed for the duration of the call.
- **Buffers out.** `fs_read_file` writes into a buffer the caller provides. Functions that return strings (`fs_list_root`, `fs_list_dir`) allocate them in Rust; free them with `fs_free_string` and nothing else.
- **Keys.** Key arguments are a pointer and a length. Master keys should be 32 bytes. Vault keys must be exactly 32 bytes.
- **Panics.** Rust code shouldn't panic across the boundary; a panic aborts the host process. Treat any panic reachable from the C ABI as a bug.

## Error codes

| Code | Name | Produced by |
| --- | --- | --- |
| 0 | `Ok` | |
| -1 | `NotFound` | `FileNotFound`, `DirectoryNotFound`, `BlockNotFound`, `ObjectNotFound` (a block that doesn't hold an object) |
| -2 | `AlreadyExists` | `FileAlreadyExists`, `DirectoryAlreadyExists` |
| -3 | `NoSpace` | `NoFreeBlocks`, `DataTooLarge` (an object too big for one block: a huge file or directory) |
| -4 | `InvalidArgument` | Null pointers, bad UTF-8, `BlockOutOfRange`, `BlockSizeMismatch` |
| -5 | `NotInitialized` | `NotInitialized`, `InvalidSuperblock`, `InvalidRootPointer` |
| -6 | `IoError` | Not currently produced by the core; the Swift factories use it for "couldn't create a handle" |
| -7 | `CryptoError` | `Encryption`, `Decryption`: usually the wrong password |
| -8 | `InternalError` | `Serialization`, `Deserialization`, `Internal` (including network errors) |
| -9 | `BufferTooSmall` | `fs_read_file` when the buffer is smaller than the data |
| -10 | `NotAFile` | A file operation on a directory |
| -11 | `NotADirectory` | A directory operation on a file |
| -12 | `DirectoryNotEmpty` | Removing a non-empty directory |
| -13 | `NameTooLong` | A name over 255 bytes |

Network failures (connection refused, timeouts, authentication failure, server errors) are all `InternalError`. The macOS extension maps `NotFound` to `ENOENT`, `CryptoError` to `EACCES`, and so on.

## Functions

### Creating and destroying handles

| Function | Description |
| --- | --- |
| `FsHandle *fs_create(uint64_t total_blocks, const uint8_t *master_key, size_t master_key_len)` | In-memory filesystem with 64 KiB blocks. For tests. |
| `FsHandle *fs_create_disk(const char *path, uint64_t total_blocks, uint32_t block_size, int32_t create_new, const uint8_t *master_key, size_t master_key_len)` | Disk image. `create_new != 0` creates a new random-filled file (failing if it exists); otherwise opens one. `total_blocks = 0` infers the size from the file; `block_size = 0` means 65536. |
| `FsHandle *fs_create_device(const char *path, uint64_t total_blocks, uint32_t block_size, int32_t initialize, const uint8_t *master_key, size_t master_key_len)` | Raw block device. `initialize != 0` fills it with random data first. |
| `FsHandle *fs_create_network(const char *addr, const char *server_name, const char *ca_cert_path, uint32_t cache_blocks, const uint8_t *vault_key, size_t vault_key_len, const uint8_t *master_key, size_t master_key_len)` | Connects and authenticates to `doublecrypt-server`. `addr` is `host:port` or a `wss://` URL; empty `server_name` uses the URL's host; empty `ca_cert_path` uses the system roots. Always adds a write-back `CachedBlockStore` of `cache_blocks` blocks (0 means 256). |
| `void fs_destroy(FsHandle *handle)` | Frees the handle and closes any connection. Doesn't flush: call `fs_sync` first. |

Creating a handle doesn't format or mount. Follow it with `fs_init_filesystem` or `fs_open`.

### Lifecycle

| Function | Description |
| --- | --- |
| `int32_t fs_init_filesystem(FsHandle *)` | Format a new filesystem, replacing anything on the store. |
| `int32_t fs_open(FsHandle *)` | Mount an existing filesystem. |
| `int32_t fs_flush(FsHandle *)` | Commit all buffered writes, without asking the store to make them durable. |
| `int32_t fs_sync(FsHandle *)` | Commit all buffered writes, then sync the store. |

### Files and directories

All paths are relative to the root; see [Paths](filesystem-operations.md#paths).

| Function | Description |
| --- | --- |
| `int32_t fs_create_file(FsHandle *, const char *path)` | Create an empty file. |
| `int32_t fs_write_file(FsHandle *, const char *path, uint64_t offset, const uint8_t *data, size_t len)` | Write at an offset, extending the file if needed. Buffered until a flush. |
| `int32_t fs_read_file(FsHandle *, const char *path, uint64_t offset, size_t len, uint8_t *out_buf, size_t *out_len)` | Read up to `len` bytes into `out_buf`, which must hold `len` bytes. Sets `*out_len` to the number read. |
| `int32_t fs_create_dir(FsHandle *, const char *path)` | Create a directory. |
| `int32_t fs_remove_file(FsHandle *, const char *path)` | Remove a file or an empty directory. |
| `int32_t fs_rename(FsHandle *, const char *old_path, const char *new_path)` | Rename or move. Fails if the destination exists. |
| `int32_t fs_stat(FsHandle *, const char *path, uint64_t *out_size, int32_t *out_kind, uint64_t *out_inode_id)` | Size, kind (0 = file, 1 = directory), and inode ID. `""` is the root. |
| `char *fs_list_root(FsHandle *, int32_t *out_error)` | List the root directory as JSON. |
| `char *fs_list_dir(FsHandle *, const char *path, int32_t *out_error)` | List a directory as JSON. On failure returns `NULL` and writes the code to `*out_error` (which may be `NULL`). |
| `void fs_free_string(char *s)` | Free a string returned by a listing. |

Listings are a JSON array:

```json
[
  {"name": "notes.txt", "kind": "File", "size": 100000, "inode_id": 7},
  {"name": "photos", "kind": "Directory", "size": 0, "inode_id": 3}
]
```

### Space and scrubbing

| Function | Description |
| --- | --- |
| `int32_t fs_space_info(FsHandle *, uint64_t *out_bytes_per_block, uint64_t *out_total_blocks, uint64_t *out_available_blocks)` | Capacity for `statfs`. See [Free space](filesystem-operations.md#free-space). |
| `int32_t fs_scrub_free_blocks(FsHandle *)` | Fill every free block with random data. |
| `int32_t fs_scrub_free_blocks_with_progress(FsHandle *, FsProgressCallback callback, void *context)` | The same, calling `callback(context, done, total)` before the first batch and after each batch of 64 blocks. Return non-zero from the callback to stop early; the call still returns 0. `FsProgressCallback` is `int32_t (*)(void *, uint64_t, uint64_t)` and may be `NULL`. |

### Keys and hashing

| Function | Description |
| --- | --- |
| `int32_t fs_generate_vault_key(uint8_t *out)` | Write 32 random bytes to `out`. |
| `int32_t fs_derive_master_key(const uint8_t *password, size_t password_len, const uint8_t *vault_key, size_t vault_key_len, uint8_t *out)` | Argon2id; writes 32 bytes. Slow on purpose (about 70 ms): don't call it on a UI thread. |
| `int32_t fs_blake3(const uint8_t *data, size_t data_len, uint8_t *out)` | Write the 32-byte BLAKE3 hash of `data` to `out`. |

### Example (C)

```c
uint8_t vault_key[32], master_key[32];
fs_generate_vault_key(vault_key);
fs_derive_master_key((const uint8_t *)"password", 8, vault_key, 32, master_key);

FsHandle *fs = fs_create_network("wss://storagecdn.doublecrypt.dev/", "", "", 0,
                                 vault_key, 32, master_key, 32);
if (!fs) { /* couldn't connect or authenticate */ }

int32_t rc = fs_open(fs);
if (rc == -7) { /* wrong password */ }

fs_create_file(fs, "hello.txt");
fs_write_file(fs, "hello.txt", 0, (const uint8_t *)"hi", 2);
fs_sync(fs);

int32_t err = 0;
char *json = fs_list_dir(fs, "", &err);
/* … */
fs_free_string(json);
fs_destroy(fs);
```

## Swift package

`import DoubleCryptCore` gives a `DoubleCryptFS` class that owns a handle (freed in `deinit`), plus `DoubleCryptError` (an `Int32` enum matching the codes above) and `DirEntry` (decoded from the listing JSON, with `isFile` and `isDirectory`).

| Swift | C |
| --- | --- |
| `DoubleCryptFS.createInMemory(totalBlocks:key:)` | `fs_create` |
| `DoubleCryptFS.createOnDisk(path:totalBlocks:blockSize:key:)` | `fs_create_disk`, new file |
| `DoubleCryptFS.open(path:totalBlocks:blockSize:key:)` | `fs_create_disk`, existing file |
| `DoubleCryptFS.initializeDevice(path:totalBlocks:blockSize:key:)` | `fs_create_device`, initialize |
| `DoubleCryptFS.openDevice(path:totalBlocks:blockSize:key:)` | `fs_create_device`, existing |
| `DoubleCryptFS.connectToServer(addr:serverName:caCertPath:cacheBlocks:vaultKey:key:)` | `fs_create_network` |
| `initFilesystem()`, `mount()` | `fs_init_filesystem`, `fs_open` |
| `flush()`, `sync()` | `fs_flush`, `fs_sync` |
| `createFile(_:)`, `writeFile(_:offset:data:)`, `readFile(_:offset:maxLength:)` | file functions (`maxLength` defaults to 1 MiB) |
| `createDirectory(_:)`, `listDirectory(path:)`, `stat(_:)` | directory functions |
| `removeFile(_:)`, `rename(from:to:)` | `fs_remove_file`, `fs_rename` |
| `spaceInfo()` | `fs_space_info` |
| `scrubFreeBlocks()`, `scrubFreeBlocks(progress:)` | scrub functions; return `false` from the closure to stop |
| `DoubleCryptFS.generateVaultKey()`, `deriveMasterKey(password:vaultKey:)`, `blake3(_:)` | key functions |
| `DoubleCryptFS.vaultKeyLength` | 32 |

The factories throw `invalidArgument` (in-memory) or `ioError` (everything else) when the C constructor returns `NULL`, so a refused connection, a failed TLS handshake, and a rejected vault key all appear as `ioError`.

Typical use, as in the macOS app:

```swift
let vaultKey = try DoubleCryptFS.generateVaultKey()   // store it in the Keychain
let masterKey = try DoubleCryptFS.deriveMasterKey(password: password, vaultKey: vaultKey)
let fs = try DoubleCryptFS.connectToServer(
    addr: "wss://storagecdn.doublecrypt.dev/", serverName: "", caCertPath: "",
    cacheBlocks: 0, vaultKey: vaultKey, key: masterKey)
try fs.mount()                                        // or initFilesystem() for a new vault
try fs.writeFile("hello.txt", data: Data("hi".utf8))
try fs.sync()
```

`swift/DOUBLECRYPT.md` has more examples. Keep it in step with this page.

## Adding a function

1. Add a `#[no_mangle] pub unsafe extern "C" fn` to `src/ffi.rs` with a doc comment and a `# Safety` section. Check every pointer for null, convert errors with `FsErrorCode::from`, and make sure nothing can panic.
2. Run `./build-swift.sh` to regenerate the header.
3. Wrap it in `swift/Sources/DoubleCryptCore/DoubleCryptFS.swift`.
4. Document it here and in `swift/DOUBLECRYPT.md`.
