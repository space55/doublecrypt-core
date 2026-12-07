# Cryptography

## Secrets

A vault has two independent secrets.

| Secret | What it is | Who has it | What it does |
| --- | --- | --- | --- |
| **Vault key** | 32 random bytes from `generate_vault_key()` | The user and the server, which receives it on every connection | Identifies the vault and authorizes access to it. Salts the password. Can't decrypt anything. |
| **Password** | Chosen by the user | Only the user's device | Turned into the master key, which encrypts everything. Never sent anywhere. |

This split is the "double" in DoubleCrypt. The server needs the vault key to attach the right volume and to refuse everyone else, but holding the vault key gives no access to the contents. Users can choose the same password for different vaults without those vaults sharing a key, because the vault key salts the derivation.

### Key hierarchy

```
password ─┐
          ├─ Argon2id ──► master key (32 bytes)
vault key ┘     ▲               │
    │           │               └─ HKDF-SHA256 ──► encryption key (32 bytes)
    │           │                                        │
    │   salt = BLAKE3-derive-key(context, vault key)     └─► ChaCha20-Poly1305
    │
    └─ BLAKE3 ──► auth_token_hash (the server's volume tag)
```

### Vault key

- Generated with the operating system's CSPRNG (`rand::thread_rng`): `generate_vault_key()`, or `fs_generate_vault_key` through the C ABI.
- Sent as `AuthenticateRequest.auth_token` when connecting. The server computes `BLAKE3(vault_key)` and attaches the one EBS volume tagged `auth_token_hash=<hex>`. A vault key of any other length is rejected.
- Not stored by the library. The macOS app keeps it in the Keychain.

Hash test vector (from `doublecrypt-server hash-vault-key`):

| Vault key | `auth_token_hash` |
| --- | --- |
| `33e6a84c766ccde9bbaab15668935e9cb979450b2a9b2bc6e7e3f354825439fd` | `48ee164389f9b5f839a6033863cd79cd619a6cbbee9e04dea4b8060fd69a7660` |

### Master key

`derive_master_key(password, vault_key)`, or `fs_derive_master_key` through the C ABI:

| Parameter | Value |
| --- | --- |
| Algorithm | Argon2id, version 0x13 |
| Memory | 64 MiB (`KDF_MEMORY_KIB = 65536`) |
| Passes | 3 |
| Lanes | 1 |
| Output | 32 bytes |
| Salt | `blake3::derive_key("doublecrypt v2 2026-12-05 master key salt", vault_key)`: 32 bytes |

The salt isn't secret: the server knows the vault key and so the salt. What protects the password is Argon2id's cost. Someone holding a vault's ciphertext and its vault key must spend about 64 MiB and three passes of memory-hard work per guess. Choose a strong password.

Derivation takes about 60 to 80 ms in an optimized build on Apple silicon. Debug builds compile `argon2` and `blake2` with `opt-level = 3` (see `Cargo.toml`) so that tests stay fast.

Test vector (`test_derive_master_key_vector` in `src/tests.rs`):

| Vault key | Password | Master key |
| --- | --- | --- |
| `11` × 32 | `password` | `23330cbc030ca7fbe9b77c3b22396ed69ce0acea36edf7398cd9372bd2923456` |

Changing any KDF parameter, the salt context string, or the HKDF labels below changes every key derived from them, so existing vaults would no longer open. Treat them as part of the format.

### Encryption key

`ChaChaEngine::new(master_key)` derives the key actually used for encryption:

| Parameter | Value |
| --- | --- |
| KDF | HKDF-SHA256 |
| Salt | `b"doublecrypt-v1"` |
| Info | `b"block-encryption"` |
| Output | 32 bytes |

The engine keeps only the derived key and zeroizes it when dropped. `ChaChaEngine::generate()` makes an engine from a random master key, for tests and throwaway filesystems.

## Encrypting objects

Every object (superblock, allocation map, inode, directory page, extent map, file data chunk) is encrypted on its own:

1. Serialize the object with postcard (file data is used as is).
2. Encrypt with ChaCha20-Poly1305 using the encryption key and a fresh random 96-bit nonce. The output is the ciphertext followed by a 16-byte Poly1305 tag.
3. Wrap the nonce and ciphertext in an `EncryptedObject` envelope, serialize it, prefix its length, and pad the block with random bytes. See [On-disk format](on-disk-format.md#encrypted-objects-blocks-3-and-up).

Decryption authenticates the ciphertext, so any change to it, or the wrong key, fails with `Decryption` (`CryptoError`, -7, through the C ABI). The macOS extension reports that as "wrong password".

### Nonces

Nonces are 96 bits from the CSPRNG for every encryption, never derived from block numbers or counters. With random 96-bit nonces, a single key can safely encrypt about 2³² objects before the chance of a repeat becomes a concern. Every commit re-encrypts the objects it changes, so a vault's lifetime count of encryptions grows with use; at billions of commits this would become relevant.

### What isn't authenticated

- The envelope's `kind` and `version` fields are outside the AEAD. They're informational: the reader decides how to parse a block from the reference that led to it, not from `kind`.
- Ciphertext isn't bound to its block number. Someone with write access to the store could copy a valid encrypted block from one location to another. The tree's structure limits what that achieves, because references come from authenticated parents, but a malicious server can roll back or replay older blocks. The root pointer's checksum binds a root pointer to its superblock, not the superblock to a point in time.
- Root pointers and the storage header are unencrypted and unauthenticated. Corrupting them makes the vault fail to mount; it can't make the client accept forged contents, because the superblock they point to must still decrypt and match its checksum.

In short: the server can deny service and can serve an older version of the vault, but can't read it or forge new contents.

## What an observer learns

Someone who sees the store (the server operator, the cloud provider, or anyone who copies the volume) learns:

- That it's a DoubleCrypt vault, its block size, and its total size (the storage header).
- The current generation number (root pointers), which counts commits.
- Which blocks change over time, if they watch writes or compare snapshots. Allocation is random across the free space, so this doesn't reveal file layout, but it does reveal how much is written and when.
- Over the network, the timing and number of reads and writes, and the vault key.

They don't learn file names, sizes, contents, directory structure, the number of files, or how full the vault is: free blocks hold random data, and every object is padded to a full block. The macOS app fills a vault's free space with random data when formatting it (`scrub_free_blocks`), and new disk images and devices are filled with random data when created.

## Memory hygiene

- `ChaChaEngine` zeroizes its key on drop.
- `NetworkBlockStoreConfig` zeroizes the vault key on drop, and the C ABI zeroizes its local copy after building the config.
- Plaintext lives in the object and chunk caches and the write buffer for as long as the `FilesystemCore` does. It isn't zeroized when evicted.
- Neither the library nor its examples log key material. Keep it that way.
