//! Connects to a `doublecrypt-server` over TLS, authenticates with the
//! vault key, derives the master key from the password, mounts a network-backed encrypted filesystem with a
//! write-back cache, and performs basic operations.
//!
//! Run with:
//!   cargo run --example network_mount -- \
//!       --addr 127.0.0.1:9100 \
//!       --server-name localhost \
//!       --ca certs/ca.pem \
//!       --vault-key 0000000000000000000000000000000000000000000000000000000000000000 \
//!       --password 'correct horse battery staple'

use std::path::Path;
use std::sync::Arc;

use doublecrypt_core::block_store::BlockStore;
use doublecrypt_core::cached_store::CachedBlockStore;
use doublecrypt_core::crypto::{derive_master_key, ChaChaEngine};
use doublecrypt_core::fs::FilesystemCore;
use doublecrypt_core::network_store::NetworkBlockStore;

fn main() {
    let args: Vec<String> = std::env::args().collect();

    let mut addr = "127.0.0.1:9100";
    let mut server_name = "localhost";
    let mut ca = "certs/ca.pem";
    let mut vault_key_hex = "";
    let mut password = "";
    let mut init = false;

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--addr" => {
                addr = &args[i + 1];
                i += 2;
            }
            "--server-name" => {
                server_name = &args[i + 1];
                i += 2;
            }
            "--ca" => {
                ca = &args[i + 1];
                i += 2;
            }
            "--vault-key" => {
                vault_key_hex = &args[i + 1];
                i += 2;
            }
            "--password" => {
                password = &args[i + 1];
                i += 2;
            }
            "--init" => {
                init = true;
                i += 1;
            }
            other => {
                eprintln!("unknown argument: {other}");
                std::process::exit(1);
            }
        }
    }

    if vault_key_hex.len() != 64 {
        eprintln!("--vault-key must be a 64-character hex string (32 bytes)");
        std::process::exit(1);
    }

    let mut vault_key = [0u8; 32];
    for (i, byte) in vault_key.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&vault_key_hex[i * 2..i * 2 + 2], 16).unwrap();
    }
    let master_key = derive_master_key(password.as_bytes(), &vault_key).expect("derive master key");

    // ── Connect ─────────────────────────────────────────────
    println!("Connecting to {addr} (SNI: {server_name})...");
    let net = NetworkBlockStore::connect(addr, server_name, Path::new(ca), vault_key)
        .expect("failed to connect to server");

    println!(
        "Connected: {} blocks × {} bytes ({} MiB)",
        net.total_blocks(),
        net.block_size(),
        net.total_blocks() as usize * net.block_size() / (1024 * 1024)
    );

    // ── Wrap with cache ─────────────────────────────────────
    let store = Arc::new(CachedBlockStore::new(net, 1024));
    let crypto = Arc::new(ChaChaEngine::new(&master_key).expect("invalid master key"));
    let mut fs = FilesystemCore::new(store.clone(), crypto);

    // ── Mount or init ───────────────────────────────────────
    if init {
        println!("Initializing new filesystem...");
        fs.init_filesystem().expect("init_filesystem failed");
    } else {
        println!("Mounting existing filesystem...");
        fs.open().expect("open failed");
    }

    // ── Demo operations ─────────────────────────────────────
    println!("\nCreating file 'hello.txt'...");
    match fs.create_file("hello.txt") {
        Ok(()) => {}
        Err(e) => println!("  (skipped: {e})"),
    }

    fs.write_file("hello.txt", 0, b"Hello from the network!")
        .expect("write failed");

    let data = fs.read_file("hello.txt", 0, 4096).expect("read failed");
    println!("Read back: {:?}", String::from_utf8_lossy(&data));

    println!("\nListing root directory:");
    for entry in fs.list_directory("").expect("list failed") {
        println!(
            "  {:?}  {:>10} bytes  {}",
            entry.kind, entry.size, entry.name
        );
    }

    // ── Sync ────────────────────────────────────────────────
    fs.sync().expect("sync failed");
    println!("\nAll data synced to server.");
}
