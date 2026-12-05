//! Network-backed block store that connects to a `doublecrypt-server`.
//!
//! Two transports carry the protobuf messages defined in
//! `proto/blockstore.proto`, chosen by the address:
//!
//! * **TCP** (`"host:port"`) — TLS straight to the server, each message
//!   prefixed with its 4-byte little-endian length.
//! * **WebSocket** (`"wss://host[:port][/path]"`, or `"ws://…"` without TLS) —
//!   one binary WebSocket message per protobuf message. This runs over
//!   ordinary HTTPS infrastructure such as Cloudflare and load balancers.
//!
//! The connection is synchronous (matching the [`BlockStore`] trait) but
//! supports:
//!
//! * **Request pipelining** — [`read_blocks`](BlockStore::read_blocks) and
//!   [`write_blocks`](BlockStore::write_blocks) send a full batch of requests
//!   before reading any responses, eliminating per-block round-trip latency.
//! * **Automatic reconnection** — a single retry on I/O failure with a fresh
//!   connection (re-authenticates automatically).
//! * **Configurable timeouts** — connect, read, and write deadlines.
//! * **Key-derived authentication** — once connected, the client sends an
//!   `Authenticate` request containing a token derived from the master key
//!   via HKDF (see [`derive_auth_token`](crate::crypto::derive_auth_token)).
//!   This proves possession of the encryption key without revealing it.
//!
//! # Quick start
//!
//! ```no_run
//! use std::path::Path;
//! use doublecrypt_core::network_store::NetworkBlockStore;
//! use doublecrypt_core::block_store::BlockStore;
//!
//! let master_key = [0u8; 32];
//! let store = NetworkBlockStore::connect(
//!     "127.0.0.1:9100",
//!     "localhost",
//!     Path::new("certs/ca.pem"),
//!     &master_key,
//! ).expect("connect to server");
//!
//! let data = store.read_block(0).expect("read block 0");
//! ```
//!
//! # Builder
//!
//! ```no_run
//! use std::time::Duration;
//! use doublecrypt_core::network_store::{NetworkBlockStore, NetworkBlockStoreConfig};
//! use doublecrypt_core::block_store::BlockStore;
//!
//! let master_key = [0u8; 32];
//! let store = NetworkBlockStore::from_config(
//!     NetworkBlockStoreConfig::new("wss://vault.example.com", "vault.example.com")
//!         .auth_token(&master_key)
//!         .connect_timeout(Duration::from_secs(5))
//!         .io_timeout(Duration::from_secs(60)),
//! ).expect("connect to server");
//! ```

use std::io::{BufReader, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use prost::Message as _;
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, ClientConnection, StreamOwned};
use tungstenite::handshake::HandshakeError;
use tungstenite::http::Uri;
use tungstenite::{Message, WebSocket};

use crate::block_store::BlockStore;
use crate::crypto;
use crate::error::{FsError, FsResult};
use crate::proto;

/// Maximum number of requests to pipeline before reading responses.
///
/// Keeps TCP buffer usage bounded and avoids deadlocks when the kernel
/// send/receive buffers are smaller than the total pipelined payload.
const PIPELINE_BATCH: usize = 64;

/// Largest response the client accepts, in bytes.
const MAX_MESSAGE_SIZE: usize = 16 * 1024 * 1024;

// ── Configuration ───────────────────────────────────────────

/// Connection parameters for a [`NetworkBlockStore`].
pub struct NetworkBlockStoreConfig {
    addr: String,
    server_name: String,
    ca_cert: PathBuf,
    auth_token: [u8; 32],
    connect_timeout: Duration,
    io_timeout: Duration,
}

impl NetworkBlockStoreConfig {
    /// Create a config targeting `addr` with the given TLS server name (SNI).
    ///
    /// `addr` is `"host:port"` for the TCP transport, or a `wss://` / `ws://`
    /// URL for the WebSocket transport. An empty `server_name` falls back to
    /// the URL's host for WebSockets. Timeouts default to 10 s (connect) and
    /// 30 s (I/O).
    pub fn new(addr: impl Into<String>, server_name: impl Into<String>) -> Self {
        Self {
            addr: addr.into(),
            server_name: server_name.into(),
            ca_cert: PathBuf::new(),
            auth_token: [0u8; 32],
            connect_timeout: Duration::from_secs(10),
            io_timeout: Duration::from_secs(30),
        }
    }

    pub fn ca_cert(mut self, path: impl Into<PathBuf>) -> Self {
        self.ca_cert = path.into();
        self
    }

    /// Set the auth token by deriving it from the given master key.
    pub fn auth_token(mut self, master_key: &[u8]) -> Self {
        self.auth_token = crypto::derive_auth_token(master_key)
            .expect("HKDF auth-token derivation should not fail with valid key material");
        self
    }

    /// Set a pre-derived auth token directly.
    pub fn auth_token_raw(mut self, token: [u8; 32]) -> Self {
        self.auth_token = token;
        self
    }

    pub fn connect_timeout(mut self, d: Duration) -> Self {
        self.connect_timeout = d;
        self
    }

    pub fn io_timeout(mut self, d: Duration) -> Self {
        self.io_timeout = d;
        self
    }
}

// ── Store ───────────────────────────────────────────────────

/// A [`BlockStore`] backed by a remote `doublecrypt-server` with key-derived
/// authentication.
///
/// On construction the client connects (TLS, plus the WebSocket upgrade for
/// `wss://` addresses), sends an `Authenticate` request with a token derived
/// from the master key, then issues a `GetInfo` RPC to learn the block size
/// and total block count. The connection is stored and reused; if it
/// breaks, one automatic reconnect (including re-authentication) is attempted.
pub struct NetworkBlockStore {
    config: NetworkBlockStoreConfig,
    tls_config: Arc<ClientConfig>,
    connection: Mutex<Option<Connection>>,
    block_size: usize,
    total_blocks: u64,
    next_request_id: AtomicU64,
}

impl NetworkBlockStore {
    /// Connect to a `doublecrypt-server` with key-derived authentication
    /// (convenience wrapper around [`from_config`](Self::from_config)).
    pub fn connect(
        addr: &str,
        server_name: &str,
        ca_cert: &Path,
        master_key: &[u8],
    ) -> FsResult<Self> {
        Self::from_config(
            NetworkBlockStoreConfig::new(addr, server_name)
                .ca_cert(ca_cert)
                .auth_token(master_key),
        )
    }

    /// Connect using a [`NetworkBlockStoreConfig`].
    pub fn from_config(config: NetworkBlockStoreConfig) -> FsResult<Self> {
        let tls_config = build_client_tls_config(&config.ca_cert)?;

        // Establish the initial connection.
        let mut conn = establish_connection(&config, &tls_config)?;

        // Authenticate with the key-derived token.
        authenticate(&mut conn, &config.auth_token)?;

        // Issue GetInfo to learn block geometry.
        let req = proto::Request {
            request_id: 2,
            command: Some(proto::request::Command::GetInfo(proto::GetInfoRequest {})),
        };
        let resp = conn.roundtrip(&req)?;

        let (block_size, total_blocks) = match resp.result {
            Some(proto::response::Result::GetInfo(info)) => {
                (info.block_size as usize, info.total_blocks)
            }
            Some(proto::response::Result::Error(e)) => {
                return Err(FsError::Internal(format!(
                    "server error on GetInfo: {}",
                    e.message
                )))
            }
            _ => return Err(FsError::Internal("unexpected response to GetInfo".into())),
        };

        Ok(Self {
            config,
            tls_config,
            connection: Mutex::new(Some(conn)),
            block_size,
            total_blocks,
            next_request_id: AtomicU64::new(3),
        })
    }

    /// Allocate a monotonically increasing request ID.
    fn next_id(&self) -> u64 {
        self.next_request_id.fetch_add(1, Ordering::Relaxed)
    }

    /// Establish a fresh connection using stored config, including
    /// re-authentication.
    fn reconnect(&self) -> FsResult<Connection> {
        let mut conn = establish_connection(&self.config, &self.tls_config)?;
        authenticate(&mut conn, &self.config.auth_token)?;
        Ok(conn)
    }

    /// Send a single request and receive its response, retrying once on I/O
    /// failure by reconnecting.
    fn roundtrip(&self, req: &proto::Request) -> FsResult<proto::Response> {
        self.with_connection(|_, conn| conn.roundtrip(req))
    }

    // ── Pipelined helpers ───────────────────────────────────

    /// Pipeline a batch of read requests on `conn`.
    fn pipeline_reads(&self, conn: &mut Connection, block_ids: &[u64]) -> FsResult<Vec<Vec<u8>>> {
        let mut results = Vec::with_capacity(block_ids.len());

        for chunk in block_ids.chunks(PIPELINE_BATCH) {
            // Queue every request in this chunk, then flush once so they
            // travel in as few TLS records as possible.
            for &block_id in chunk {
                conn.queue(&proto::Request {
                    request_id: self.next_id(),
                    command: Some(proto::request::Command::ReadBlock(
                        proto::ReadBlockRequest { block_id },
                    )),
                })?;
            }
            conn.flush()?;

            // Read all responses.
            for _ in chunk {
                let resp = conn.recv()?;
                match resp.result {
                    Some(proto::response::Result::ReadBlock(r)) => results.push(r.data),
                    Some(proto::response::Result::Error(e)) => {
                        return Err(FsError::Internal(format!("server: {}", e.message)));
                    }
                    _ => return Err(FsError::Internal("unexpected response".into())),
                }
            }
        }

        Ok(results)
    }

    /// Pipeline a batch of write requests on `conn`.
    fn pipeline_writes(&self, conn: &mut Connection, blocks: &[(u64, &[u8])]) -> FsResult<()> {
        for chunk in blocks.chunks(PIPELINE_BATCH) {
            for &(block_id, data) in chunk {
                conn.queue(&proto::Request {
                    request_id: self.next_id(),
                    command: Some(proto::request::Command::WriteBlock(
                        proto::WriteBlockRequest {
                            block_id,
                            data: data.to_vec(),
                        },
                    )),
                })?;
            }
            conn.flush()?;

            for _ in chunk {
                let resp = conn.recv()?;
                match resp.result {
                    Some(proto::response::Result::WriteBlock(_)) => {}
                    Some(proto::response::Result::Error(e)) => {
                        return Err(FsError::Internal(format!("server: {}", e.message)));
                    }
                    _ => return Err(FsError::Internal("unexpected response".into())),
                }
            }
        }

        Ok(())
    }

    /// Run `op` on the live connection, reconnecting once on failure.
    fn with_connection<F, T>(&self, op: F) -> FsResult<T>
    where
        F: Fn(&Self, &mut Connection) -> FsResult<T>,
    {
        let mut guard = self
            .connection
            .lock()
            .map_err(|e| FsError::Internal(e.to_string()))?;

        if guard.is_none() {
            *guard = Some(self.reconnect()?);
        }

        match op(self, guard.as_mut().unwrap()) {
            Ok(v) => Ok(v),
            Err(_) => {
                // Connection may be dead — reconnect and retry once.
                *guard = Some(self.reconnect()?);
                op(self, guard.as_mut().unwrap())
            }
        }
    }
}

impl BlockStore for NetworkBlockStore {
    fn block_size(&self) -> usize {
        self.block_size
    }

    fn total_blocks(&self) -> u64 {
        self.total_blocks
    }

    fn read_block(&self, block_id: u64) -> FsResult<Vec<u8>> {
        let id = self.next_id();
        let req = proto::Request {
            request_id: id,
            command: Some(proto::request::Command::ReadBlock(
                proto::ReadBlockRequest { block_id },
            )),
        };
        let resp = self.roundtrip(&req)?;

        match resp.result {
            Some(proto::response::Result::ReadBlock(r)) => Ok(r.data),
            Some(proto::response::Result::Error(e)) => {
                Err(FsError::Internal(format!("server: {}", e.message)))
            }
            _ => Err(FsError::Internal("unexpected response".into())),
        }
    }

    fn write_block(&self, block_id: u64, data: &[u8]) -> FsResult<()> {
        let id = self.next_id();
        let req = proto::Request {
            request_id: id,
            command: Some(proto::request::Command::WriteBlock(
                proto::WriteBlockRequest {
                    block_id,
                    data: data.to_vec(),
                },
            )),
        };
        let resp = self.roundtrip(&req)?;

        match resp.result {
            Some(proto::response::Result::WriteBlock(_)) => Ok(()),
            Some(proto::response::Result::Error(e)) => {
                Err(FsError::Internal(format!("server: {}", e.message)))
            }
            _ => Err(FsError::Internal("unexpected response".into())),
        }
    }

    fn sync(&self) -> FsResult<()> {
        let id = self.next_id();
        let req = proto::Request {
            request_id: id,
            command: Some(proto::request::Command::Sync(proto::SyncRequest {})),
        };
        let resp = self.roundtrip(&req)?;

        match resp.result {
            Some(proto::response::Result::Sync(_)) => Ok(()),
            Some(proto::response::Result::Error(e)) => {
                Err(FsError::Internal(format!("server: {}", e.message)))
            }
            _ => Err(FsError::Internal("unexpected response".into())),
        }
    }

    fn read_blocks(&self, block_ids: &[u64]) -> FsResult<Vec<Vec<u8>>> {
        if block_ids.is_empty() {
            return Ok(Vec::new());
        }
        self.with_connection(|s, conn| s.pipeline_reads(conn, block_ids))
    }

    fn write_blocks(&self, blocks: &[(u64, &[u8])]) -> FsResult<()> {
        if blocks.is_empty() {
            return Ok(());
        }
        self.with_connection(|s, conn| s.pipeline_writes(conn, blocks))
    }
}

// ── Authentication ──────────────────────────────────────────

/// Send an Authenticate request and verify the server accepts it.
fn authenticate(conn: &mut Connection, auth_token: &[u8; 32]) -> FsResult<()> {
    let req = proto::Request {
        request_id: 2,
        command: Some(proto::request::Command::Authenticate(
            proto::AuthenticateRequest {
                auth_token: auth_token.to_vec(),
            },
        )),
    };
    let resp = conn.roundtrip(&req)?;

    match resp.result {
        Some(proto::response::Result::Authenticate(_)) => Ok(()),
        Some(proto::response::Result::Error(e)) => Err(FsError::Internal(format!(
            "authentication failed: {}",
            e.message
        ))),
        _ => Err(FsError::Internal(
            "unexpected response to Authenticate".into(),
        )),
    }
}

// ── Transports ──────────────────────────────────────────────

/// The byte stream under a WebSocket: TLS for `wss://`, plain for `ws://`.
enum ByteStream {
    Plain(TcpStream),
    Tls(Box<StreamOwned<ClientConnection, TcpStream>>),
}

impl Read for ByteStream {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        match self {
            ByteStream::Plain(s) => s.read(buf),
            ByteStream::Tls(s) => s.read(buf),
        }
    }
}

impl Write for ByteStream {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        match self {
            ByteStream::Plain(s) => s.write(buf),
            ByteStream::Tls(s) => s.write(buf),
        }
    }

    fn flush(&mut self) -> std::io::Result<()> {
        match self {
            ByteStream::Plain(s) => s.flush(),
            ByteStream::Tls(s) => s.flush(),
        }
    }
}

/// An open connection to the server, framing protobuf messages for its
/// transport.
enum Connection {
    /// TLS over TCP, each message prefixed with its 4-byte little-endian
    /// length. Queued frames collect in `pending` so a pipelined batch goes
    /// out in one write.
    Framed {
        stream: Box<StreamOwned<ClientConnection, TcpStream>>,
        pending: Vec<u8>,
    },
    /// One binary WebSocket message per protobuf message.
    WebSocket(Box<WebSocket<ByteStream>>),
}

impl Connection {
    /// Queue a request without sending it; [`flush`](Self::flush) sends.
    fn queue(&mut self, msg: &proto::Request) -> FsResult<()> {
        let payload = msg.encode_to_vec();
        match self {
            Connection::Framed { pending, .. } => {
                pending.extend_from_slice(&(payload.len() as u32).to_le_bytes());
                pending.extend_from_slice(&payload);
                Ok(())
            }
            Connection::WebSocket(ws) => ws
                .write(Message::binary(payload))
                .map_err(|e| FsError::Internal(format!("queue WebSocket message: {e}"))),
        }
    }

    /// Send everything queued so far.
    fn flush(&mut self) -> FsResult<()> {
        match self {
            Connection::Framed { stream, pending } => {
                stream
                    .write_all(pending)
                    .and_then(|()| stream.flush())
                    .map_err(|e| FsError::Internal(format!("send: {e}")))?;
                pending.clear();
                Ok(())
            }
            Connection::WebSocket(ws) => ws
                .flush()
                .map_err(|e| FsError::Internal(format!("flush WebSocket: {e}"))),
        }
    }

    /// Receive the next response.
    fn recv(&mut self) -> FsResult<proto::Response> {
        let payload = match self {
            Connection::Framed { stream, .. } => {
                let mut len_buf = [0u8; 4];
                stream
                    .read_exact(&mut len_buf)
                    .map_err(|e| FsError::Internal(format!("read length prefix: {e}")))?;
                let len = u32::from_le_bytes(len_buf) as usize;
                if len > MAX_MESSAGE_SIZE {
                    return Err(FsError::Internal(format!("response too large: {len} bytes")));
                }
                let mut buf = vec![0u8; len];
                stream
                    .read_exact(&mut buf)
                    .map_err(|e| FsError::Internal(format!("read payload: {e}")))?;
                buf
            }
            Connection::WebSocket(ws) => loop {
                match ws.read() {
                    Ok(Message::Binary(data)) => break data.to_vec(),
                    // tungstenite answers pings itself; skip control frames.
                    Ok(Message::Ping(_) | Message::Pong(_) | Message::Frame(_)) => continue,
                    Ok(Message::Close(frame)) => {
                        return Err(FsError::Internal(format!(
                            "server closed the WebSocket: {frame:?}"
                        )))
                    }
                    Ok(Message::Text(_)) => {
                        return Err(FsError::Internal(
                            "unexpected text WebSocket message".into(),
                        ))
                    }
                    Err(e) => return Err(FsError::Internal(format!("read WebSocket: {e}"))),
                }
            },
        };

        proto::Response::decode(&*payload)
            .map_err(|e| FsError::Internal(format!("decode response: {e}")))
    }

    fn roundtrip(&mut self, req: &proto::Request) -> FsResult<proto::Response> {
        self.queue(req)?;
        self.flush()?;
        self.recv()
    }
}

// ── Connection establishment ────────────────────────────────

/// Where and how to connect, parsed from the configured address.
enum Endpoint {
    Tcp { addr: String },
    WebSocket { url: String, host: String, port: u16, tls: bool },
}

impl Endpoint {
    fn parse(addr: &str) -> FsResult<Self> {
        let is_ws = addr.starts_with("ws://") || addr.starts_with("wss://");
        if !is_ws {
            return Ok(Endpoint::Tcp { addr: addr.to_string() });
        }

        let uri: Uri = addr
            .parse()
            .map_err(|e| FsError::Internal(format!("invalid WebSocket URL '{addr}': {e}")))?;
        let tls = uri.scheme_str() == Some("wss");
        let host = uri
            .host()
            .ok_or_else(|| FsError::Internal(format!("WebSocket URL '{addr}' has no host")))?
            .trim_start_matches('[')
            .trim_end_matches(']')
            .to_string();
        let port = uri.port_u16().unwrap_or(if tls { 443 } else { 80 });
        Ok(Endpoint::WebSocket { url: addr.to_string(), host, port, tls })
    }
}

fn establish_connection(
    config: &NetworkBlockStoreConfig,
    tls_config: &Arc<ClientConfig>,
) -> FsResult<Connection> {
    match Endpoint::parse(&config.addr)? {
        Endpoint::Tcp { addr } => {
            let tcp = connect_tcp(&addr, config)?;
            let tls = tls_stream(tcp, &config.server_name, tls_config)?;
            Ok(Connection::Framed {
                stream: Box::new(tls),
                pending: Vec::new(),
            })
        }
        Endpoint::WebSocket { url, host, port, tls } => {
            let tcp = connect_tcp(&format!("{host}:{port}"), config)?;
            let stream = if tls {
                let server_name = if config.server_name.is_empty() {
                    &host
                } else {
                    &config.server_name
                };
                ByteStream::Tls(Box::new(tls_stream(tcp, server_name, tls_config)?))
            } else {
                ByteStream::Plain(tcp)
            };

            let (ws, _response) = tungstenite::client::client(url.as_str(), stream).map_err(|e| {
                let detail = match e {
                    HandshakeError::Failure(err) => err.to_string(),
                    HandshakeError::Interrupted(_) => "handshake interrupted".to_string(),
                };
                FsError::Internal(format!("WebSocket handshake with {url}: {detail}"))
            })?;
            Ok(Connection::WebSocket(Box::new(ws)))
        }
    }
}

/// Connect to the first resolved address that accepts, so a host with both
/// IPv6 and IPv4 records works when only one of them is reachable.
fn connect_tcp(addr: &str, config: &NetworkBlockStoreConfig) -> FsResult<TcpStream> {
    let socket_addrs: Vec<_> = addr
        .to_socket_addrs()
        .map_err(|e| FsError::Internal(format!("resolve {addr}: {e}")))?
        .collect();
    if socket_addrs.is_empty() {
        return Err(FsError::Internal(format!("no addresses for {addr}")));
    }

    let mut last_error = None;
    let mut connected = None;
    for socket_addr in &socket_addrs {
        match TcpStream::connect_timeout(socket_addr, config.connect_timeout) {
            Ok(tcp) => {
                connected = Some(tcp);
                break;
            }
            Err(e) => last_error = Some(e),
        }
    }
    let tcp = connected.ok_or_else(|| {
        FsError::Internal(format!(
            "connect to {addr}: {}",
            last_error.map_or_else(|| "no address accepted".to_string(), |e| e.to_string())
        ))
    })?;

    tcp.set_read_timeout(Some(config.io_timeout))
        .map_err(|e| FsError::Internal(format!("set read timeout: {e}")))?;
    tcp.set_write_timeout(Some(config.io_timeout))
        .map_err(|e| FsError::Internal(format!("set write timeout: {e}")))?;
    let _ = tcp.set_nodelay(true);
    Ok(tcp)
}

fn tls_stream(
    tcp: TcpStream,
    server_name: &str,
    tls_config: &Arc<ClientConfig>,
) -> FsResult<StreamOwned<ClientConnection, TcpStream>> {
    let sni = ServerName::try_from(server_name.to_string())
        .map_err(|e| FsError::Internal(format!("invalid SNI '{server_name}': {e}")))?;

    let tls_conn = ClientConnection::new(Arc::clone(tls_config), sni)
        .map_err(|e| FsError::Internal(format!("TLS connection: {e}")))?;

    Ok(StreamOwned::new(tls_conn, tcp))
}

// ── TLS configuration ───────────────────────────────────────

fn build_client_tls_config(ca_path: &Path) -> FsResult<Arc<ClientConfig>> {
    let mut root_store = rustls::RootCertStore::empty();

    if ca_path.as_os_str().is_empty() {
        // Use system CA certificates.
        let native_certs = rustls_native_certs::load_native_certs();
        for cert in native_certs.certs {
            root_store
                .add(cert)
                .map_err(|e| FsError::Internal(format!("add native CA cert: {e}")))?;
        }
        if root_store.is_empty() {
            return Err(FsError::Internal("no system CA certificates found".into()));
        }
    } else {
        // Use the provided custom CA certificate file.
        let ca_pem = std::fs::read(ca_path)
            .map_err(|e| FsError::Internal(format!("read CA cert {}: {e}", ca_path.display())))?;
        let ca_certs: Vec<CertificateDer<'static>> =
            rustls_pemfile::certs(&mut BufReader::new(&*ca_pem))
                .collect::<std::result::Result<Vec<_>, _>>()
                .map_err(|e| FsError::Internal(format!("parse CA certs: {e}")))?;

        for cert in ca_certs {
            root_store
                .add(cert)
                .map_err(|e| FsError::Internal(format!("add CA cert: {e}")))?;
        }
    }

    let config = ClientConfig::builder()
        .with_root_certificates(root_store)
        .with_no_client_auth();

    Ok(Arc::new(config))
}
