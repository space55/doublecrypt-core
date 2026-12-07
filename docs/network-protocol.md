# Network protocol

`NetworkBlockStore` talks to [`doublecrypt-server`](https://github.com/space55/doublecrypt-server), which serves raw blocks from an EBS volume (or a file or device in static mode). The protocol is small: read a block, write a block, sync, get the geometry, and authenticate.

The message definitions live in `proto/blockstore.proto` for reference, and as hand-written prost structs in `src/proto.rs`, which the server also uses. There's no build-time code generation. Keep the two in sync, and change the protocol only together with the server.

## Transports

The address chooses the transport:

| Address | Transport | Framing |
| --- | --- | --- |
| `host:port` | TLS over TCP | Each message is a 4-byte little-endian length, then the protobuf bytes |
| `wss://host[:port][/path]` | WebSocket over TLS (default port 443) | One binary WebSocket message per protobuf message |
| `ws://host[:port][/path]` | WebSocket without TLS (default port 80) | Same; for local testing or behind a TLS-terminating proxy |

The WebSocket transport exists so the server can sit behind Cloudflare or an HTTP load balancer. The production endpoint is `wss://storagecdn.doublecrypt.dev/`.

Details:

- TCP connects to each resolved address in turn, with `connect_timeout`. Reads and writes time out after `io_timeout`. `TCP_NODELAY` is set.
- TLS uses rustls with the ring provider. Trust comes from `ca_cert` if given, otherwise the system's root certificates. There are no client certificates.
- For WebSockets, the TLS server name defaults to the URL's host. tungstenite answers pings itself; the server pings idle connections every 20 seconds so that proxies keep them open.
- Messages larger than 16 MiB (`MAX_MESSAGE_SIZE`) are refused on the TCP transport.

## Messages

Every request carries a `request_id` that the response echoes. The client numbers requests from a counter; the server answers requests on one connection in the order it received them.

```protobuf
message Request {
  uint64 request_id = 1;
  oneof command {
    ReadBlockRequest    read_block   = 2;  // { uint64 block_id = 1; }
    WriteBlockRequest   write_block  = 3;  // { uint64 block_id = 1; bytes data = 2; }
    SyncRequest         sync         = 4;  // {}
    GetInfoRequest      get_info     = 5;  // {}
    AuthenticateRequest authenticate = 6;  // { bytes auth_token = 1; }
  }
}

message Response {
  uint64 request_id = 1;
  oneof result {
    ReadBlockResponse    read_block   = 2;  // { bytes data = 1; }
    WriteBlockResponse   write_block  = 3;  // {}
    SyncResponse         sync         = 4;  // {}
    GetInfoResponse      get_info     = 5;  // { uint32 block_size = 1; uint64 total_blocks = 2; }
    ErrorResponse        error        = 6;  // { int32 code = 1; string message = 2; }
    AuthenticateResponse authenticate = 7;  // {}
  }
}
```

| Command | Server does | Notes |
| --- | --- | --- |
| `Authenticate` | Looks up and attaches the vault's volume | Must be the first request. See below. |
| `GetInfo` | Returns the block size and number of blocks | Sent once after authenticating. |
| `ReadBlock` | Returns the whole block | `data` is exactly `block_size` bytes. |
| `WriteBlock` | Writes the whole block | `data` must be exactly `block_size` bytes. |
| `Sync` | `fsync`s the device | |

Any failure comes back as an `ErrorResponse` with a message. The client turns it into `FsError::Internal("server: …")`.

## Authentication

1. The client connects and sends `Authenticate { auth_token: vault_key }`. The vault key must be exactly 32 bytes.
2. The server computes `BLAKE3(vault_key)` and finds the one EBS volume in its availability zone tagged `auth_token_hash=<hex>`. If the volume is still attached, for example because the client's previous connection just closed and its detach hasn't finished, the server waits up to 20 seconds for it to become `available`. Then it attaches the volume and opens it. In static mode, it compares the hash with the one it was started with.
3. On success it answers `AuthenticateResponse`. On any failure it answers with the generic error `"authentication failed"` and closes the connection: one attempt per connection, and no hint about whether the volume exists or is in use.

A volume can only be attached to one connection at a time, so a vault can only be mounted from one place at a time. When the connection closes, the server syncs and detaches the volume.

The password and master key are never sent. See [Cryptography](cryptography.md).

## Pipelining

`read_blocks` and `write_blocks` don't wait for each response before sending the next request:

```
client                                      server
  │ ── ReadBlock 1, ReadBlock 2, … 64 ──►     │  (one flush)
  │                                           │  handles them concurrently
  │ ◄── response 1, response 2, … 64 ──       │  (one flush, in request order)
  │ ── next 64 … ──►                          │
```

The client sends up to 64 requests (`PIPELINE_BATCH`), then reads 64 responses. The server reads whatever requests have arrived, up to 64 at a time (`MAX_PIPELINE_BATCH`), runs them concurrently, and writes the responses back in request order with one flush. A batch of N blocks therefore costs about `ceil(N / 64)` round trips, plus the time to transfer the data.

Because the server runs the requests in a batch concurrently, their order within the batch isn't guaranteed. A client that needs one write to land before another must wait for the first write's response before sending the second. The filesystem does this for the root pointer; see [Filesystem operations](filesystem-operations.md#commits).

## Reconnection

If an operation fails (an I/O error, a timeout, a closed connection, or an error response), the client opens a new connection, authenticates again, and retries the whole operation once. If that fails too, the error is returned. The server detaches the volume when the old connection closes; the new connection's `Authenticate` waits for that detach to finish (up to 20 seconds), so reconnecting can take a few seconds.

## Compatibility

- Add new commands as new `oneof` fields with new numbers; never reuse numbers. An old server answers an unknown command with an error.
- The server and client must agree on the block size. It's set on the server (`--block-size`, default 65536) and reported by `GetInfo`; the filesystem's header records it too.
- Changing what a message means needs a coordinated release of the core, the server, and the apps.
