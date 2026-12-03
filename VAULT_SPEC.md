# Vault Protocol — Implementation Specification

> **Audience:** Claude (implementation agent)  
> **Project language:** Odin  
> **Document status:** Working v1 specification  
> **Protocol message enum:** `ValhallaMessageType`  
>
> This document separates decisions already established by the project from implementation defaults proposed to make the first version buildable. Do not silently present a proposed default as an earlier project decision.

---

## 1. Project overview

Vault is a custom client/server network protocol and its Odin implementation. It defines messages for:

- Session management and authentication
- File and directory metadata queries
- File downloads and uploads
- Directory and file modifications
- Connection-level control and error reporting

The protocol is binary at the framing layer. A message is conceptually composed of:

```text
[ Header ][ Metadata ][ Payload ]
```

The implementation should support sending these regions without first concatenating them into one temporary buffer. Prefer vectored I/O (`writev`/`sendmsg`, or the equivalent supported by the chosen asynchronous backend). Since asynchronous sends may outlive the function that submits them, all referenced memory must remain valid and unchanged until the operation completes. Partial sends must be handled.

### 1.1 Goals

1. Define an unambiguous message boundary over a byte-stream transport.
2. Support request/response exchanges and multi-message file transfers.
3. Keep protocol parsing independent from the networking backend.
4. Make parsing incremental: a read may contain a partial message, one message, or several messages.
5. Avoid unnecessary copies, especially for large transfer payloads.
6. Make malformed input, disconnects, and asynchronous operation lifetimes safe and explicit.
7. Keep the first implementation understandable and testable; do not introduce an unnecessary framework or distributed-systems architecture.

### 1.2 Non-goals for the first version

Unless explicitly requested later, do not add:

- Peer-to-peer transfer
- Replication, clustering, or distributed consensus
- Compression
- Chunk deduplication
- Resumable transfers
- Multiplexing streams within one transfer
- A general-purpose RPC framework
- A user interface

---

## 2. Established protocol message types

The following message names and group assignments are project decisions. Preserve their numeric values.

```odin
ValhallaMessageType :: enum u16 {
    // Session messages
    AUTH_REQUEST  = 0x01,
    AUTH_RESPONSE,
    LOGOUT_REQUEST,
    LOGOUT_RESPONSE,

    // Metadata messages
    LIST_REQUEST = 0x10,
    LIST_RESPONSE,
    STAT_RESPONSE,
    STAT_REQUEST,

    // Transfer messages
    DOWNLOAD_REQUEST = 0x20,
    DOWNLOAD_ACCEPTED,
    DOWNLOAD_DATA,
    DOWNLOAD_COMPLETE,
    UPLOAD_REQUEST,
    UPLOAD_ACCEPTED,
    UPLOAD_DATA,
    UPLOAD_COMPLETE,
    UPLOAD_RESULT,

    // Modification messages
    CREATE_DIR_REQUEST = 0x30,
    CREATE_DIR_RESPONSE,
    DELETE_REQUEST,
    DELETE_RESPONSE,
    RENAME_REQUEST,
    RENAME_RESPONSE,

    // Control messages
    ERROR = 0xF0,
    PING,
    PONG,
}
```

### 2.1 Numeric value table

Because implicit enum values increment from the preceding explicitly assigned value, the values are:

| Value | Message |
|---:|---|
| `0x0001` | `AUTH_REQUEST` |
| `0x0002` | `AUTH_RESPONSE` |
| `0x0003` | `LOGOUT_REQUEST` |
| `0x0004` | `LOGOUT_RESPONSE` |
| `0x0010` | `LIST_REQUEST` |
| `0x0011` | `LIST_RESPONSE` |
| `0x0012` | `STAT_RESPONSE` |
| `0x0013` | `STAT_REQUEST` |
| `0x0020` | `DOWNLOAD_REQUEST` |
| `0x0021` | `DOWNLOAD_ACCEPTED` |
| `0x0022` | `DOWNLOAD_DATA` |
| `0x0023` | `DOWNLOAD_COMPLETE` |
| `0x0024` | `UPLOAD_REQUEST` |
| `0x0025` | `UPLOAD_ACCEPTED` |
| `0x0026` | `UPLOAD_DATA` |
| `0x0027` | `UPLOAD_COMPLETE` |
| `0x0028` | `UPLOAD_RESULT` |
| `0x0030` | `CREATE_DIR_REQUEST` |
| `0x0031` | `CREATE_DIR_RESPONSE` |
| `0x0032` | `DELETE_REQUEST` |
| `0x0033` | `DELETE_RESPONSE` |
| `0x0034` | `RENAME_REQUEST` |
| `0x0035` | `RENAME_RESPONSE` |
| `0x00F0` | `ERROR` |
| `0x00F1` | `PING` |
| `0x00F2` | `PONG` |

**Important:** Keep `STAT_RESPONSE = 0x12` and `STAT_REQUEST = 0x13` exactly as above. Do not reorder or renumber them to make the names look symmetrical.

---

## 3. Message exchange model

A connection is a byte stream, not a message stream. TCP read boundaries must never be treated as protocol message boundaries.

- A request/response operation should carry a correlation identifier.
- A response should echo the request's correlation identifier.
- Transfer messages belonging to one transfer should carry a stable transfer identifier.
- `PING` should be answered with `PONG`.
- `ERROR` should communicate a protocol or operation failure and, when applicable, identify the request that failed.

The message enum establishes message kinds, but does not by itself define every message's fields. The field schemas below are implementation contracts proposed for v1; keep them centralized and versioned.

### 3.1 Expected request/response pairs

| Request / initiating message | Expected response or sequence |
|---|---|
| `AUTH_REQUEST` | `AUTH_RESPONSE` |
| `LOGOUT_REQUEST` | `LOGOUT_RESPONSE` |
| `LIST_REQUEST` | `LIST_RESPONSE` |
| `STAT_REQUEST` | `STAT_RESPONSE` |
| `DOWNLOAD_REQUEST` | `DOWNLOAD_ACCEPTED`, zero or more `DOWNLOAD_DATA`, then `DOWNLOAD_COMPLETE` |
| `UPLOAD_REQUEST` | `UPLOAD_ACCEPTED`, zero or more `UPLOAD_DATA`, then `UPLOAD_COMPLETE`, followed by `UPLOAD_RESULT` |
| `CREATE_DIR_REQUEST` | `CREATE_DIR_RESPONSE` |
| `DELETE_REQUEST` | `DELETE_RESPONSE` |
| `RENAME_REQUEST` | `RENAME_RESPONSE` |
| `PING` | `PONG` |

`ERROR` may be sent when a request cannot be processed. Do not send both a success response and an error response for the same terminal outcome.

---

## 4. Wire framing

### 4.1 Status of this section

The established conceptual layout is `[Header][Metadata][Payload]`. The exact byte-level header was not part of the recovered project decisions. The following is the **proposed v1 framing contract** so the implementation can proceed consistently. Keep it isolated in the codec and do not scatter offsets or constants through the server.

### 4.2 Proposed fixed header

All integer fields are unsigned and encoded in **big-endian (network byte order)**.

| Field | Size | Meaning |
|---|---:|---|
| `magic` | 4 bytes | Constant identifying a Vault frame; proposed value ASCII `VAUL` (`56 41 55 4C`) |
| `version` | 1 byte | Protocol version; v1 is `1` |
| `flags` | 1 byte | Reserved; must be zero in v1 |
| `message_type` | 2 bytes | `ValhallaMessageType` |
| `request_id` | 8 bytes | Correlates a response with its request; zero for unsolicited control messages if no request is being answered |
| `metadata_length` | 4 bytes | Number of bytes in the metadata section |
| `payload_length` | 8 bytes | Number of bytes in the payload section |

Total fixed header size: **28 bytes**.

```text
+--------+---------+-------+-------------+------------+-----------------+--------------+
| magic  | version | flags | message_type| request_id  | metadata_length | payload_length|
| 4 bytes| 1 byte  |1 byte | 2 bytes     | 8 bytes    | 4 bytes         | 8 bytes      |
+--------+---------+-------+-------------+------------+-----------------+--------------+
```

The complete frame is:

```text
frame = fixed_header || metadata_bytes || payload_bytes
```

`||` means byte concatenation on the wire. It does **not** mean the implementation must allocate a concatenated buffer.

### 4.3 Metadata encoding

**Proposed v1 default:** metadata is a UTF-8 JSON object. It contains small descriptive/control fields such as paths, names, sizes, transfer identifiers, status codes, and timestamps. Large file contents belong in the raw payload, never in JSON/base64.

Rules:

- The metadata section must be a valid UTF-8 JSON object.
- An empty metadata section is allowed only for message types whose schema permits it.
- Do not accept arbitrary JSON scalar or array roots.
- Validate required fields, types, ranges, and string lengths per message type.
- Reject duplicate keys if the chosen JSON parser exposes them reliably; otherwise document the parser's behavior.
- Do not trust paths or metadata values received from a peer.

### 4.4 Payload encoding

Payload is an opaque byte sequence at the framing layer.

- For ordinary control and metadata messages, payload length is usually zero.
- `DOWNLOAD_DATA` and `UPLOAD_DATA` carry raw file bytes in the payload.
- Do not encode binary file bytes as JSON or base64.
- A zero-length payload is valid where the message schema allows it.

### 4.5 Frame limits

Use configurable limits and validate lengths **before** allocating memory.

Proposed conservative starting defaults:

| Limit | Default |
|---|---:|
| Maximum metadata size | 64 KiB |
| Maximum data payload per frame | 1 MiB |
| Maximum total frame size | 1 MiB + 64 KiB + 28 bytes |

The transfer layer should split large files into multiple data frames. Keep these limits configurable; do not let an untrusted peer request an unbounded allocation.

### 4.6 Validation

Before dispatching a frame:

1. Verify the magic bytes.
2. Verify the supported protocol version.
3. Verify reserved flags are zero.
4. Verify the message type is a known enum value.
5. Verify metadata and payload lengths are within configured limits.
6. Read exactly the declared metadata and payload byte counts.
7. Parse and validate metadata for that message type.
8. Only then dispatch the message to application logic.

Malformed framing is a connection-level protocol error. Do not attempt to continue parsing at an arbitrary byte offset after losing frame synchronization.

---

## 5. Incremental parsing

The parser must work correctly regardless of how the operating system splits or combines reads.

Examples it must handle:

- A read containing only the first 3 bytes of the header.
- A read containing the rest of the header but only part of the metadata.
- A read containing a complete header and metadata but only part of the payload.
- A read containing one complete frame and part of the next frame.
- A read containing several complete frames.

Implement a parser/decoder that can be fed arbitrary byte slices and reports one of:

- Need more bytes
- Complete frame available
- Invalid frame / protocol error

Do not assume one `recv` call returns one message. Do not block the event loop waiting for the remainder of a frame.

For large payloads, avoid repeatedly copying the entire accumulated buffer. Prefer a segmented/ring-buffer strategy or a parser that can retain slices/segments safely. Keep the first implementation as simple as possible while preserving correct ownership.

---

## 6. Message metadata schemas

The following schemas are proposed v1 application-level conventions. Use consistent field names and validate them centrally.

### 6.1 Session messages

#### `AUTH_REQUEST`

Metadata:
```json
{
  "username": "string",
  "credential": "string"
}
```

Payload: empty.

The credential must only be transmitted over a protected transport in a real deployment. Do not log credentials.

#### `AUTH_RESPONSE`

Metadata:
```json
{
  "success": true,
  "session_id": "string",
  "message": "optional human-readable text"
}
```

Payload: empty.

Do not invent a token format. Keep session representation behind an authentication/session interface so it can be changed.

#### `LOGOUT_REQUEST`

Metadata: empty object or session context supplied by the authenticated connection.

Payload: empty.

#### `LOGOUT_RESPONSE`

Metadata:
```json
{
  "success": true
}
```

Payload: empty.

### 6.2 Metadata messages

#### `LIST_REQUEST`

Metadata:
```json
{
  "path": "string",
  "include_hidden": false
}
```

Payload: empty.

`cursor` may be omitted or empty on the first request. For subsequent requests, send the
`next_cursor` string from the previous response. The cursor is a decimal
zero-based offset into the directory entries sorted by name; keep `path` and
`include_hidden` unchanged while following a cursor. A response returns at
most the entries that fit in one server message, and sets `next_cursor` to the
first entry not included, or `null` when the listing is complete. Directory
changes while paging may change the result set; clients should restart the
listing if a consistent view is required.

#### `LIST_RESPONSE`

Metadata:
```json
{
  "path": "string",
  "entries": [
    {
      "name": "string",
      "kind": "file | directory",
      "size": 123,
      "modified_unix_ms": 0
    }
  ],
  "next_cursor": null
}
```

Payload: empty.

#### `STAT_REQUEST`

Metadata:
```json
{
  "path": "string"
}
```

Payload: empty.

#### `STAT_RESPONSE`

Metadata:
```json
{
  "path": "string",
  "kind": "file | directory",
  "size": 123,
  "modified_unix_ms": 0
}
```

Payload: empty.

### 6.3 Transfer messages

All transfer messages use a `transfer_id` string (or a fixed-width identifier if the implementation later standardizes one). It remains unchanged for the lifetime of that transfer.

#### `DOWNLOAD_REQUEST`

Metadata:
```json
{
  "path": "string"
}
```

Payload: empty.

#### `DOWNLOAD_ACCEPTED`

Metadata:
```json
{
  "transfer_id": "string",
  "path": "string",
  "size": 123,
  "chunk_size": 65536
}
```

Payload: empty.

#### `DOWNLOAD_DATA`

Metadata:
```json
{
  "transfer_id": "string",
  "offset": 0,
  "length": 65536
}
```

Payload: exactly `length` bytes.

Offsets are byte offsets from the beginning of the file. The receiver must verify that the payload length matches the declared length and that chunks do not exceed the accepted file size.

#### `DOWNLOAD_COMPLETE`

Metadata:
```json
{
  "transfer_id": "string",
  "size": 123
}
```

Payload: empty.

The receiver should verify that the number of bytes received matches the announced size. Integrity hashes are not part of the established protocol; do not invent a required hash algorithm. Keep an extension point for a future checksum.

#### `UPLOAD_REQUEST`

Metadata:
```json
{
  "path": "string",
  "size": 123,
  "overwrite": false
}
```

Payload: empty.

#### `UPLOAD_ACCEPTED`

Metadata:
```json
{
  "transfer_id": "string",
  "chunk_size": 65536
}
```

Payload: empty.

#### `UPLOAD_DATA`

Metadata:
```json
{
  "transfer_id": "string",
  "offset": 0,
  "length": 65536
}
```

Payload: exactly `length` bytes.

The server must validate transfer identity, offset, declared length, and total expected size. Define and enforce whether v1 requires strictly sequential chunks; the recommended v1 behavior is strictly sequential writes.

#### `UPLOAD_COMPLETE`

Metadata:
```json
{
  "transfer_id": "string",
  "size": 123
}
```

Payload: empty.

This marks that the client has finished sending bytes. It is not, by itself, proof that the server has successfully committed the file.

#### `UPLOAD_RESULT`

Metadata:
```json
{
  "transfer_id": "string",
  "success": true,
  "path": "string",
  "message": "optional human-readable text"
}
```

Payload: empty.

Send this only after the server has finalized the upload and can report its outcome.

### 6.4 Modification messages

#### `CREATE_DIR_REQUEST`

Metadata:
```json
{
  "path": "string"
}
```

Payload: empty.

#### `CREATE_DIR_RESPONSE`

Metadata:
```json
{
  "success": true,
  "path": "string"
}
```

Payload: empty.

#### `DELETE_REQUEST`

Metadata:
```json
{
  "path": "string",
  "recursive": false
}
```

Payload: empty.

#### `DELETE_RESPONSE`

Metadata:
```json
{
  "success": true,
  "path": "string"
}
```

Payload: empty.

#### `RENAME_REQUEST`

Metadata:
```json
{
  "source_path": "string",
  "destination_path": "string"
}
```

Payload: empty.

#### `RENAME_RESPONSE`

Metadata:
```json
{
  "success": true,
  "source_path": "string",
  "destination_path": "string"
}
```

Payload: empty.

### 6.5 Control messages

#### `ERROR`

Metadata:
```json
{
  "code": "string",
  "message": "string",
  "related_request_id": 123
}
```

Payload: empty.

Error codes should be stable machine-readable identifiers. Human-readable messages are for diagnostics and must not be used for program logic.

#### `PING`

Metadata: empty object.

Payload: empty.

#### `PONG`

Metadata: empty object.

Payload: empty.

---

## 7. Transfer behavior

### 7.1 Download sequence

```text
Client                                      Server
  |                                           |
  |------ DOWNLOAD_REQUEST ------------------>|
  |<----- DOWNLOAD_ACCEPTED ------------------|
  |<----- DOWNLOAD_DATA (offset 0) ------------|
  |<----- DOWNLOAD_DATA (offset N) ------------|
  |<----- ... ---------------------------------|
  |<----- DOWNLOAD_COMPLETE ------------------|
  |                                           |
```

The server chooses a chunk size no larger than the configured payload limit. Each data message contains one contiguous chunk. The receiver tracks bytes and offsets and rejects inconsistent sequences.

### 7.2 Upload sequence

```text
Client                                      Server
  |                                           |
  |------ UPLOAD_REQUEST -------------------->|
  |<----- UPLOAD_ACCEPTED --------------------|
  |------ UPLOAD_DATA (offset 0) ------------>|
  |------ UPLOAD_DATA (offset N) ------------>|
  |------ ... ------------------------------->|
  |------ UPLOAD_COMPLETE ------------------->|
  |<----- UPLOAD_RESULT ----------------------|
  |                                           |
```

The server should write to a temporary file and only publish/rename it to the destination after the complete upload has been validated. This avoids exposing a partially uploaded file as if it were complete. Ensure cleanup on failure or disconnect.

### 7.3 Transfer invariants

- One `transfer_id` identifies exactly one transfer on a connection.
- A transfer must not accept data before its corresponding `*_ACCEPTED` message.
- Every chunk's declared length must equal its payload length.
- Every chunk must fit within the announced total size.
- Do not report completion until all expected bytes have been processed.
- On disconnect or failure, release transfer state and close/delete temporary resources.
- Do not retain pointers into a reusable receive buffer after that buffer is compacted or overwritten.

---

## 8. Paths and filesystem safety

All paths received from clients are untrusted.

- Configure one server-side root directory.
- Resolve requested paths relative to that root.
- Reject absolute paths unless an explicit, separately reviewed feature requires them.
- Reject traversal outside the root (`..` components and equivalent normalized paths).
- Account for platform-specific separators and symlinks; lexical normalization alone is not sufficient to prevent symlink escape.
- Do not concatenate a client path with the root and assume it is safe.
- Apply authorization checks to every operation, not only at login.
- Do not expose host filesystem paths in error messages.

The server must define behavior for existing destinations, missing files, permission failures, non-empty directories, and rename collisions.

---

## 9. Connection and session lifecycle

A connection should have explicit lifecycle state. A minimal conceptual model is:

```text
Accepted -> Connected -> Authenticated -> Closing -> Closed
```

The exact Odin representation is an implementation choice.

- Reject authenticated-only operations before successful authentication.
- A successful logout invalidates the session.
- A peer disconnect must cancel or clean up connection-owned work.
- Do not free a connection while asynchronous operations still reference it.
- Do not reuse a connection slot until all outstanding operations that reference its generation have completed.
- Keep connection state separate from individual transfer state.
- `PING`/`PONG` must not mutate transfer state.

If the server uses `io_uring`, track outstanding operations per connection. Transition to closing when a close is requested, stop submitting new work, and release the connection only after outstanding operations have drained and completion events have been handled. Use generation counters or equivalent stale-reference protection if connection slots are reused.

---

## 10. Odin implementation architecture

Keep the implementation layered. Names below are suggestions, not mandatory public APIs.

```text
vault/
├── protocol/
│   ├── types.odin          // ValhallaMessageType and protocol constants
│   ├── header.odin         // Header representation and byte encoding
│   ├── frame.odin          // Frame representation
│   ├── encode.odin         // Header/metadata/payload encoding
│   ├── decode.odin         // Incremental frame decoder
│   ├── metadata.odin       // JSON metadata parsing and validation
│   └── errors.odin         // Protocol error codes
├── transport/
│   ├── stream.odin         // Transport-facing interface/helpers
│   ├── tcp.odin            // TCP implementation
│   └── io_uring.odin       // Optional async backend, if selected
├── server/
│   ├── server.odin
│   ├── connection.odin
│   ├── session.odin
│   ├── dispatcher.odin
│   ├── filesystem.odin
│   └── transfer.odin
├── client/
│   ├── client.odin
│   ├── connection.odin
│   └── transfer.odin
├── tests/
│   ├── protocol/
│   ├── transport/
│   ├── server/
│   └── integration/
└── examples/
```

### 10.1 Separation of responsibilities

**Protocol layer**
- Knows message types, frame layout, byte order, metadata schemas, and validation.
- Does not open sockets or perform filesystem operations.
- Must be independently unit-testable.

**Transport layer**
- Reads and writes bytes.
- Handles partial reads/writes and asynchronous completion.
- Does not interpret file paths or application-level operations.

**Server layer**
- Authenticates sessions, authorizes operations, dispatches messages, and coordinates transfers/filesystem work.
- Does not manually parse header bytes.

**Client layer**
- Builds requests, correlates responses, and manages transfer progress.
- Does not duplicate framing logic.

### 10.2 Core data structures

Create small explicit types for:

- `ValhallaMessageType`
- `VaultHeader`
- `VaultFrame` (header + metadata bytes + payload bytes or owned buffer slices)
- `FrameDecoder` (incremental parser state)
- `Connection`
- `Session`
- `Transfer`
- `ProtocolError`

Do not store raw pointers into transient receive buffers unless their lifetime is guaranteed. Document ownership for every buffer passed to asynchronous I/O.

### 10.3 Encoding and decoding APIs

Provide APIs with equivalent behavior to:

```odin
encode_header :: proc(header: VaultHeader, out: []u8) -> (written: int, ok: bool)
decode_header :: proc(input: []u8) -> (header: VaultHeader, consumed: int, status: Decode_Status)

feed_decoder :: proc(decoder: ^Frame_Decoder, bytes: []u8) -> Decode_Result
```

These are illustrative signatures, not a requirement to copy invalid or non-idiomatic Odin syntax. The actual implementation must distinguish incomplete input from malformed input.

### 10.4 Async send ownership

For vectored sends:

- Keep header, metadata, and payload buffers alive until the send completion is observed.
- Do not mutate or recycle those buffers while the operation is in flight.
- Track the current iovec index and byte offset when a send completes partially.
- Submit the remaining slices until all bytes are sent.
- Do not assume one asynchronous send transmits the complete frame.
- Ensure cancellation and connection teardown do not free memory still referenced by the kernel.

Avoid building a single temporary frame buffer solely to make sending easier. A contiguous encoding path may still be useful for tests and simple clients, but the production send path should support scatter/gather I/O.

---

## 11. Security requirements

- Never log passwords, credentials, session secrets, or raw authentication metadata.
- Authentication must be protected by TLS before the protocol is used outside a trusted local development environment. Do not invent a custom encryption scheme.
- The current network transport uses OpenSSL TLS with a TLS 1.2 minimum. Server startup requires a certificate chain and matching private key; clients verify both the certificate chain and the configured DNS name or IP address.
- Clients use the operating system trust store by default. A PEM CA file may be provided to trust a private or development CA. Do not disable certificate verification.
- TLS protects transport confidentiality and integrity, but does not authenticate Valhalla users or authorize filesystem operations.
- OpenSSL development/runtime libraries and a C compiler are required. Compile `Core/Security/tls_shim.c` to `build/tls_shim.o` before building with Odin; the VS Code build tasks do this automatically. The current integration has no TLS handshake deadline; add handshake and idle timeouts before exposing the server to untrusted networks.
- Validate all lengths before allocation.
- Validate message types and message-specific metadata.
- Apply authentication and authorization to every protected operation.
- Restrict filesystem access to the configured root.
- Prevent path traversal and symlink escape.
- Limit concurrent transfers and per-connection memory use.
- Apply read/write timeouts or idle connection policies.
- Treat peer-provided error text and metadata as untrusted input.
- Avoid leaking internal paths, stack traces, or secrets to clients.

TLS behavior and platform support must be tested on every supported target before release.

---

## 12. Error handling

Use stable error codes, for example:

- `INVALID_MAGIC`
- `UNSUPPORTED_VERSION`
- `UNKNOWN_MESSAGE_TYPE`
- `INVALID_FLAGS`
- `FRAME_TOO_LARGE`
- `INVALID_METADATA`
- `MISSING_FIELD`
- `UNAUTHORIZED`
- `FORBIDDEN`
- `NOT_FOUND`
- `ALREADY_EXISTS`
- `INVALID_PATH`
- `TRANSFER_NOT_FOUND`
- `INVALID_TRANSFER_OFFSET`
- `TRANSFER_SIZE_MISMATCH`
- `IO_ERROR`
- `INTERNAL_ERROR`

This list is a proposed initial vocabulary. Keep it centralized.

Distinguish:
- **Protocol errors:** malformed or unsupported wire data.
- **Authentication errors:** missing or invalid session credentials.
- **Authorization errors:** authenticated user lacks permission.
- **Operation errors:** filesystem or transfer operation failed.
- **Transport errors:** disconnect, timeout, or socket failure.

Do not crash the server because one peer sends malformed data. Close the connection when framing is no longer trustworthy.

---

## 13. Testing requirements

### 13.1 Protocol unit tests

- Header encodes to exactly 28 bytes.
- Header fields round-trip correctly.
- Integer fields use big-endian order.
- Every enum value matches the table in section 2.1.
- Unknown message type is rejected.
- Invalid magic/version/flags are rejected.
- Lengths above configured limits are rejected before allocation.
- Empty metadata/payload cases are handled according to each schema.
- JSON metadata rejects invalid UTF-8, malformed JSON, wrong root type, missing fields, and wrong field types.

### 13.2 Incremental decoder tests

For every valid encoded frame:
- Feed it one byte at a time.
- Feed it in every possible two-part split for small test frames.
- Feed header, metadata, and payload in separate calls.
- Feed two or more frames in one call.
- Feed one complete frame plus a partial next frame.
- Confirm the decoder emits each frame exactly once and preserves remaining bytes.

### 13.3 Transfer tests

- Empty file.
- File smaller than one chunk.
- File exactly one chunk.
- File spanning multiple chunks.
- Incorrect chunk length.
- Incorrect offset.
- Data before accepted.
- Premature completion.
- Declared size mismatch.
- Disconnect during upload.
- Disconnect during download.
- Destination already exists.
- Temporary file cleanup after failure.

### 13.4 Async and lifetime tests

- Partial send across multiple completions.
- Multiple outstanding operations on one connection.
- Connection closes while operations are outstanding.
- Connection slot is not reused too early.
- Buffer is not modified/freed before completion.
- Stale completion cannot mutate a newly reused connection.

### 13.5 Integration tests

Run a local client and server and verify:
- Authentication and logout.
- List and stat.
- Create directory, rename, delete.
- Download and upload.
- Ping/pong.
- Error response behavior.
- Multiple clients.
- Malformed client input does not crash the server.

---

## 14. Implementation milestones

Build in this order. Do not start with the complete file server before the protocol core is tested.

### Milestone 1 — Protocol primitives
- Define enum and constants.
- Implement header encoding/decoding.
- Implement frame representation.
- Implement metadata parsing/validation.
- Add unit tests and golden byte fixtures.

**Done when:** a frame can be encoded and decoded deterministically without sockets.

### Milestone 2 — Incremental stream decoder
- Implement arbitrary-chunk input.
- Support multiple frames in one input.
- Enforce frame limits.
- Test all split-boundary cases.

**Done when:** decoder behavior is independent of socket read boundaries.

### Milestone 3 — Basic TCP transport
- Establish client/server connections.
- Send and receive complete framed messages.
- Correctly handle partial reads and writes.
- Add ping/pong and error handling.

**Done when:** two local processes can exchange protocol messages reliably.

### Milestone 4 — Session and metadata operations
- Implement authentication/session abstraction.
- Implement list/stat.
- Add authorization checks.

**Done when:** an authenticated client can inspect only permitted filesystem content.

### Milestone 5 — Filesystem modifications
- Implement create directory, rename, and delete.
- Add path containment and symlink safety.
- Add operation-specific tests.

**Done when:** modifications are safe and constrained to the configured root.

### Milestone 6 — Transfers
- Implement accepted/data/complete/result flows.
- Add chunking, offsets, and transfer state.
- Use temporary files for uploads.
- Implement cleanup on disconnect and failure.

**Done when:** client and server can transfer files of varying sizes without unbounded memory use or corrupted output.

### Milestone 7 — Async optimization
- Add the selected asynchronous backend (for example `io_uring`).
- Add scatter/gather sends.
- Track outstanding operations and buffer ownership.
- Verify partial sends and shutdown behavior.

**Done when:** async behavior passes lifetime, partial-I/O, and teardown tests.

### Milestone 8 — Hardening
- Add resource limits, timeouts, and robust error handling.
- Run malformed-input and multi-client tests.
- Document operational configuration.

**Done when:** the server handles hostile or unreliable clients without memory-safety bugs, unbounded resource use, or process crashes. TLS is required for all network connections.

---

## 15. Instructions to Claude

You are implementing the Vault protocol and its Odin client/server codebase.

1. Read this entire specification before changing code.
2. Inspect the existing repository and report its current structure before proposing file changes.
3. Preserve the exact `ValhallaMessageType` names and numeric values.
4. Keep framing, encoding, decoding, transport, and application logic separate.
5. Treat the 28-byte header and JSON metadata as proposed v1 defaults defined by this document, not as historical decisions. Implement them consistently unless the user explicitly changes this specification.
6. Do not silently add message types, renumber enum values, or change field meanings.
7. Do not implement fake authentication or custom cryptography.
8. Do not use unbounded allocations based on peer-controlled lengths.
9. Do not assume socket reads or writes transfer a complete frame.
10. Preserve asynchronous buffer lifetimes and handle partial sends.
11. Write tests alongside each milestone; do not defer all tests until the end.
12. Prefer simple Odin code and the standard library where practical. Avoid unnecessary abstractions, dependencies, and framework-like architecture.
13. Do not implement every milestone in one enormous change. Complete one milestone, run its tests, summarize the result, and then proceed.
14. When an important protocol decision is genuinely unspecified and cannot be safely inferred from this document, stop and ask the user rather than inventing a wire-incompatible behavior.
15. Keep a short `IMPLEMENTATION_PLAN.md` and update it as milestones are completed.

### First task

Do not immediately implement the whole server.

First:
1. Inspect the repository.
2. Identify existing code and constraints.
3. Compare the repository against this specification.
4. List ambiguities or conflicts.
5. Propose the smallest Milestone 1 implementation plan.
6. Wait for approval before making broad architectural changes.

---

## 16. Open decisions to confirm before a production release

These items are deliberately visible so they are not mistaken for settled historical decisions:

- Whether the proposed `VAUL` magic and 28-byte header are accepted as the permanent v1 wire format.
- Whether JSON is the desired metadata encoding or whether metadata should use a compact binary/TLV representation.
- Whether TCP is the only v1 transport.
- Authentication credential format and session expiration/revocation policy.
- User identity and permission model.
- Whether TLS is in scope for the first usable deployment.
- Whether listing needs pagination and sorting.
- Whether upload chunks must be strictly sequential (recommended for v1).
- Whether downloads/uploads need checksums or resume support in a later protocol version.
- Whether overwrite and recursive delete are allowed, and under what authorization.
- Whether `request_id` is unique per connection or globally unique.
- Whether concurrent requests and concurrent transfers are allowed on one connection.
- Exact error-code registry and whether an `ERROR` response always terminates the related operation.

Do not change the established enum while resolving these questions. Any future wire-format change must be versioned and documented.
