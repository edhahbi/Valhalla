# Valhalla

Valhalla is an Odin client/server application for filesystem operations over a
framed TCP protocol. Network connections use OpenSSL TLS.

This README summarizes the optimizations currently present in the implementation.
They are design choices, not claims of measured speedup; the project does not
currently publish performance benchmarks.

## Current optimizations

### Event-driven network I/O

The server uses `nbio` operations and callbacks for accepting connections and
receiving and sending data. It does not create a dedicated blocking worker
thread for each connection. Connection state and operation counters are used to
track outstanding I/O and defer teardown until callbacks complete.

### Reusable pooled server buffers

The server preallocates a pool of 1,024 buffers, each 4 KiB. Each accepted
connection acquires a request buffer and a response buffer, then releases them
when the connection is destroyed. Reusing these buffers avoids allocating
those two buffers on every connection. The pool is finite: because each
connection uses two buffers, it can serve at most 512 connections at once;
additional connections cannot acquire buffers.

### Incremental frame parsing and partial-I/O handling

The parser advances through header, metadata, and payload phases as data
arrives, so a complete frame does not need to arrive in one read. Incomplete
input is retained and the network layer compacts unread bytes before receiving
more. Frame limits and metadata validation are applied during parsing.

Send progress is tracked with byte offsets. If a socket send transmits only
part of its buffer, the server resubmits the remaining bytes instead of
restarting or assuming the whole response was sent.

### Chunked file transfers

Uploads and downloads use 3,500-byte data chunks. Downloads read and serialize
the next chunk as it is needed rather than loading an entire file into memory.
Uploads write each received chunk to a temporary file at its validated offset,
then complete the upload without buffering the whole file in memory.

### Bounded TLS ciphertext buffers

The server drives TLS handshakes and application reads/writes through
OpenSSL memory BIOs. Ciphertext is drained into per-connection output buffers
and sent asynchronously, while pending TLS input/output is continued through
the network callbacks.

## Not currently implemented or benchmarked

- Production scatter/gather serialization and sends: responses are serialized
  into a contiguous response buffer before TLS writes. Scatter/gather is
  described as a desired direction in [VAULT_SPEC.md](./VAULT_SPEC.md), but
  should not be treated as an implemented optimization.
- Measured throughput, latency, allocation, or memory comparisons: no
  performance figures are claimed here.
- TLS handshake and idle deadlines: the current TLS integration does not set
  these timeouts; see the security requirements in [VAULT_SPEC.md](./VAULT_SPEC.md)
  before exposing the server to untrusted networks.

## Tests

The `Tests` directory contains coverage for buffer-pool behavior, incremental
parsing, partial send progress, TLS certificate verification, and chunked
transfers. The VS Code task **odin: build tests** builds the test executable.
