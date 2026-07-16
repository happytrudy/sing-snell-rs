# sing-snell-rs

An asynchronous Rust implementation of the protocol boundary used by
`sing-snell` and `sing-box`.

The crate exposes Tokio `Client` and `Server` implementations for stream,
packet, ping, and sequential connection-reuse sessions. Protocol framing stays
inside this crate, while callers provide the underlying transport.

Implemented:

- Snell v4 client / v5 server legacy records
- Snell v6 default shaped, unshaped, and unsafe-raw modes
- TCP CONNECT and CONNECT_V2 connection reuse
- UDP tunnel packets with domain, IPv4, and IPv6 destinations
- HTTP and TLS obfuscation
- Argon2id key derivation with the upstream parameters
- AES-128-GCM encrypted headers and payloads
- Per-direction salts and incrementing nonces
- Legacy record padding and byte mixing
- v6 PSK-derived profiles, shaped salts, prefixes, padding, mixing, and chunking
- Client IDs and server-side user authentication
- Early payload preservation and half-close records
- shared server-side salt replay protection
- PING/PONG
- Tokio stream and packet adapters

The legacy record layout follows the upstream format:

```text
first record: salt[16] | encrypted-header[23] | padding | encrypted-payload
next record:             encrypted-header[23] | padding | encrypted-payload

plain header: version[1] | reserved[2] | padding-len[2] | payload-len[2]
nonce:        little-endian increment after each encrypted header and payload
```

Use `Client::connect` / `Server::accept_session` for a single stream,
`Client::connect_udp` for packets, and `Client::reuse_session` together with
`Server::accept_sessions` for sequential CONNECT_V2 sessions. Select v6 with
`with_v6_mode(V6Mode::...)` and obfuscation with `with_obfs(...)`.

The v6 profile implementation is checked against deterministic vectors from
the upstream Go implementation. Unsafe-raw mode intentionally provides no
record encryption or replay protection, matching its wire semantics.

## Test

```bash
cargo test
cargo clippy --all-targets -- -D warnings
```
