# sing-snell-rs

An asynchronous Rust implementation of the protocol boundary used by
`sing-snell` and `sing-box`.

The crate exposes a Tokio `Client` and `Server`. Both convert an underlying TCP
transport into a `DuplexStream`, keeping protocol framing outside the proxy
runtime.

Implemented:

- Snell v4 client / v5 server TCP CONNECT path
- Argon2id key derivation with the upstream parameters
- AES-128-GCM encrypted headers and payloads
- Per-direction salts and incrementing nonces
- Legacy record padding and byte mixing
- Client IDs and server-side user authentication
- Early payload preservation and half-close records
- Tokio stream adapters

The legacy record layout follows the upstream format:

```text
first record: salt[16] | encrypted-header[23] | padding | encrypted-payload
next record:             encrypted-header[23] | padding | encrypted-payload

plain header: version[1] | reserved[2] | padding-len[2] | payload-len[2]
nonce:        little-endian increment after each encrypted header and payload
```

Not implemented yet:

- connection reuse (`CONNECT_V2`)
- UDP tunnel records
- HTTP and TLS obfuscation
- salt replay cache
- Snell v6 default shaped profile
- Snell v6 unshaped and unsafe-raw modes

The API rejects unsupported commands instead of falling back to a different
wire format.

## Test

```bash
cargo test
cargo clippy --all-targets -- -D warnings
```
