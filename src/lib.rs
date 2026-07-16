//! Snell protocol primitives and Tokio client/server adapters.
//!
//! Supports legacy Snell v4/v5 records, all Snell v6 record modes, TCP,
//! CONNECT_V2 reuse, UDP, PING/PONG, replay protection, and HTTP/TLS obfs.

mod address;
mod client;
mod crypto;
mod error;
mod obfs;
mod packet;
mod profile;
mod record;
mod replay;
mod request;
mod reuse;
mod server;

pub use address::Address;
pub use client::{Client, ClientOptions};
pub use error::{Error, Result};
pub use obfs::{ObfsMode, ObfsOptions};
pub use packet::{Packet, PacketConnection};
pub use request::{Command, Request};
pub use reuse::{AcceptedSessionReceiver, ReuseClientSession};
pub use server::{Accepted, AcceptedPacket, AcceptedSession, Server, ServerOptions, User};
pub use tokio::io::DuplexStream as SnellStream;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum V6Mode {
    Default,
    Unshaped,
    UnsafeRaw,
}

pub const HEADER_VERSION: u8 = 0x04;
pub const HEADER_PLAIN_LEN: usize = 7;
pub const AEAD_TAG_LEN: usize = 16;
pub const HEADER_CIPHER_LEN: usize = HEADER_PLAIN_LEN + AEAD_TAG_LEN;
pub const SALT_LEN: usize = 16;
pub const NONCE_LEN: usize = 12;
pub const MAX_PAYLOAD_LEN: usize = 0x3fff;
pub const V6_MAX_PAYLOAD_LEN: usize = 0xffff;

pub(crate) const REPLY_TUNNEL: u8 = 0x00;
pub(crate) const REPLY_PONG: u8 = 0x01;
pub(crate) const REPLY_ERROR: u8 = 0x02;
pub(crate) const UDP_COMMAND_FORWARD: u8 = 0x01;
pub(crate) const ADDRESS_TYPE_IPV4: u8 = 0x04;
pub(crate) const ADDRESS_TYPE_IPV6: u8 = 0x06;
