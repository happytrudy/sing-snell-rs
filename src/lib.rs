//! Snell protocol primitives and Tokio client/server adapters.
//!
//! The current implementation covers the TCP path shared by a Snell v4
//! client and a Snell v5 server. Unsupported protocol capabilities are
//! rejected explicitly instead of silently changing wire semantics.

mod address;
mod client;
mod crypto;
mod error;
mod record;
mod request;
mod server;

pub use address::Address;
pub use client::{Client, ClientOptions};
pub use error::{Error, Result};
pub use request::{Command, Request};
pub use server::{Accepted, Server, ServerOptions, User};
pub use tokio::io::DuplexStream as SnellStream;

pub const HEADER_VERSION: u8 = 0x04;
pub const HEADER_PLAIN_LEN: usize = 7;
pub const AEAD_TAG_LEN: usize = 16;
pub const HEADER_CIPHER_LEN: usize = HEADER_PLAIN_LEN + AEAD_TAG_LEN;
pub const SALT_LEN: usize = 16;
pub const NONCE_LEN: usize = 12;
pub const MAX_PAYLOAD_LEN: usize = 0x3fff;

pub(crate) const REPLY_TUNNEL: u8 = 0x00;
pub(crate) const REPLY_ERROR: u8 = 0x02;
