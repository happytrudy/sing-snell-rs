use std::io;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
    #[error("invalid Snell header version {0:#04x}")]
    BadHeaderVersion(u8),
    #[error("invalid Snell request version {0:#04x}")]
    BadRequestVersion(u8),
    #[error("reserved header bytes are non-zero")]
    ReservedHeader,
    #[error("missing pre-shared key")]
    MissingPsk,
    #[error("pre-shared key must be between 12 and 255 bytes for a server")]
    InvalidServerPsk,
    #[error("host is empty or longer than 255 bytes")]
    InvalidHost,
    #[error("client id is longer than 255 bytes")]
    ClientIdTooLong,
    #[error("unsupported command {0:#04x}")]
    UnsupportedCommand(u8),
    #[error("authentication failed")]
    AuthenticationFailed,
    #[error("invalid tunnel reply")]
    InvalidReply,
    #[error("server rejected the tunnel ({code:#04x}): {message}")]
    ServerReply { code: u8, message: String },
    #[error("record authentication failed")]
    RecordAuthentication,
    #[error("duplicated record salt")]
    DuplicateSalt,
    #[error("invalid obfuscation stream: {0}")]
    InvalidObfs(String),
    #[error("record payload is too large")]
    PayloadTooLarge,
    #[error("UDP response address must be a literal IP address")]
    UdpResponseNotIp,
    #[error("packet connection is closed")]
    PacketClosed,
    #[error("reuse session is busy")]
    ReuseBusy,
    #[error("protocol task ended before the handshake completed")]
    HandshakeClosed,
}

pub type Result<T> = std::result::Result<T, Error>;
