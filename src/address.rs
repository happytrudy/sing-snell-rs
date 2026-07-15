use std::{fmt, net::SocketAddr};

use crate::{Error, Result};

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct Address {
    host: String,
    port: u16,
}

impl Address {
    pub fn new(host: impl Into<String>, port: u16) -> Result<Self> {
        let host = host.into();
        if host.is_empty() || host.len() > u8::MAX as usize {
            return Err(Error::InvalidHost);
        }
        Ok(Self { host, port })
    }

    pub fn host(&self) -> &str {
        &self.host
    }

    pub fn port(&self) -> u16 {
        self.port
    }

    pub fn encode_connect(&self, output: &mut Vec<u8>) -> Result<()> {
        if self.host.is_empty() || self.host.len() > u8::MAX as usize {
            return Err(Error::InvalidHost);
        }
        output.push(self.host.len() as u8);
        output.extend_from_slice(self.host.as_bytes());
        output.extend_from_slice(&self.port.to_be_bytes());
        Ok(())
    }

    pub fn decode_connect(input: &[u8]) -> Result<(Self, usize)> {
        let host_len = *input.first().ok_or_else(unexpected_eof)? as usize;
        if host_len == 0 || input.len() < 1 + host_len + 2 {
            return Err(unexpected_eof().into());
        }
        let host = std::str::from_utf8(&input[1..1 + host_len])
            .map_err(|_| Error::InvalidHost)?
            .to_owned();
        let port_offset = 1 + host_len;
        let port = u16::from_be_bytes([input[port_offset], input[port_offset + 1]]);
        Ok((Self { host, port }, port_offset + 2))
    }
}

impl From<SocketAddr> for Address {
    fn from(value: SocketAddr) -> Self {
        Self {
            host: value.ip().to_string(),
            port: value.port(),
        }
    }
}

impl fmt::Display for Address {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.host.contains(':') {
            write!(f, "[{}]:{}", self.host, self.port)
        } else {
            write!(f, "{}:{}", self.host, self.port)
        }
    }
}

fn unexpected_eof() -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "truncated Snell address")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn connect_address_round_trip() {
        let address = Address::new("example.com", 443).unwrap();
        let mut encoded = Vec::new();
        address.encode_connect(&mut encoded).unwrap();
        let (decoded, consumed) = Address::decode_connect(&encoded).unwrap();
        assert_eq!(decoded, address);
        assert_eq!(consumed, encoded.len());
    }
}
