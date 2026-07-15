use crate::{Address, Error, Result};

const REQUEST_VERSION: u8 = 0x01;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum Command {
    Ping = 0x00,
    Connect = 0x01,
    ConnectV2 = 0x05,
    Udp = 0x06,
}

impl TryFrom<u8> for Command {
    type Error = Error;

    fn try_from(value: u8) -> Result<Self> {
        match value {
            0x00 => Ok(Self::Ping),
            0x01 => Ok(Self::Connect),
            0x05 => Ok(Self::ConnectV2),
            0x06 => Ok(Self::Udp),
            other => Err(Error::UnsupportedCommand(other)),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Request {
    pub command: Command,
    pub client_id: Vec<u8>,
    pub destination: Option<Address>,
}

impl Request {
    pub fn connect(destination: Address, client_id: Vec<u8>) -> Self {
        Self {
            command: Command::Connect,
            client_id,
            destination: Some(destination),
        }
    }

    pub fn encode(&self) -> Result<Vec<u8>> {
        if self.client_id.len() > u8::MAX as usize {
            return Err(Error::ClientIdTooLong);
        }
        let mut output = Vec::with_capacity(3 + self.client_id.len() + 258);
        output.extend_from_slice(&[
            REQUEST_VERSION,
            self.command as u8,
            self.client_id.len() as u8,
        ]);
        output.extend_from_slice(&self.client_id);
        match self.command {
            Command::Connect | Command::ConnectV2 => self
                .destination
                .as_ref()
                .ok_or(Error::InvalidHost)?
                .encode_connect(&mut output)?,
            Command::Ping | Command::Udp => {}
        }
        Ok(output)
    }

    pub fn decode(input: &[u8]) -> Result<(Self, usize)> {
        if input.len() < 3 {
            return Err(truncated_request().into());
        }
        if input[0] != REQUEST_VERSION {
            return Err(Error::BadRequestVersion(input[0]));
        }
        let command = Command::try_from(input[1])?;
        let client_id_len = input[2] as usize;
        if input.len() < 3 + client_id_len {
            return Err(truncated_request().into());
        }
        let mut consumed = 3 + client_id_len;
        let client_id = input[3..consumed].to_vec();
        let destination = match command {
            Command::Connect | Command::ConnectV2 => {
                let (address, address_len) = Address::decode_connect(&input[consumed..])?;
                consumed += address_len;
                Some(address)
            }
            Command::Ping | Command::Udp => None,
        };
        Ok((
            Self {
                command,
                client_id,
                destination,
            },
            consumed,
        ))
    }
}

fn truncated_request() -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "truncated Snell request")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_round_trip_and_preserves_early_data() {
        let request = Request::connect(Address::new("localhost", 8080).unwrap(), b"user".to_vec());
        let mut encoded = request.encode().unwrap();
        encoded.extend_from_slice(b"payload");
        let (decoded, consumed) = Request::decode(&encoded).unwrap();
        assert_eq!(decoded, request);
        assert_eq!(&encoded[consumed..], b"payload");
    }
}
