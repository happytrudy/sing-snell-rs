use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use tokio::sync::{Mutex, mpsc};

use crate::{
    ADDRESS_TYPE_IPV4, ADDRESS_TYPE_IPV6, Address, Error, Result, UDP_COMMAND_FORWARD,
    record::{RecordReader, RecordWriter},
};

const CHANNEL_CAPACITY: usize = 64;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Packet {
    pub data: Vec<u8>,
    pub destination: Address,
}

#[derive(Debug)]
pub struct PacketConnection {
    incoming: Mutex<mpsc::Receiver<Packet>>,
    outgoing: mpsc::Sender<Packet>,
}

impl PacketConnection {
    pub async fn send(&self, data: Vec<u8>, destination: Address) -> Result<()> {
        self.outgoing
            .send(Packet { data, destination })
            .await
            .map_err(|_| Error::PacketClosed)
    }

    pub async fn recv(&self) -> Result<Packet> {
        self.incoming
            .lock()
            .await
            .recv()
            .await
            .ok_or(Error::PacketClosed)
    }
}

pub(crate) fn client_connection<R, W>(
    mut reader: RecordReader<R>,
    mut writer: RecordWriter<W>,
) -> PacketConnection
where
    R: tokio::io::AsyncRead + Unpin + Send + 'static,
    W: tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let max_payload_len = writer.max_payload_len();
    let (outgoing, mut outgoing_rx) = mpsc::channel::<Packet>(CHANNEL_CAPACITY);
    let (incoming_tx, incoming) = mpsc::channel(CHANNEL_CAPACITY);
    tokio::spawn(async move {
        while let Some(packet) = outgoing_rx.recv().await {
            let encoded = match encode_request(&packet, max_payload_len) {
                Ok(encoded) => encoded,
                Err(_) => break,
            };
            if writer.write_packet(&encoded).await.is_err() {
                break;
            }
        }
        let _ = writer.shutdown().await;
    });
    tokio::spawn(async move {
        while let Ok(Some(record)) = reader.read_record().await {
            let packet = match decode_response(record) {
                Ok(packet) => packet,
                Err(_) => break,
            };
            if incoming_tx.send(packet).await.is_err() {
                break;
            }
        }
    });
    PacketConnection {
        incoming: Mutex::new(incoming),
        outgoing,
    }
}

pub(crate) fn server_connection<R, W>(
    mut reader: RecordReader<R>,
    mut writer: RecordWriter<W>,
) -> PacketConnection
where
    R: tokio::io::AsyncRead + Unpin + Send + 'static,
    W: tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let max_payload_len = writer.max_payload_len();
    let (outgoing, mut outgoing_rx) = mpsc::channel::<Packet>(CHANNEL_CAPACITY);
    let (incoming_tx, incoming) = mpsc::channel(CHANNEL_CAPACITY);
    tokio::spawn(async move {
        while let Some(packet) = outgoing_rx.recv().await {
            let encoded = match encode_response(&packet, max_payload_len) {
                Ok(encoded) => encoded,
                Err(_) => break,
            };
            if writer.write_packet(&encoded).await.is_err() {
                break;
            }
        }
        let _ = writer.shutdown().await;
    });
    tokio::spawn(async move {
        while let Ok(Some(record)) = reader.read_record().await {
            let packet = match decode_request(record) {
                Ok(packet) => packet,
                Err(_) => break,
            };
            if incoming_tx.send(packet).await.is_err() {
                break;
            }
        }
    });
    PacketConnection {
        incoming: Mutex::new(incoming),
        outgoing,
    }
}

fn encode_request(packet: &Packet, max_payload_len: usize) -> Result<Vec<u8>> {
    let mut output = Vec::with_capacity(1 + 20 + packet.data.len());
    output.push(UDP_COMMAND_FORWARD);
    let host = packet.destination.host();
    match host.parse::<IpAddr>() {
        Ok(IpAddr::V4(address)) => {
            output.extend_from_slice(&[0, ADDRESS_TYPE_IPV4]);
            output.extend_from_slice(&address.octets());
        }
        Ok(IpAddr::V6(address)) => {
            output.extend_from_slice(&[0, ADDRESS_TYPE_IPV6]);
            output.extend_from_slice(&address.octets());
        }
        Err(_) => {
            if host.is_empty() || host.len() > u8::MAX as usize {
                return Err(Error::InvalidHost);
            }
            output.push(host.len() as u8);
            output.extend_from_slice(host.as_bytes());
        }
    }
    output.extend_from_slice(&packet.destination.port().to_be_bytes());
    output.extend_from_slice(&packet.data);
    if output.len() > max_payload_len {
        return Err(Error::PayloadTooLarge);
    }
    Ok(output)
}

fn decode_request(mut input: Vec<u8>) -> Result<Packet> {
    let command = take_u8(&mut input)?;
    if command != UDP_COMMAND_FORWARD {
        return Err(Error::UnsupportedCommand(command));
    }
    let destination = decode_request_address(&mut input)?;
    Ok(Packet {
        data: input,
        destination,
    })
}

fn encode_response(packet: &Packet, max_payload_len: usize) -> Result<Vec<u8>> {
    let address: IpAddr = packet
        .destination
        .host()
        .parse()
        .map_err(|_| Error::UdpResponseNotIp)?;
    let mut output = Vec::with_capacity(19 + packet.data.len());
    match address {
        IpAddr::V4(address) => {
            output.push(ADDRESS_TYPE_IPV4);
            output.extend_from_slice(&address.octets());
        }
        IpAddr::V6(address) => {
            output.push(ADDRESS_TYPE_IPV6);
            output.extend_from_slice(&address.octets());
        }
    }
    output.extend_from_slice(&packet.destination.port().to_be_bytes());
    output.extend_from_slice(&packet.data);
    if output.len() > max_payload_len {
        return Err(Error::PayloadTooLarge);
    }
    Ok(output)
}

fn decode_response(mut input: Vec<u8>) -> Result<Packet> {
    let destination = decode_ip_address(&mut input, take_u8)?;
    Ok(Packet {
        data: input,
        destination,
    })
}

fn decode_request_address(input: &mut Vec<u8>) -> Result<Address> {
    let first = take_u8(input)?;
    if first == 0 {
        return decode_ip_address(input, take_u8);
    }
    let host = take(input, first as usize)?;
    let port = take_u16(input)?;
    Address::new(
        String::from_utf8(host).map_err(|_| Error::InvalidHost)?,
        port,
    )
}

fn decode_ip_address(
    input: &mut Vec<u8>,
    family: impl FnOnce(&mut Vec<u8>) -> Result<u8>,
) -> Result<Address> {
    let host = match family(input)? {
        ADDRESS_TYPE_IPV4 => {
            let bytes: [u8; 4] = take(input, 4)?.try_into().expect("IPv4 length");
            IpAddr::V4(Ipv4Addr::from(bytes)).to_string()
        }
        ADDRESS_TYPE_IPV6 => {
            let bytes: [u8; 16] = take(input, 16)?.try_into().expect("IPv6 length");
            IpAddr::V6(Ipv6Addr::from(bytes)).to_string()
        }
        family => return Err(Error::UnsupportedCommand(family)),
    };
    Address::new(host, take_u16(input)?)
}

fn take(input: &mut Vec<u8>, length: usize) -> Result<Vec<u8>> {
    if input.len() < length {
        return Err(std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "packet header").into());
    }
    Ok(input.drain(..length).collect())
}

fn take_u8(input: &mut Vec<u8>) -> Result<u8> {
    take(input, 1).map(|value| value[0])
}

fn take_u16(input: &mut Vec<u8>) -> Result<u16> {
    let value = take(input, 2)?;
    Ok(u16::from_be_bytes([value[0], value[1]]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_and_response_round_trip() {
        for destination in [
            Address::new("example.com", 53).unwrap(),
            Address::new("127.0.0.1", 5353).unwrap(),
            Address::new("::1", 5353).unwrap(),
        ] {
            let packet = Packet {
                data: b"query".to_vec(),
                destination: destination.clone(),
            };
            assert_eq!(
                decode_request(encode_request(&packet, crate::MAX_PAYLOAD_LEN).unwrap()).unwrap(),
                packet
            );
            if destination.host().parse::<IpAddr>().is_ok() {
                assert_eq!(
                    decode_response(encode_response(&packet, crate::MAX_PAYLOAD_LEN).unwrap())
                        .unwrap(),
                    packet
                );
            }
        }
    }
}
