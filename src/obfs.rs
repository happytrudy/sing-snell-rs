use std::time::{SystemTime, UNIX_EPOCH};

use base64::{Engine, engine::general_purpose::STANDARD};
use rand::{Rng, RngCore, rngs::OsRng};
use tokio::io::{
    AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, ReadHalf, WriteHalf,
};

use crate::{Error, Result};

const BRIDGE_CAPACITY: usize = 256 * 1024;
const DEFAULT_HTTP_HOST: &str = "bing.com";
const DEFAULT_TLS_HOST: &str = "cloudfront.net";
const TLS_FIRST_CLIENT_PAYLOAD: usize = 0x400;
const TLS_RECORD_PAYLOAD: usize = 0x4000;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum ObfsMode {
    #[default]
    None,
    Http,
    Tls,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ObfsOptions {
    pub mode: ObfsMode,
    pub host: String,
}

pub(crate) fn wrap_client<T>(stream: T, options: ObfsOptions) -> DuplexStream
where
    T: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    wrap(stream, options, false)
}

pub(crate) fn wrap_server<T>(stream: T, options: ObfsOptions) -> DuplexStream
where
    T: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    wrap(stream, options, true)
}

fn wrap<T>(stream: T, options: ObfsOptions, server: bool) -> DuplexStream
where
    T: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (network_read, network_write) = tokio::io::split(stream);
    let (application, bridge) = tokio::io::duplex(BRIDGE_CAPACITY);
    let (bridge_read, bridge_write) = tokio::io::split(bridge);
    if server {
        tokio::spawn(encode_server(bridge_read, network_write, options.clone()));
        tokio::spawn(decode_server(network_read, bridge_write, options));
    } else {
        tokio::spawn(encode_client(bridge_read, network_write, options.clone()));
        tokio::spawn(decode_client(network_read, bridge_write, options));
    }
    application
}

async fn encode_client<W>(
    mut source: ReadHalf<DuplexStream>,
    mut destination: W,
    options: ObfsOptions,
) where
    W: AsyncWrite + Unpin + Send + 'static,
{
    let result = async {
        match options.mode {
            ObfsMode::None => copy_plain(&mut source, &mut destination).await,
            ObfsMode::Http => {
                let first = read_first(&mut source).await?;
                let host = host_or_default(&options.host, DEFAULT_HTTP_HOST);
                let mut key = [0u8; 16];
                OsRng.fill_bytes(&mut key);
                let (os_minor, firefox_version) = {
                    let mut rng = rand::thread_rng();
                    (rng.gen_range(9..15), rng.gen_range(22..65))
                };
                let user_agent = format!(
                    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10.{}; rv:64.0) Gecko/20100101 Firefox/{}.0",
                    os_minor,
                    firefox_version
                );
                let header = format!(
                    "GET / HTTP/1.1\r\nHost: {host}\r\nUser-Agent: {user_agent}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nContent-Length: {}\r\nSec-WebSocket-Key: {}\r\n\r\n",
                    first.len(),
                    STANDARD.encode(key)
                );
                destination.write_all(header.as_bytes()).await?;
                destination.write_all(&first).await?;
                copy_plain(&mut source, &mut destination).await
            }
            ObfsMode::Tls => {
                let first = read_first(&mut source).await?;
                let first_length = first.len().min(TLS_FIRST_CLIENT_PAYLOAD);
                let host = host_or_default(&options.host, DEFAULT_TLS_HOST);
                destination
                    .write_all(&client_hello(host, &first[..first_length]))
                    .await?;
                write_tls_records(&mut destination, &first[first_length..]).await?;
                copy_as_tls_records(&mut source, &mut destination).await
            }
        }
    }
    .await;
    if result.is_err() {
        let _ = destination.shutdown().await;
    }
}

async fn decode_client<R>(
    mut source: R,
    mut destination: WriteHalf<DuplexStream>,
    options: ObfsOptions,
) where
    R: AsyncRead + Unpin + Send + 'static,
{
    let result = async {
        match options.mode {
            ObfsMode::None => copy_plain(&mut source, &mut destination).await,
            ObfsMode::Http => {
                discard_http_header(&mut source).await?;
                copy_plain(&mut source, &mut destination).await
            }
            ObfsMode::Tls => {
                copy_tls_payload(&mut source, &mut destination, 105).await?;
                loop {
                    copy_tls_payload(&mut source, &mut destination, 3).await?;
                }
            }
        }
    }
    .await;
    let _ = result;
    let _ = destination.shutdown().await;
}

async fn encode_server<W>(
    mut source: ReadHalf<DuplexStream>,
    mut destination: W,
    options: ObfsOptions,
) where
    W: AsyncWrite + Unpin + Send + 'static,
{
    let result = async {
        match options.mode {
            ObfsMode::None => copy_plain(&mut source, &mut destination).await,
            ObfsMode::Http => {
                let first = read_first(&mut source).await?;
                let mut accept = [0u8; 16];
                OsRng.fill_bytes(&mut accept);
                let (version_minor, version_patch) = {
                    let mut rng = rand::thread_rng();
                    (rng.gen_range(0..14), rng.gen_range(0..12))
                };
                let header = format!(
                    "HTTP/1.1 101 Switching Protocols\r\nServer: nginx/1.{}.{}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {}\r\n\r\n",
                    version_minor,
                    version_patch,
                    STANDARD.encode(accept)
                );
                destination.write_all(header.as_bytes()).await?;
                destination.write_all(&first).await?;
                copy_plain(&mut source, &mut destination).await
            }
            ObfsMode::Tls => {
                let first = read_first(&mut source).await?;
                let first_length = first.len().min(TLS_RECORD_PAYLOAD);
                destination
                    .write_all(&server_hello(&first[..first_length]))
                    .await?;
                write_tls_records(&mut destination, &first[first_length..]).await?;
                copy_as_tls_records(&mut source, &mut destination).await
            }
        }
    }
    .await;
    if result.is_err() {
        let _ = destination.shutdown().await;
    }
}

async fn decode_server<R>(
    mut source: R,
    mut destination: WriteHalf<DuplexStream>,
    options: ObfsOptions,
) where
    R: AsyncRead + Unpin + Send + 'static,
{
    let result = async {
        match options.mode {
            ObfsMode::None => copy_plain(&mut source, &mut destination).await,
            ObfsMode::Http => {
                discard_http_header(&mut source).await?;
                copy_plain(&mut source, &mut destination).await
            }
            ObfsMode::Tls => {
                copy_tls_payload(&mut source, &mut destination, 140).await?;
                discard_exact(&mut source, 7).await?;
                let extension_length = source.read_u16().await? as usize;
                discard_exact(&mut source, extension_length + 66).await?;
                loop {
                    copy_tls_payload(&mut source, &mut destination, 3).await?;
                }
            }
        }
    }
    .await;
    let _ = result;
    let _ = destination.shutdown().await;
}

async fn copy_plain<R, W>(source: &mut R, destination: &mut W) -> Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    tokio::io::copy(source, destination).await?;
    destination.shutdown().await?;
    Ok(())
}

async fn read_first<R: AsyncRead + Unpin>(source: &mut R) -> Result<Vec<u8>> {
    let mut buffer = vec![0u8; 32 * 1024];
    let length = source.read(&mut buffer).await?;
    if length == 0 {
        return Err(Error::InvalidObfs("empty first payload".into()));
    }
    buffer.truncate(length);
    Ok(buffer)
}

async fn discard_http_header<R: AsyncRead + Unpin>(source: &mut R) -> Result<()> {
    let mut matched = 0;
    let terminator = b"\r\n\r\n";
    loop {
        let byte = source.read_u8().await?;
        if byte == terminator[matched] {
            matched += 1;
            if matched == terminator.len() {
                return Ok(());
            }
        } else {
            matched = usize::from(byte == terminator[0]);
        }
    }
}

async fn discard_exact<R: AsyncRead + Unpin>(source: &mut R, length: usize) -> Result<()> {
    let mut buffer = vec![0u8; length];
    source.read_exact(&mut buffer).await?;
    Ok(())
}

async fn copy_tls_payload<R, W>(source: &mut R, destination: &mut W, prefix: usize) -> Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    discard_exact(source, prefix).await?;
    let length = source.read_u16().await? as usize;
    let mut payload = vec![0u8; length];
    source.read_exact(&mut payload).await?;
    destination.write_all(&payload).await?;
    Ok(())
}

async fn copy_as_tls_records<R, W>(source: &mut R, destination: &mut W) -> Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut buffer = vec![0u8; TLS_RECORD_PAYLOAD];
    loop {
        let length = source.read(&mut buffer).await?;
        if length == 0 {
            destination.shutdown().await?;
            return Ok(());
        }
        write_tls_records(destination, &buffer[..length]).await?;
    }
}

async fn write_tls_records<W: AsyncWrite + Unpin>(
    destination: &mut W,
    mut payload: &[u8],
) -> Result<()> {
    while !payload.is_empty() {
        let length = payload.len().min(TLS_RECORD_PAYLOAD);
        destination.write_all(&[0x17, 0x03, 0x03]).await?;
        destination.write_u16(length as u16).await?;
        destination.write_all(&payload[..length]).await?;
        payload = &payload[length..];
    }
    destination.flush().await?;
    Ok(())
}

fn client_hello(host: &str, payload: &[u8]) -> Vec<u8> {
    let mut random = [0u8; 28];
    let mut session_id = [0u8; 32];
    OsRng.fill_bytes(&mut random);
    OsRng.fill_bytes(&mut session_id);
    let timestamp = unix_timestamp();
    let mut output = Vec::with_capacity(217 + host.len() + payload.len());
    output.extend_from_slice(&[0x16, 0x03, 0x01]);
    output.extend_from_slice(&((212 + payload.len() + host.len()) as u16).to_be_bytes());
    output.extend_from_slice(&[0x01, 0x00]);
    output.extend_from_slice(&((208 + payload.len() + host.len()) as u16).to_be_bytes());
    output.extend_from_slice(&[0x03, 0x03]);
    output.extend_from_slice(&timestamp.to_be_bytes());
    output.extend_from_slice(&random);
    output.push(0x20);
    output.extend_from_slice(&session_id);
    output.extend_from_slice(&0x0038u16.to_be_bytes());
    output.extend_from_slice(&[
        0xc0, 0x2c, 0xc0, 0x30, 0x00, 0x9f, 0xcc, 0xa9, 0xcc, 0xa8, 0xcc, 0xaa, 0xc0, 0x2b, 0xc0,
        0x2f, 0x00, 0x9e, 0xc0, 0x24, 0xc0, 0x28, 0x00, 0x6b, 0xc0, 0x23, 0xc0, 0x27, 0x00, 0x67,
        0xc0, 0x0a, 0xc0, 0x14, 0x00, 0x39, 0xc0, 0x09, 0xc0, 0x13, 0x00, 0x33, 0x00, 0x9d, 0x00,
        0x9c, 0x00, 0x3d, 0x00, 0x3c, 0x00, 0x35, 0x00, 0x2f, 0x00, 0xff, 0x01, 0x00,
    ]);
    output.extend_from_slice(&((79 + payload.len() + host.len()) as u16).to_be_bytes());
    output.extend_from_slice(&0x0023u16.to_be_bytes());
    output.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    output.extend_from_slice(payload);
    output.extend_from_slice(&0x0000u16.to_be_bytes());
    output.extend_from_slice(&((host.len() + 5) as u16).to_be_bytes());
    output.extend_from_slice(&((host.len() + 3) as u16).to_be_bytes());
    output.push(0);
    output.extend_from_slice(&(host.len() as u16).to_be_bytes());
    output.extend_from_slice(host.as_bytes());
    output.extend_from_slice(&[
        0x00, 0x0b, 0x00, 0x04, 0x03, 0x01, 0x00, 0x02, 0x00, 0x0a, 0x00, 0x0a, 0x00, 0x08, 0x00,
        0x1d, 0x00, 0x17, 0x00, 0x19, 0x00, 0x18, 0x00, 0x0d, 0x00, 0x20, 0x00, 0x1e, 0x06, 0x01,
        0x06, 0x02, 0x06, 0x03, 0x05, 0x01, 0x05, 0x02, 0x05, 0x03, 0x04, 0x01, 0x04, 0x02, 0x04,
        0x03, 0x03, 0x01, 0x03, 0x02, 0x03, 0x03, 0x02, 0x01, 0x02, 0x02, 0x02, 0x03, 0x00, 0x16,
        0x00, 0x00, 0x00, 0x17, 0x00, 0x00,
    ]);
    output
}

fn server_hello(payload: &[u8]) -> Vec<u8> {
    let mut random = [0u8; 28];
    let mut session_id = [0u8; 32];
    OsRng.fill_bytes(&mut random);
    OsRng.fill_bytes(&mut session_id);
    let mut output = Vec::with_capacity(107 + payload.len());
    output.extend_from_slice(&[
        0x16, 0x03, 0x01, 0x00, 0x5b, 0x02, 0x00, 0x00, 0x57, 0x03, 0x03,
    ]);
    output.extend_from_slice(&unix_timestamp().to_be_bytes());
    output.extend_from_slice(&random);
    output.push(0x20);
    output.extend_from_slice(&session_id);
    output.extend_from_slice(&[
        0xcc, 0xa8, 0x00, 0x00, 0x00, 0xff, 0x01, 0x00, 0x01, 0x00, 0x00, 0x17, 0x00, 0x00, 0x00,
        0x0b, 0x00, 0x02, 0x01, 0x00, 0x14, 0x03, 0x03, 0x00, 0x01, 0x01, 0x16, 0x03, 0x03,
    ]);
    output.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    output.extend_from_slice(payload);
    output
}

fn unix_timestamp() -> u32 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as u32
}

fn host_or_default<'a>(host: &'a str, default: &'a str) -> &'a str {
    if host.is_empty() { default } else { host }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn http_and_tls_round_trip() {
        for mode in [ObfsMode::Http, ObfsMode::Tls] {
            let (client_transport, server_transport) = tokio::io::duplex(512 * 1024);
            let mut client = wrap_client(
                client_transport,
                ObfsOptions {
                    mode,
                    host: "example.com".into(),
                },
            );
            let mut server = wrap_server(
                server_transport,
                ObfsOptions {
                    mode,
                    host: String::new(),
                },
            );
            let server_task = tokio::spawn(async move {
                let mut request = vec![0u8; 70_000];
                server.read_exact(&mut request).await.unwrap();
                server.write_all(&request).await.unwrap();
            });
            let payload = vec![0x5a; 70_000];
            client.write_all(&payload).await.unwrap();
            let mut response = vec![0u8; payload.len()];
            client.read_exact(&mut response).await.unwrap();
            assert_eq!(response, payload);
            server_task.await.unwrap();
        }
    }
}
