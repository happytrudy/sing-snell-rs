use tokio::io::{
    AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, ReadHalf, WriteHalf,
};

use crate::{
    Address, Error, REPLY_ERROR, REPLY_TUNNEL, Request, Result,
    record::{RecordReader, RecordWriter},
};

const BRIDGE_CAPACITY: usize = 256 * 1024;

#[derive(Clone, Debug)]
pub struct ClientOptions {
    pub psk: Vec<u8>,
    pub user_key: Vec<u8>,
}

#[derive(Clone, Debug)]
pub struct Client {
    options: ClientOptions,
}

impl Client {
    pub fn new(options: ClientOptions) -> Result<Self> {
        if options.psk.is_empty() {
            return Err(Error::MissingPsk);
        }
        if options.user_key.len() > u8::MAX as usize {
            return Err(Error::ClientIdTooLong);
        }
        Ok(Self { options })
    }

    pub async fn connect<T>(&self, stream: T, destination: Address) -> Result<DuplexStream>
    where
        T: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let (network_read, network_write) = tokio::io::split(stream);
        let mut writer = RecordWriter::new(network_write, self.options.psk.clone());
        let request = Request::connect(destination, self.options.user_key.clone()).encode()?;
        writer.write(&request).await?;

        let mut reader = RecordReader::new(network_read, self.options.psk.clone());
        let reply = reader.read_record().await?.ok_or(Error::HandshakeClosed)?;
        let initial_payload = parse_reply(reply)?;

        let (application, bridge) = tokio::io::duplex(BRIDGE_CAPACITY);
        let (bridge_read, mut bridge_write) = tokio::io::split(bridge);
        if !initial_payload.is_empty() {
            bridge_write.write_all(&initial_payload).await?;
        }
        spawn_encode(bridge_read, writer);
        spawn_decode(reader, bridge_write);
        Ok(application)
    }
}

fn parse_reply(reply: Vec<u8>) -> Result<Vec<u8>> {
    let Some((&kind, payload)) = reply.split_first() else {
        return Err(Error::InvalidReply);
    };
    match kind {
        REPLY_TUNNEL => Ok(payload.to_vec()),
        REPLY_ERROR => {
            if payload.len() < 2 {
                return Err(Error::InvalidReply);
            }
            let message_len = payload[1] as usize;
            if payload.len() != 2 + message_len {
                return Err(Error::InvalidReply);
            }
            Err(Error::ServerReply {
                code: payload[0],
                message: String::from_utf8_lossy(&payload[2..]).into_owned(),
            })
        }
        _ => Err(Error::InvalidReply),
    }
}

fn spawn_encode<W>(mut source: ReadHalf<DuplexStream>, mut writer: RecordWriter<W>)
where
    W: AsyncWrite + Unpin + Send + 'static,
{
    tokio::spawn(async move {
        let mut buffer = vec![0u8; 32 * 1024];
        loop {
            match source.read(&mut buffer).await {
                Ok(0) => {
                    let _ = writer.shutdown().await;
                    break;
                }
                Ok(length) => {
                    if writer.write(&buffer[..length]).await.is_err() {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
    });
}

fn spawn_decode<R>(mut reader: RecordReader<R>, mut destination: WriteHalf<DuplexStream>)
where
    R: AsyncRead + Unpin + Send + 'static,
{
    tokio::spawn(async move {
        loop {
            match reader.read_record().await {
                Ok(Some(payload)) => {
                    if destination.write_all(&payload).await.is_err() {
                        break;
                    }
                }
                Ok(None) | Err(_) => {
                    let _ = destination.shutdown().await;
                    break;
                }
            }
        }
    });
}
