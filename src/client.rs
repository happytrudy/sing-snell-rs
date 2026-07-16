use tokio::io::{
    AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, ReadHalf, WriteHalf,
};

use crate::{
    Address, Command, Error, ObfsOptions, PacketConnection, REPLY_ERROR, REPLY_PONG, REPLY_TUNNEL,
    Request, Result, V6Mode, obfs, packet,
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
    pub(crate) options: ClientOptions,
    pub(crate) obfs: ObfsOptions,
    pub(crate) v6_mode: Option<V6Mode>,
}

impl Client {
    pub fn new(options: ClientOptions) -> Result<Self> {
        if options.psk.is_empty() {
            return Err(Error::MissingPsk);
        }
        if options.user_key.len() > u8::MAX as usize {
            return Err(Error::ClientIdTooLong);
        }
        Ok(Self {
            options,
            obfs: ObfsOptions::default(),
            v6_mode: None,
        })
    }

    pub fn with_obfs(mut self, options: ObfsOptions) -> Self {
        self.obfs = options;
        self
    }

    pub fn with_v6_mode(mut self, mode: V6Mode) -> Result<Self> {
        self.v6_mode = Some(mode);
        Ok(self)
    }

    pub async fn connect<T>(&self, stream: T, destination: Address) -> Result<DuplexStream>
    where
        T: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let stream = obfs::wrap_client(stream, self.obfs.clone());
        let (network_read, network_write) = tokio::io::split(stream);
        let mut writer = self.record_writer(network_write)?;
        let request = Request {
            command: if self.v6_mode.is_some() {
                Command::ConnectV2
            } else {
                Command::Connect
            },
            client_id: self.options.user_key.clone(),
            destination: Some(destination),
        }
        .encode()?;
        writer.write(&request).await?;

        let mut reader = self.record_reader(network_read)?;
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

    pub async fn connect_udp<T>(&self, stream: T) -> Result<PacketConnection>
    where
        T: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let stream = obfs::wrap_client(stream, self.obfs.clone());
        let (network_read, network_write) = tokio::io::split(stream);
        let mut writer = self.record_writer(network_write)?;
        let request = Request {
            command: Command::Udp,
            client_id: self.options.user_key.clone(),
            destination: None,
        }
        .encode()?;
        writer.write(&request).await?;

        let mut reader = self.record_reader(network_read)?;
        let reply = reader.read_record().await?.ok_or(Error::HandshakeClosed)?;
        if !parse_reply(reply)?.is_empty() {
            return Err(Error::InvalidReply);
        }
        Ok(packet::client_connection(reader, writer))
    }

    pub fn reuse_session<T>(&self, stream: T) -> Result<crate::ReuseClientSession>
    where
        T: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        crate::reuse::client_session(self.clone(), stream)
    }

    pub async fn ping<T>(&self, stream: T) -> Result<()>
    where
        T: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let stream = obfs::wrap_client(stream, self.obfs.clone());
        let (network_read, network_write) = tokio::io::split(stream);
        let mut writer = self.record_writer(network_write)?;
        writer
            .write(
                &Request {
                    command: Command::Ping,
                    client_id: Vec::new(),
                    destination: None,
                }
                .encode()?,
            )
            .await?;
        let mut reader = self.record_reader(network_read)?;
        let reply = reader.read_record().await?.ok_or(Error::HandshakeClosed)?;
        if reply != [REPLY_PONG] {
            return Err(Error::InvalidReply);
        }
        Ok(())
    }

    fn record_writer<W: AsyncWrite + Unpin>(&self, writer: W) -> Result<RecordWriter<W>> {
        match self.v6_mode {
            Some(mode) => RecordWriter::new_v6(writer, self.options.psk.clone(), mode),
            None => Ok(RecordWriter::new(writer, self.options.psk.clone())),
        }
    }

    fn record_reader<R: AsyncRead + Unpin>(&self, reader: R) -> Result<RecordReader<R>> {
        match self.v6_mode {
            Some(mode) => RecordReader::new_v6(reader, self.options.psk.clone(), mode),
            None => Ok(RecordReader::new(reader, self.options.psk.clone())),
        }
    }
}

pub(crate) fn parse_reply(reply: Vec<u8>) -> Result<Vec<u8>> {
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
