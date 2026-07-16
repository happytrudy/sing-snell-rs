use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};

use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    sync::{mpsc, oneshot},
};

use crate::{
    Accepted, AcceptedPacket, AcceptedSession, Address, Client, Command, Error, REPLY_PONG,
    REPLY_TUNNEL, Request, Result, Server,
    client::parse_reply,
    obfs, packet,
    record::{RecordReader, RecordWriter},
};

const CHANNEL_CAPACITY: usize = 64;
const BRIDGE_CAPACITY: usize = 256 * 1024;

enum ClientCommand {
    Connect {
        destination: Address,
        response: oneshot::Sender<Result<tokio::io::DuplexStream>>,
    },
    Close,
}

#[derive(Clone)]
pub struct ReuseClientSession {
    commands: mpsc::Sender<ClientCommand>,
    closed: Arc<AtomicBool>,
    busy: Arc<AtomicBool>,
}

impl ReuseClientSession {
    pub async fn connect(&self, destination: Address) -> Result<tokio::io::DuplexStream> {
        if self.is_closed() {
            return Err(Error::HandshakeClosed);
        }
        if self
            .busy
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return Err(Error::ReuseBusy);
        }
        let (response, result) = oneshot::channel();
        if self
            .commands
            .send(ClientCommand::Connect {
                destination,
                response,
            })
            .await
            .is_err()
        {
            self.busy.store(false, Ordering::Release);
            return Err(Error::HandshakeClosed);
        }
        match result.await {
            Ok(result) => result,
            Err(_) => {
                self.busy.store(false, Ordering::Release);
                Err(Error::HandshakeClosed)
            }
        }
    }

    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }

    pub fn is_busy(&self) -> bool {
        self.busy.load(Ordering::Acquire)
    }

    pub async fn close(&self) {
        let _ = self.commands.send(ClientCommand::Close).await;
    }
}

pub(crate) fn client_session<T>(client: Client, stream: T) -> Result<ReuseClientSession>
where
    T: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let stream = obfs::wrap_client(stream, client.obfs.clone());
    let (network_read, network_write) = tokio::io::split(stream);
    let reader = match client.v6_mode {
        Some(mode) => RecordReader::new_v6(network_read, client.options.psk.clone(), mode)?,
        None => RecordReader::new(network_read, client.options.psk.clone()),
    };
    let writer = match client.v6_mode {
        Some(mode) => RecordWriter::new_v6(network_write, client.options.psk.clone(), mode)?,
        None => RecordWriter::new(network_write, client.options.psk.clone()),
    };
    let (commands, receiver) = mpsc::channel(CHANNEL_CAPACITY);
    let closed = Arc::new(AtomicBool::new(false));
    let busy = Arc::new(AtomicBool::new(false));
    tokio::spawn(run_client(
        client,
        reader,
        writer,
        receiver,
        Arc::clone(&closed),
        Arc::clone(&busy),
    ));
    Ok(ReuseClientSession {
        commands,
        closed,
        busy,
    })
}

async fn run_client<R, W>(
    client: Client,
    mut reader: RecordReader<R>,
    mut writer: RecordWriter<W>,
    mut commands: mpsc::Receiver<ClientCommand>,
    closed: Arc<AtomicBool>,
    busy: Arc<AtomicBool>,
) where
    R: AsyncRead + Unpin + Send + 'static,
    W: AsyncWrite + Unpin + Send + 'static,
{
    while let Some(command) = commands.recv().await {
        match command {
            ClientCommand::Connect {
                destination,
                response,
            } => {
                let request = Request {
                    command: Command::ConnectV2,
                    client_id: client.options.user_key.clone(),
                    destination: Some(destination),
                };
                let result = async {
                    writer.write(&request.encode()?).await?;
                    let reply = reader.read_record().await?.ok_or(Error::HandshakeClosed)?;
                    let initial_payload = parse_reply(reply)?;
                    let (application, bridge) = tokio::io::duplex(BRIDGE_CAPACITY);
                    let (bridge_read, mut bridge_write) = tokio::io::split(bridge);
                    if !initial_payload.is_empty() {
                        bridge_write.write_all(&initial_payload).await?;
                    }
                    Ok::<_, Error>((application, bridge_read, bridge_write))
                }
                .await;
                let (application, bridge_read, bridge_write) = match result {
                    Ok(value) => value,
                    Err(error) => {
                        let _ = response.send(Err(error));
                        break;
                    }
                };
                if response.send(Ok(application)).is_err() {
                    let _ = writer.write_zero().await;
                    break;
                }
                if relay_logical(&mut reader, &mut writer, bridge_read, bridge_write)
                    .await
                    .is_err()
                {
                    break;
                }
                busy.store(false, Ordering::Release);
            }
            ClientCommand::Close => break,
        }
    }
    closed.store(true, Ordering::Release);
    busy.store(false, Ordering::Release);
}

pub struct AcceptedSessionReceiver {
    receiver: mpsc::Receiver<Result<AcceptedSession>>,
}

impl AcceptedSessionReceiver {
    pub async fn recv(&mut self) -> Option<Result<AcceptedSession>> {
        self.receiver.recv().await
    }
}

pub(crate) fn server_sessions<T>(server: Server, stream: T) -> AcceptedSessionReceiver
where
    T: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (sender, receiver) = mpsc::channel(CHANNEL_CAPACITY);
    tokio::spawn(async move {
        if let Err(error) = run_server(server, stream, sender.clone()).await {
            let _ = sender.send(Err(error)).await;
        }
    });
    AcceptedSessionReceiver { receiver }
}

async fn run_server<T>(
    server: Server,
    stream: T,
    sender: mpsc::Sender<Result<AcceptedSession>>,
) -> Result<()>
where
    T: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let stream = obfs::wrap_server(stream, server.obfs.clone());
    let (network_read, network_write) = tokio::io::split(stream);
    let mut reader = match server.v6_mode {
        Some(mode) => RecordReader::new_v6(network_read, server.psk.clone(), mode)?,
        None => RecordReader::new(network_read, server.psk.clone()),
    }
    .with_replay_filter(server.replay_filter.clone());
    let mut writer = match server.v6_mode {
        Some(mode) => RecordWriter::new_v6(network_write, server.psk.clone(), mode)?,
        None => RecordWriter::new(network_write, server.psk.clone()),
    };

    loop {
        let first_record = reader.read_record().await?.ok_or(Error::HandshakeClosed)?;
        let (request, consumed) = Request::decode(&first_record)?;
        match request.command {
            Command::Connect | Command::ConnectV2 => {
                let user = authenticate(&server, &request.client_id)?;
                writer.write(&[REPLY_TUNNEL]).await?;
                let reusable = request.command == Command::ConnectV2;
                let destination = request.destination.ok_or(Error::InvalidHost)?;
                let (application, bridge) = tokio::io::duplex(BRIDGE_CAPACITY);
                let (bridge_read, mut bridge_write) = tokio::io::split(bridge);
                let early_payload = &first_record[consumed..];
                if !early_payload.is_empty() {
                    bridge_write.write_all(early_payload).await?;
                }
                sender
                    .send(Ok(AcceptedSession::Stream(Accepted {
                        stream: application,
                        destination,
                        user,
                    })))
                    .await
                    .map_err(|_| Error::HandshakeClosed)?;
                relay_logical(&mut reader, &mut writer, bridge_read, bridge_write).await?;
                if !reusable {
                    return Ok(());
                }
            }
            Command::Udp => {
                let user = authenticate(&server, &request.client_id)?;
                if first_record.len() != consumed {
                    return Err(Error::InvalidReply);
                }
                writer.write(&[REPLY_TUNNEL]).await?;
                sender
                    .send(Ok(AcceptedSession::Packet(AcceptedPacket {
                        connection: packet::server_connection(reader, writer),
                        user,
                    })))
                    .await
                    .map_err(|_| Error::HandshakeClosed)?;
                return Ok(());
            }
            Command::Ping => {
                writer.write(&[REPLY_PONG]).await?;
                sender
                    .send(Ok(AcceptedSession::Pong))
                    .await
                    .map_err(|_| Error::HandshakeClosed)?;
                return Ok(());
            }
        }
    }
}

fn authenticate(server: &Server, client_id: &[u8]) -> Result<Option<String>> {
    if server.users.is_empty() {
        Ok(None)
    } else {
        server
            .users
            .get(client_id)
            .cloned()
            .map(Some)
            .ok_or(Error::AuthenticationFailed)
    }
}

async fn relay_logical<R, W>(
    reader: &mut RecordReader<R>,
    writer: &mut RecordWriter<W>,
    mut application_read: tokio::io::ReadHalf<tokio::io::DuplexStream>,
    mut application_write: tokio::io::WriteHalf<tokio::io::DuplexStream>,
) -> Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let upload = async {
        let mut buffer = vec![0u8; 32 * 1024];
        loop {
            let length = application_read.read(&mut buffer).await?;
            if length == 0 {
                writer.write_zero().await?;
                return Ok::<(), Error>(());
            }
            writer.write(&buffer[..length]).await?;
        }
    };
    let download = async {
        while let Some(payload) = reader.read_record().await? {
            application_write.write_all(&payload).await?;
        }
        application_write.shutdown().await?;
        Ok::<(), Error>(())
    };
    tokio::try_join!(upload, download)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ClientOptions, ServerOptions};

    #[tokio::test]
    async fn reuses_one_transport_for_two_logical_connections() {
        let (client_transport, server_transport) = tokio::io::duplex(2 * 1024 * 1024);
        let psk = b"correct horse battery staple".to_vec();
        let client = Client::new(ClientOptions {
            psk: psk.clone(),
            user_key: Vec::new(),
        })
        .unwrap();
        let session = client.reuse_session(client_transport).unwrap();
        let server = Server::new(ServerOptions {
            psk,
            users: Vec::new(),
        })
        .unwrap();
        let mut accepted = server.accept_sessions(server_transport);
        let server_task = tokio::spawn(async move {
            for expected in ["one.example", "two.example"] {
                let AcceptedSession::Stream(mut connection) =
                    accepted.recv().await.unwrap().unwrap()
                else {
                    panic!("expected stream");
                };
                assert_eq!(connection.destination.host(), expected);
                let (mut read, mut write) = tokio::io::split(&mut connection.stream);
                tokio::io::copy(&mut read, &mut write).await.unwrap();
            }
        });

        for host in ["one.example", "two.example"] {
            let mut stream = session
                .connect(Address::new(host, 443).unwrap())
                .await
                .unwrap();
            stream.write_all(host.as_bytes()).await.unwrap();
            let mut response = vec![0u8; host.len()];
            stream.read_exact(&mut response).await.unwrap();
            assert_eq!(response, host.as_bytes());
            stream.shutdown().await.unwrap();
            let mut trailing = Vec::new();
            stream.read_to_end(&mut trailing).await.unwrap();
        }
        session.close().await;
        server_task.await.unwrap();
    }
}
