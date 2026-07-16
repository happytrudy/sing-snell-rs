use std::collections::HashMap;

use tokio::io::{
    AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, ReadHalf, WriteHalf,
};

use crate::{
    Address, Command, Error, ObfsOptions, PacketConnection, REPLY_PONG, REPLY_TUNNEL, Request,
    Result, V6Mode, obfs, packet,
    record::{RecordReader, RecordWriter},
    replay::ReplayFilter,
};

const BRIDGE_CAPACITY: usize = 256 * 1024;

#[derive(Clone, Debug)]
pub struct User {
    pub name: String,
    pub key: Vec<u8>,
}

#[derive(Clone, Debug)]
pub struct ServerOptions {
    pub psk: Vec<u8>,
    pub users: Vec<User>,
}

#[derive(Clone, Debug)]
pub struct Server {
    pub(crate) psk: Vec<u8>,
    pub(crate) users: HashMap<Vec<u8>, String>,
    pub(crate) obfs: ObfsOptions,
    pub(crate) replay_filter: ReplayFilter,
    pub(crate) v6_mode: Option<V6Mode>,
}

#[derive(Debug)]
pub struct Accepted {
    pub stream: DuplexStream,
    pub destination: Address,
    pub user: Option<String>,
}

#[derive(Debug)]
pub struct AcceptedPacket {
    pub connection: PacketConnection,
    pub user: Option<String>,
}

#[derive(Debug)]
pub enum AcceptedSession {
    Stream(Accepted),
    Packet(AcceptedPacket),
    Pong,
}

impl Server {
    pub fn new(options: ServerOptions) -> Result<Self> {
        if !(12..=255).contains(&options.psk.len()) {
            return Err(Error::InvalidServerPsk);
        }
        let users = options
            .users
            .into_iter()
            .map(|user| (user.key, user.name))
            .collect();
        Ok(Self {
            psk: options.psk,
            users,
            obfs: ObfsOptions::default(),
            replay_filter: ReplayFilter::default(),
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

    pub async fn accept<T>(&self, stream: T) -> Result<Accepted>
    where
        T: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        match self.accept_session(stream).await? {
            AcceptedSession::Stream(accepted) => Ok(accepted),
            AcceptedSession::Packet(_) => Err(Error::UnsupportedCommand(Command::Udp as u8)),
            AcceptedSession::Pong => Err(Error::UnsupportedCommand(Command::Ping as u8)),
        }
    }

    pub async fn accept_session<T>(&self, stream: T) -> Result<AcceptedSession>
    where
        T: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let stream = obfs::wrap_server(stream, self.obfs.clone());
        let (network_read, network_write) = tokio::io::split(stream);
        let mut reader = match self.v6_mode {
            Some(mode) => RecordReader::new_v6(network_read, self.psk.clone(), mode)?,
            None => RecordReader::new(network_read, self.psk.clone()),
        }
        .with_replay_filter(self.replay_filter.clone());
        let first_record = reader.read_record().await?.ok_or(Error::HandshakeClosed)?;
        let (request, consumed) = Request::decode(&first_record)?;
        let mut writer = match self.v6_mode {
            Some(mode) => RecordWriter::new_v6(network_write, self.psk.clone(), mode)?,
            None => RecordWriter::new(network_write, self.psk.clone()),
        };

        match request.command {
            Command::Connect | Command::ConnectV2 => {
                let user = self.authenticate(&request.client_id)?;
                writer.write(&[REPLY_TUNNEL]).await?;
                let destination = request.destination.ok_or(Error::InvalidHost)?;
                let (application, bridge) = tokio::io::duplex(BRIDGE_CAPACITY);
                let (bridge_read, mut bridge_write) = tokio::io::split(bridge);
                let early_payload = &first_record[consumed..];
                if !early_payload.is_empty() {
                    bridge_write.write_all(early_payload).await?;
                }
                spawn_encode(bridge_read, writer);
                spawn_decode(reader, bridge_write);
                Ok(AcceptedSession::Stream(Accepted {
                    stream: application,
                    destination,
                    user,
                }))
            }
            Command::Udp => {
                let user = self.authenticate(&request.client_id)?;
                if first_record.len() != consumed {
                    return Err(Error::InvalidReply);
                }
                writer.write(&[REPLY_TUNNEL]).await?;
                Ok(AcceptedSession::Packet(AcceptedPacket {
                    connection: packet::server_connection(reader, writer),
                    user,
                }))
            }
            Command::Ping => {
                writer.write(&[REPLY_PONG]).await?;
                Ok(AcceptedSession::Pong)
            }
        }
    }

    pub fn accept_sessions<T>(&self, stream: T) -> crate::AcceptedSessionReceiver
    where
        T: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        crate::reuse::server_sessions(self.clone(), stream)
    }

    fn authenticate(&self, client_id: &[u8]) -> Result<Option<String>> {
        if self.users.is_empty() {
            Ok(None)
        } else {
            self.users
                .get(client_id)
                .cloned()
                .map(Some)
                .ok_or(Error::AuthenticationFailed)
        }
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Client, ClientOptions};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn client_server_stream_round_trip() {
        let (client_transport, server_transport) = tokio::io::duplex(512 * 1024);
        let psk = b"correct horse battery staple".to_vec();
        let server = Server::new(ServerOptions {
            psk: psk.clone(),
            users: vec![User {
                name: "alice".into(),
                key: b"secret".to_vec(),
            }],
        })
        .unwrap();
        let server_task = tokio::spawn(async move {
            let accepted = server.accept(server_transport).await.unwrap();
            assert_eq!(
                accepted.destination,
                Address::new("example.com", 443).unwrap()
            );
            assert_eq!(accepted.user.as_deref(), Some("alice"));
            let (mut read, mut write) = tokio::io::split(accepted.stream);
            tokio::io::copy(&mut read, &mut write).await.unwrap();
        });

        let client = Client::new(ClientOptions {
            psk,
            user_key: b"secret".to_vec(),
        })
        .unwrap();
        let mut stream = client
            .connect(client_transport, Address::new("example.com", 443).unwrap())
            .await
            .unwrap();
        stream.write_all(b"hello over snell").await.unwrap();
        let mut response = vec![0u8; 16];
        stream.read_exact(&mut response).await.unwrap();
        assert_eq!(&response, b"hello over snell");
        stream.shutdown().await.unwrap();
        server_task.await.unwrap();
    }

    #[tokio::test]
    async fn client_server_packet_round_trip() {
        let (client_transport, server_transport) = tokio::io::duplex(512 * 1024);
        let psk = b"correct horse battery staple".to_vec();
        let server = Server::new(ServerOptions {
            psk: psk.clone(),
            users: vec![User {
                name: "alice".into(),
                key: b"secret".to_vec(),
            }],
        })
        .unwrap();
        let server_task = tokio::spawn(async move {
            let AcceptedSession::Packet(accepted) =
                server.accept_session(server_transport).await.unwrap()
            else {
                panic!("expected packet session");
            };
            assert_eq!(accepted.user.as_deref(), Some("alice"));
            let packet = accepted.connection.recv().await.unwrap();
            assert_eq!(packet.destination, Address::new("example.com", 53).unwrap());
            assert_eq!(packet.data, b"dns query");
            accepted
                .connection
                .send(packet.data, Address::new("127.0.0.1", 53).unwrap())
                .await
                .unwrap();
        });

        let client = Client::new(ClientOptions {
            psk,
            user_key: b"secret".to_vec(),
        })
        .unwrap();
        let connection = client.connect_udp(client_transport).await.unwrap();
        connection
            .send(
                b"dns query".to_vec(),
                Address::new("example.com", 53).unwrap(),
            )
            .await
            .unwrap();
        let packet = connection.recv().await.unwrap();
        assert_eq!(packet.destination, Address::new("127.0.0.1", 53).unwrap());
        assert_eq!(packet.data, b"dns query");
        server_task.await.unwrap();
    }

    #[tokio::test]
    async fn client_server_v6_modes_round_trip() {
        for mode in [V6Mode::Default, V6Mode::Unshaped, V6Mode::UnsafeRaw] {
            let (client_transport, server_transport) = tokio::io::duplex(2 * 1024 * 1024);
            let psk = b"correct horse battery staple".to_vec();
            let server = Server::new(ServerOptions {
                psk: psk.clone(),
                users: Vec::new(),
            })
            .unwrap()
            .with_v6_mode(mode)
            .unwrap();
            let server_task = tokio::spawn(async move {
                let accepted = server.accept(server_transport).await.unwrap();
                assert_eq!(
                    accepted.destination,
                    Address::new("example.com", 443).unwrap()
                );
                let (mut read, mut write) = tokio::io::split(accepted.stream);
                tokio::io::copy(&mut read, &mut write).await.unwrap();
            });
            let client = Client::new(ClientOptions {
                psk,
                user_key: Vec::new(),
            })
            .unwrap()
            .with_v6_mode(mode)
            .unwrap();
            let mut stream = client
                .connect(client_transport, Address::new("example.com", 443).unwrap())
                .await
                .unwrap();
            stream.write_all(b"snell v6").await.unwrap();
            let mut response = [0u8; 8];
            stream.read_exact(&mut response).await.unwrap();
            assert_eq!(&response, b"snell v6");
            stream.shutdown().await.unwrap();
            server_task.await.unwrap();
        }
    }

    #[tokio::test]
    async fn ping_bypasses_user_authentication() {
        let (client_transport, server_transport) = tokio::io::duplex(512 * 1024);
        let psk = b"correct horse battery staple".to_vec();
        let server = Server::new(ServerOptions {
            psk: psk.clone(),
            users: vec![User {
                name: "alice".into(),
                key: b"secret".to_vec(),
            }],
        })
        .unwrap();
        let server_task = tokio::spawn(async move {
            assert!(matches!(
                server.accept_session(server_transport).await.unwrap(),
                AcceptedSession::Pong
            ));
        });
        Client::new(ClientOptions {
            psk,
            user_key: b"wrong user is ignored for ping".to_vec(),
        })
        .unwrap()
        .ping(client_transport)
        .await
        .unwrap();
        server_task.await.unwrap();
    }
}
