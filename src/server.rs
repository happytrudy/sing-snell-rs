use std::collections::HashMap;

use tokio::io::{
    AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, ReadHalf, WriteHalf,
};

use crate::{
    Address, Command, Error, REPLY_TUNNEL, Request, Result,
    record::{RecordReader, RecordWriter},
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
    psk: Vec<u8>,
    users: HashMap<Vec<u8>, String>,
}

#[derive(Debug)]
pub struct Accepted {
    pub stream: DuplexStream,
    pub destination: Address,
    pub user: Option<String>,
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
        })
    }

    pub async fn accept<T>(&self, stream: T) -> Result<Accepted>
    where
        T: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let (network_read, network_write) = tokio::io::split(stream);
        let mut reader = RecordReader::new(network_read, self.psk.clone());
        let first_record = reader.read_record().await?.ok_or(Error::HandshakeClosed)?;
        let (request, consumed) = Request::decode(&first_record)?;
        if request.command != Command::Connect {
            return Err(Error::UnsupportedCommand(request.command as u8));
        }
        let destination = request.destination.ok_or(Error::InvalidHost)?;
        let user = if self.users.is_empty() {
            None
        } else {
            self.users
                .get(&request.client_id)
                .cloned()
                .ok_or(Error::AuthenticationFailed)?
                .into()
        };

        let mut writer = RecordWriter::new(network_write, self.psk.clone());
        writer.write(&[REPLY_TUNNEL]).await?;

        let (application, bridge) = tokio::io::duplex(BRIDGE_CAPACITY);
        let (bridge_read, mut bridge_write) = tokio::io::split(bridge);
        let early_payload = &first_record[consumed..];
        if !early_payload.is_empty() {
            bridge_write.write_all(early_payload).await?;
        }
        spawn_encode(bridge_read, writer);
        spawn_decode(reader, bridge_write);
        Ok(Accepted {
            stream: application,
            destination,
            user,
        })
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
}
