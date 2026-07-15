use aes_gcm::{Aes128Gcm, aead::Aead};
use rand::{Rng, RngCore, rngs::OsRng};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::{
    AEAD_TAG_LEN, Error, HEADER_CIPHER_LEN, HEADER_PLAIN_LEN, HEADER_VERSION, MAX_PAYLOAD_LEN,
    NONCE_LEN, Result, SALT_LEN,
    crypto::{derive_cipher, increase_nonce},
};

pub(crate) struct RecordWriter<W> {
    inner: W,
    psk: Vec<u8>,
    cipher: Option<Aes128Gcm>,
    nonce: [u8; NONCE_LEN],
    salt: [u8; SALT_LEN],
    salt_sent: bool,
}

impl<W: AsyncWrite + Unpin> RecordWriter<W> {
    pub(crate) fn new(inner: W, psk: Vec<u8>) -> Self {
        Self {
            inner,
            psk,
            cipher: None,
            nonce: [0; NONCE_LEN],
            salt: [0; SALT_LEN],
            salt_sent: false,
        }
    }

    fn initialize(&mut self) -> Result<()> {
        if self.cipher.is_none() {
            OsRng.fill_bytes(&mut self.salt);
            self.cipher = Some(derive_cipher(&self.psk, &self.salt)?);
        }
        Ok(())
    }

    pub(crate) async fn write(&mut self, payload: &[u8]) -> Result<()> {
        if payload.is_empty() {
            return self.write_record(payload).await;
        }
        for chunk in payload.chunks(MAX_PAYLOAD_LEN) {
            self.write_record(chunk).await?;
        }
        Ok(())
    }

    async fn write_record(&mut self, payload: &[u8]) -> Result<()> {
        if payload.len() > MAX_PAYLOAD_LEN {
            return Err(Error::PayloadTooLarge);
        }
        self.initialize()?;
        let first_record = !self.salt_sent;
        let padding_len = if first_record && !payload.is_empty() {
            OsRng.gen_range(0x100usize..0x200)
        } else {
            0
        };

        let mut header = [0u8; HEADER_PLAIN_LEN];
        header[0] = HEADER_VERSION;
        header[3..5].copy_from_slice(&(padding_len as u16).to_be_bytes());
        header[5..7].copy_from_slice(&(payload.len() as u16).to_be_bytes());

        let cipher = self.cipher.as_ref().expect("writer initialized");
        let header_cipher = cipher
            .encrypt((&self.nonce).into(), header.as_slice())
            .map_err(|_| Error::RecordAuthentication)?;
        debug_assert_eq!(header_cipher.len(), HEADER_CIPHER_LEN);
        increase_nonce(&mut self.nonce);

        let mut payload_cipher = if payload.is_empty() {
            Vec::new()
        } else {
            let encrypted = cipher
                .encrypt((&self.nonce).into(), payload)
                .map_err(|_| Error::RecordAuthentication)?;
            increase_nonce(&mut self.nonce);
            encrypted
        };
        let mut padding = vec![0u8; padding_len];
        OsRng.fill_bytes(&mut padding);
        for index in (0..padding.len().min(payload_cipher.len())).step_by(2) {
            std::mem::swap(&mut padding[index], &mut payload_cipher[index]);
        }

        if first_record {
            self.inner.write_all(&self.salt).await?;
            self.salt_sent = true;
        }
        self.inner.write_all(&header_cipher).await?;
        self.inner.write_all(&padding).await?;
        self.inner.write_all(&payload_cipher).await?;
        self.inner.flush().await?;
        Ok(())
    }

    pub(crate) async fn shutdown(mut self) -> Result<()> {
        self.write_record(&[]).await?;
        self.inner.shutdown().await?;
        Ok(())
    }
}

pub(crate) struct RecordReader<R> {
    inner: R,
    psk: Vec<u8>,
    cipher: Option<Aes128Gcm>,
    nonce: [u8; NONCE_LEN],
}

impl<R: AsyncRead + Unpin> RecordReader<R> {
    pub(crate) fn new(inner: R, psk: Vec<u8>) -> Self {
        Self {
            inner,
            psk,
            cipher: None,
            nonce: [0; NONCE_LEN],
        }
    }

    async fn initialize(&mut self) -> Result<()> {
        if self.cipher.is_none() {
            let mut salt = [0u8; SALT_LEN];
            self.inner.read_exact(&mut salt).await?;
            self.cipher = Some(derive_cipher(&self.psk, &salt)?);
        }
        Ok(())
    }

    pub(crate) async fn read_record(&mut self) -> Result<Option<Vec<u8>>> {
        self.initialize().await?;
        let mut header_cipher = [0u8; HEADER_CIPHER_LEN];
        self.inner.read_exact(&mut header_cipher).await?;
        let cipher = self.cipher.as_ref().expect("reader initialized");
        let header = cipher
            .decrypt((&self.nonce).into(), header_cipher.as_slice())
            .map_err(|_| Error::RecordAuthentication)?;
        increase_nonce(&mut self.nonce);
        if header.len() != HEADER_PLAIN_LEN || header[0] != HEADER_VERSION {
            return Err(Error::BadHeaderVersion(
                header.first().copied().unwrap_or_default(),
            ));
        }
        if header[1] != 0 || header[2] != 0 {
            return Err(Error::ReservedHeader);
        }
        let padding_len = u16::from_be_bytes([header[3], header[4]]) as usize;
        let payload_len = u16::from_be_bytes([header[5], header[6]]) as usize;
        if payload_len == 0 {
            return Ok(None);
        }

        let mut padding = vec![0u8; padding_len];
        self.inner.read_exact(&mut padding).await?;
        let mut payload_cipher = vec![0u8; payload_len + AEAD_TAG_LEN];
        self.inner.read_exact(&mut payload_cipher).await?;
        for index in (0..padding.len().min(payload_cipher.len())).step_by(2) {
            std::mem::swap(&mut padding[index], &mut payload_cipher[index]);
        }
        let payload = cipher
            .decrypt((&self.nonce).into(), payload_cipher.as_slice())
            .map_err(|_| Error::RecordAuthentication)?;
        increase_nonce(&mut self.nonce);
        Ok(Some(payload))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn record_round_trip_and_eof() {
        let (left, right) = tokio::io::duplex(128 * 1024);
        let psk = b"correct horse battery staple".to_vec();
        let writer_task = tokio::spawn({
            let psk = psk.clone();
            async move {
                let mut writer = RecordWriter::new(left, psk);
                writer
                    .write(&vec![0x5a; MAX_PAYLOAD_LEN + 19])
                    .await
                    .unwrap();
                writer.shutdown().await.unwrap();
            }
        });
        let mut reader = RecordReader::new(right, psk);
        assert_eq!(
            reader.read_record().await.unwrap().unwrap().len(),
            MAX_PAYLOAD_LEN
        );
        assert_eq!(reader.read_record().await.unwrap().unwrap(), vec![0x5a; 19]);
        assert!(reader.read_record().await.unwrap().is_none());
        writer_task.await.unwrap();
    }
}
