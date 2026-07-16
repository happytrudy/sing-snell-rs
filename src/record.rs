use std::time::{SystemTime, UNIX_EPOCH};

use aes_gcm::{
    Aes128Gcm,
    aead::{Aead, Payload},
};
use rand::{Rng, RngCore, rngs::OsRng};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::{
    AEAD_TAG_LEN, Error, HEADER_CIPHER_LEN, HEADER_PLAIN_LEN, HEADER_VERSION, MAX_PAYLOAD_LEN,
    NONCE_LEN, Result, SALT_LEN, V6_MAX_PAYLOAD_LEN, V6Mode,
    crypto::{derive_cipher, increase_nonce},
    profile::Profile,
    replay::ReplayFilter,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum RecordMode {
    Legacy,
    V6Default,
    V6Unshaped,
    V6UnsafeRaw,
}

pub(crate) struct RecordWriter<W> {
    inner: W,
    psk: Vec<u8>,
    cipher: Option<Aes128Gcm>,
    nonce: [u8; NONCE_LEN],
    salt: [u8; SALT_LEN],
    salt_sent: bool,
    mode: RecordMode,
    profile: Option<Profile>,
    sequence: u32,
    chunk_size: usize,
    last_write_unix: u64,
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
            mode: RecordMode::Legacy,
            profile: None,
            sequence: 0,
            chunk_size: 0,
            last_write_unix: 0,
        }
    }

    pub(crate) fn new_v6(inner: W, psk: Vec<u8>, mode: V6Mode) -> Result<Self> {
        let (mode, profile) = match mode {
            V6Mode::Default => (RecordMode::V6Default, Some(Profile::new(&psk))),
            V6Mode::Unshaped => (RecordMode::V6Unshaped, None),
            V6Mode::UnsafeRaw => (RecordMode::V6UnsafeRaw, None),
        };
        Ok(Self {
            inner,
            psk,
            cipher: None,
            nonce: [0; NONCE_LEN],
            salt: [0; SALT_LEN],
            salt_sent: false,
            mode,
            profile,
            sequence: 0,
            chunk_size: 0,
            last_write_unix: 0,
        })
    }

    pub(crate) fn max_payload_len(&self) -> usize {
        match self.mode {
            RecordMode::Legacy => MAX_PAYLOAD_LEN,
            RecordMode::V6Default => self.profile.as_ref().unwrap().chunk_max,
            RecordMode::V6Unshaped | RecordMode::V6UnsafeRaw => V6_MAX_PAYLOAD_LEN,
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
            if self.mode == RecordMode::V6Default {
                self.shaped_payload_limit();
            }
            return self.write_record(payload).await;
        }
        if self.mode == RecordMode::V6Default {
            let mut remaining = payload;
            while !remaining.is_empty() {
                let length = remaining.len().min(self.shaped_payload_limit());
                self.write_record(&remaining[..length]).await?;
                remaining = &remaining[length..];
            }
            return Ok(());
        }
        for chunk in payload.chunks(self.max_payload_len()) {
            self.write_record(chunk).await?;
        }
        Ok(())
    }

    pub(crate) async fn write_packet(&mut self, payload: &[u8]) -> Result<()> {
        let limit = if self.mode == RecordMode::V6Default {
            self.shaped_payload_limit()
        } else {
            self.max_payload_len()
        };
        if payload.is_empty() || payload.len() > limit {
            return Err(Error::PayloadTooLarge);
        }
        self.write_record(payload).await
    }

    pub(crate) async fn write_zero(&mut self) -> Result<()> {
        if self.mode == RecordMode::V6Default {
            self.shaped_payload_limit();
        }
        self.write_record(&[]).await
    }

    fn shaped_payload_limit(&mut self) -> usize {
        let profile = self.profile.as_ref().expect("shaped profile");
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        if self.last_write_unix == 0
            || now.saturating_sub(self.last_write_unix) > profile.idle_reset_sec as u64
        {
            self.chunk_size = profile.chunk_initial;
        }
        if self.chunk_size == 0 {
            self.chunk_size = profile.chunk_initial;
        }
        let mut limit = profile.chunk_payload_limit(self.sequence, self.chunk_size);
        if self.sequence == 0 {
            limit = limit.min(profile.first_record_cap);
        }
        self.chunk_size = profile.next_chunk_size(self.chunk_size);
        self.last_write_unix = now;
        limit.clamp(1, V6_MAX_PAYLOAD_LEN)
    }

    async fn write_record(&mut self, payload: &[u8]) -> Result<()> {
        if payload.len() > self.max_payload_len() {
            return Err(Error::PayloadTooLarge);
        }
        if self.mode == RecordMode::V6UnsafeRaw {
            let mut header = [0u8; HEADER_PLAIN_LEN];
            header[0] = HEADER_VERSION;
            header[5..7].copy_from_slice(&(payload.len() as u16).to_be_bytes());
            self.inner.write_all(&header).await?;
            self.inner.write_all(payload).await?;
            self.inner.flush().await?;
            return Ok(());
        }
        self.initialize()?;
        if self.mode == RecordMode::V6Default {
            return self.write_shaped_record(payload).await;
        }
        let first_record = !self.salt_sent;
        let padding_len = if self.mode == RecordMode::Legacy && first_record && !payload.is_empty()
        {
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

    async fn write_shaped_record(&mut self, payload: &[u8]) -> Result<()> {
        let profile = self.profile.as_ref().expect("shaped profile");
        let prefix_len = profile.record_prefix_len(self.sequence);
        let salt_block_len = if self.salt_sent {
            0
        } else {
            profile.salt_block_len
        };
        let salt_prefix_len = salt_block_len.saturating_sub(SALT_LEN);
        let padding_len = profile.padding_len(
            self.sequence,
            payload.len(),
            prefix_len,
            salt_prefix_len,
            salt_block_len,
        );
        let mut output = Vec::with_capacity(
            salt_block_len
                + prefix_len
                + HEADER_CIPHER_LEN
                + padding_len
                + payload.len()
                + usize::from(!payload.is_empty()) * AEAD_TAG_LEN,
        );
        if salt_block_len > 0 {
            let mut block = vec![0u8; salt_block_len];
            profile.fill_padding(u32::MAX, &mut block);
            profile.write_salt_block(&self.salt, &mut block);
            output.extend_from_slice(&block);
            self.salt_sent = true;
        }
        let mut prefix = vec![0u8; prefix_len];
        profile.fill_padding(self.sequence, &mut prefix);
        output.extend_from_slice(&prefix);

        let mut header = [0u8; HEADER_PLAIN_LEN];
        header[0] = HEADER_VERSION;
        header[3..5].copy_from_slice(&(padding_len as u16).to_be_bytes());
        header[5..7].copy_from_slice(&(payload.len() as u16).to_be_bytes());
        let cipher = self.cipher.as_ref().expect("writer initialized");
        let header_cipher = cipher
            .encrypt(
                (&self.nonce).into(),
                Payload {
                    msg: &header,
                    aad: &prefix,
                },
            )
            .map_err(|_| Error::RecordAuthentication)?;
        increase_nonce(&mut self.nonce);
        output.extend_from_slice(&header_cipher);

        let mut padding = vec![0u8; padding_len];
        profile.fill_padding(self.sequence, &mut padding);
        if payload.is_empty() {
            output.extend_from_slice(&padding);
        } else {
            let mut payload_cipher = cipher
                .encrypt(
                    (&self.nonce).into(),
                    Payload {
                        msg: payload,
                        aad: &padding,
                    },
                )
                .map_err(|_| Error::RecordAuthentication)?;
            increase_nonce(&mut self.nonce);
            profile.mix_padding_payload(self.sequence, &mut padding, &mut payload_cipher);
            output.extend_from_slice(&padding);
            output.extend_from_slice(&payload_cipher);
        }
        self.sequence = self.sequence.wrapping_add(1);
        self.inner.write_all(&output).await?;
        self.inner.flush().await?;
        Ok(())
    }

    pub(crate) async fn shutdown(mut self) -> Result<()> {
        self.write_zero().await?;
        self.inner.shutdown().await?;
        Ok(())
    }
}

pub(crate) struct RecordReader<R> {
    inner: R,
    psk: Vec<u8>,
    cipher: Option<Aes128Gcm>,
    nonce: [u8; NONCE_LEN],
    replay_filter: Option<ReplayFilter>,
    mode: RecordMode,
    profile: Option<Profile>,
    sequence: u32,
}

impl<R: AsyncRead + Unpin> RecordReader<R> {
    pub(crate) fn new(inner: R, psk: Vec<u8>) -> Self {
        Self {
            inner,
            psk,
            cipher: None,
            nonce: [0; NONCE_LEN],
            replay_filter: None,
            mode: RecordMode::Legacy,
            profile: None,
            sequence: 0,
        }
    }

    pub(crate) fn new_v6(inner: R, psk: Vec<u8>, mode: V6Mode) -> Result<Self> {
        let (mode, profile) = match mode {
            V6Mode::Default => (RecordMode::V6Default, Some(Profile::new(&psk))),
            V6Mode::Unshaped => (RecordMode::V6Unshaped, None),
            V6Mode::UnsafeRaw => (RecordMode::V6UnsafeRaw, None),
        };
        Ok(Self {
            inner,
            psk,
            cipher: None,
            nonce: [0; NONCE_LEN],
            replay_filter: None,
            mode,
            profile,
            sequence: 0,
        })
    }

    pub(crate) fn with_replay_filter(mut self, replay_filter: ReplayFilter) -> Self {
        self.replay_filter = Some(replay_filter);
        self
    }

    async fn initialize(&mut self) -> Result<()> {
        if self.mode == RecordMode::V6UnsafeRaw {
            return Ok(());
        }
        if self.cipher.is_none() {
            let salt = if self.mode == RecordMode::V6Default {
                let profile = self.profile.as_ref().expect("shaped profile");
                let mut block = vec![0u8; profile.salt_block_len];
                self.inner.read_exact(&mut block).await?;
                profile.extract_salt(&block)
            } else {
                let mut salt = [0u8; SALT_LEN];
                self.inner.read_exact(&mut salt).await?;
                salt
            };
            if self
                .replay_filter
                .as_ref()
                .is_some_and(|filter| filter.check_and_add(salt))
            {
                return Err(Error::DuplicateSalt);
            }
            self.cipher = Some(derive_cipher(&self.psk, &salt)?);
        }
        Ok(())
    }

    pub(crate) async fn read_record(&mut self) -> Result<Option<Vec<u8>>> {
        self.initialize().await?;
        if self.mode == RecordMode::V6UnsafeRaw {
            let mut header = [0u8; HEADER_PLAIN_LEN];
            self.inner.read_exact(&mut header).await?;
            let payload_len = parse_header(&header, true)?;
            if payload_len == 0 {
                return Ok(None);
            }
            let mut payload = vec![0u8; payload_len];
            self.inner.read_exact(&mut payload).await?;
            return Ok(Some(payload));
        }
        if self.mode == RecordMode::V6Default {
            return self.read_shaped_record().await;
        }
        let mut header_cipher = [0u8; HEADER_CIPHER_LEN];
        self.inner.read_exact(&mut header_cipher).await?;
        let cipher = self.cipher.as_ref().expect("reader initialized");
        let header = cipher
            .decrypt((&self.nonce).into(), header_cipher.as_slice())
            .map_err(|_| Error::RecordAuthentication)?;
        increase_nonce(&mut self.nonce);
        if header.len() != HEADER_PLAIN_LEN {
            return Err(Error::BadHeaderVersion(0));
        }
        let padding_len = u16::from_be_bytes([header[3], header[4]]) as usize;
        let payload_len = parse_header(&header, self.mode == RecordMode::V6Unshaped)?;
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

    async fn read_shaped_record(&mut self) -> Result<Option<Vec<u8>>> {
        let profile = self.profile.as_ref().expect("shaped profile");
        let prefix_len = profile.record_prefix_len(self.sequence);
        let mut prefix = vec![0u8; prefix_len];
        self.inner.read_exact(&mut prefix).await?;
        let mut header_cipher = vec![0u8; HEADER_CIPHER_LEN];
        self.inner.read_exact(&mut header_cipher).await?;
        let cipher = self.cipher.as_ref().expect("reader initialized");
        let header = cipher
            .decrypt(
                (&self.nonce).into(),
                Payload {
                    msg: &header_cipher,
                    aad: &prefix,
                },
            )
            .map_err(|_| Error::RecordAuthentication)?;
        increase_nonce(&mut self.nonce);
        if header.len() != HEADER_PLAIN_LEN || header[0] != HEADER_VERSION {
            return Err(Error::BadHeaderVersion(
                header.first().copied().unwrap_or_default(),
            ));
        }
        let padding_len = u16::from_be_bytes([header[3], header[4]]) as usize;
        let payload_len = u16::from_be_bytes([header[5], header[6]]) as usize;
        let sequence = self.sequence;
        self.sequence = self.sequence.wrapping_add(1);
        let mut padding = vec![0u8; padding_len];
        self.inner.read_exact(&mut padding).await?;
        if payload_len == 0 {
            return Ok(None);
        }
        let mut payload_cipher = vec![0u8; payload_len + AEAD_TAG_LEN];
        self.inner.read_exact(&mut payload_cipher).await?;
        profile.mix_padding_payload(sequence, &mut padding, &mut payload_cipher);
        let payload = cipher
            .decrypt(
                (&self.nonce).into(),
                Payload {
                    msg: &payload_cipher,
                    aad: &padding,
                },
            )
            .map_err(|_| Error::RecordAuthentication)?;
        increase_nonce(&mut self.nonce);
        Ok(Some(payload))
    }
}

fn parse_header(header: &[u8], require_zero_padding: bool) -> Result<usize> {
    if header[0] != HEADER_VERSION {
        return Err(Error::BadHeaderVersion(header[0]));
    }
    if header[1] != 0 || header[2] != 0 {
        return Err(Error::ReservedHeader);
    }
    if require_zero_padding && header[3..5] != [0, 0] {
        return Err(Error::ReservedHeader);
    }
    Ok(u16::from_be_bytes([header[5], header[6]]) as usize)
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

    #[tokio::test]
    async fn all_v6_record_modes_round_trip() {
        for mode in [V6Mode::Default, V6Mode::Unshaped, V6Mode::UnsafeRaw] {
            let (left, right) = tokio::io::duplex(2 * 1024 * 1024);
            let psk = b"correct horse battery staple".to_vec();
            let expected = vec![0x6b; V6_MAX_PAYLOAD_LEN + 1234];
            let writer_task = tokio::spawn({
                let psk = psk.clone();
                let expected = expected.clone();
                async move {
                    let mut writer = RecordWriter::new_v6(left, psk, mode).unwrap();
                    writer.write(&expected).await.unwrap();
                    writer.shutdown().await.unwrap();
                }
            });
            let mut reader = RecordReader::new_v6(right, psk, mode).unwrap();
            let mut actual = Vec::new();
            while let Some(record) = reader.read_record().await.unwrap() {
                actual.extend_from_slice(&record);
            }
            assert_eq!(actual, expected, "mode {mode:?}");
            writer_task.await.unwrap();
        }
    }
}
