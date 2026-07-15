use aes_gcm::{Aes128Gcm, KeyInit};
use argon2::{Algorithm, Argon2, Params, Version};

use crate::{Error, Result};

pub(crate) fn derive_cipher(psk: &[u8], salt: &[u8]) -> Result<Aes128Gcm> {
    let params = Params::new(8, 3, 1, Some(32)).expect("constant Argon2 parameters");
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut output = [0u8; 32];
    argon2
        .hash_password_into(psk, salt, &mut output)
        .map_err(|_| Error::RecordAuthentication)?;
    Ok(Aes128Gcm::new_from_slice(&output[..16]).expect("AES-128 key length"))
}

pub(crate) fn increase_nonce(nonce: &mut [u8; crate::NONCE_LEN]) {
    for byte in nonce {
        *byte = byte.wrapping_add(1);
        if *byte != 0 {
            return;
        }
    }
}
