// SPDX-License-Identifier: GPL-2.0-only
//! MTA v2 ECDH P-256 + AES-128-CBC (fixed IV "0102030405060708") handshake cipher.

use aes::cipher::{block_padding::Pkcs7, BlockDecryptMut, BlockEncryptMut, KeyIvInit};
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use p256::ecdh::EphemeralSecret;
use p256::pkcs8::{DecodePublicKey, EncodePublicKey};
use p256::PublicKey;

type Aes128CbcEnc = cbc::Encryptor<aes::Aes128>;
type Aes128CbcDec = cbc::Decryptor<aes::Aes128>;

pub const FIXED_IV: &[u8; 16] = b"0102030405060708";

pub struct MtaKeyPair {
    secret: EphemeralSecret,
    pub spki_b64: String,
}

impl MtaKeyPair {
    pub fn generate() -> Result<Self, String> {
        let secret = EphemeralSecret::random(&mut rand::thread_rng());
        let pub_key = secret.public_key();
        let der = pub_key.to_public_key_der().map_err(|e| e.to_string())?;
        Ok(Self {
            secret,
            spki_b64: B64.encode(der.as_bytes()),
        })
    }

    pub fn derive_aes128(&self, peer_spki_b64: &str) -> Result<[u8; 16], String> {
        let der = B64.decode(peer_spki_b64.trim()).map_err(|e| e.to_string())?;
        let peer_pub = PublicKey::from_public_key_der(&der).map_err(|e| e.to_string())?;
        let shared = self.secret.diffie_hellman(&peer_pub);
        let encoded = B64.encode(shared.raw_secret_bytes());
        let raw = encoded.as_bytes();
        if raw.len() < 16 {
            return Err("derived secret too short".into());
        }
        let mut key = [0u8; 16];
        key.copy_from_slice(&raw[..16]);
        Ok(key)
    }
}

pub fn encrypt_field(key: &[u8; 16], plain: &str) -> Result<String, String> {
    let ct = Aes128CbcEnc::new(key.into(), FIXED_IV.into())
        .encrypt_padded_vec_mut::<Pkcs7>(plain.as_bytes());
    Ok(B64.encode(ct))
}

pub fn decrypt_field(key: &[u8; 16], b64_cipher: &str) -> Result<String, String> {
    let mut buf = B64.decode(b64_cipher.trim()).map_err(|e| e.to_string())?;
    let pt = Aes128CbcDec::new(key.into(), FIXED_IV.into())
        .decrypt_padded_mut::<Pkcs7>(&mut buf)
        .map_err(|_| "AES-128-CBC decrypt failed".to_string())?;
    Ok(String::from_utf8_lossy(pt).into_owned())
}
