// SPDX-License-Identifier: GPL-2.0-only
//! UKEY2 P-256 ECDH, HKDF-SHA256 D2D key derivation, and SecureMessage AES-256-CBC+HMAC-SHA256 channel.

use crate::proto::{parse_fields, put_bytes_field, put_varint_field};
use aes::cipher::{block_padding::Pkcs7, BlockDecryptMut, BlockEncryptMut, KeyIvInit};
use hmac::{Hmac, Mac};
use p256::ecdh::EphemeralSecret;
use p256::elliptic_curve::sec1::ToEncodedPoint;
use p256::PublicKey;
use rand::RngCore;
use sha2::{Digest, Sha256, Sha512};

type HmacSha256 = Hmac<Sha256>;
type Aes256CbcEnc = cbc::Encryptor<aes::Aes256>;
type Aes256CbcDec = cbc::Decryptor<aes::Aes256>;

const AUTH_SALT: &[u8] = b"UKEY2 v1 auth";
const NEXT_SALT: &[u8] = b"UKEY2 v1 next";

#[derive(Clone, Debug)]
pub struct D2DKeys {
    pub encrypt_key: [u8; 32],
    pub decrypt_key: [u8; 32],
    pub pin: String,
    pub tx_seq: u32,
    pub rx_seq: u32,
}

fn hkdf_extract_expand(salt: &[u8], ikm: &[u8], info: &[u8]) -> [u8; 32] {
    let mut ext = <HmacSha256 as Mac>::new_from_slice(salt).expect("hmac key");
    ext.update(ikm);
    let prk = ext.finalize().into_bytes();

    let mut exp = <HmacSha256 as Mac>::new_from_slice(&prk).expect("hmac prk");
    exp.update(info);
    exp.update(&[1u8]);
    let okm = exp.finalize().into_bytes();
    let mut out = [0u8; 32];
    out.copy_from_slice(&okm);
    out
}

pub fn to_four_digit_pin(auth_string: &[u8]) -> String {
    const MOD: i64 = 9973;
    const BASE: i64 = 31;
    let mut h: i64 = 0;
    let mut mult: i64 = 1;
    for &b in auth_string {
        let signed = if b >= 128 { b as i64 - 256 } else { b as i64 };
        h = (h + signed * mult) % MOD;
        mult = (mult * BASE) % MOD;
    }
    format!("{:04}", h.abs())
}

pub fn encode_generic_p256_pub(pub_key: &PublicKey) -> Vec<u8> {
    let pt = pub_key.to_encoded_point(false);
    let x = pt.x().map(|s| s.as_slice()).unwrap_or(&[]);
    let y = pt.y().map(|s| s.as_slice()).unwrap_or(&[]);
    let mut ec = Vec::new();
    // Signed two's complement coordinate encoding (prepend 0x00)
    let mut x_s = Vec::with_capacity(1 + x.len());
    x_s.push(0);
    x_s.extend_from_slice(x);
    let mut y_s = Vec::with_capacity(1 + y.len());
    y_s.push(0);
    y_s.extend_from_slice(y);
    put_bytes_field(&mut ec, 1, &x_s);
    put_bytes_field(&mut ec, 2, &y_s);

    let mut generic = Vec::new();
    put_varint_field(&mut generic, 1, 1); // EC_P256
    put_bytes_field(&mut generic, 2, &ec);
    generic
}

pub fn decode_generic_p256_pub(raw: &[u8]) -> Result<PublicKey, String> {
    let fields = parse_fields(raw)?;
    let ec_bytes = fields
        .iter()
        .find(|f| f.0 == 2 && f.1 == 2)
        .map(|f| f.2)
        .ok_or_else(|| "missing ec_p256_public_key".to_string())?;
    let coords = parse_fields(ec_bytes)?;
    let x_raw = coords.iter().find(|f| f.0 == 1).map(|f| f.2).unwrap_or(&[]);
    let y_raw = coords.iter().find(|f| f.0 == 2).map(|f| f.2).unwrap_or(&[]);

    let pad32 = |src: &[u8]| -> [u8; 32] {
        let mut out = [0u8; 32];
        let trimmed = src.iter().skip_while(|&&b| b == 0).copied().collect::<Vec<u8>>();
        let n = trimmed.len().min(32);
        out[32 - n..].copy_from_slice(&trimmed[trimmed.len() - n..]);
        out
    };
    let mut sec1 = [0u8; 65];
    sec1[0] = 0x04;
    sec1[1..33].copy_from_slice(&pad32(x_raw));
    sec1[33..65].copy_from_slice(&pad32(y_raw));
    PublicKey::from_sec1_bytes(&sec1).map_err(|e| format!("invalid P256 pubkey: {e}"))
}

pub struct Ukey2Handshake {
    secret: EphemeralSecret,
    pub random: [u8; 32],
    pub public_key_bytes: Vec<u8>,
}

impl Ukey2Handshake {
    pub fn new() -> Self {
        let secret = EphemeralSecret::random(&mut rand::thread_rng());
        let public_key_bytes = encode_generic_p256_pub(&secret.public_key());
        let mut random = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut random);
        Self {
            secret,
            random,
            public_key_bytes,
        }
    }

    pub fn build_client_init_and_finished(&self) -> (Vec<u8>, Vec<u8>) {
        // Ukey2ClientFinished: field 1 = public_key
        let mut fin_inner = Vec::new();
        put_bytes_field(&mut fin_inner, 1, &self.public_key_bytes);
        let mut fin_msg = Vec::new();
        put_varint_field(&mut fin_msg, 1, 4); // CLIENT_FINISH = 4
        put_bytes_field(&mut fin_msg, 2, &fin_inner);
        let commitment = Sha512::digest(&fin_msg);

        // Ukey2ClientInit: version=1, random(32), cipher_commitments, next_protocol
        let mut cc = Vec::new();
        put_varint_field(&mut cc, 1, 100); // P256_SHA512 = 100
        put_bytes_field(&mut cc, 2, &commitment);

        let mut init_inner = Vec::new();
        put_varint_field(&mut init_inner, 1, 1);
        put_bytes_field(&mut init_inner, 2, &self.random);
        put_bytes_field(&mut init_inner, 3, &cc);
        put_bytes_field(&mut init_inner, 4, b"AES_256_CBC-HMAC_SHA256");

        let mut init_msg = Vec::new();
        put_varint_field(&mut init_msg, 1, 2); // CLIENT_INIT = 2
        put_bytes_field(&mut init_msg, 2, &init_inner);
        (init_msg, fin_msg)
    }

    pub fn build_server_init(&self) -> Vec<u8> {
        let mut init_inner = Vec::new();
        put_varint_field(&mut init_inner, 1, 1);
        put_bytes_field(&mut init_inner, 2, &self.random);
        put_varint_field(&mut init_inner, 3, 100); // P256_SHA512
        put_bytes_field(&mut init_inner, 4, &self.public_key_bytes);

        let mut msg = Vec::new();
        put_varint_field(&mut msg, 1, 3); // SERVER_INIT = 3
        put_bytes_field(&mut msg, 2, &init_inner);
        msg
    }

    pub fn finish(
        self,
        is_initiator: bool,
        peer_pub_raw: &[u8],
        client_init_wire: &[u8],
        server_init_wire: &[u8],
    ) -> Result<D2DKeys, String> {
        let peer_pub = decode_generic_p256_pub(peer_pub_raw)?;
        let raw_shared = self.secret.diffie_hellman(&peer_pub);
        let ikm = Sha256::digest(raw_shared.raw_secret_bytes());
        let mut info = Vec::with_capacity(client_init_wire.len() + server_init_wire.len());
        info.extend_from_slice(client_init_wire);
        info.extend_from_slice(server_init_wire);

        let auth = hkdf_extract_expand(AUTH_SALT, &ikm, &info);
        let next = hkdf_extract_expand(NEXT_SALT, &ikm, &info);
        let d2d_salt = Sha256::digest(b"D2D");
        let client_key = hkdf_extract_expand(&d2d_salt, &next, b"client");
        let server_key = hkdf_extract_expand(&d2d_salt, &next, b"server");

        let (encrypt_key, decrypt_key) = if is_initiator {
            (client_key, server_key)
        } else {
            (server_key, client_key)
        };
        Ok(D2DKeys {
            encrypt_key,
            decrypt_key,
            pin: to_four_digit_pin(&auth),
            tx_seq: 0,
            rx_seq: 0,
        })
    }
}

pub fn encrypt_secure_payload(keys: &mut D2DKeys, plaintext: &[u8]) -> Vec<u8> {
    keys.tx_seq += 1;
    let seq = keys.tx_seq;
    let sm_salt = Sha256::digest(b"SecureMessage");
    let enc_key = hkdf_extract_expand(&sm_salt, &keys.encrypt_key, b"ENC:2");
    let sig_key = hkdf_extract_expand(&sm_salt, &keys.encrypt_key, b"SIG:1");

    // DeviceToDeviceMessage wrapper: field 1 = message, field 2 = sequence_number
    let mut d2d = Vec::new();
    put_bytes_field(&mut d2d, 1, plaintext);
    put_varint_field(&mut d2d, 2, seq as u64);

    let mut iv = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut iv);
    let ct = Aes256CbcEnc::new((&enc_key).into(), (&iv).into())
        .encrypt_padded_vec_mut::<Pkcs7>(&d2d);

    let mut hb = Vec::new();
    put_bytes_field(&mut hb, 1, &iv);
    put_bytes_field(&mut hb, 2, &ct);

    let mut mac = <HmacSha256 as Mac>::new_from_slice(&sig_key).unwrap();
    mac.update(&hb);
    let sig = mac.finalize().into_bytes();

    let mut outer = Vec::new();
    put_bytes_field(&mut outer, 1, &hb);
    put_bytes_field(&mut outer, 2, &sig);
    outer
}

pub fn decrypt_secure_payload(keys: &mut D2DKeys, frame: &[u8]) -> Result<Vec<u8>, String> {
    keys.rx_seq += 1;
    let sm_salt = Sha256::digest(b"SecureMessage");
    let enc_key = hkdf_extract_expand(&sm_salt, &keys.decrypt_key, b"ENC:2");
    let sig_key = hkdf_extract_expand(&sm_salt, &keys.decrypt_key, b"SIG:1");

    let fields = parse_fields(frame)?;
    let hb = fields.iter().find(|f| f.0 == 1).map(|f| f.2).unwrap_or(&[]);
    let sig = fields.iter().find(|f| f.0 == 2).map(|f| f.2).unwrap_or(&[]);

    let mut mac = <HmacSha256 as Mac>::new_from_slice(&sig_key).unwrap();
    mac.update(hb);
    mac.verify_slice(sig).map_err(|_| "SecureMessage HMAC failed".to_string())?;

    let hb_fields = parse_fields(hb)?;
    let iv_raw = hb_fields.iter().find(|f| f.0 == 1).map(|f| f.2).unwrap_or(&[]);
    let ct_raw = hb_fields.iter().find(|f| f.0 == 2).map(|f| f.2).unwrap_or(&[]);
    if iv_raw.len() != 16 {
        return Err("bad AES IV length".into());
    }
    let mut buf = ct_raw.to_vec();
    let d2d = Aes256CbcDec::new((&enc_key).into(), iv_raw.into())
        .decrypt_padded_mut::<Pkcs7>(&mut buf)
        .map_err(|_| "SecureMessage decrypt failed".to_string())?;
    let d2d_fields = parse_fields(d2d)?;
    let inner = d2d_fields
        .iter()
        .find(|f| f.0 == 1)
        .map(|f| f.2.to_vec())
        .ok_or_else(|| "missing inner payload".to_string())?;
    Ok(inner)
}
