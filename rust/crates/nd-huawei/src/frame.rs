// SPDX-License-Identifier: GPL-2.0-only
//! Huawei DSoftBus 0xBABEFACE packet framing, 7-bit MSB-final varint TLV, and AES-256-GCM (16-byte nonce).

use aes::Aes256;
use aes_gcm::aead::consts::U16;
use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{AesGcm, Nonce};
use rand::RngCore;

pub const HUAWEI_MAGIC: u32 = 0xBABEFACE;
type Aes256Gcm16 = AesGcm<Aes256, U16>;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Frame {
    pub module: u32,
    pub sequence: u64,
    pub payload: Vec<u8>,
}

pub fn pack_frame(module: u32, sequence: u64, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(24 + payload.len());
    out.extend_from_slice(&HUAWEI_MAGIC.to_le_bytes());
    out.extend_from_slice(&module.to_le_bytes());
    out.extend_from_slice(&sequence.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    out.extend_from_slice(payload);
    out
}

pub fn parse_frame_header(hdr: &[u8; 24]) -> Result<(u32, u64, usize), String> {
    let magic = u32::from_le_bytes(hdr[0..4].try_into().unwrap());
    if magic != HUAWEI_MAGIC {
        return Err(format!("bad huawei frame magic {magic:#010x}"));
    }
    let module = u32::from_le_bytes(hdr[4..8].try_into().unwrap());
    let sequence = u64::from_le_bytes(hdr[8..16].try_into().unwrap());
    let len = u32::from_le_bytes(hdr[20..24].try_into().unwrap()) as usize;
    Ok((module, sequence, len))
}

pub fn encode_varint(out: &mut Vec<u8>, mut value: usize) {
    while value >= 128 {
        out.push((value & 127) as u8);
        value >>= 7;
    }
    out.push((value as u8) | 128);
}

pub fn decode_varint(data: &[u8], off: &mut usize) -> Result<usize, String> {
    let mut val = 0usize;
    for shift in (0..28).step_by(7) {
        if *off >= data.len() {
            return Err("truncated huawei varint".into());
        }
        let b = data[*off];
        *off += 1;
        val |= ((b & 127) as usize) << shift;
        if (b & 128) != 0 {
            return Ok(val);
        }
    }
    Err("oversized huawei varint".into())
}

pub fn tlv(tag: usize, val: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(val.len() + 8);
    encode_varint(&mut out, tag);
    encode_varint(&mut out, val.len());
    out.extend_from_slice(val);
    out
}

pub fn parse_tlvs(data: &[u8]) -> Result<Vec<(usize, &[u8])>, String> {
    let mut items = Vec::new();
    let mut off = 0usize;
    while off < data.len() {
        let tag = decode_varint(data, &mut off)?;
        let len = decode_varint(data, &mut off)?;
        if off + len > data.len() {
            return Err("truncated huawei TLV".into());
        }
        items.push((tag, &data[off..off + len]));
        off += len;
    }
    Ok(items)
}

pub fn encrypt_gcm16(key: &[u8; 32], plaintext: &[u8]) -> Result<(Vec<u8>, [u8; 16]), String> {
    let mut nonce = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut nonce);
    let cipher = Aes256Gcm16::new(key.into());
    let ct = cipher
        .encrypt(Nonce::<U16>::from_slice(&nonce), plaintext)
        .map_err(|_| "AES-GCM encrypt failed".to_string())?;
    Ok((ct, nonce))
}

pub fn decrypt_gcm16(key: &[u8; 32], nonce: &[u8; 16], ct: &[u8]) -> Result<Vec<u8>, String> {
    let cipher = Aes256Gcm16::new(key.into());
    cipher
        .decrypt(Nonce::<U16>::from_slice(nonce), ct)
        .map_err(|_| "AES-GCM decrypt failed".to_string())
}
