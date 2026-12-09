// SPDX-License-Identifier: GPL-2.0-only
//! Pure-Rust 256-bit unsigned big-integer modular exponentiation for Xiaomi legacy DH.
//! Avoids any third-party bigint build scripts while matching BigInteger.ModPow(g, priv, p).

use aes::cipher::{block_padding::Pkcs7, BlockDecryptMut, BlockEncryptMut, KeyIvInit};
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use rand::RngCore;
use sha2::{Digest, Sha256};

type Aes128CbcEnc = cbc::Encryptor<aes::Aes128>;
type Aes128CbcDec = cbc::Decryptor<aes::Aes128>;

pub const DEFAULT_P_HEX: &str =
    "ad2da572b49028ecd6e5ac40eeaf0d0a834805ba11e0aaee1357f8177a2190a3";
pub const DEFAULT_G_HEX: &str =
    "5c6a17022bddf71c64b656da3896a97753af89782888653e6491031f19e46b70";

/// 512-bit unsigned integer (8 little-endian u64 limbs) to hold intermediate 256x256 products.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct U512(pub [u64; 8]);

impl U512 {
    pub const ZERO: Self = Self([0; 8]);
    pub const ONE: Self = Self([1, 0, 0, 0, 0, 0, 0, 0]);

    pub fn from_be_hex(hex_str: &str) -> Result<Self, String> {
        let mut s = hex_str.trim().to_string();
        if s.len() % 2 == 1 {
            s.insert(0, '0');
        }
        let bytes = hex::decode(&s).map_err(|e| e.to_string())?;
        if bytes.len() > 64 {
            return Err("hex integer exceeds 512 bits".into());
        }
        let mut padded = [0u8; 64];
        padded[64 - bytes.len()..].copy_from_slice(&bytes);
        let mut limbs = [0u64; 8];
        for i in 0..8 {
            let off = 64 - (i + 1) * 8;
            limbs[i] = u64::from_be_bytes(padded[off..off + 8].try_into().unwrap());
        }
        Ok(Self(limbs))
    }

    pub fn to_be_bytes_32(&self) -> [u8; 32] {
        let mut out = [0u8; 32];
        for i in 0..4 {
            let off = 32 - (i + 1) * 8;
            out[off..off + 8].copy_from_slice(&self.0[i].to_be_bytes());
        }
        out
    }

    pub fn to_be_hex(&self) -> String {
        let b = self.to_be_bytes_32();
        let h = hex::encode(b);
        let trimmed = h.trim_start_matches('0');
        if trimmed.is_empty() {
            "0".into()
        } else {
            trimmed.into()
        }
    }

    fn cmp_val(&self, other: &Self) -> std::cmp::Ordering {
        for i in (0..8).rev() {
            match self.0[i].cmp(&other.0[i]) {
                std::cmp::Ordering::Equal => continue,
                ord => return ord,
            }
        }
        std::cmp::Ordering::Equal
    }

    fn bit(&self, idx: usize) -> bool {
        (self.0[idx / 64] >> (idx % 64)) & 1 == 1
    }

    fn bit_len(&self) -> usize {
        for i in (0..8).rev() {
            if self.0[i] != 0 {
                return i * 64 + (64 - self.0[i].leading_zeros() as usize);
            }
        }
        0
    }

    fn sub(&self, rhs: &Self) -> Self {
        let mut out = [0u64; 8];
        let mut borrow = 0u128;
        for i in 0..8 {
            let a = self.0[i] as u128;
            let b = rhs.0[i] as u128 + borrow;
            if a >= b {
                out[i] = (a - b) as u64;
                borrow = 0;
            } else {
                out[i] = ((1u128 << 64) + a - b) as u64;
                borrow = 1;
            }
        }
        Self(out)
    }

    fn shl1(&self) -> Self {
        let mut out = [0u64; 8];
        let mut carry = 0u64;
        for i in 0..8 {
            out[i] = (self.0[i] << 1) | carry;
            carry = self.0[i] >> 63;
        }
        Self(out)
    }

    fn rem(&self, modulus: &Self) -> Self {
        let mut r = Self::ZERO;
        let bits = self.bit_len();
        for idx in (0..bits).rev() {
            r = r.shl1();
            if self.bit(idx) {
                r.0[0] |= 1;
            }
            if r.cmp_val(modulus) != std::cmp::Ordering::Less {
                r = r.sub(modulus);
            }
        }
        r
    }

    fn mul_mod(a: &Self, b: &Self, modulus: &Self) -> Self {
        let mut prod = [0u64; 8];
        for i in 0..4 {
            let mut carry = 0u128;
            for j in 0..4 {
                let cur = (prod[i + j] as u128) + (a.0[i] as u128) * (b.0[j] as u128) + carry;
                prod[i + j] = cur as u64;
                carry = cur >> 64;
            }
            prod[i + 4] = carry as u64;
        }
        Self(prod).rem(modulus)
    }

    pub fn mod_pow(base: &Self, exp: &Self, modulus: &Self) -> Self {
        let mut res = Self::ONE;
        let mut b = base.rem(modulus);
        let bits = exp.bit_len();
        for idx in 0..bits {
            if exp.bit(idx) {
                res = Self::mul_mod(&res, &b, modulus);
            }
            b = Self::mul_mod(&b, &b, modulus);
        }
        res
    }
}

pub fn generate_dh_keypair() -> (U512, U512, U512, U512) {
    let p = U512::from_be_hex(DEFAULT_P_HEX).unwrap();
    let g = U512::from_be_hex(DEFAULT_G_HEX).unwrap();
    let mut rnd = [0u8; 30];
    rand::thread_rng().fill_bytes(&mut rnd);
    let mut exp_hex = hex::encode(rnd);
    if exp_hex.chars().all(|c| c == '0') {
        exp_hex = "02".into();
    }
    let priv_k = U512::from_be_hex(&exp_hex).unwrap();
    let pub_k = U512::mod_pow(&g, &priv_k, &p);
    (p, g, priv_k, pub_k)
}

pub fn derive_aes128_from_shared(peer_pub: &U512, priv_k: &U512, p: &U512) -> [u8; 16] {
    let shared = U512::mod_pow(peer_pub, priv_k, p);
    let digest = Sha256::digest(shared.to_be_bytes_32());
    let mut key = [0u8; 16];
    key.copy_from_slice(&digest[..16]);
    key
}

pub fn aes_encrypt_line(key: &[u8; 16], plain: &str) -> String {
    let iv = [0u8; 16];
    let ct = Aes128CbcEnc::new(key.into(), (&iv).into())
        .encrypt_padded_vec_mut::<Pkcs7>(plain.as_bytes());
    B64.encode(ct)
}

pub fn aes_decrypt_line(key: &[u8; 16], b64: &str) -> Result<String, String> {
    let iv = [0u8; 16];
    let mut raw = B64.decode(b64.trim()).map_err(|e| e.to_string())?;
    let pt = Aes128CbcDec::new(key.into(), (&iv).into())
        .decrypt_padded_mut::<Pkcs7>(&mut raw)
        .map_err(|_| "xiaomi aes decrypt failed".to_string())?;
    Ok(String::from_utf8_lossy(pt).into_owned())
}
