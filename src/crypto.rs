//! WinZip AES-256 (AE-1 / AE-2) encryption and decryption.
//!
//! Layout of an encrypted entry payload (ZIP method 99, extra field `0x9901`):
//!   `salt (16B) | password_verifier (2B) | ciphertext (N bytes) | auth_tag (10B)`
//!
//! Key derivation: PBKDF2-HMAC-SHA1(password, salt, 1000) -> 66 bytes:
//!   `enc_key (32B) | hmac_key (32B) | verifier (2B)`
//! Cipher: AES-256-CTR with a 128-bit **little-endian** counter starting at 1.
//! Auth: first 10 bytes of HMAC-SHA1(hmac_key, ciphertext).

use aes::Aes256;
use aes::cipher::{BlockEncrypt, KeyInit, generic_array::GenericArray};
use hmac::{Hmac, Mac};
use pbkdf2::pbkdf2_hmac;
use sha1::Sha1;

type HmacSha1 = Hmac<Sha1>;

pub const AES_METHOD: u16 = 99;
pub const AES_EXTRA_ID: u16 = 0x9901;
pub const AES256_STRENGTH: u8 = 3;
pub const SALT_LEN: usize = 16;
pub const VERIFIER_LEN: usize = 2;
pub const AUTH_TAG_LEN: usize = 10;
const PBKDF2_ROUNDS: u32 = 1000;

#[derive(Clone, Copy, Debug)]
pub struct AesExtra {
    /// 1 = AE-1 (CRC stored), 2 = AE-2 (CRC set to 0, verified by HMAC only).
    pub vendor_version: u16,
    /// 1 = AES-128, 2 = AES-192, 3 = AES-256.
    pub strength: u8,
    /// Underlying compression method (0 = store, 8 = deflate).
    pub actual_method: u16,
}

impl AesExtra {
    pub fn salt_and_key_len(self) -> Result<(usize, usize), &'static str> {
        match self.strength {
            1 => Ok((8, 16)),
            2 => Ok((12, 24)),
            3 => Ok((16, 32)),
            _ => Err("unsupported AES key strength"),
        }
    }
}

/// Applies WinZip AES-256-CTR (little-endian 128-bit counter starting at 1) in-place.
fn apply_ctr_le(key: &[u8], data: &mut [u8]) {
    let cipher = Aes256::new(GenericArray::from_slice(key));
    let mut counter: u128 = 1;
    let mut block = GenericArray::default();
    for chunk in data.chunks_mut(16) {
        block.copy_from_slice(&counter.to_le_bytes());
        cipher.encrypt_block(&mut block);
        for (dst, &ks) in chunk.iter_mut().zip(block.iter()) {
            *dst ^= ks;
        }
        counter = counter.wrapping_add(1);
    }
}

#[inline]
fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Encrypts `plaintext` using WinZip AES-256 (AE-2).
pub fn encrypt_aes256(plaintext: &[u8], password: &str) -> Result<Vec<u8>, String> {
    let mut salt = [0u8; SALT_LEN];
    getrandom::getrandom(&mut salt).map_err(|e| format!("random salt failed: {e}"))?;

    let mut derived = [0u8; 32 + 32 + VERIFIER_LEN];
    pbkdf2_hmac::<Sha1>(password.as_bytes(), &salt, PBKDF2_ROUNDS, &mut derived);
    let enc_key = &derived[0..32];
    let hmac_key = &derived[32..64];
    let verifier = &derived[64..66];

    let mut out = Vec::with_capacity(SALT_LEN + VERIFIER_LEN + plaintext.len() + AUTH_TAG_LEN);
    out.extend_from_slice(&salt);
    out.extend_from_slice(verifier);
    let ct_start = out.len();
    out.extend_from_slice(plaintext);

    apply_ctr_le(enc_key, &mut out[ct_start..]);

    let mut mac = <HmacSha1 as Mac>::new_from_slice(hmac_key)
        .map_err(|_| "failed to initialize HMAC-SHA1".to_string())?;
    mac.update(&out[ct_start..]);
    let tag = mac.finalize().into_bytes();
    out.extend_from_slice(&tag[..AUTH_TAG_LEN]);
    Ok(out)
}

/// Decrypts and authenticates a WinZip AES-256 (AE-1/AE-2) payload.
pub fn decrypt_aes256(payload: &[u8], password: &str, extra: AesExtra) -> Result<Vec<u8>, String> {
    let (salt_len, key_len) = extra.salt_and_key_len().map_err(|e| e.to_string())?;
    if key_len != 32 {
        return Err("only AES-256 is supported for decryption".into());
    }
    let min_len = salt_len + VERIFIER_LEN + AUTH_TAG_LEN;
    if payload.len() < min_len {
        return Err("truncated AES encrypted entry".into());
    }

    let salt = &payload[..salt_len];
    let verifier = &payload[salt_len..salt_len + VERIFIER_LEN];
    let ct_start = salt_len + VERIFIER_LEN;
    let ct_end = payload.len() - AUTH_TAG_LEN;
    let ciphertext = &payload[ct_start..ct_end];
    let tag = &payload[ct_end..];

    let mut derived = [0u8; 32 + 32 + VERIFIER_LEN];
    pbkdf2_hmac::<Sha1>(password.as_bytes(), salt, PBKDF2_ROUNDS, &mut derived);
    let enc_key = &derived[0..32];
    let hmac_key = &derived[32..64];
    let expected_verifier = &derived[64..66];

    if !ct_eq(verifier, expected_verifier) {
        return Err("wrong password".into());
    }

    let mut mac = <HmacSha1 as Mac>::new_from_slice(hmac_key)
        .map_err(|_| "failed to initialize HMAC-SHA1".to_string())?;
    mac.update(ciphertext);
    let computed = mac.finalize().into_bytes();
    if !ct_eq(tag, &computed[..AUTH_TAG_LEN]) {
        return Err("AES authentication failed (corrupted data or wrong password)".into());
    }

    let mut plaintext = ciphertext.to_vec();
    apply_ctr_le(enc_key, &mut plaintext);
    Ok(plaintext)
}

/// Standard CRC32 byte update table for legacy PKZIP ZipCrypto.
fn zipcrypto_crc_byte(crc: u32, b: u8) -> u32 {
    let mut c = crc ^ (b as u32);
    for _ in 0..8 {
        let mask = (c & 1).wrapping_neg();
        c = (c >> 1) ^ (0xEDB8_8320 & mask);
    }
    c
}

/// Decrypts a legacy PKZIP ZipCrypto payload (12-byte encryption header + data).
/// `check_byte` is `(entry.crc32 >> 24) as u8`, or `(entry.dos_time >> 8) as u8`
/// when general purpose bit 3 (data descriptor) is set.
pub fn decrypt_zipcrypto(
    payload: &[u8],
    password: &str,
    check_byte: u8,
) -> Result<Vec<u8>, String> {
    if payload.len() < 12 {
        return Err("truncated ZipCrypto entry".into());
    }
    let mut k0: u32 = 0x1234_5678;
    let mut k1: u32 = 0x2345_6789;
    let mut k2: u32 = 0x3456_7890;

    let update_keys = |b: u8, k0: &mut u32, k1: &mut u32, k2: &mut u32| {
        *k0 = zipcrypto_crc_byte(*k0, b);
        *k1 = k1.wrapping_add(*k0 & 0xFF);
        *k1 = k1.wrapping_mul(134_775_813).wrapping_add(1);
        *k2 = zipcrypto_crc_byte(*k2, (*k1 >> 24) as u8);
    };
    let decrypt_byte = |k2: u32| -> u8 {
        let t = (k2 & 0xFFFF) | 2;
        ((t.wrapping_mul(t ^ 1)) >> 8) as u8
    };

    for &b in password.as_bytes() {
        update_keys(b, &mut k0, &mut k1, &mut k2);
    }

    let mut last = 0u8;
    for &enc in &payload[..12] {
        let dec = enc ^ decrypt_byte(k2);
        update_keys(dec, &mut k0, &mut k1, &mut k2);
        last = dec;
    }
    if last != check_byte {
        return Err("wrong password (ZipCrypto header mismatch)".into());
    }

    let mut out = Vec::with_capacity(payload.len() - 12);
    for &enc in &payload[12..] {
        let dec = enc ^ decrypt_byte(k2);
        update_keys(dec, &mut k0, &mut k1, &mut k2);
        out.push(dec);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aes256_roundtrip_and_wrong_password() {
        let msg = b"hello world! this is secret AES-256 WinZip AE-2 data.";
        let ct = encrypt_aes256(msg, "supersecret").unwrap();
        assert_ne!(&ct[SALT_LEN + 2..ct.len() - AUTH_TAG_LEN], msg);

        let extra = AesExtra {
            vendor_version: 2,
            strength: AES256_STRENGTH,
            actual_method: 8,
        };
        let pt = decrypt_aes256(&ct, "supersecret", extra).unwrap();
        assert_eq!(pt, msg);
        assert!(decrypt_aes256(&ct, "wrongpass", extra).is_err());
    }

    #[test]
    fn zipcrypto_roundtrip_and_wrong_password() {
        let msg = b"legacy zipcrypto payload!";
        let pw = "pw123";
        let check_byte = 0xABu8;

        // Encrypt using the same key schedule.
        let mut k0: u32 = 0x1234_5678;
        let mut k1: u32 = 0x2345_6789;
        let mut k2: u32 = 0x3456_7890;
        let update = |b: u8, k0: &mut u32, k1: &mut u32, k2: &mut u32| {
            *k0 = zipcrypto_crc_byte(*k0, b);
            *k1 = k1.wrapping_add(*k0 & 0xFF).wrapping_mul(134_775_813).wrapping_add(1);
            *k2 = zipcrypto_crc_byte(*k2, (*k1 >> 24) as u8);
        };
        let keybyte = |k2: u32| -> u8 {
            let t = (k2 & 0xFFFF) | 2;
            ((t.wrapping_mul(t ^ 1)) >> 8) as u8
        };
        for &b in pw.as_bytes() {
            update(b, &mut k0, &mut k1, &mut k2);
        }
        let mut ct = Vec::new();
        for i in 0..11u8 {
            let e = i ^ keybyte(k2);
            update(i, &mut k0, &mut k1, &mut k2);
            ct.push(e);
        }
        let e = check_byte ^ keybyte(k2);
        update(check_byte, &mut k0, &mut k1, &mut k2);
        ct.push(e);
        for &b in msg {
            let e = b ^ keybyte(k2);
            update(b, &mut k0, &mut k1, &mut k2);
            ct.push(e);
        }

        assert_eq!(decrypt_zipcrypto(&ct, pw, check_byte).unwrap(), msg);
        assert!(decrypt_zipcrypto(&ct, "wrong", check_byte).is_err());
    }
}
