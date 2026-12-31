//! Cryptographic primitives for passi-secrets:
//! - AES-256-GCM authenticated encryption with per-secret AAD (`service\0key\0v{version}`)
//! - Unbiased CSPRNG secret & token generation via OS entropy (`getrandom`)
//! - Domain-separated HMAC-SHA256 session cookie signing

use aes_gcm::{
    Aes256Gcm, KeyInit, Nonce,
    aead::{Aead, Payload},
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use std::{fmt, path::Path};
use subtle::ConstantTimeEq;

type HmacSha256 = Hmac<Sha256>;

#[derive(Debug)]
pub enum CryptoError {
    Rng,
    InvalidKey(&'static str),
    Encrypt,
    Decrypt,
    Io(std::io::Error),
}

impl fmt::Display for CryptoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Rng => f.write_str("OS random number generator failed"),
            Self::InvalidKey(msg) => f.write_str(msg),
            Self::Encrypt => f.write_str("Secret encryption failed"),
            Self::Decrypt => f.write_str("Secret decryption or integrity check failed"),
            Self::Io(err) => write!(f, "Key file I/O error: {err}"),
        }
    }
}

impl std::error::Error for CryptoError {}

#[derive(Clone)]
pub struct MasterKey([u8; 32]);

impl fmt::Debug for MasterKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("MasterKey([REDACTED])")
    }
}

impl MasterKey {
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub fn generate() -> Result<Self, CryptoError> {
        let mut bytes = [0u8; 32];
        getrandom::fill(&mut bytes).map_err(|_| CryptoError::Rng)?;
        Ok(Self(bytes))
    }

    pub fn to_hex(&self) -> String {
        hex_encode(&self.0)
    }

    pub fn from_hex(raw: &str) -> Result<Self, CryptoError> {
        let trimmed = raw.trim();
        if trimmed.len() != 64 {
            return Err(CryptoError::InvalidKey(
                "Master key hex must be exactly 64 hex characters (32 bytes)",
            ));
        }
        let mut bytes = [0u8; 32];
        for (i, chunk) in trimmed.as_bytes().as_chunks::<2>().0.iter().enumerate() {
            let hi = hex_nibble(chunk[0]).ok_or(CryptoError::InvalidKey(
                "Invalid hex character in master key",
            ))?;
            let lo = hex_nibble(chunk[1]).ok_or(CryptoError::InvalidKey(
                "Invalid hex character in master key",
            ))?;
            bytes[i] = (hi << 4) | lo;
        }
        Ok(Self(bytes))
    }

    /// Loads either a 32-byte raw binary key or a 64-character hex key file.
    pub fn from_file(path: &Path) -> Result<Self, CryptoError> {
        let bytes = std::fs::read(path).map_err(CryptoError::Io)?;
        if bytes.len() == 32 {
            let mut arr = [0u8; 32];
            arr.copy_from_slice(&bytes);
            return Ok(Self(arr));
        }
        let text = std::str::from_utf8(&bytes).map_err(|_| {
            CryptoError::InvalidKey("Master key file must be 32 raw bytes or 64 hex chars")
        })?;
        Self::from_hex(text)
    }

    fn derive_subkey(&self, domain: &[u8]) -> [u8; 32] {
        let mut mac =
            <HmacSha256 as Mac>::new_from_slice(&self.0).expect("HMAC accepts 32-byte keys");
        mac.update(domain);
        let out = mac.finalize().into_bytes();
        let mut key = [0u8; 32];
        key.copy_from_slice(&out);
        key
    }

    pub fn session_signing_key(&self) -> [u8; 32] {
        self.derive_subkey(b"passi-secrets-session-v1")
    }
}

fn secret_aad(service: &str, key: &str, version: i64) -> Vec<u8> {
    format!("{service}\0{key}\0v{version}").into_bytes()
}

pub fn encrypt_secret(
    master_key: &MasterKey,
    service: &str,
    key: &str,
    version: i64,
    plaintext: &str,
) -> Result<(Vec<u8>, [u8; 12]), CryptoError> {
    let cipher = Aes256Gcm::new_from_slice(&master_key.0)
        .map_err(|_| CryptoError::InvalidKey("Invalid AES-256 key"))?;
    let mut nonce_bytes = [0u8; 12];
    getrandom::fill(&mut nonce_bytes).map_err(|_| CryptoError::Rng)?;
    let aad = secret_aad(service, key, version);
    let ciphertext = cipher
        .encrypt(
            Nonce::from_slice(&nonce_bytes),
            Payload {
                msg: plaintext.as_bytes(),
                aad: &aad,
            },
        )
        .map_err(|_| CryptoError::Encrypt)?;
    Ok((ciphertext, nonce_bytes))
}

pub fn decrypt_secret(
    master_key: &MasterKey,
    service: &str,
    key: &str,
    version: i64,
    nonce: &[u8],
    ciphertext: &[u8],
) -> Result<String, CryptoError> {
    if nonce.len() != 12 {
        return Err(CryptoError::Decrypt);
    }
    let cipher = Aes256Gcm::new_from_slice(&master_key.0)
        .map_err(|_| CryptoError::InvalidKey("Invalid AES-256 key"))?;
    let aad = secret_aad(service, key, version);
    let plaintext = cipher
        .decrypt(
            Nonce::from_slice(nonce),
            Payload {
                msg: ciphertext,
                aad: &aad,
            },
        )
        .map_err(|_| CryptoError::Decrypt)?;
    String::from_utf8(plaintext).map_err(|_| CryptoError::Decrypt)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Charset {
    /// `[A-Za-z0-9]` — URL-safe and SQL-safe (ideal for PostgreSQL passwords).
    Alphanumeric,
    /// `[A-Za-z0-9_-]`
    UrlSafe,
    /// Lowercase hex `[0-9a-f]`
    Hex,
    /// Printable ASCII without quotes/backslashes/spaces.
    AsciiSafe,
}

impl Charset {
    pub fn parse(raw: Option<&str>) -> Self {
        match raw.map(str::trim).map(str::to_ascii_lowercase).as_deref() {
            Some("urlsafe") | Some("url_safe") => Self::UrlSafe,
            Some("hex") => Self::Hex,
            Some("asciisafe") | Some("ascii_safe") => Self::AsciiSafe,
            _ => Self::Alphanumeric,
        }
    }

    fn alphabet(self) -> &'static [u8] {
        match self {
            Self::Alphanumeric => b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789",
            Self::UrlSafe => b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-",
            Self::Hex => b"0123456789abcdef",
            Self::AsciiSafe => {
                b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789!#$%&()*+,-.:;<=>?@[]^_{|}~"
            }
        }
    }
}

pub fn generate_random_secret(length: usize, charset: Charset) -> Result<String, CryptoError> {
    let clamped = length.clamp(16, 128);
    let alphabet = charset.alphabet();
    let modulo = alphabet.len();
    let limit = (256 / modulo) * modulo;
    let mut out = String::with_capacity(clamped);
    let mut buf = [0u8; 64];
    while out.len() < clamped {
        getrandom::fill(&mut buf).map_err(|_| CryptoError::Rng)?;
        for &byte in &buf {
            if (byte as usize) < limit {
                out.push(alphabet[(byte as usize) % modulo] as char);
                if out.len() == clamped {
                    break;
                }
            }
        }
    }
    Ok(out)
}

pub fn generate_token(prefix: &str) -> Result<String, CryptoError> {
    let mut raw = [0u8; 32];
    getrandom::fill(&mut raw).map_err(|_| CryptoError::Rng)?;
    Ok(format!("{prefix}{}", URL_SAFE_NO_PAD.encode(raw)))
}

pub fn sha256_hex(input: &str) -> String {
    hex_encode(&Sha256::digest(input.as_bytes()))
}

pub fn ct_eq(a: &str, b: &str) -> bool {
    a.len() == b.len() && bool::from(a.as_bytes().ct_eq(b.as_bytes()))
}

pub fn sign_session_cookie(master_key: &MasterKey, payload_json: &str) -> String {
    let encoded = URL_SAFE_NO_PAD.encode(payload_json.as_bytes());
    let key = master_key.session_signing_key();
    let mut mac = <HmacSha256 as Mac>::new_from_slice(&key).expect("HMAC accepts 32-byte keys");
    mac.update(encoded.as_bytes());
    let sig = URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes());
    format!("{encoded}.{sig}")
}

pub fn verify_session_cookie(master_key: &MasterKey, cookie_value: &str) -> Option<String> {
    let (encoded, sig) = cookie_value.split_once('.')?;
    let key = master_key.session_signing_key();
    let mut mac = <HmacSha256 as Mac>::new_from_slice(&key).expect("HMAC accepts 32-byte keys");
    mac.update(encoded.as_bytes());
    let expected_sig = URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes());
    if !ct_eq(sig, &expected_sig) {
        return None;
    }
    let decoded = URL_SAFE_NO_PAD.decode(encoded).ok()?;
    String::from_utf8(decoded).ok()
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encrypt_decrypt_roundtrip_and_aad_tamper_rejected() {
        let key = MasterKey::generate().unwrap();
        let (ct, nonce) = encrypt_secret(&key, "passi-rust", "DB_PASSWORD", 1, "s3cr3t!").unwrap();
        assert_eq!(
            decrypt_secret(&key, "passi-rust", "DB_PASSWORD", 1, &nonce, &ct).unwrap(),
            "s3cr3t!"
        );
        // Wrong service, key, or version AAD must fail decryption
        assert!(decrypt_secret(&key, "finance", "DB_PASSWORD", 1, &nonce, &ct).is_err());
        assert!(decrypt_secret(&key, "passi-rust", "OTHER_KEY", 1, &nonce, &ct).is_err());
        assert!(decrypt_secret(&key, "passi-rust", "DB_PASSWORD", 2, &nonce, &ct).is_err());
        // Tampered ciphertext must fail
        let mut tampered = ct.clone();
        tampered[0] ^= 0xff;
        assert!(decrypt_secret(&key, "passi-rust", "DB_PASSWORD", 1, &nonce, &tampered).is_err());
    }

    #[test]
    fn master_key_hex_roundtrip_and_redacted_debug() {
        let key = MasterKey::generate().unwrap();
        let hex = key.to_hex();
        assert_eq!(hex.len(), 64);
        let parsed = MasterKey::from_hex(&hex).unwrap();
        assert_eq!(parsed.to_hex(), hex);
        assert!(!format!("{key:?}").contains(&hex[..8]));
    }

    #[test]
    fn random_secret_respects_length_and_charset() {
        let alnum = generate_random_secret(40, Charset::Alphanumeric).unwrap();
        assert_eq!(alnum.len(), 40);
        assert!(alnum.chars().all(|c| c.is_ascii_alphanumeric()));

        let hex = generate_random_secret(64, Charset::Hex).unwrap();
        assert_eq!(hex.len(), 64);
        assert!(
            hex.chars()
                .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
        );
    }

    #[test]
    fn session_cookie_sign_and_verify() {
        let key = MasterKey::generate().unwrap();
        let cookie = sign_session_cookie(&key, r#"{"email":"admin@passi.cloud"}"#);
        assert_eq!(
            verify_session_cookie(&key, &cookie).as_deref(),
            Some(r#"{"email":"admin@passi.cloud"}"#)
        );
        assert!(verify_session_cookie(&key, &format!("{cookie}x")).is_none());
    }
}
