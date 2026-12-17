//! Idempotency keys.

use crate::error::{Error, Result};

const KEY_MESSAGE: &str =
    "idempotency key must be 1-255 characters and contain only letters, digits, underscore, dash or colon";

/// Generates a random UUIDv4 idempotency key (OS cryptographic RNG).
pub fn new_idempotency_key() -> Result<String> {
    let mut b = [0u8; 16];
    getrandom::getrandom(&mut b)
        .map_err(|_| Error::config("the operating system random generator is unavailable"))?;
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(36);
    for (i, byte) in b.iter().enumerate() {
        if matches!(i, 4 | 6 | 8 | 10) {
            out.push('-');
        }
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    Ok(out)
}

/// Derives a deterministic key from an external id: `ext-` plus the first 40
/// lowercase hex characters of the SHA-256 of its UTF-8 bytes.
pub fn idempotency_key_from_external_id(external_id: &str) -> String {
    use sha2::{Digest, Sha256};
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let digest = Sha256::digest(external_id.as_bytes());
    let mut out = String::with_capacity(44);
    out.push_str("ext-");
    for byte in digest.iter().take(20) {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

/// Whether `key` (trimmed) matches `^[A-Za-z0-9_\-:]{1,255}$`.
pub fn is_valid_idempotency_key(key: &str) -> bool {
    let key = key.trim();
    !key.is_empty()
        && key.len() <= 255
        && key
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-' | b':'))
}

/// Returns the caller key (trimmed) or a generated one, validated against the
/// gateway rule and `max_len`.
pub(crate) fn resolve_key(key: Option<&str>, max_len: usize, message: &str) -> Result<String> {
    let key = match key.map(str::trim).filter(|k| !k.is_empty()) {
        Some(k) => k.to_owned(),
        None => new_idempotency_key()?,
    };
    if key.len() > max_len || !is_valid_idempotency_key(&key) {
        return Err(Error::validation(message));
    }
    Ok(key)
}

pub(crate) fn resolve_default(key: Option<&str>) -> Result<String> {
    resolve_key(key, 255, KEY_MESSAGE)
}
