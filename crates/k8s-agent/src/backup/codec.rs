//! X25519 key parsing and bounded `64 KB` chunk compression codecs (`zstd` on Linux, pure-Rust RLE on `windows-gnu`).

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use subtle::ConstantTimeEq;
use thiserror::Error;
use zeroize::Zeroizing;

pub const BACKUP_CHUNK_SIZE: usize = 65_536;
pub const CODEC_RAW: u8 = 0;
pub const CODEC_ZSTD: u8 = 1;
pub const CODEC_RLE: u8 = 2;

const X25519_SPKI_PREFIX: [u8; 12] = [
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x6e, 0x03, 0x21, 0x00,
];
const X25519_PKCS8_PREFIX: [u8; 16] = [
    0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x6e, 0x04, 0x22, 0x04, 0x20,
];

#[derive(Debug, Error)]
pub enum BackupCryptoError {
    #[error("invalid X25519 key: {0}")]
    InvalidKey(&'static str),
    #[error("invalid backup envelope header: {0}")]
    InvalidHeader(&'static str),
    #[error("cryptographic failure: {0}")]
    Crypto(&'static str),
    #[error("truncated or corrupted backup stream: {0}")]
    TruncatedStream(&'static str),
    #[error("compression codec error: {0}")]
    Codec(String),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

pub(crate) fn is_all_zero(bytes: &[u8; 32]) -> bool {
    bool::from(bytes.ct_eq(&[0u8; 32]))
}

fn decode_b64_bytes(raw: &str) -> Option<Zeroizing<Vec<u8>>> {
    for engine in [&STANDARD, &STANDARD_NO_PAD, &URL_SAFE, &URL_SAFE_NO_PAD] {
        if let Ok(decoded) = engine.decode(raw.as_bytes()) {
            return Some(Zeroizing::new(decoded));
        }
    }
    None
}

fn extract_pem_body(raw: &str, begin: &str, end: &str) -> Option<String> {
    let start = raw.find(begin)? + begin.len();
    let rest = &raw[start..];
    let stop = rest.find(end)?;
    Some(
        rest[..stop]
            .chars()
            .filter(|c| !c.is_ascii_whitespace())
            .collect(),
    )
}

/// Parses an X25519 public key (64-char hex, 32-byte base64, or SPKI PEM), rejecting private keys.
pub fn parse_x25519_public_key(raw: &str) -> Result<[u8; 32], BackupCryptoError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(BackupCryptoError::InvalidKey("public key is empty"));
    }
    let upper = trimmed.to_ascii_uppercase();
    if upper.contains("PRIVATE KEY") || upper.contains("AGE-SECRET-KEY-") {
        return Err(BackupCryptoError::InvalidKey(
            "private key material is forbidden in x25519_public_key",
        ));
    }

    let mut out = [0u8; 32];
    if trimmed.contains("-----BEGIN PUBLIC KEY-----") {
        let body = extract_pem_body(
            trimmed,
            "-----BEGIN PUBLIC KEY-----",
            "-----END PUBLIC KEY-----",
        )
        .ok_or(BackupCryptoError::InvalidKey("malformed SPKI PEM"))?;
        let der = decode_b64_bytes(&body)
            .ok_or(BackupCryptoError::InvalidKey("invalid base64 in SPKI PEM"))?;
        if der.len() != 44 || der[..12] != X25519_SPKI_PREFIX {
            return Err(BackupCryptoError::InvalidKey("unexpected X25519 SPKI DER"));
        }
        out.copy_from_slice(&der[12..44]);
    } else if trimmed.len() == 64 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        hex::decode_to_slice(trimmed, &mut out)
            .map_err(|_| BackupCryptoError::InvalidKey("invalid hex public key"))?;
    } else if let Some(decoded) = decode_b64_bytes(trimmed) {
        if decoded.len() == 32 {
            out.copy_from_slice(&decoded);
        } else if decoded.len() == 44 && decoded[..12] == X25519_SPKI_PREFIX {
            out.copy_from_slice(&decoded[12..44]);
        } else {
            return Err(BackupCryptoError::InvalidKey(
                "base64 public key must decode to 32 bytes",
            ));
        }
    } else {
        return Err(BackupCryptoError::InvalidKey(
            "expected 64-char hex, 32-byte base64, or X25519 SPKI PEM",
        ));
    }

    if is_all_zero(&out) {
        return Err(BackupCryptoError::InvalidKey(
            "all-zero identity public key rejected",
        ));
    }
    Ok(out)
}

/// Parses an X25519 private key into `Zeroizing<[u8; 32]>` (64-char hex, base64, or PKCS#8 PEM).
pub fn parse_x25519_private_key(raw: &str) -> Result<Zeroizing<[u8; 32]>, BackupCryptoError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(BackupCryptoError::InvalidKey("private key is empty"));
    }
    if trimmed.to_ascii_uppercase().contains("PUBLIC KEY") {
        return Err(BackupCryptoError::InvalidKey(
            "expected X25519 private key, got public key",
        ));
    }

    let mut out = Zeroizing::new([0u8; 32]);
    if trimmed.contains("-----BEGIN PRIVATE KEY-----") {
        let body = Zeroizing::new(
            extract_pem_body(
                trimmed,
                "-----BEGIN PRIVATE KEY-----",
                "-----END PRIVATE KEY-----",
            )
            .ok_or(BackupCryptoError::InvalidKey("malformed PKCS#8 PEM"))?,
        );
        let der = decode_b64_bytes(&body).ok_or(BackupCryptoError::InvalidKey(
            "invalid base64 in PKCS#8 PEM",
        ))?;
        if der.len() != 48 || der[..16] != X25519_PKCS8_PREFIX {
            return Err(BackupCryptoError::InvalidKey(
                "unexpected X25519 PKCS#8 DER",
            ));
        }
        out.copy_from_slice(&der[16..48]);
    } else if trimmed.len() == 64 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        hex::decode_to_slice(trimmed, out.as_mut())
            .map_err(|_| BackupCryptoError::InvalidKey("invalid hex private key"))?;
    } else if let Some(decoded) = decode_b64_bytes(trimmed) {
        if decoded.len() == 32 {
            out.copy_from_slice(&decoded);
        } else if decoded.len() == 48 && decoded[..16] == X25519_PKCS8_PREFIX {
            out.copy_from_slice(&decoded[16..48]);
        } else {
            return Err(BackupCryptoError::InvalidKey(
                "base64 private key must decode to 32 bytes",
            ));
        }
    } else {
        return Err(BackupCryptoError::InvalidKey(
            "expected 64-char hex, 32-byte base64, or X25519 PKCS#8 PEM",
        ));
    }

    if is_all_zero(&out) {
        return Err(BackupCryptoError::InvalidKey(
            "all-zero private key rejected",
        ));
    }
    Ok(out)
}

#[cfg(all(target_os = "windows", target_env = "gnu"))]
fn rle_compress(input: &[u8]) -> Zeroizing<Vec<u8>> {
    let mut out = Zeroizing::new(Vec::with_capacity(input.len() + input.len() / 128 + 2));
    let mut i = 0;
    while i < input.len() {
        let mut run = 1;
        while i + run < input.len() && run < 128 && input[i + run] == input[i] {
            run += 1;
        }
        if run >= 3 {
            out.push(0x80 | ((run - 1) as u8));
            out.push(input[i]);
            i += run;
        } else {
            let lit_start = i;
            let mut lit_len = 0;
            while i + lit_len < input.len() && lit_len < 128 {
                let rem = input.len() - (i + lit_len);
                if rem >= 3
                    && input[i + lit_len] == input[i + lit_len + 1]
                    && input[i + lit_len] == input[i + lit_len + 2]
                {
                    break;
                }
                lit_len += 1;
            }
            if lit_len == 0 {
                lit_len = 1;
            }
            out.push((lit_len - 1) as u8);
            out.extend_from_slice(&input[lit_start..lit_start + lit_len]);
            i += lit_len;
        }
    }
    out
}

fn rle_decompress(input: &[u8], max_out: usize) -> Result<Zeroizing<Vec<u8>>, BackupCryptoError> {
    let mut out = Zeroizing::new(Vec::with_capacity(input.len().min(max_out)));
    let mut i = 0;
    while i < input.len() {
        let ctrl = input[i];
        i += 1;
        if (ctrl & 0x80) != 0 {
            let count = usize::from(ctrl & 0x7f) + 1;
            let byte = *input
                .get(i)
                .ok_or_else(|| BackupCryptoError::Codec("truncated RLE run".to_owned()))?;
            i += 1;
            let new_len = out.len() + count;
            if new_len > max_out {
                return Err(BackupCryptoError::Codec(
                    "RLE chunk exceeds 64 KB output bound".to_owned(),
                ));
            }
            out.resize(new_len, byte);
        } else {
            let count = usize::from(ctrl) + 1;
            let end = i + count;
            let slice = input
                .get(i..end)
                .ok_or_else(|| BackupCryptoError::Codec("truncated RLE literal".to_owned()))?;
            if out.len() + count > max_out {
                return Err(BackupCryptoError::Codec(
                    "RLE chunk exceeds 64 KB output bound".to_owned(),
                ));
            }
            out.extend_from_slice(slice);
            i = end;
        }
    }
    Ok(out)
}

pub(crate) const fn active_codec() -> u8 {
    #[cfg(not(all(target_os = "windows", target_env = "gnu")))]
    {
        CODEC_ZSTD
    }
    #[cfg(all(target_os = "windows", target_env = "gnu"))]
    {
        CODEC_RLE
    }
}

pub(crate) fn compress_chunk(chunk: &[u8]) -> Result<(u8, Zeroizing<Vec<u8>>), BackupCryptoError> {
    #[cfg(not(all(target_os = "windows", target_env = "gnu")))]
    {
        let compressed = zstd::bulk::compress(chunk, 3)
            .map_err(|err| BackupCryptoError::Codec(format!("zstd compress failed: {err}")))?;
        Ok((CODEC_ZSTD, Zeroizing::new(compressed)))
    }
    #[cfg(all(target_os = "windows", target_env = "gnu"))]
    {
        Ok((CODEC_RLE, rle_compress(chunk)))
    }
}

pub(crate) fn decompress_chunk(
    codec: u8,
    comp: &[u8],
) -> Result<Zeroizing<Vec<u8>>, BackupCryptoError> {
    match codec {
        CODEC_RAW => {
            if comp.len() > BACKUP_CHUNK_SIZE {
                return Err(BackupCryptoError::Codec(
                    "raw chunk exceeds 64 KB bound".to_owned(),
                ));
            }
            Ok(Zeroizing::new(comp.to_vec()))
        }
        CODEC_RLE => rle_decompress(comp, BACKUP_CHUNK_SIZE),
        #[cfg(not(all(target_os = "windows", target_env = "gnu")))]
        CODEC_ZSTD => {
            let plain = zstd::bulk::decompress(comp, BACKUP_CHUNK_SIZE).map_err(|err| {
                BackupCryptoError::Codec(format!("zstd decompress failed: {err}"))
            })?;
            if plain.len() > BACKUP_CHUNK_SIZE {
                return Err(BackupCryptoError::Codec(
                    "decompressed zstd chunk exceeds 64 KB bound".to_owned(),
                ));
            }
            Ok(Zeroizing::new(plain))
        }
        #[cfg(all(target_os = "windows", target_env = "gnu"))]
        CODEC_ZSTD => Err(BackupCryptoError::Codec(
            "zstd codec is unavailable on windows-gnu builds".to_owned(),
        )),
        _ => Err(BackupCryptoError::Codec(format!("unknown codec {codec}"))),
    }
}
