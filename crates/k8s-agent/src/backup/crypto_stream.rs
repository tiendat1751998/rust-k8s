//! Zero-knowledge `64 KB` streaming `X25519 + HKDF-SHA256 + AES-256-GCM` backup envelope codec.

use std::io::{Read, Write};

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Key, Nonce};
use common::{BackupRunId, WorkspaceId};
use hkdf::Hkdf;
use rand::RngCore;
use rand::rngs::OsRng;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use x25519_dalek::{EphemeralSecret, PublicKey, StaticSecret};
use zeroize::{Zeroize, Zeroizing};

pub use super::codec::{
    BACKUP_CHUNK_SIZE, BackupCryptoError, CODEC_RAW, CODEC_RLE, CODEC_ZSTD,
    parse_x25519_private_key, parse_x25519_public_key,
};
use super::codec::{active_codec, compress_chunk, decompress_chunk, is_all_zero};

pub const ENVELOPE_MAGIC: &[u8; 8] = b"K8SBK1\0\x01";
pub const BACKUP_HEADER_LEN: usize = 152;
pub const HKDF_INFO: &[u8] = b"k8sagents-backup-dek-wrap-v1";

const AES_GCM_TAG_BYTES: usize = 16;
const MAX_COMPRESSED_CHUNK_BYTES: usize = BACKUP_CHUNK_SIZE + 4_096;
const MAX_CHUNK_CIPHERTEXT_BYTES: usize = MAX_COMPRESSED_CHUNK_BYTES + AES_GCM_TAG_BYTES;

/// Fixed 152-byte self-describing header prefixed to every encrypted `.k8sbk` stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackupEnvelopeHeader {
    pub codec: u8,
    pub sender_pubkey: [u8; 32],
    pub recipient_pubkey: [u8; 32],
    pub wrap_nonce: [u8; 12],
    pub wrapped_dek: [u8; 48],
    pub base_nonce: [u8; 12],
    pub chunk_size: u32,
}

impl BackupEnvelopeHeader {
    pub fn encode(&self) -> [u8; BACKUP_HEADER_LEN] {
        let mut out = [0u8; BACKUP_HEADER_LEN];
        out[0..8].copy_from_slice(ENVELOPE_MAGIC);
        out[8] = self.codec;
        out[12..44].copy_from_slice(&self.sender_pubkey);
        out[44..76].copy_from_slice(&self.recipient_pubkey);
        out[76..88].copy_from_slice(&self.wrap_nonce);
        out[88..136].copy_from_slice(&self.wrapped_dek);
        out[136..148].copy_from_slice(&self.base_nonce);
        out[148..152].copy_from_slice(&self.chunk_size.to_be_bytes());
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, BackupCryptoError> {
        if bytes.len() < BACKUP_HEADER_LEN {
            return Err(BackupCryptoError::InvalidHeader(
                "header shorter than 152 bytes",
            ));
        }
        if &bytes[0..8] != ENVELOPE_MAGIC {
            return Err(BackupCryptoError::InvalidHeader(
                "envelope magic mismatch (expected K8SBK1)",
            ));
        }
        let codec = bytes[8];
        if !matches!(codec, CODEC_RAW | CODEC_ZSTD | CODEC_RLE) {
            return Err(BackupCryptoError::InvalidHeader(
                "unknown compression codec",
            ));
        }
        if bytes[9..12] != [0, 0, 0] {
            return Err(BackupCryptoError::InvalidHeader("non-zero reserved flags"));
        }
        let chunk_size = u32::from_be_bytes([bytes[148], bytes[149], bytes[150], bytes[151]]);
        if chunk_size as usize != BACKUP_CHUNK_SIZE {
            return Err(BackupCryptoError::InvalidHeader(
                "unexpected chunk_size (expected 65536)",
            ));
        }
        let mut sender_pubkey = [0u8; 32];
        sender_pubkey.copy_from_slice(&bytes[12..44]);
        let mut recipient_pubkey = [0u8; 32];
        recipient_pubkey.copy_from_slice(&bytes[44..76]);
        if is_all_zero(&sender_pubkey) || is_all_zero(&recipient_pubkey) {
            return Err(BackupCryptoError::InvalidHeader(
                "non-contributory zero X25519 key in header",
            ));
        }
        let mut wrap_nonce = [0u8; 12];
        wrap_nonce.copy_from_slice(&bytes[76..88]);
        let mut wrapped_dek = [0u8; 48];
        wrapped_dek.copy_from_slice(&bytes[88..136]);
        let mut base_nonce = [0u8; 12];
        base_nonce.copy_from_slice(&bytes[136..148]);
        Ok(Self {
            codec,
            sender_pubkey,
            recipient_pubkey,
            wrap_nonce,
            wrapped_dek,
            base_nonce,
            chunk_size,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StreamEncryptResult {
    pub sha256_manifest: String,
    pub bytes_uncompressed: u64,
    pub bytes_compressed: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StreamDecryptResult {
    pub sha256_manifest: String,
    pub bytes_uncompressed: u64,
    pub bytes_compressed: u64,
}

fn derive_kek(
    shared: &[u8; 32],
    sender_pub: &[u8; 32],
    recipient_pub: &[u8; 32],
) -> Result<Zeroizing<[u8; 32]>, BackupCryptoError> {
    let mut salt = [0u8; 64];
    salt[..32].copy_from_slice(sender_pub);
    salt[32..].copy_from_slice(recipient_pub);
    let hk = Hkdf::<Sha256>::new(Some(&salt), shared);
    let mut kek = Zeroizing::new([0u8; 32]);
    hk.expand(HKDF_INFO, kek.as_mut())
        .map_err(|_| BackupCryptoError::Crypto("HKDF-SHA256 expand failed"))?;
    Ok(kek)
}

fn wrap_aad(workspace_id: WorkspaceId, run_id: BackupRunId, sender_pub: &[u8; 32]) -> [u8; 64] {
    let mut aad = [0u8; 64];
    aad[..16].copy_from_slice(workspace_id.as_uuid().as_bytes());
    aad[16..32].copy_from_slice(run_id.as_uuid().as_bytes());
    aad[32..64].copy_from_slice(sender_pub);
    aad
}

fn chunk_nonce(base_nonce: &[u8; 12], chunk_idx: u64) -> [u8; 12] {
    let mut out = *base_nonce;
    let idx = chunk_idx.to_be_bytes();
    for (slot, b) in out[4..12].iter_mut().zip(idx.iter()) {
        *slot ^= *b;
    }
    out
}

fn chunk_aad(
    workspace_id: WorkspaceId,
    run_id: BackupRunId,
    chunk_idx: u64,
    is_final: bool,
) -> [u8; 41] {
    let mut aad = [0u8; 41];
    aad[..16].copy_from_slice(workspace_id.as_uuid().as_bytes());
    aad[16..32].copy_from_slice(run_id.as_uuid().as_bytes());
    aad[32..40].copy_from_slice(&chunk_idx.to_be_bytes());
    aad[40] = u8::from(is_final);
    aad
}

fn read_chunk_or_eof<R: Read>(reader: &mut R, buf: &mut [u8]) -> std::io::Result<usize> {
    let mut filled = 0;
    while filled < buf.len() {
        match reader.read(&mut buf[filled..]) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(err),
        }
    }
    Ok(filled)
}

fn write_and_hash<W: Write>(
    writer: &mut W,
    hasher: &mut Sha256,
    data: &[u8],
    total_written: &mut u64,
) -> std::io::Result<()> {
    writer.write_all(data)?;
    hasher.update(data);
    *total_written = total_written.saturating_add(data.len() as u64);
    Ok(())
}

/// Streams `reader` in bounded `64 KB` chunks through compression + `X25519` + `AES-256-GCM` into `writer`.
pub fn encrypt_stream<R: Read, W: Write>(
    mut reader: R,
    mut writer: W,
    workspace_id: WorkspaceId,
    run_id: BackupRunId,
    recipient_pubkey: &[u8; 32],
) -> Result<StreamEncryptResult, BackupCryptoError> {
    if is_all_zero(recipient_pubkey) {
        return Err(BackupCryptoError::InvalidKey(
            "all-zero recipient public key rejected",
        ));
    }

    let ephemeral = EphemeralSecret::random_from_rng(OsRng);
    let sender_pub = PublicKey::from(&ephemeral);
    let shared = ephemeral.diffie_hellman(&PublicKey::from(*recipient_pubkey));
    if !shared.was_contributory() {
        return Err(BackupCryptoError::Crypto(
            "non-contributory X25519 shared secret",
        ));
    }

    let kek = derive_kek(shared.as_bytes(), sender_pub.as_bytes(), recipient_pubkey)?;
    let mut dek = Zeroizing::new([0u8; 32]);
    OsRng.fill_bytes(dek.as_mut());

    let mut wrap_nonce = [0u8; 12];
    OsRng.fill_bytes(&mut wrap_nonce);
    let wrap_cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&*kek));
    let wrapped_vec = wrap_cipher
        .encrypt(
            Nonce::from_slice(&wrap_nonce),
            Payload {
                msg: &*dek,
                aad: &wrap_aad(workspace_id, run_id, sender_pub.as_bytes()),
            },
        )
        .map_err(|_| BackupCryptoError::Crypto("DEK wrap failed"))?;
    let wrapped_dek: [u8; 48] = wrapped_vec
        .try_into()
        .map_err(|_| BackupCryptoError::Crypto("wrapped DEK length mismatch"))?;

    let mut base_nonce = [0u8; 12];
    OsRng.fill_bytes(&mut base_nonce);
    let header = BackupEnvelopeHeader {
        codec: active_codec(),
        sender_pubkey: *sender_pub.as_bytes(),
        recipient_pubkey: *recipient_pubkey,
        wrap_nonce,
        wrapped_dek,
        base_nonce,
        chunk_size: BACKUP_CHUNK_SIZE as u32,
    };

    let mut hasher = Sha256::new();
    let mut bytes_compressed = 0_u64;
    let mut bytes_uncompressed = 0_u64;
    write_and_hash(
        &mut writer,
        &mut hasher,
        &header.encode(),
        &mut bytes_compressed,
    )?;

    let chunk_cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&*dek));
    let mut plain_buf = Zeroizing::new(vec![0u8; BACKUP_CHUNK_SIZE]);
    let mut chunk_idx = 0_u64;

    loop {
        let n = read_chunk_or_eof(&mut reader, &mut plain_buf)?;
        if n == 0 {
            break;
        }
        if chunk_idx == u64::MAX {
            return Err(BackupCryptoError::Crypto("chunk index reached u64::MAX"));
        }
        bytes_uncompressed = bytes_uncompressed.saturating_add(n as u64);

        let (_codec, comp) = compress_chunk(&plain_buf[..n])?;
        plain_buf[..n].zeroize();

        let nonce = chunk_nonce(&base_nonce, chunk_idx);
        let aad = chunk_aad(workspace_id, run_id, chunk_idx, false);
        let ct = chunk_cipher
            .encrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: &comp,
                    aad: &aad,
                },
            )
            .map_err(|_| BackupCryptoError::Crypto("chunk AES-256-GCM encryption failed"))?;
        let ct_len = u32::try_from(ct.len())
            .map_err(|_| BackupCryptoError::Crypto("chunk ciphertext length overflow"))?;
        write_and_hash(&mut writer, &mut hasher, &[0u8], &mut bytes_compressed)?;
        write_and_hash(
            &mut writer,
            &mut hasher,
            &ct_len.to_be_bytes(),
            &mut bytes_compressed,
        )?;
        write_and_hash(&mut writer, &mut hasher, &ct, &mut bytes_compressed)?;
        chunk_idx += 1;
    }

    if chunk_idx == u64::MAX {
        return Err(BackupCryptoError::Crypto(
            "EOF chunk index reached u64::MAX",
        ));
    }
    let eof_ct = chunk_cipher
        .encrypt(
            Nonce::from_slice(&chunk_nonce(&base_nonce, chunk_idx)),
            Payload {
                msg: b"",
                aad: &chunk_aad(workspace_id, run_id, chunk_idx, true),
            },
        )
        .map_err(|_| BackupCryptoError::Crypto("EOF chunk encryption failed"))?;
    let eof_len = eof_ct.len() as u32;
    write_and_hash(&mut writer, &mut hasher, &[1u8], &mut bytes_compressed)?;
    write_and_hash(
        &mut writer,
        &mut hasher,
        &eof_len.to_be_bytes(),
        &mut bytes_compressed,
    )?;
    write_and_hash(&mut writer, &mut hasher, &eof_ct, &mut bytes_compressed)?;
    writer.flush()?;

    Ok(StreamEncryptResult {
        sha256_manifest: hex::encode(hasher.finalize()),
        bytes_uncompressed,
        bytes_compressed,
    })
}

/// Streams `reader` through `X25519` unwrap + `AES-256-GCM` verify/decrypt + decompression into `writer`.
pub fn decrypt_stream<R: Read, W: Write>(
    mut reader: R,
    mut writer: W,
    workspace_id: WorkspaceId,
    run_id: BackupRunId,
    recipient_privkey: &Zeroizing<[u8; 32]>,
) -> Result<StreamDecryptResult, BackupCryptoError> {
    if is_all_zero(recipient_privkey) {
        return Err(BackupCryptoError::InvalidKey(
            "all-zero private key rejected",
        ));
    }

    let mut header_buf = [0u8; BACKUP_HEADER_LEN];
    if let Err(err) = reader.read_exact(&mut header_buf) {
        return if err.kind() == std::io::ErrorKind::UnexpectedEof {
            Err(BackupCryptoError::TruncatedStream(
                "incomplete K8SBK1 header",
            ))
        } else {
            Err(BackupCryptoError::Io(err))
        };
    }
    let header = BackupEnvelopeHeader::decode(&header_buf)?;

    let mut hasher = Sha256::new();
    hasher.update(header_buf);
    let mut bytes_compressed = BACKUP_HEADER_LEN as u64;
    let mut bytes_uncompressed = 0_u64;

    let static_sec = StaticSecret::from(**recipient_privkey);
    let derived_pub = PublicKey::from(&static_sec);
    if !bool::from(derived_pub.as_bytes().ct_eq(&header.recipient_pubkey)) {
        return Err(BackupCryptoError::Crypto(
            "X25519 private key does not match envelope recipient",
        ));
    }
    let shared = static_sec.diffie_hellman(&PublicKey::from(header.sender_pubkey));
    if !shared.was_contributory() {
        return Err(BackupCryptoError::Crypto(
            "non-contributory X25519 shared secret",
        ));
    }

    let kek = derive_kek(
        shared.as_bytes(),
        &header.sender_pubkey,
        &header.recipient_pubkey,
    )?;
    let wrap_cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&*kek));
    let dek_vec = Zeroizing::new(
        wrap_cipher
            .decrypt(
                Nonce::from_slice(&header.wrap_nonce),
                Payload {
                    msg: &header.wrapped_dek,
                    aad: &wrap_aad(workspace_id, run_id, &header.sender_pubkey),
                },
            )
            .map_err(|_| BackupCryptoError::Crypto("DEK unwrap or AAD verification failed"))?,
    );
    let mut dek = Zeroizing::new([0u8; 32]);
    if dek_vec.len() != 32 {
        return Err(BackupCryptoError::Crypto("unwrapped DEK length invalid"));
    }
    dek.copy_from_slice(&dek_vec);

    let chunk_cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&*dek));
    let mut chunk_hdr = [0u8; 5];
    let mut ct_buf = Vec::with_capacity(MAX_CHUNK_CIPHERTEXT_BYTES);
    let mut chunk_idx = 0_u64;

    loop {
        if chunk_idx == u64::MAX {
            return Err(BackupCryptoError::Crypto("chunk index reached u64::MAX"));
        }
        match reader.read_exact(&mut chunk_hdr) {
            Ok(()) => {}
            Err(err) if err.kind() == std::io::ErrorKind::UnexpectedEof => {
                return Err(BackupCryptoError::TruncatedStream(
                    "missing final EOF chunk marker",
                ));
            }
            Err(err) => return Err(BackupCryptoError::Io(err)),
        }
        hasher.update(chunk_hdr);
        bytes_compressed = bytes_compressed.saturating_add(5);

        let is_final = match chunk_hdr[0] {
            0 => false,
            1 => true,
            _ => {
                return Err(BackupCryptoError::TruncatedStream(
                    "invalid chunk final flag",
                ));
            }
        };
        let ct_len =
            u32::from_be_bytes([chunk_hdr[1], chunk_hdr[2], chunk_hdr[3], chunk_hdr[4]]) as usize;
        if !(AES_GCM_TAG_BYTES..=MAX_CHUNK_CIPHERTEXT_BYTES).contains(&ct_len) {
            return Err(BackupCryptoError::TruncatedStream(
                "chunk ciphertext length out of bounds",
            ));
        }

        ct_buf.resize(ct_len, 0);
        if let Err(err) = reader.read_exact(&mut ct_buf) {
            return if err.kind() == std::io::ErrorKind::UnexpectedEof {
                Err(BackupCryptoError::TruncatedStream("truncated chunk body"))
            } else {
                Err(BackupCryptoError::Io(err))
            };
        }
        hasher.update(&ct_buf);
        bytes_compressed = bytes_compressed.saturating_add(ct_len as u64);

        let comp_plain = Zeroizing::new(
            chunk_cipher
                .decrypt(
                    Nonce::from_slice(&chunk_nonce(&header.base_nonce, chunk_idx)),
                    Payload {
                        msg: &ct_buf,
                        aad: &chunk_aad(workspace_id, run_id, chunk_idx, is_final),
                    },
                )
                .map_err(|_| {
                    BackupCryptoError::Crypto("chunk AES-GCM tag or AAD verification failed")
                })?,
        );

        if is_final {
            if !comp_plain.is_empty() {
                return Err(BackupCryptoError::TruncatedStream(
                    "final EOF marker payload must be empty",
                ));
            }
            let mut trailing = [0u8; 1];
            if reader.read(&mut trailing)? != 0 {
                return Err(BackupCryptoError::TruncatedStream(
                    "unexpected trailing bytes after EOF marker",
                ));
            }
            writer.flush()?;
            return Ok(StreamDecryptResult {
                sha256_manifest: hex::encode(hasher.finalize()),
                bytes_uncompressed,
                bytes_compressed,
            });
        }

        let plain = decompress_chunk(header.codec, &comp_plain)?;
        writer.write_all(&plain)?;
        bytes_uncompressed = bytes_uncompressed.saturating_add(plain.len() as u64);
        chunk_idx += 1;
    }
}
