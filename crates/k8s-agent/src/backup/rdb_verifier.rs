//! Pure-Rust constant-RAM Valkey/Redis RDB stream validator using CRC-64/Jones (`0xad93d23594c935a9`).

use std::collections::VecDeque;
use std::fs::File;
use std::io::{BufReader, Read};
use std::path::Path;

use super::BackupExecError;

/// Normal CRC-64/Jones polynomial (`0xad93d23594c935a9`); Redis/Valkey `crc64.c` reflects it (`reverse_bits()`) for LSB-first table evaluation (`"123456789" -> 0xe9c6d914c4b8d9ca`).
pub const CRC64_JONES_POLY: u64 = 0xad93_d235_94c9_35a9;
const CRC64_JONES_REFLECTED_POLY: u64 = CRC64_JONES_POLY.reverse_bits();
const MIN_RDB_CRC_VERSION: u32 = 6;
const RDB_HEADER_LEN: usize = 9;
const RDB_FOOTER_LEN: usize = 9; // 0xFF EOF opcode + 8-byte LE CRC-64
const RDB_VERIFY_CHUNK_BYTES: usize = 64 * 1024;

const CRC64_JONES_TABLE: [u64; 256] = build_crc64_jones_table();

const fn build_crc64_jones_table() -> [u64; 256] {
    let mut table = [0u64; 256];
    let mut i = 0_usize;
    while i < 256 {
        let mut crc = i as u64;
        let mut bit = 0;
        while bit < 8 {
            crc = if (crc & 1) != 0 {
                (crc >> 1) ^ CRC64_JONES_REFLECTED_POLY
            } else {
                crc >> 1
            };
            bit += 1;
        }
        table[i] = crc;
        i += 1;
    }
    table
}

/// Incrementally updates a Redis/Valkey CRC-64/Jones checksum across a byte slice.
pub const fn crc64_jones_update(mut crc: u64, data: &[u8]) -> u64 {
    let mut idx = 0_usize;
    while idx < data.len() {
        let lut_idx = ((crc ^ (data[idx] as u64)) & 0xff) as usize;
        crc = CRC64_JONES_TABLE[lut_idx] ^ (crc >> 8);
        idx += 1;
    }
    crc
}

/// Computes the Redis/Valkey CRC-64/Jones checksum of `data`.
pub const fn crc64_jones(data: &[u8]) -> u64 {
    crc64_jones_update(0, data)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RdbVerifyInfo {
    pub version: u32,
    pub bytes_total: u64,
    pub crc64: u64,
}

/// Streaming constant-memory pure-Rust RDB validator (`REDIS` + version `>= 0006` + `0xFF` + LE CRC-64/Jones).
pub struct RdbStreamVerifier {
    header_buf: [u8; RDB_HEADER_LEN],
    header_len: usize,
    version: Option<u32>,
    tail: VecDeque<u8>,
    crc: u64,
    bytes_total: u64,
}

impl Default for RdbStreamVerifier {
    fn default() -> Self {
        Self::new()
    }
}

impl RdbStreamVerifier {
    pub fn new() -> Self {
        Self {
            header_buf: [0u8; RDB_HEADER_LEN],
            header_len: 0,
            version: None,
            tail: VecDeque::with_capacity(RDB_FOOTER_LEN + 1),
            crc: 0,
            bytes_total: 0,
        }
    }

    pub fn feed(&mut self, mut chunk: &[u8]) -> Result<(), BackupExecError> {
        if chunk.is_empty() {
            return Ok(());
        }
        self.bytes_total = self.bytes_total.saturating_add(chunk.len() as u64);

        if self.header_len < RDB_HEADER_LEN {
            let take = (RDB_HEADER_LEN - self.header_len).min(chunk.len());
            self.header_buf[self.header_len..self.header_len + take]
                .copy_from_slice(&chunk[..take]);
            self.header_len += take;
            chunk = &chunk[take..];

            if self.header_len == RDB_HEADER_LEN {
                if &self.header_buf[0..5] != b"REDIS" {
                    return Err(BackupExecError::InvalidInput(
                        "invalid RDB header magic (expected REDIS)".to_owned(),
                    ));
                }
                let ver_bytes = &self.header_buf[5..9];
                if !ver_bytes.iter().all(u8::is_ascii_digit) {
                    return Err(BackupExecError::InvalidInput(
                        "invalid RDB version bytes (expected 4 ASCII digits)".to_owned(),
                    ));
                }
                let version: u32 = std::str::from_utf8(ver_bytes)
                    .map_err(|_| {
                        BackupExecError::InvalidInput("non-UTF8 RDB version header".to_owned())
                    })?
                    .parse()
                    .map_err(|_| {
                        BackupExecError::InvalidInput("invalid RDB version integer".to_owned())
                    })?;
                if version < MIN_RDB_CRC_VERSION {
                    return Err(BackupExecError::InvalidInput(format!(
                        "unsupported RDB version {version:04} (< 0006 lacks CRC-64 checksum)"
                    )));
                }
                self.version = Some(version);
                self.crc = crc64_jones_update(self.crc, &self.header_buf);
            }
        }

        if chunk.is_empty() {
            return Ok(());
        }

        if chunk.len() >= RDB_FOOTER_LEN {
            let tail_slice = self.tail.make_contiguous();
            if !tail_slice.is_empty() {
                self.crc = crc64_jones_update(self.crc, tail_slice);
                self.tail.clear();
            }
            let body_end = chunk.len() - RDB_FOOTER_LEN;
            self.crc = crc64_jones_update(self.crc, &chunk[..body_end]);
            self.tail.extend(&chunk[body_end..]);
        } else {
            for &b in chunk {
                if self.tail.len() == RDB_FOOTER_LEN
                    && let Some(evicted) = self.tail.pop_front()
                {
                    self.crc = crc64_jones_update(self.crc, &[evicted]);
                }
                self.tail.push_back(b);
            }
        }
        Ok(())
    }

    pub fn finish(mut self) -> Result<RdbVerifyInfo, BackupExecError> {
        let Some(version) = self.version else {
            return Err(BackupExecError::InvalidInput(
                "truncated RDB stream: incomplete 9-byte header".to_owned(),
            ));
        };
        if self.tail.len() < RDB_FOOTER_LEN {
            return Err(BackupExecError::InvalidInput(
                "truncated RDB stream: missing 0xFF EOF opcode and CRC-64 footer".to_owned(),
            ));
        }
        let eof_byte = self.tail.pop_front().ok_or_else(|| {
            BackupExecError::InvalidInput(
                "truncated RDB stream: missing 0xFF EOF opcode".to_owned(),
            )
        })?;
        if eof_byte != 0xFF {
            return Err(BackupExecError::InvalidInput(format!(
                "invalid RDB EOF opcode 0x{eof_byte:02x} (expected 0xff)"
            )));
        }
        self.crc = crc64_jones_update(self.crc, &[0xFF]);

        let mut expected_bytes = [0u8; 8];
        for slot in &mut expected_bytes {
            *slot = self.tail.pop_front().ok_or_else(|| {
                BackupExecError::InvalidInput("truncated RDB CRC-64 footer".to_owned())
            })?;
        }
        let expected_crc = u64::from_le_bytes(expected_bytes);
        if self.crc != expected_crc {
            return Err(BackupExecError::InvalidInput(format!(
                "RDB CRC-64/Jones mismatch: computed 0x{:016x}, expected 0x{expected_crc:016x}",
                self.crc
            )));
        }

        Ok(RdbVerifyInfo {
            version,
            bytes_total: self.bytes_total,
            crc64: self.crc,
        })
    }
}

/// Validates an RDB byte stream (`REDIS` + `>= 0006` + `0xFF` + LE CRC-64/Jones) in constant RAM.
pub fn verify_rdb_stream<R: Read>(mut reader: R) -> Result<RdbVerifyInfo, BackupExecError> {
    let mut verifier = RdbStreamVerifier::new();
    let mut buf = [0u8; RDB_VERIFY_CHUNK_BYTES];
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        verifier.feed(&buf[..n])?;
    }
    verifier.finish()
}

/// Validates an RDB file on disk through [`verify_rdb_stream`].
pub fn verify_rdb_file(path: &Path) -> Result<RdbVerifyInfo, BackupExecError> {
    verify_rdb_stream(BufReader::with_capacity(
        RDB_VERIFY_CHUNK_BYTES,
        File::open(path)?,
    ))
}
