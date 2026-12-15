//! PostgreSQL DSN parsing (`postgres://` URI & libpq conninfo), env secret resolution, and credential scrubbing.

use std::collections::{BTreeMap, HashMap};
use std::path::Path;

use common::{ErrorCode, InStreamRedactor, SecretRefName};
use secrecy::SecretString;
use url::Url;
use zeroize::Zeroizing;

use crate::backup::{BackupExecError, resolve_agent_secret_with_unsealed};

pub(super) const MAX_ERROR_MESSAGE_CHARS: usize = 1024;
const MIN_SCRUB_SECRET_LEN: usize = 4;

/// Libpq environment key-value pairs extracted from a PostgreSQL DSN with zeroized secret values.
pub type PgEnvPairs = Vec<(String, Zeroizing<String>)>;
pub(super) type PgHaResult<T> = Result<T, (ErrorCode, String)>;

pub(super) struct SecretScrubContext {
    raw_dsn: Zeroizing<String>,
    secret_fragments: Vec<Zeroizing<String>>,
}

impl SecretScrubContext {
    pub(super) fn from_dsn_and_env(
        raw_dsn: Zeroizing<String>,
        env_pairs: &[(String, Zeroizing<String>)],
    ) -> Self {
        let mut secret_fragments: Vec<Zeroizing<String>> = Vec::new();
        let mut push_fragment = |candidate: &str| {
            if candidate.len() >= MIN_SCRUB_SECRET_LEN
                && !secret_fragments
                    .iter()
                    .any(|existing| existing.as_str() == candidate)
            {
                secret_fragments.push(Zeroizing::new(candidate.to_owned()));
            }
        };

        if let Some((_, pw)) = env_pairs.iter().find(|(k, _)| k == "PGPASSWORD") {
            push_fragment(pw.as_str());
        }

        let trimmed = raw_dsn.trim();
        if (trimmed.starts_with("postgres://") || trimmed.starts_with("postgresql://"))
            && let Ok(parsed) = Url::parse(trimmed)
        {
            if let Some(raw_pw) = parsed.password() {
                push_fragment(raw_pw);
            }
            if let Some(query) = parsed.query() {
                for pair in query.split('&') {
                    if let Some((raw_k, raw_v)) = pair.split_once('=') {
                        let is_password_key = raw_k == "password"
                            || percent_decode_utf8(raw_k)
                                .ok()
                                .is_some_and(|k| k.as_str() == "password");
                        if is_password_key {
                            push_fragment(raw_v);
                        }
                    }
                }
            }
        }

        secret_fragments.sort_by_key(|frag| std::cmp::Reverse(frag.len()));

        Self {
            raw_dsn,
            secret_fragments,
        }
    }

    pub(super) fn scrub_error(&self, text: &str) -> String {
        let mut work = text.to_owned();
        if self.raw_dsn.len() >= 8 && (self.raw_dsn.contains("://") || self.raw_dsn.contains('=')) {
            work = work.replace(self.raw_dsn.as_str(), "[REDACTED]");
        }
        for frag in &self.secret_fragments {
            if frag.len() >= MIN_SCRUB_SECRET_LEN {
                work = work.replace(frag.as_str(), "[REDACTED]");
            }
        }
        let redacted = InStreamRedactor::redact_str(&work);
        let cleaned: String = redacted
            .chars()
            .map(|c| if c.is_control() { ' ' } else { c })
            .collect();
        truncate_utf8_chars(cleaned.trim(), MAX_ERROR_MESSAGE_CHARS)
    }

    pub(super) fn scrub_field(&self, raw: &str, max_bytes: usize) -> String {
        let scrubbed = self.scrub_error(raw);
        truncate_utf8_chars(&scrubbed, max_bytes)
    }
}

pub(super) fn resolve_dsn_env(
    secret_ref: &SecretRefName,
    secrets_env_path: Option<&Path>,
    secret_overrides: Option<&HashMap<String, SecretString>>,
    unsealed_secrets: Option<&BTreeMap<String, Zeroizing<String>>>,
) -> PgHaResult<(PgEnvPairs, SecretScrubContext)> {
    let raw_dsn = resolve_agent_secret_with_unsealed(
        secret_ref,
        secrets_env_path,
        secret_overrides,
        unsealed_secrets,
    )
    .map_err(|err| match err {
        BackupExecError::SecretMissing(_)
        | BackupExecError::InsecureSecretsFile(_)
        | BackupExecError::InvalidInput(_) => (
            ErrorCode::InvalidInput,
            InStreamRedactor::redact_str(&err.to_string()),
        ),
        other => (
            ErrorCode::InternalError,
            InStreamRedactor::redact_str(&other.to_string()),
        ),
    })?;

    let env_pairs = extract_psql_env(&raw_dsn)?;
    let scrub_ctx = SecretScrubContext::from_dsn_and_env(raw_dsn, &env_pairs);
    Ok((env_pairs, scrub_ctx))
}

/// Parses a PostgreSQL DSN (`postgres://` URI or libpq `key=value` conninfo) into child-env `PG*` pairs.
pub fn extract_psql_env(dsn: &str) -> PgHaResult<PgEnvPairs> {
    let trimmed = dsn.trim();
    if trimmed.is_empty() || trimmed.chars().any(char::is_control) {
        return Err((
            ErrorCode::InvalidInput,
            "postgres DSN secret is empty or contains control characters".to_owned(),
        ));
    }

    let mut env_map: BTreeMap<String, Zeroizing<String>> = BTreeMap::new();
    if trimmed.starts_with("postgres://") || trimmed.starts_with("postgresql://") {
        let parsed = Url::parse(trimmed).map_err(|_| {
            (
                ErrorCode::InvalidInput,
                "malformed postgres DSN URI".to_owned(),
            )
        })?;
        if let Some(host) = parsed.host_str() {
            let unbracketed = host
                .strip_prefix('[')
                .and_then(|s| s.strip_suffix(']'))
                .unwrap_or(host);
            if unbracketed.chars().any(char::is_control) {
                return Err((
                    ErrorCode::InvalidInput,
                    "postgres DSN host contains control characters".to_owned(),
                ));
            }
            if !unbracketed.is_empty() {
                env_map.insert("PGHOST".to_owned(), Zeroizing::new(unbracketed.to_owned()));
            }
        }
        if let Some(port) = parsed.port() {
            env_map.insert("PGPORT".to_owned(), Zeroizing::new(port.to_string()));
        }
        if !parsed.username().is_empty() {
            let user = percent_decode_utf8(parsed.username())?;
            if !user.is_empty() {
                env_map.insert("PGUSER".to_owned(), user);
            }
        }
        if let Some(pass) = parsed.password() {
            let decoded = percent_decode_utf8(pass)?;
            env_map.insert("PGPASSWORD".to_owned(), decoded);
        }
        let path_db = parsed.path().trim_start_matches('/');
        if !path_db.is_empty() {
            let decoded_db = percent_decode_utf8(path_db)?;
            if !decoded_db.is_empty() {
                env_map.insert("PGDATABASE".to_owned(), decoded_db);
            }
        }
        if let Some(query) = parsed.query() {
            for pair in query.split('&') {
                if pair.is_empty() {
                    continue;
                }
                let Some((raw_k, raw_v)) = pair.split_once('=') else {
                    let _ = percent_decode_utf8(pair)?;
                    continue;
                };
                let k = percent_decode_utf8(raw_k)?;
                let v = percent_decode_utf8(raw_v)?;
                if v.is_empty() {
                    continue;
                }
                if let Some(env_key) = map_libpq_param_to_env(k.as_str()) {
                    env_map.insert(env_key.to_owned(), v);
                }
            }
        }
    } else if trimmed.contains('=') && !trimmed.contains("://") {
        parse_libpq_conninfo_kv(trimmed, &mut env_map)?;
    } else {
        return Err((
            ErrorCode::InvalidInput,
            "postgres DSN secret must be a postgres:// URI or libpq conninfo string".to_owned(),
        ));
    }

    let has_target = env_map.contains_key("PGHOST")
        || env_map.contains_key("PGHOSTADDR")
        || env_map.contains_key("PGDATABASE");
    if !has_target {
        return Err((
            ErrorCode::InvalidInput,
            "postgres DSN must specify host or database".to_owned(),
        ));
    }

    Ok(env_map.into_iter().collect())
}

fn map_libpq_param_to_env(key: &str) -> Option<&'static str> {
    match key {
        "host" => Some("PGHOST"),
        "hostaddr" => Some("PGHOSTADDR"),
        "port" => Some("PGPORT"),
        "user" => Some("PGUSER"),
        "password" => Some("PGPASSWORD"),
        "dbname" => Some("PGDATABASE"),
        "sslmode" => Some("PGSSLMODE"),
        "sslrootcert" => Some("PGSSLROOTCERT"),
        "sslcert" => Some("PGSSLCERT"),
        "sslkey" => Some("PGSSLKEY"),
        "target_session_attrs" => Some("PGTARGETSESSIONATTRS"),
        _ => None,
    }
}

fn percent_decode_utf8(input: &str) -> PgHaResult<Zeroizing<String>> {
    let bytes = input.as_bytes();
    let mut out = Zeroizing::new(Vec::with_capacity(bytes.len()));
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err((
                    ErrorCode::InvalidInput,
                    "malformed percent escape in postgres DSN URI".to_owned(),
                ));
            }
            let hi = decode_hex_nibble(bytes[i + 1]).ok_or_else(|| {
                (
                    ErrorCode::InvalidInput,
                    "malformed percent escape in postgres DSN URI".to_owned(),
                )
            })?;
            let lo = decode_hex_nibble(bytes[i + 2]).ok_or_else(|| {
                (
                    ErrorCode::InvalidInput,
                    "malformed percent escape in postgres DSN URI".to_owned(),
                )
            })?;
            out.push((hi << 4) | lo);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    let decoded = Zeroizing::new(String::from_utf8(std::mem::take(&mut *out)).map_err(|err| {
        drop(Zeroizing::new(err.into_bytes()));
        (
            ErrorCode::InvalidInput,
            "postgres DSN URI component is not valid UTF-8".to_owned(),
        )
    })?);
    if decoded.chars().any(char::is_control) {
        return Err((
            ErrorCode::InvalidInput,
            "postgres DSN URI component contains control characters".to_owned(),
        ));
    }
    Ok(decoded)
}

const fn decode_hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn parse_libpq_conninfo_kv(
    raw: &str,
    env_map: &mut BTreeMap<String, Zeroizing<String>>,
) -> PgHaResult<()> {
    let bytes = raw.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let key_start = i;
        while i < bytes.len() && bytes[i] != b'=' && !bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() || bytes[i] != b'=' || i == key_start {
            return Err((
                ErrorCode::InvalidInput,
                "malformed libpq conninfo key=value pair".to_owned(),
            ));
        }
        let key = &raw[key_start..i];
        i += 1; // skip '='

        let mut val = Zeroizing::new(String::new());
        if i < bytes.len() && bytes[i] == b'\'' {
            i += 1;
            let mut closed = false;
            while i < bytes.len() {
                if bytes[i] == b'\\' && i + 1 < bytes.len() {
                    let ch = raw[i + 1..].chars().next().ok_or_else(|| {
                        (
                            ErrorCode::InvalidInput,
                            "malformed UTF-8 in libpq conninfo".to_owned(),
                        )
                    })?;
                    val.push(ch);
                    i += 1 + ch.len_utf8();
                } else if bytes[i] == b'\'' {
                    closed = true;
                    i += 1;
                    break;
                } else {
                    let ch = raw[i..].chars().next().ok_or_else(|| {
                        (
                            ErrorCode::InvalidInput,
                            "malformed UTF-8 in libpq conninfo".to_owned(),
                        )
                    })?;
                    val.push(ch);
                    i += ch.len_utf8();
                }
            }
            if !closed {
                return Err((
                    ErrorCode::InvalidInput,
                    "unterminated quoted value in libpq conninfo".to_owned(),
                ));
            }
        } else {
            let val_start = i;
            while i < bytes.len() && !bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            val.push_str(&raw[val_start..i]);
        }

        if val.chars().any(char::is_control) {
            return Err((
                ErrorCode::InvalidInput,
                "libpq conninfo value contains control characters".to_owned(),
            ));
        }

        if let Some(env_key) = map_libpq_param_to_env(key)
            && !val.is_empty()
        {
            env_map.insert(env_key.to_owned(), val);
        }
    }
    Ok(())
}

pub(super) fn truncate_utf8_chars(input: &str, max_bytes: usize) -> String {
    if input.len() <= max_bytes {
        return input.to_owned();
    }
    let mut end = 0;
    for (idx, ch) in input.char_indices() {
        let next = idx + ch.len_utf8();
        if next > max_bytes {
            break;
        }
        end = next;
    }
    input[..end].trim_end().to_owned()
}
