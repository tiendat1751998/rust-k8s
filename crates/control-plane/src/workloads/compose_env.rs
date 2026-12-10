//! Encrypted Docker Compose `.env` vault (`EnvelopeCipher` v2), dotenv codec, and literal scrubber.

use core::fmt;
use std::collections::{BTreeMap, BTreeSet};

use common::{
    ComposeEnvUpdateMode, ComposeStackActionResult, ErrorCode, InStreamRedactor,
    MAX_COMPOSE_DEPLOY_LOG_BYTES, MAX_COMPOSE_ENV_BYTES, WorkspaceId,
};
use secrecy::{ExposeSecret, SecretString};
use serde::Deserialize;
use zeroize::Zeroizing;

use crate::AppState;
use crate::error::AppError;

pub(crate) const DOCKER_STACK_ENV_AAD_PURPOSE: &str = "docker_stack_env";
const MAX_COMPOSE_ENV_ENTRIES: usize = 256;
const MIN_SCRUB_LITERAL_LEN: usize = 4;

/// Single key/value entry submitted to the Compose Studio encrypted `.env` vault.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ComposeEnvEntryInput {
    pub key: String,
    #[serde(default)]
    pub value: Option<SecretString>,
}

impl fmt::Debug for ComposeEnvEntryInput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ComposeEnvEntryInput")
            .field("key", &self.key)
            .field("value", &self.value.as_ref().map(|_| "[REDACTED]"))
            .finish()
    }
}

/// Encrypted DB columns plus optional in-memory plaintext `.env` for agent dispatch and scrubbing.
pub(crate) struct ResolvedComposeEnv {
    pub env_enc: Option<Vec<u8>>,
    pub env_key_version: i16,
    pub env_keys: Vec<String>,
    pub plaintext_dotenv: Option<SecretString>,
    pub scrub_literals: Vec<String>,
    pub clear_env: bool,
}

impl ResolvedComposeEnv {
    fn empty() -> Self {
        Self {
            env_enc: None,
            env_key_version: 1,
            env_keys: Vec::new(),
            plaintext_dotenv: None,
            scrub_literals: Vec::new(),
            clear_env: true,
        }
    }
}

pub(crate) fn validate_dotenv_key(raw: &str) -> Result<String, AppError> {
    let key = raw.trim();
    let b = key.as_bytes();
    let ok = !b.is_empty()
        && b.len() <= 256
        && (b[0].is_ascii_alphabetic() || b[0] == b'_')
        && b[1..]
            .iter()
            .all(|c| c.is_ascii_alphanumeric() || *c == b'_');
    if !ok {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            format!("invalid .env variable key '{raw}'"),
        ));
    }
    Ok(key.to_owned())
}

fn unescape_dotenv_value(raw: &str) -> String {
    let t = raw.trim_start();
    if let Some(rest) = t.strip_prefix('"') {
        let mut out = String::with_capacity(rest.len());
        let mut it = rest.chars();
        while let Some(c) = it.next() {
            if c == '\\' {
                if let Some(e) = it.next() {
                    out.push(e);
                }
            } else if c == '"' {
                break;
            } else {
                out.push(c);
            }
        }
        return out;
    }
    if let Some(rest) = t.strip_prefix('\'')
        && let Some(end) = rest.find('\'')
    {
        return rest[..end].to_owned();
    }
    t.trim_end().to_owned()
}

pub(crate) fn parse_dotenv_map(raw: &str) -> BTreeMap<String, Zeroizing<String>> {
    raw.lines()
        .filter_map(|l| {
            let line = l.trim_end_matches('\r').trim();
            if line.is_empty() || line.starts_with('#') {
                return None;
            }
            let (k, v) = line
                .strip_prefix("export ")
                .unwrap_or(line)
                .trim_start()
                .split_once('=')?;
            let key = k.trim();
            (!key.is_empty()).then(|| (key.to_owned(), Zeroizing::new(unescape_dotenv_value(v))))
        })
        .collect()
}

pub(crate) fn render_dotenv_map(
    map: &BTreeMap<String, Zeroizing<String>>,
) -> Result<Zeroizing<String>, AppError> {
    let mut out = Zeroizing::new(String::new());
    for (k, v) in map {
        let val = v.as_str();
        if val.contains(['\0', '\n', '\r']) {
            return Err(AppError::new(
                ErrorCode::InvalidInput,
                format!(".env variable '{k}' must not contain NUL or newline"),
            ));
        }
        out.push_str(k);
        out.push('=');
        if val
            .chars()
            .any(|c| c.is_whitespace() || matches!(c, '#' | '"' | '\'' | '\\'))
        {
            out.push('"');
            for ch in val.chars() {
                if matches!(ch, '\\' | '"') {
                    out.push('\\');
                }
                out.push(ch);
            }
            out.push('"');
        } else {
            out.push_str(val);
        }
        out.push('\n');
        if out.len() > MAX_COMPOSE_ENV_BYTES {
            return Err(AppError::new(
                ErrorCode::InvalidInput,
                format!("compose .env exceeds {MAX_COMPOSE_ENV_BYTES} bytes"),
            ));
        }
    }
    Ok(out)
}

pub(crate) fn collect_scrub_literals(map: &BTreeMap<String, Zeroizing<String>>) -> Vec<String> {
    let mut vals: Vec<String> = map
        .values()
        .filter(|v| v.len() >= MIN_SCRUB_LITERAL_LEN)
        .map(|v| v.as_str().to_owned())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    vals.sort_by_key(|s| std::cmp::Reverse(s.len()));
    vals
}

pub(crate) fn scrub_compose_text(raw: &str, literals: &[String]) -> String {
    let mut text = InStreamRedactor::redact_str(raw).replace('\0', "");
    for secret in literals {
        if secret.len() >= MIN_SCRUB_LITERAL_LEN && text.contains(secret.as_str()) {
            text = text.replace(secret.as_str(), "[REDACTED]");
        }
    }
    if text.len() <= MAX_COMPOSE_DEPLOY_LOG_BYTES {
        return text;
    }
    let mut end = MAX_COMPOSE_DEPLOY_LOG_BYTES;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    text[..end].to_owned()
}

pub(crate) fn scrub_action_result(
    mut res: ComposeStackActionResult,
    literals: &[String],
) -> ComposeStackActionResult {
    res.output = scrub_compose_text(&res.output, literals);
    for s in &mut res.services {
        s.service = scrub_compose_text(&s.service, literals);
        s.container_name = scrub_compose_text(&s.container_name, literals);
        s.container_id = s
            .container_id
            .as_deref()
            .map(|c| scrub_compose_text(c, literals));
        s.image = scrub_compose_text(&s.image, literals);
        s.status = scrub_compose_text(&s.status, literals);
        s.ports = s
            .ports
            .iter()
            .map(|p| scrub_compose_text(p, literals))
            .collect();
    }
    res
}

/// Decrypts an encrypted `.env` blob strictly outside any SQL transaction.
pub(crate) async fn decrypt_env_outside_tx(
    state: &AppState,
    workspace_id: WorkspaceId,
    env_enc: &[u8],
) -> Result<Zeroizing<String>, AppError> {
    let raw = state
        .crypto
        .decrypt(workspace_id, DOCKER_STACK_ENV_AAD_PURPOSE, env_enc)
        .await?;
    let mut bytes = raw.to_vec();
    String::from_utf8(std::mem::take(&mut bytes))
        .map(Zeroizing::new)
        .map_err(|_| {
            AppError::new(
                ErrorCode::InternalError,
                "decrypted compose .env is not UTF-8",
            )
        })
}

/// Decrypts an optional stored `.env` blob into `(Option<SecretString>, scrub_literals)` outside TX.
pub(crate) async fn decrypt_optional_env_with_literals(
    state: &AppState,
    workspace_id: WorkspaceId,
    env_enc: Option<&[u8]>,
) -> Result<(Option<SecretString>, Vec<String>), AppError> {
    let Some(blob) = env_enc else {
        return Ok((None, Vec::new()));
    };
    let plain = decrypt_env_outside_tx(state, workspace_id, blob).await?;
    let literals = collect_scrub_literals(&parse_dotenv_map(&plain));
    Ok((
        Some(SecretString::from(plain.as_str().to_owned())),
        literals,
    ))
}

/// Applies `keep` | `replace` (with partial preservation for `value: None`) | `clear` strictly outside SQL TX.
pub(crate) async fn resolve_compose_env_outside_tx(
    state: &AppState,
    ws_id: WorkspaceId,
    mode: ComposeEnvUpdateMode,
    entries: &[ComposeEnvEntryInput],
    existing: Option<(Option<Vec<u8>>, i16, Vec<String>)>,
    need_plain: bool,
) -> Result<ResolvedComposeEnv, AppError> {
    let (cur_enc, cur_ver, cur_keys) = existing.unwrap_or((None, 1, Vec::new()));
    match mode {
        ComposeEnvUpdateMode::Keep => {
            if !entries.is_empty() {
                return Err(AppError::new(
                    ErrorCode::InvalidInput,
                    "env_entries must be empty when env_mode is 'keep'",
                ));
            }
            let (plaintext_dotenv, scrub_literals) = if need_plain {
                decrypt_optional_env_with_literals(state, ws_id, cur_enc.as_deref()).await?
            } else {
                (None, Vec::new())
            };
            let clear_env = cur_enc.is_none();
            Ok(ResolvedComposeEnv {
                env_enc: cur_enc,
                env_key_version: cur_ver,
                env_keys: cur_keys,
                plaintext_dotenv,
                scrub_literals,
                clear_env,
            })
        }
        ComposeEnvUpdateMode::Clear => {
            if !entries.is_empty() {
                return Err(AppError::new(
                    ErrorCode::InvalidInput,
                    "env_entries must be empty when env_mode is 'clear'",
                ));
            }
            Ok(ResolvedComposeEnv::empty())
        }
        ComposeEnvUpdateMode::Replace => {
            if entries.len() > MAX_COMPOSE_ENV_ENTRIES {
                return Err(AppError::new(
                    ErrorCode::InvalidInput,
                    format!("compose env_entries exceeds max {MAX_COMPOSE_ENV_ENTRIES}"),
                ));
            }
            if entries.is_empty() {
                return Ok(ResolvedComposeEnv::empty());
            }
            let existing_map = if entries.iter().any(|e| e.value.is_none())
                && let Some(blob) = cur_enc.as_deref()
            {
                parse_dotenv_map(&decrypt_env_outside_tx(state, ws_id, blob).await?)
            } else {
                BTreeMap::new()
            };
            let mut merged = BTreeMap::new();
            for entry in entries {
                let key = validate_dotenv_key(&entry.key)?;
                if merged.contains_key(&key) {
                    return Err(AppError::new(
                        ErrorCode::InvalidInput,
                        format!("duplicate compose .env key '{key}'"),
                    ));
                }
                let val = match entry.value {
                    Some(ref s) => Zeroizing::new(s.expose_secret().to_owned()),
                    None => existing_map.get(&key).cloned().ok_or_else(|| {
                        AppError::new(
                            ErrorCode::InvalidInput,
                            format!("env variable '{key}' has no stored value to preserve"),
                        )
                    })?,
                };
                merged.insert(key, val);
            }
            let rendered = render_dotenv_map(&merged)?;
            let scrub_literals = collect_scrub_literals(&merged);
            let env_keys: Vec<String> = merged.keys().cloned().collect();
            let sealed = state
                .crypto
                .encrypt(ws_id, DOCKER_STACK_ENV_AAD_PURPOSE, rendered.as_bytes())
                .await?;
            Ok(ResolvedComposeEnv {
                env_enc: Some(sealed.ciphertext),
                env_key_version: sealed.key_version,
                env_keys,
                plaintext_dotenv: need_plain
                    .then(|| SecretString::from(rendered.as_str().to_owned())),
                scrub_literals,
                clear_env: false,
            })
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn dotenv_parse_render_validation_and_scrubbing_roundtrip() {
        let mut map = BTreeMap::new();
        map.insert(
            "APP_ENV".to_owned(),
            Zeroizing::new("production".to_owned()),
        );
        let synth = format!("{}{}", concat!("cust_sec_", "m3_"), "val #1 \"quoted\"");
        map.insert("API_SECRET".to_owned(), Zeroizing::new(synth.clone()));
        let rendered = render_dotenv_map(&map).unwrap();
        let reparsed = parse_dotenv_map(&rendered);
        assert_eq!(
            reparsed.get("APP_ENV").map(|v| v.as_str()),
            Some("production")
        );
        assert_eq!(
            reparsed.get("API_SECRET").map(|v| v.as_str()),
            Some(synth.as_str())
        );
        let scrubbed = scrub_compose_text(
            &format!("echoed {synth} done"),
            &collect_scrub_literals(&reparsed),
        );
        assert!(!scrubbed.contains(&synth) && scrubbed.contains("[REDACTED]"));
        assert!(validate_dotenv_key("DB_PASS_1").is_ok() && validate_dotenv_key("1BAD").is_err());
    }
}
