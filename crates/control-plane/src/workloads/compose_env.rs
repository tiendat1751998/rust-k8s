//! Encrypted Docker Compose `.env` vault (`EnvelopeCipher` v2), dotenv codec, and literal scrubber.

use core::fmt;
use std::collections::{BTreeMap, BTreeSet};

use common::{
    ComposeEnvUpdateMode, ComposeStackActionResult, EphemeralRegistryAuth, ErrorCode,
    InStreamRedactor, MAX_COMPOSE_DEPLOY_LOG_BYTES, MAX_COMPOSE_ENV_BYTES, NodeId, WorkspaceId,
};
use secrecy::{ExposeSecret, SecretString};
use serde::Deserialize;
use zeroize::Zeroizing;

use crate::AppState;
use crate::error::AppError;

const MAX_COMPOSE_ENV_ENTRIES: usize = 256;
const MIN_SCRUB_LITERAL_LEN: usize = 4;

/// Builds the stack-bound AAD purpose string tying `.env` ciphertexts to `(workspace_id, node_id, stack_name)`.
pub(crate) fn compose_env_aad(node_id: NodeId, stack_name: &str) -> String {
    format!("docker_stack_env:{node_id}:{stack_name}")
}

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
    pub scrub_literals: Vec<Zeroizing<String>>,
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
        let mut it = rest.chars().peekable();
        while let Some(c) = it.next() {
            if c == '\\' {
                if let Some(e) = it.next() {
                    out.push(e);
                }
            } else if c == '$' && it.peek() == Some(&'$') {
                it.next();
                out.push('$');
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

/// Renders a `.env` file safely for Docker Compose v2 without unintended `$VAR` interpolation:
/// - Values containing `'` use double quotes with `\\`, `\"`, and `$$` escaping.
/// - Other values containing `$`, whitespace, `#`, `"`, or `\` use single quotes (100% literal).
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
        if val.contains('\'') {
            out.push('"');
            for ch in val.chars() {
                match ch {
                    '\\' | '"' => {
                        out.push('\\');
                        out.push(ch);
                    }
                    '$' => out.push_str("$$"),
                    _ => out.push(ch),
                }
            }
            out.push('"');
        } else if val
            .chars()
            .any(|c| c.is_whitespace() || matches!(c, '#' | '"' | '\\' | '$'))
        {
            out.push('\'');
            out.push_str(val);
            out.push('\'');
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

pub(crate) fn collect_scrub_literals(
    map: &BTreeMap<String, Zeroizing<String>>,
) -> Vec<Zeroizing<String>> {
    let mut vals: Vec<Zeroizing<String>> = map
        .values()
        .filter(|v| v.len() >= MIN_SCRUB_LITERAL_LEN)
        .map(|v| v.as_str().to_owned())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .map(Zeroizing::new)
        .collect();
    vals.sort_by_key(|s| std::cmp::Reverse(s.len()));
    vals
}

pub(crate) fn append_registry_scrub_literals(
    literals: &mut Vec<Zeroizing<String>>,
    registries: &[EphemeralRegistryAuth],
) {
    let mut added = false;
    for reg in registries {
        let sec = reg.secret.as_str();
        if sec.len() >= MIN_SCRUB_LITERAL_LEN && !literals.iter().any(|l| l.as_str() == sec) {
            literals.push(Zeroizing::new(sec.to_owned()));
            added = true;
        }
    }
    if added {
        literals.sort_by_key(|s| std::cmp::Reverse(s.len()));
    }
}

pub(crate) fn scrub_compose_text(raw: &str, literals: &[Zeroizing<String>]) -> String {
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
    literals: &[Zeroizing<String>],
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
        s.state = scrub_compose_text(&s.state, literals);
        s.status = scrub_compose_text(&s.status, literals);
        s.health = s.health.as_deref().map(|h| scrub_compose_text(h, literals));
        s.ports = s
            .ports
            .iter()
            .map(|p| scrub_compose_text(p, literals))
            .collect();
    }
    res
}

/// Decrypts an encrypted `.env` blob strictly outside any SQL transaction with stack-bound AAD.
pub(crate) async fn decrypt_env_outside_tx(
    state: &AppState,
    workspace_id: WorkspaceId,
    node_id: NodeId,
    stack_name: &str,
    env_enc: &[u8],
) -> Result<Zeroizing<String>, AppError> {
    let aad = compose_env_aad(node_id, stack_name);
    let raw = state.crypto.decrypt(workspace_id, &aad, env_enc).await?;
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
    node_id: NodeId,
    stack_name: &str,
    env_enc: Option<&[u8]>,
) -> Result<(Option<SecretString>, Vec<Zeroizing<String>>), AppError> {
    let Some(blob) = env_enc else {
        return Ok((None, Vec::new()));
    };
    let plain = decrypt_env_outside_tx(state, workspace_id, node_id, stack_name, blob).await?;
    let literals = collect_scrub_literals(&parse_dotenv_map(&plain));
    Ok((
        Some(SecretString::from(plain.as_str().to_owned())),
        literals,
    ))
}

pub(crate) struct ResolveComposeEnvArgs<'a> {
    pub ws_id: WorkspaceId,
    pub node_id: NodeId,
    pub stack_name: &'a str,
    pub mode: ComposeEnvUpdateMode,
    pub entries: &'a [ComposeEnvEntryInput],
    pub existing: Option<(Option<Vec<u8>>, i16, Vec<String>)>,
    pub need_plain: bool,
}

/// Applies `keep` | `replace` (with partial preservation for `value: None`) | `clear` strictly outside SQL TX.
pub(crate) async fn resolve_compose_env_outside_tx(
    state: &AppState,
    args: ResolveComposeEnvArgs<'_>,
) -> Result<ResolvedComposeEnv, AppError> {
    let (cur_enc, cur_ver, cur_keys) = args.existing.unwrap_or((None, 1, Vec::new()));
    match args.mode {
        ComposeEnvUpdateMode::Keep => {
            if !args.entries.is_empty() {
                return Err(AppError::new(
                    ErrorCode::InvalidInput,
                    "env_entries must be empty when env_mode is 'keep'",
                ));
            }
            let (plaintext_dotenv, scrub_literals) = if args.need_plain {
                decrypt_optional_env_with_literals(
                    state,
                    args.ws_id,
                    args.node_id,
                    args.stack_name,
                    cur_enc.as_deref(),
                )
                .await?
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
            if !args.entries.is_empty() {
                return Err(AppError::new(
                    ErrorCode::InvalidInput,
                    "env_entries must be empty when env_mode is 'clear'",
                ));
            }
            Ok(ResolvedComposeEnv::empty())
        }
        ComposeEnvUpdateMode::Replace => {
            if args.entries.len() > MAX_COMPOSE_ENV_ENTRIES {
                return Err(AppError::new(
                    ErrorCode::InvalidInput,
                    format!("compose env_entries exceeds max {MAX_COMPOSE_ENV_ENTRIES}"),
                ));
            }
            if args.entries.is_empty() {
                return Ok(ResolvedComposeEnv::empty());
            }
            let existing_map = if args.entries.iter().any(|e| e.value.is_none())
                && let Some(blob) = cur_enc.as_deref()
            {
                parse_dotenv_map(
                    &decrypt_env_outside_tx(state, args.ws_id, args.node_id, args.stack_name, blob)
                        .await?,
                )
            } else {
                BTreeMap::new()
            };
            let mut merged = BTreeMap::new();
            for entry in args.entries {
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
            let aad = compose_env_aad(args.node_id, args.stack_name);
            let sealed = state
                .crypto
                .encrypt(args.ws_id, &aad, rendered.as_bytes())
                .await?;
            Ok(ResolvedComposeEnv {
                env_enc: Some(sealed.ciphertext),
                env_key_version: sealed.key_version,
                env_keys,
                plaintext_dotenv: args
                    .need_plain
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
    use common::{ComposeActionKind, ComposeDeployStatus, ComposeServiceStatus};

    #[test]
    fn dotenv_dollar_quoting_aad_and_scrubbing_roundtrip() {
        let mut map = BTreeMap::new();
        map.insert(
            "APP_ENV".to_owned(),
            Zeroizing::new("production".to_owned()),
        );
        let dollar_val = format!("{}${{HOME}}/$VAR#1 \"q\"", concat!("sec_", "m3_"));
        let mixed_val = format!("{}it's $100 \"ok\" \\", concat!("mix_", "m3_"));
        map.insert("API_SECRET".to_owned(), Zeroizing::new(dollar_val.clone()));
        map.insert("MIXED_SECRET".to_owned(), Zeroizing::new(mixed_val.clone()));

        let rendered = render_dotenv_map(&map).unwrap();
        assert!(rendered.contains(&format!("API_SECRET='{dollar_val}'")));
        assert!(rendered.contains("$$100"));

        let reparsed = parse_dotenv_map(&rendered);
        assert_eq!(
            reparsed.get("APP_ENV").map(|v| v.as_str()),
            Some("production")
        );
        assert_eq!(
            reparsed.get("API_SECRET").map(|v| v.as_str()),
            Some(dollar_val.as_str())
        );
        assert_eq!(
            reparsed.get("MIXED_SECRET").map(|v| v.as_str()),
            Some(mixed_val.as_str())
        );

        let mut lits = collect_scrub_literals(&reparsed);
        let reg_sec = format!("{}{}", concat!("reg_", "tok_"), "987654321");
        append_registry_scrub_literals(
            &mut lits,
            &[EphemeralRegistryAuth {
                server_address: "ghcr.io".to_owned(),
                username: Some("ci".to_owned()),
                secret: Zeroizing::new(reg_sec.clone()),
                tls_verify: true,
            }],
        );
        let res = scrub_action_result(
            ComposeStackActionResult {
                stack_name: "demo".to_owned(),
                action: ComposeActionKind::Ps,
                status: ComposeDeployStatus::Succeeded,
                exit_code: 0,
                output: format!("out {dollar_val} {reg_sec}"),
                truncated: false,
                services: vec![ComposeServiceStatus {
                    service: "web".to_owned(),
                    container_name: "demo-web-1".to_owned(),
                    container_id: None,
                    image: "nginx:1.27".to_owned(),
                    state: format!("running {reg_sec}"),
                    status: "Up".to_owned(),
                    ports: Vec::new(),
                    health: Some(format!("unhealthy {dollar_val}")),
                }],
                compose_sha256: None,
                duration_ms: 5,
            },
            &lits,
        );
        assert!(!res.output.contains(&dollar_val) && !res.output.contains(&reg_sec));
        assert!(!res.services[0].state.contains(&reg_sec));
        assert!(
            !res.services[0]
                .health
                .as_deref()
                .unwrap()
                .contains(&dollar_val)
        );
        let nid = NodeId::new_v4();
        assert_eq!(
            compose_env_aad(nid, "app"),
            format!("docker_stack_env:{nid}:app")
        );
        assert!(validate_dotenv_key("DB_PASS_1").is_ok() && validate_dotenv_key("1BAD").is_err());
    }
}
