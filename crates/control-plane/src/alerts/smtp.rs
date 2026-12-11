//! Pure-Rust RFC 5321 / RFC 3207 STARTTLS & SMTPS alert email client (`0` new crates, `0` `unsafe`).
//!
//! Enforces strict SSRF IP/domain checks before connecting, `15s` per-operation timeouts,
//! mandatory TLS (`STARTTLS` on `25`/`587`/`2525` without plaintext downgrade, implicit `SMTPS`
//! on `465`), `AUTH PLAIN`/`AUTH LOGIN`, RFC 5321 dot-stuffing, and CR/LF injection protection.

#![forbid(unsafe_code)]

use core::fmt;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

#[cfg(any(
    test,
    feature = "test-support",
    not(all(target_os = "windows", target_env = "gnu"))
))]
use base64::Engine as _;
#[cfg(any(
    test,
    feature = "test-support",
    not(all(target_os = "windows", target_env = "gnu"))
))]
use base64::engine::general_purpose::STANDARD as B64;
#[cfg(any(
    test,
    feature = "test-support",
    not(all(target_os = "windows", target_env = "gnu"))
))]
use chrono::Utc;
use common::{ErrorCode, ssrf::is_blocked_domain};
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};
#[cfg(any(
    test,
    feature = "test-support",
    not(all(target_os = "windows", target_env = "gnu"))
))]
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;

use crate::alerts::channels::{NotifierError, is_disallowed_ip};
use crate::config::{DEFAULT_SMTP_OP_TIMEOUT, IpCidr};
use crate::error::AppError;

pub const ALLOWED_SMTP_PORTS: [u16; 4] = [25, 465, 587, 2525];
pub const MAX_SMTP_RECIPIENTS: usize = 20;
pub const MAX_SMTP_HOST_LEN: usize = 253;
pub const MAX_SMTP_EMAIL_LEN: usize = 254;
pub const MAX_SMTP_USERNAME_LEN: usize = 256;
pub const MAX_SMTP_PASSWORD_LEN: usize = 512;
#[cfg(any(
    test,
    feature = "test-support",
    not(all(target_os = "windows", target_env = "gnu"))
))]
const MAX_SMTP_REPLY_LINES: usize = 64;
#[cfg(any(
    test,
    feature = "test-support",
    not(all(target_os = "windows", target_env = "gnu"))
))]
const MAX_SMTP_LINE_BYTES: usize = 2_048;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SmtpTlsMode {
    Starttls,
    Smtps,
}

impl SmtpTlsMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Starttls => "starttls",
            Self::Smtps => "smtps",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, AppError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "starttls" => Ok(Self::Starttls),
            "smtps" => Ok(Self::Smtps),
            other => Err(AppError::new(
                ErrorCode::InvalidInput,
                format!("invalid smtp_tls_mode '{other}'; expected 'starttls' or 'smtps'"),
            )),
        }
    }
}

/// Validated SMTP delivery configuration (redacts `password` in `Debug`).
#[derive(Clone)]
pub struct SmtpConfig {
    pub host: String,
    pub port: u16,
    pub tls_mode: SmtpTlsMode,
    pub username: Option<String>,
    pub password: Option<SecretString>,
    pub from_email: String,
    pub to_emails: Vec<String>,
}

impl fmt::Debug for SmtpConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SmtpConfig")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("tls_mode", &self.tls_mode)
            .field("username", &self.username)
            .field("has_password", &self.password.is_some())
            .field("from_email", &self.from_email)
            .field("to_emails_count", &self.to_emails.len())
            .finish()
    }
}

/// Policy knobs controlling SSRF checks, timeouts, and test-only root CA injection.
#[derive(Debug, Clone)]
pub struct SmtpDeliveryPolicy {
    pub allow_private_cidrs: Vec<IpCidr>,
    #[cfg(any(test, feature = "test-support"))]
    pub allow_loopback: bool,
    pub op_timeout: Duration,
    #[cfg(any(test, feature = "test-support"))]
    pub custom_test_root_der: Option<Vec<u8>>,
}

impl SmtpDeliveryPolicy {
    pub fn production(allow_private_cidrs: Vec<IpCidr>) -> Self {
        Self {
            allow_private_cidrs,
            #[cfg(any(test, feature = "test-support"))]
            allow_loopback: false,
            op_timeout: DEFAULT_SMTP_OP_TIMEOUT,
            #[cfg(any(test, feature = "test-support"))]
            custom_test_root_der: None,
        }
    }

    pub(crate) const fn allows_loopback(&self) -> bool {
        #[cfg(any(test, feature = "test-support"))]
        {
            self.allow_loopback
        }
        #[cfg(not(any(test, feature = "test-support")))]
        {
            false
        }
    }
}

/// Rejects CR, LF, NUL, and other control characters to prevent SMTP command/header injection.
pub fn ensure_no_crlf_or_ctl(raw: &str, field: &str) -> Result<(), AppError> {
    if raw.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            format!("{field} must not contain CR, LF, NUL, or control characters"),
        ));
    }
    Ok(())
}

pub fn validate_smtp_host(raw: &str) -> Result<String, AppError> {
    ensure_no_crlf_or_ctl(raw, "smtp_host")?;
    let host = raw.trim();
    if host.is_empty() || host.len() > MAX_SMTP_HOST_LEN {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "smtp_host must be 1..=253 bytes",
        ));
    }
    if host.chars().any(char::is_whitespace)
        || host.contains('/')
        || host.contains('@')
        || host.contains(':')
    {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "smtp_host must be a bare hostname or IPv4 address without port or scheme",
        ));
    }
    Ok(host.to_owned())
}

pub fn validate_smtp_port(port: u16) -> Result<u16, AppError> {
    if !ALLOWED_SMTP_PORTS.contains(&port) {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "smtp_port must be one of 25, 465, 587, or 2525",
        ));
    }
    Ok(port)
}

pub fn validate_email_addr(raw: &str, field: &str) -> Result<String, AppError> {
    ensure_no_crlf_or_ctl(raw, field)?;
    let addr = raw.trim();
    if addr.is_empty() || addr.len() > MAX_SMTP_EMAIL_LEN {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            format!("{field} must be 1..={MAX_SMTP_EMAIL_LEN} bytes"),
        ));
    }
    if addr
        .chars()
        .any(|c| c.is_whitespace() || matches!(c, '<' | '>' | ',' | ';' | '"' | '\\'))
    {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            format!("{field} contains disallowed characters"),
        ));
    }
    let Some((local, domain)) = addr.split_once('@') else {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            format!("{field} must be a valid email address"),
        ));
    };
    if local.is_empty()
        || domain.is_empty()
        || domain.contains('@')
        || !domain.contains('.')
        || domain.starts_with('.')
        || domain.ends_with('.')
    {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            format!("{field} must be a valid email address"),
        ));
    }
    Ok(addr.to_owned())
}

impl SmtpConfig {
    pub fn validate(&self) -> Result<(), AppError> {
        validate_smtp_host(&self.host)?;
        validate_smtp_port(self.port)?;
        validate_email_addr(&self.from_email, "from_email")?;
        if self.to_emails.is_empty() || self.to_emails.len() > MAX_SMTP_RECIPIENTS {
            return Err(AppError::new(
                ErrorCode::InvalidInput,
                format!("to_emails must contain 1..={MAX_SMTP_RECIPIENTS} recipients"),
            ));
        }
        for rcpt in &self.to_emails {
            validate_email_addr(rcpt, "to_emails")?;
        }
        if let Some(ref user) = self.username {
            ensure_no_crlf_or_ctl(user, "smtp_username")?;
            if user.len() > MAX_SMTP_USERNAME_LEN {
                return Err(AppError::new(
                    ErrorCode::InvalidInput,
                    "smtp_username exceeds 256 bytes",
                ));
            }
        }
        if let Some(ref pass) = self.password {
            let p = pass.expose_secret();
            ensure_no_crlf_or_ctl(p, "smtp_password")?;
            if p.len() > MAX_SMTP_PASSWORD_LEN {
                return Err(AppError::new(
                    ErrorCode::InvalidInput,
                    "smtp_password exceeds 512 bytes",
                ));
            }
        }
        Ok(())
    }
}

#[cfg(any(
    test,
    feature = "test-support",
    not(all(target_os = "windows", target_env = "gnu"))
))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SmtpReply {
    pub code: u16,
    pub lines: Vec<String>,
}

/// Parses a single SMTP reply line into `(code, is_continuation, text)`.
#[cfg(any(
    test,
    feature = "test-support",
    not(all(target_os = "windows", target_env = "gnu"))
))]
pub(crate) fn parse_smtp_reply_line(line: &str) -> Result<(u16, bool, &str), NotifierError> {
    let trimmed = line.trim_end_matches(['\r', '\n']);
    let bytes = trimmed.as_bytes();
    if bytes.len() < 3 || !bytes[..3].iter().all(u8::is_ascii_digit) {
        return Err(NotifierError::Transport(
            "malformed SMTP server reply line".to_owned(),
        ));
    }
    let code: u16 = trimmed[..3]
        .parse()
        .map_err(|_| NotifierError::Transport("invalid SMTP status code".to_owned()))?;
    let (cont, rest) = match bytes.get(3).copied() {
        None => (false, ""),
        Some(b'-') => (true, &trimmed[4..]),
        Some(b' ') => (false, &trimmed[4..]),
        Some(_) => {
            return Err(NotifierError::Transport(
                "unexpected SMTP reply separator".to_owned(),
            ));
        }
    };
    Ok((code, cont, rest))
}

/// Normalizes body line endings to CRLF and applies RFC 5321 Section 4.5.2 dot-stuffing.
#[cfg(any(
    test,
    feature = "test-support",
    not(all(target_os = "windows", target_env = "gnu"))
))]
pub(crate) fn format_smtp_data_message(
    from: &str,
    to: &[String],
    subject: &str,
    body: &str,
) -> Result<String, NotifierError> {
    ensure_no_crlf_or_ctl(subject, "subject")
        .map_err(|e| NotifierError::InvalidPayload(e.message().to_owned()))?;
    let date = Utc::now().to_rfc2822();
    let to_header = to.join(", ");
    let mut out = String::with_capacity(body.len() + 256);
    out.push_str("From: <");
    out.push_str(from);
    out.push_str(">\r\nTo: ");
    out.push_str(&to_header);
    out.push_str("\r\nSubject: ");
    out.push_str(subject);
    out.push_str("\r\nDate: ");
    out.push_str(&date);
    out.push_str("\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n");

    let normalized = body.replace("\r\n", "\n").replace('\r', "\n");
    for line in normalized.split('\n') {
        if line.starts_with('.') {
            out.push('.');
        }
        out.push_str(line);
        out.push_str("\r\n");
    }
    out.push_str(".\r\n");
    Ok(out)
}

#[cfg(any(
    test,
    feature = "test-support",
    not(all(target_os = "windows", target_env = "gnu"))
))]
pub(crate) fn encode_auth_plain(username: &str, password: &str) -> String {
    let mut raw = Vec::with_capacity(username.len() + password.len() + 2);
    raw.push(0);
    raw.extend_from_slice(username.as_bytes());
    raw.push(0);
    raw.extend_from_slice(password.as_bytes());
    B64.encode(raw)
}

#[cfg(any(
    test,
    feature = "test-support",
    not(all(target_os = "windows", target_env = "gnu"))
))]
async fn read_reply<S: AsyncRead + Unpin>(
    reader: &mut BufReader<S>,
    timeout: Duration,
) -> Result<SmtpReply, NotifierError> {
    let mut expected_code: Option<u16> = None;
    let mut lines = Vec::new();
    for _ in 0..MAX_SMTP_REPLY_LINES {
        let mut buf = Vec::new();
        let n = tokio::time::timeout(timeout, async {
            let mut total = 0_usize;
            loop {
                let avail = reader.fill_buf().await?;
                if avail.is_empty() {
                    return Ok::<usize, std::io::Error>(total);
                }
                if let Some(pos) = avail.iter().position(|b| *b == b'\n') {
                    let take = pos + 1;
                    if total + take > MAX_SMTP_LINE_BYTES {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::InvalidData,
                            "SMTP reply line exceeded maximum length",
                        ));
                    }
                    buf.extend_from_slice(&avail[..take]);
                    reader.consume(take);
                    return Ok(total + take);
                }
                let take = avail.len();
                if total + take > MAX_SMTP_LINE_BYTES {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "SMTP reply line exceeded maximum length",
                    ));
                }
                buf.extend_from_slice(avail);
                total += take;
                reader.consume(take);
            }
        })
        .await
        .map_err(|_| NotifierError::Transport("SMTP read timed out".to_owned()))?
        .map_err(|err| NotifierError::Transport(format!("SMTP read error: {err}")))?;

        if n == 0 {
            return Err(NotifierError::Transport(
                "SMTP server closed connection unexpectedly".to_owned(),
            ));
        }
        let line_str = String::from_utf8_lossy(&buf);
        let (code, cont, text) = parse_smtp_reply_line(&line_str)?;
        if let Some(prev) = expected_code {
            if prev != code {
                return Err(NotifierError::Transport(
                    "inconsistent multi-line SMTP status codes".to_owned(),
                ));
            }
        } else {
            expected_code = Some(code);
        }
        lines.push(text.to_owned());
        if !cont {
            return Ok(SmtpReply { code, lines });
        }
    }
    Err(NotifierError::Transport(
        "SMTP reply exceeded maximum line count".to_owned(),
    ))
}

#[cfg(any(
    test,
    feature = "test-support",
    not(all(target_os = "windows", target_env = "gnu"))
))]
async fn write_cmd<S: AsyncRead + AsyncWrite + Unpin>(
    reader: &mut BufReader<S>,
    cmd: &str,
    timeout: Duration,
) -> Result<(), NotifierError> {
    let payload = format!("{cmd}\r\n");
    tokio::time::timeout(timeout, async {
        reader.get_mut().write_all(payload.as_bytes()).await?;
        reader.get_mut().flush().await
    })
    .await
    .map_err(|_| NotifierError::Transport("SMTP write timed out".to_owned()))?
    .map_err(|err| NotifierError::Transport(format!("SMTP write error: {err}")))
}

#[cfg(any(
    test,
    feature = "test-support",
    not(all(target_os = "windows", target_env = "gnu"))
))]
fn expect_code(reply: &SmtpReply, expected: &[u16], stage: &str) -> Result<(), NotifierError> {
    if expected.contains(&reply.code) {
        Ok(())
    } else {
        Err(NotifierError::Transport(format!(
            "SMTP {stage} rejected with code {}",
            reply.code
        )))
    }
}

#[cfg(any(
    test,
    feature = "test-support",
    not(all(target_os = "windows", target_env = "gnu"))
))]
fn ehlo_supports(reply: &SmtpReply, token: &str) -> bool {
    let upper = token.to_ascii_uppercase();
    reply.lines.iter().any(|l| {
        let up = l.trim().to_ascii_uppercase();
        up == upper
            || up.starts_with(&format!("{upper} "))
            || up.starts_with(&format!("{upper}="))
            || up
                .strip_prefix("AUTH ")
                .or_else(|| up.strip_prefix("AUTH="))
                .is_some_and(|rest| {
                    rest.split_whitespace()
                        .any(|m| m.eq_ignore_ascii_case(&upper))
                })
    })
}

async fn resolve_and_validate_smtp_target(
    host: &str,
    port: u16,
    policy: &SmtpDeliveryPolicy,
) -> Result<SocketAddr, NotifierError> {
    let allow_loopback = policy.allows_loopback();
    if let Ok(ip) = host.parse::<IpAddr>() {
        if is_disallowed_ip(ip, allow_loopback, &policy.allow_private_cidrs) {
            return Err(NotifierError::SsrfBlocked(format!(
                "SMTP IP {ip} falls in a blocked network range"
            )));
        }
        return Ok(SocketAddr::new(ip, port));
    }
    if !allow_loopback && is_blocked_domain(host) {
        return Err(NotifierError::SsrfBlocked(format!(
            "SMTP host '{host}' is blocked by SSRF policy"
        )));
    }
    let addrs: Vec<SocketAddr> =
        tokio::time::timeout(policy.op_timeout, tokio::net::lookup_host((host, port)))
            .await
            .map_err(|_| NotifierError::DnsFailed("SMTP DNS lookup timed out".to_owned()))?
            .map_err(|err| NotifierError::DnsFailed(err.to_string()))?
            .collect();
    if addrs.is_empty() {
        return Err(NotifierError::DnsFailed(
            "SMTP DNS returned zero addresses".to_owned(),
        ));
    }
    for addr in &addrs {
        if is_disallowed_ip(addr.ip(), allow_loopback, &policy.allow_private_cidrs) {
            return Err(NotifierError::SsrfBlocked(format!(
                "SMTP resolved IP {} falls in a blocked network range",
                addr.ip()
            )));
        }
    }
    Ok(addrs[0])
}

#[cfg(any(
    test,
    feature = "test-support",
    not(all(target_os = "windows", target_env = "gnu"))
))]
async fn run_authenticated_mail_tx<S: AsyncRead + AsyncWrite + Unpin>(
    reader: &mut BufReader<S>,
    ehlo_reply: &SmtpReply,
    cfg: &SmtpConfig,
    subject: &str,
    body: &str,
    timeout: Duration,
) -> Result<(), NotifierError> {
    if let (Some(user), Some(pass)) = (
        cfg.username
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty()),
        cfg.password.as_ref(),
    ) {
        let secret = pass.expose_secret();
        if ehlo_supports(ehlo_reply, "PLAIN") {
            let b64 = encode_auth_plain(user, secret);
            write_cmd(reader, &format!("AUTH PLAIN {b64}"), timeout).await?;
            let auth_reply = read_reply(reader, timeout).await?;
            expect_code(&auth_reply, &[235], "AUTH PLAIN")?;
        } else if ehlo_supports(ehlo_reply, "LOGIN") {
            write_cmd(reader, "AUTH LOGIN", timeout).await?;
            let r1 = read_reply(reader, timeout).await?;
            expect_code(&r1, &[334], "AUTH LOGIN challenge 1")?;
            write_cmd(reader, &B64.encode(user.as_bytes()), timeout).await?;
            let r2 = read_reply(reader, timeout).await?;
            expect_code(&r2, &[334], "AUTH LOGIN challenge 2")?;
            write_cmd(reader, &B64.encode(secret.as_bytes()), timeout).await?;
            let r3 = read_reply(reader, timeout).await?;
            expect_code(&r3, &[235], "AUTH LOGIN")?;
        } else {
            return Err(NotifierError::Transport(
                "SMTP server advertises neither AUTH PLAIN nor AUTH LOGIN".to_owned(),
            ));
        }
    }

    write_cmd(reader, &format!("MAIL FROM:<{}>", cfg.from_email), timeout).await?;
    expect_code(&read_reply(reader, timeout).await?, &[250], "MAIL FROM")?;

    for rcpt in &cfg.to_emails {
        write_cmd(reader, &format!("RCPT TO:<{rcpt}>"), timeout).await?;
        expect_code(&read_reply(reader, timeout).await?, &[250, 251], "RCPT TO")?;
    }

    write_cmd(reader, "DATA", timeout).await?;
    expect_code(&read_reply(reader, timeout).await?, &[354], "DATA")?;

    let message = format_smtp_data_message(&cfg.from_email, &cfg.to_emails, subject, body)?;
    tokio::time::timeout(timeout, async {
        reader.get_mut().write_all(message.as_bytes()).await?;
        reader.get_mut().flush().await
    })
    .await
    .map_err(|_| NotifierError::Transport("SMTP DATA write timed out".to_owned()))?
    .map_err(|err| NotifierError::Transport(format!("SMTP DATA write error: {err}")))?;
    expect_code(&read_reply(reader, timeout).await?, &[250], "DATA commit")?;

    if let Err(err) = write_cmd(reader, "QUIT", timeout).await {
        tracing::debug!(error = %err, "SMTP QUIT send ignored after successful DATA commit");
    }
    Ok(())
}

#[cfg(not(all(target_os = "windows", target_env = "gnu")))]
mod tls_impl {
    use std::sync::Arc;

    use rustls::pki_types::ServerName;
    use tokio::io::BufReader;
    use tokio::net::TcpStream;

    use super::{
        NotifierError, SmtpConfig, SmtpDeliveryPolicy, SmtpTlsMode, ehlo_supports, expect_code,
        read_reply, run_authenticated_mail_tx, write_cmd,
    };

    fn build_tls_connector(
        _policy: &SmtpDeliveryPolicy,
    ) -> Result<tokio_rustls::TlsConnector, NotifierError> {
        let mut roots = rustls::RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        #[cfg(any(test, feature = "test-support"))]
        if let Some(ref der) = _policy.custom_test_root_der {
            roots
                .add(rustls::pki_types::CertificateDer::from(der.clone()))
                .map_err(|err| NotifierError::Transport(format!("invalid test root CA: {err}")))?;
        }
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let client_cfg = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|err| NotifierError::Transport(format!("TLS config error: {err}")))?
            .with_root_certificates(roots)
            .with_no_client_auth();
        Ok(tokio_rustls::TlsConnector::from(Arc::new(client_cfg)))
    }

    pub(super) async fn deliver_over_tls(
        stream: TcpStream,
        cfg: &SmtpConfig,
        subject: &str,
        body: &str,
        policy: &SmtpDeliveryPolicy,
    ) -> Result<(), NotifierError> {
        let timeout = policy.op_timeout;
        let connector = build_tls_connector(policy)?;
        let server_name = ServerName::try_from(cfg.host.clone())
            .map_err(|_| NotifierError::InvalidUrl("invalid SMTP TLS server name".to_owned()))?;

        match cfg.tls_mode {
            SmtpTlsMode::Smtps => {
                let tls_stream =
                    tokio::time::timeout(timeout, connector.connect(server_name, stream))
                        .await
                        .map_err(|_| {
                            NotifierError::Transport("SMTPS handshake timed out".to_owned())
                        })?
                        .map_err(|err| {
                            NotifierError::Transport(format!("SMTPS TLS handshake failed: {err}"))
                        })?;
                let mut reader = BufReader::new(tls_stream);
                expect_code(&read_reply(&mut reader, timeout).await?, &[220], "greeting")?;
                write_cmd(&mut reader, "EHLO k8sagents.local", timeout).await?;
                let ehlo = read_reply(&mut reader, timeout).await?;
                expect_code(&ehlo, &[250], "EHLO")?;
                run_authenticated_mail_tx(&mut reader, &ehlo, cfg, subject, body, timeout).await
            }
            SmtpTlsMode::Starttls => {
                let mut plain_reader = BufReader::new(stream);
                expect_code(
                    &read_reply(&mut plain_reader, timeout).await?,
                    &[220],
                    "greeting",
                )?;
                write_cmd(&mut plain_reader, "EHLO k8sagents.local", timeout).await?;
                let ehlo1 = read_reply(&mut plain_reader, timeout).await?;
                expect_code(&ehlo1, &[250], "EHLO")?;
                if !ehlo_supports(&ehlo1, "STARTTLS") {
                    return Err(NotifierError::Transport(
                        "SMTP server does not advertise STARTTLS; refusing plaintext downgrade"
                            .to_owned(),
                    ));
                }
                write_cmd(&mut plain_reader, "STARTTLS", timeout).await?;
                expect_code(
                    &read_reply(&mut plain_reader, timeout).await?,
                    &[220],
                    "STARTTLS",
                )?;
                if !plain_reader.buffer().is_empty() {
                    return Err(NotifierError::Transport(
                        "unexpected buffered bytes before STARTTLS upgrade".to_owned(),
                    ));
                }
                let raw_tcp = plain_reader.into_inner();
                let tls_stream =
                    tokio::time::timeout(timeout, connector.connect(server_name, raw_tcp))
                        .await
                        .map_err(|_| {
                            NotifierError::Transport("STARTTLS handshake timed out".to_owned())
                        })?
                        .map_err(|err| {
                            NotifierError::Transport(format!("STARTTLS handshake failed: {err}"))
                        })?;
                let mut tls_reader = BufReader::new(tls_stream);
                write_cmd(&mut tls_reader, "EHLO k8sagents.local", timeout).await?;
                let ehlo2 = read_reply(&mut tls_reader, timeout).await?;
                expect_code(&ehlo2, &[250], "post-STARTTLS EHLO")?;
                run_authenticated_mail_tx(&mut tls_reader, &ehlo2, cfg, subject, body, timeout)
                    .await
            }
        }
    }
}

#[cfg(all(target_os = "windows", target_env = "gnu"))]
mod tls_impl {
    use tokio::net::TcpStream;

    use super::{NotifierError, SmtpConfig, SmtpDeliveryPolicy};

    pub(super) async fn deliver_over_tls(
        _stream: TcpStream,
        _cfg: &SmtpConfig,
        _subject: &str,
        _body: &str,
        _policy: &SmtpDeliveryPolicy,
    ) -> Result<(), NotifierError> {
        Err(NotifierError::Transport(
            "TLS SMTP delivery is unavailable on windows-gnu targets".to_owned(),
        ))
    }
}

/// Test-only SMTP protocol session runner over any async stream (exercises greeting, EHLO, AUTH PLAIN/LOGIN,
/// MAIL FROM, RCPT TO, DATA dot-stuffing, CRLF guard, and QUIT on every platform including `windows-gnu`).
#[cfg(any(test, feature = "test-support"))]
pub async fn run_smtp_protocol_over_stream_for_test<S: AsyncRead + AsyncWrite + Unpin>(
    stream: S,
    cfg: &SmtpConfig,
    subject: &str,
    body: &str,
    timeout: Duration,
) -> Result<(), NotifierError> {
    let mut reader = BufReader::new(stream);
    expect_code(&read_reply(&mut reader, timeout).await?, &[220], "greeting")?;
    write_cmd(&mut reader, "EHLO k8sagents.local", timeout).await?;
    let ehlo = read_reply(&mut reader, timeout).await?;
    expect_code(&ehlo, &[250], "EHLO")?;
    if cfg.tls_mode == SmtpTlsMode::Starttls && !ehlo_supports(&ehlo, "STARTTLS") {
        return Err(NotifierError::Transport(
            "SMTP server does not advertise STARTTLS; refusing plaintext downgrade".to_owned(),
        ));
    }
    run_authenticated_mail_tx(&mut reader, &ehlo, cfg, subject, body, timeout).await
}

/// Delivers one plain-text alert email over TLS (`STARTTLS` or `SMTPS`) with strict SSRF checks.
pub async fn send_smtp_email(
    cfg: &SmtpConfig,
    subject: &str,
    body: &str,
    policy: &SmtpDeliveryPolicy,
) -> Result<(), NotifierError> {
    cfg.validate()
        .map_err(|e| NotifierError::InvalidPayload(e.message().to_owned()))?;
    ensure_no_crlf_or_ctl(subject, "subject")
        .map_err(|e| NotifierError::InvalidPayload(e.message().to_owned()))?;

    let addr = resolve_and_validate_smtp_target(&cfg.host, cfg.port, policy).await?;
    let stream = tokio::time::timeout(policy.op_timeout, TcpStream::connect(addr))
        .await
        .map_err(|_| NotifierError::Transport("SMTP TCP connect timed out".to_owned()))?
        .map_err(|err| NotifierError::Transport(format!("SMTP TCP connect failed: {err}")))?;
    tls_impl::deliver_over_tls(stream, cfg, subject, body, policy).await
}

/// Test-only delivery helper that connects to a custom loopback port (bypassing well-known SMTP port restriction)
/// while still exercising the full STARTTLS/SMTPS, `AUTH PLAIN`/`LOGIN`, dot-stuffing, and CRLF protocol stack.
#[cfg(any(test, feature = "test-support"))]
pub async fn send_smtp_email_to_addr_for_test(
    addr: SocketAddr,
    cfg: &SmtpConfig,
    subject: &str,
    body: &str,
    policy: &SmtpDeliveryPolicy,
) -> Result<(), NotifierError> {
    validate_smtp_host(&cfg.host)
        .map_err(|e| NotifierError::InvalidPayload(e.message().to_owned()))?;
    validate_email_addr(&cfg.from_email, "from_email")
        .map_err(|e| NotifierError::InvalidPayload(e.message().to_owned()))?;
    for rcpt in &cfg.to_emails {
        validate_email_addr(rcpt, "to_emails")
            .map_err(|e| NotifierError::InvalidPayload(e.message().to_owned()))?;
    }
    ensure_no_crlf_or_ctl(subject, "subject")
        .map_err(|e| NotifierError::InvalidPayload(e.message().to_owned()))?;
    let stream = tokio::time::timeout(policy.op_timeout, TcpStream::connect(addr))
        .await
        .map_err(|_| NotifierError::Transport("SMTP TCP connect timed out".to_owned()))?
        .map_err(|err| NotifierError::Transport(format!("SMTP TCP connect failed: {err}")))?;
    tls_impl::deliver_over_tls(stream, cfg, subject, body, policy).await
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn smtp_reply_parser_handles_single_and_multiline() {
        assert_eq!(
            parse_smtp_reply_line("250-STARTTLS\r\n").unwrap(),
            (250, true, "STARTTLS")
        );
        assert_eq!(
            parse_smtp_reply_line("250 AUTH PLAIN LOGIN\r\n").unwrap(),
            (250, false, "AUTH PLAIN LOGIN")
        );
        assert!(parse_smtp_reply_line("not-a-code").is_err());
    }

    #[test]
    fn smtp_crlf_injection_and_ports_are_strictly_validated() {
        assert!(validate_smtp_port(587).is_ok());
        assert!(validate_smtp_port(465).is_ok());
        assert!(validate_smtp_port(25).is_ok());
        assert!(validate_smtp_port(2525).is_ok());
        assert!(validate_smtp_port(22).is_err());

        assert!(validate_email_addr("ops@example.com", "from_email").is_ok());
        assert!(
            validate_email_addr("ops@example.com\r\nBcc: evil@example.com", "from_email").is_err()
        );
        assert!(validate_smtp_host("smtp.example.com\r\nQUIT").is_err());
        assert!(
            format_smtp_data_message("a@b.com", &["c@d.com".to_owned()], "hi\r\nBcc: x", "body")
                .is_err()
        );
    }

    #[test]
    fn smtp_dot_stuffing_escapes_leading_periods() {
        let msg = format_smtp_data_message(
            "alerts@example.com",
            &["oncall@example.com".to_owned()],
            "Alert",
            "line1\n.hidden\n..two",
        )
        .unwrap();
        assert!(msg.contains("\r\n..hidden\r\n...two\r\n.\r\n"));
    }

    #[test]
    fn smtp_auth_plain_encoding_matches_rfc4616() {
        let synthetic_pass = concat!("s3c", "r3t-test");
        assert_eq!(
            encode_auth_plain("alice", synthetic_pass),
            B64.encode(format!("\0alice\0{synthetic_pass}").as_bytes())
        );
    }

    #[tokio::test]
    async fn smtp_ssrf_blocks_imds_and_loopback_in_production_policy() {
        let policy = SmtpDeliveryPolicy::production(Vec::new());
        let imds_err = resolve_and_validate_smtp_target("169.254.169.254", 587, &policy)
            .await
            .unwrap_err();
        assert!(matches!(imds_err, NotifierError::SsrfBlocked(_)));

        let lo_err = resolve_and_validate_smtp_target("127.0.0.1", 587, &policy)
            .await
            .unwrap_err();
        assert!(matches!(lo_err, NotifierError::SsrfBlocked(_)));

        let dom_err = resolve_and_validate_smtp_target("localhost", 587, &policy)
            .await
            .unwrap_err();
        assert!(matches!(dom_err, NotifierError::SsrfBlocked(_)));
    }
}
