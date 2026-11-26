//! AWS credential chain and encryption backend configuration parsing for `control-plane`.

use core::fmt;
use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::PathBuf;

use anyhow::{Context, bail, ensure};
use secrecy::{ExposeSecret, SecretString};
use url::{Host, Url};
use zeroize::{Zeroize, Zeroizing};

use super::parsers;
use super::sections::MasterEncryptionKey;

const DEFAULT_ROLE_SESSION_NAME: &str = "k8sagents-control-plane";

/// Configured encryption backend (`CRYPTO_BACKEND`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CryptoBackend {
    #[default]
    MasterKey,
    Kms,
}

/// Envelope encryption configuration supporting rotated local keyrings and AWS KMS CMKs.
#[derive(Clone)]
pub struct CryptoConfig {
    pub backend: CryptoBackend,
    pub master_encryption_key: Option<MasterEncryptionKey>,
    pub keyring: BTreeMap<u16, MasterEncryptionKey>,
    pub active_key_version: u16,
    pub kms_key_id: Option<String>,
}

impl CryptoConfig {
    /// Looks up a configured local key by version (`1` resolves `master_encryption_key` first).
    pub fn local_key_for_version(&self, version: u16) -> Option<&MasterEncryptionKey> {
        if version == 1 {
            self.master_encryption_key
                .as_ref()
                .or_else(|| self.keyring.get(&1))
        } else {
            self.keyring.get(&version)
        }
    }
}

impl fmt::Debug for CryptoConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let versions: Vec<u16> = self.keyring.keys().copied().collect();
        f.debug_struct("CryptoConfig")
            .field("backend", &self.backend)
            .field(
                "has_master_encryption_key",
                &self.master_encryption_key.is_some(),
            )
            .field("keyring_versions", &versions)
            .field("active_key_version", &self.active_key_version)
            .field("kms_key_id", &self.kms_key_id)
            .finish()
    }
}

/// AWS credential chain & Secrets Manager configuration (no `std::env::var` outside `config/`).
#[derive(Clone)]
pub struct AwsEnvConfig {
    pub access_key_id: Option<String>,
    pub secret_access_key: Option<SecretString>,
    pub session_token: Option<SecretString>,
    pub web_identity_token_file: Option<PathBuf>,
    pub role_arn: Option<String>,
    pub role_session_name: String,
    pub container_credentials_full_uri: Option<String>,
    pub container_authorization_token_file: Option<PathBuf>,
    pub container_authorization_token: Option<SecretString>,
    pub container_credentials_relative_uri: Option<String>,
    pub ec2_metadata_disabled: bool,
    pub region: Option<String>,
    pub secrets_manager_secret_id: Option<String>,
    #[cfg(any(test, feature = "test-support"))]
    pub sts_endpoint_override: Option<String>,
    #[cfg(any(test, feature = "test-support"))]
    pub ecs_endpoint_override: Option<String>,
    #[cfg(any(test, feature = "test-support"))]
    pub imds_endpoint_override: Option<String>,
    #[cfg(any(test, feature = "test-support"))]
    pub kms_endpoint_override: Option<String>,
    #[cfg(any(test, feature = "test-support"))]
    pub secrets_manager_endpoint_override: Option<String>,
}

impl AwsEnvConfig {
    pub fn expose_secret_key(&self) -> Option<&str> {
        self.secret_access_key
            .as_ref()
            .map(ExposeSecret::expose_secret)
    }

    pub fn expose_session_token(&self) -> Option<&str> {
        self.session_token.as_ref().map(ExposeSecret::expose_secret)
    }

    pub fn expose_container_auth_token(&self) -> Option<&str> {
        self.container_authorization_token
            .as_ref()
            .map(ExposeSecret::expose_secret)
    }

    pub fn has_any_source(&self) -> bool {
        self.has_explicit_sources() || !self.ec2_metadata_disabled
    }

    pub fn has_explicit_sources(&self) -> bool {
        (self.access_key_id.is_some() && self.secret_access_key.is_some())
            || (self.web_identity_token_file.is_some() && self.role_arn.is_some())
            || self.container_credentials_full_uri.is_some()
            || self.container_credentials_relative_uri.is_some()
    }

    /// Returns an empty [`AwsEnvConfig`] with `ec2_metadata_disabled = true` (no implicit IMDS).
    pub fn empty_defaults() -> Self {
        Self {
            access_key_id: None,
            secret_access_key: None,
            session_token: None,
            web_identity_token_file: None,
            role_arn: None,
            role_session_name: DEFAULT_ROLE_SESSION_NAME.to_owned(),
            container_credentials_full_uri: None,
            container_authorization_token_file: None,
            container_authorization_token: None,
            container_credentials_relative_uri: None,
            ec2_metadata_disabled: true,
            region: None,
            secrets_manager_secret_id: None,
            #[cfg(any(test, feature = "test-support"))]
            sts_endpoint_override: None,
            #[cfg(any(test, feature = "test-support"))]
            ecs_endpoint_override: None,
            #[cfg(any(test, feature = "test-support"))]
            imds_endpoint_override: None,
            #[cfg(any(test, feature = "test-support"))]
            kms_endpoint_override: None,
            #[cfg(any(test, feature = "test-support"))]
            secrets_manager_endpoint_override: None,
        }
    }
}

impl fmt::Debug for AwsEnvConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AwsEnvConfig")
            .field("has_static_key", &self.access_key_id.is_some())
            .field("has_session_token", &self.session_token.is_some())
            .field("web_identity_token_file", &self.web_identity_token_file)
            .field("role_arn", &self.role_arn)
            .field("role_session_name", &self.role_session_name)
            .field(
                "container_credentials_full_uri",
                &self.container_credentials_full_uri,
            )
            .field(
                "container_authorization_token_file",
                &self.container_authorization_token_file,
            )
            .field(
                "has_container_auth_token",
                &self.container_authorization_token.is_some(),
            )
            .field(
                "container_credentials_relative_uri",
                &self.container_credentials_relative_uri,
            )
            .field("ec2_metadata_disabled", &self.ec2_metadata_disabled)
            .field("region", &self.region)
            .field("secrets_manager_secret_id", &self.secrets_manager_secret_id)
            .finish()
    }
}

/// Strictly validates an AWS IAM role ARN (`arn:(aws|aws-cn|aws-us-gov):iam::\d{12}:role/[\w+=,.@/-]+`).
pub fn validate_role_arn(raw: &str) -> Result<(), String> {
    let trimmed = raw.trim();
    if trimmed.len() > 2048 {
        return Err("AWS IAM role ARN exceeds 2048 characters".to_owned());
    }
    let mut parts = trimmed.splitn(6, ':');
    let (Some("arn"), Some(partition), Some("iam"), Some(""), Some(account), Some(resource)) = (
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
    ) else {
        return Err("invalid AWS IAM role ARN format".to_owned());
    };
    if !matches!(partition, "aws" | "aws-cn" | "aws-us-gov")
        || account.len() != 12
        || !account.bytes().all(|b| b.is_ascii_digit())
    {
        return Err("invalid AWS partition or 12-digit account ID in IAM role ARN".to_owned());
    }
    let Some(role_name) = resource.strip_prefix("role/") else {
        return Err("IAM role ARN must target ':role/<name>'".to_owned());
    };
    if role_name.is_empty()
        || role_name.starts_with('/')
        || role_name.ends_with('/')
        || role_name.contains("//")
        || !role_name.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(b, b'_' | b'+' | b'=' | b',' | b'.' | b'@' | b'/' | b'-')
        })
    {
        return Err("invalid role name characters in AWS IAM role ARN".to_owned());
    }
    Ok(())
}

/// Validates `AWS_CONTAINER_CREDENTIALS_FULL_URI` against SSRF, embedded userinfo, and IMDS hosts.
pub fn validate_pod_identity_uri(url: &Url) -> Result<(), String> {
    if !url.username().is_empty() || url.password().is_some() {
        return Err("container credentials URI must not contain embedded userinfo".to_owned());
    }
    if !matches!(url.scheme(), "https" | "http") {
        return Err(
            "container credentials URI must use https or approved loopback/link-local http"
                .to_owned(),
        );
    }
    match url.host() {
        Some(Host::Domain(domain)) => {
            if domain.eq_ignore_ascii_case("localhost") {
                Ok(())
            } else {
                Err(format!(
                    "container credentials URI host `{domain}` not permitted"
                ))
            }
        }
        Some(Host::Ipv4(v4)) => validate_pod_identity_ip(IpAddr::V4(v4)),
        Some(Host::Ipv6(v6)) => validate_pod_identity_ip(IpAddr::V6(v6)),
        None => Err("container credentials URI must contain a valid host".to_owned()),
    }
}

fn validate_pod_identity_ip(ip: IpAddr) -> Result<(), String> {
    const ECS_V4: Ipv4Addr = Ipv4Addr::new(169, 254, 170, 2);
    const EKS_V4: Ipv4Addr = Ipv4Addr::new(169, 254, 170, 23);
    const EKS_V6: Ipv6Addr = Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0023);

    let allowed = match ip {
        IpAddr::V4(v4) => v4.is_loopback() || v4 == ECS_V4 || v4 == EKS_V4,
        IpAddr::V6(v6) => {
            v6.is_loopback()
                || v6 == EKS_V6
                || v6
                    .to_ipv4_mapped()
                    .is_some_and(|m| m.is_loopback() || m == ECS_V4 || m == EKS_V4)
        }
    };
    if allowed {
        return Ok(());
    }
    if common::ssrf::is_ssrf_blocked_ip(ip, &[]) {
        return Err(format!(
            "SSRF guard blocked container credentials IP `{ip}`"
        ));
    }
    Err(format!(
        "container credentials URI IP `{ip}` is not in loopback or AWS Pod Identity allowlist"
    ))
}

pub(super) fn peek_aws_env_config(map: &HashMap<String, String>) -> anyhow::Result<AwsEnvConfig> {
    parse_aws_with_reader(|k| map.get(k).cloned())
}

pub(super) fn parse_aws_env_config(
    map: &mut HashMap<String, String>,
) -> anyhow::Result<AwsEnvConfig> {
    parse_aws_with_reader(|k| map.remove(k))
}

fn parse_aws_with_reader<F>(mut read: F) -> anyhow::Result<AwsEnvConfig>
where
    F: FnMut(&str) -> Option<String>,
{
    let access_key_id = parsers::parse_optional_trimmed(read("AWS_ACCESS_KEY_ID"));
    let secret_access_key = read("AWS_SECRET_ACCESS_KEY").and_then(parsers::trim_to_secret);
    let session_token = read("AWS_SESSION_TOKEN").and_then(parsers::trim_to_secret);

    ensure!(
        access_key_id.is_some() == secret_access_key.is_some(),
        "AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY must both be set when providing static AWS credentials"
    );

    let web_identity_token_file =
        parsers::parse_optional_trimmed(read("AWS_WEB_IDENTITY_TOKEN_FILE")).map(PathBuf::from);
    let role_arn = parsers::parse_optional_trimmed(read("AWS_ROLE_ARN"));
    if let Some(ref arn) = role_arn {
        validate_role_arn(arn).map_err(anyhow::Error::msg)?;
    }
    let role_session_name = parsers::parse_optional_trimmed(read("AWS_ROLE_SESSION_NAME"))
        .unwrap_or_else(|| DEFAULT_ROLE_SESSION_NAME.to_owned());
    let container_credentials_full_uri =
        parsers::parse_optional_trimmed(read("AWS_CONTAINER_CREDENTIALS_FULL_URI"));
    if let Some(ref raw_uri) = container_credentials_full_uri {
        let parsed = Url::parse(raw_uri).context("invalid AWS_CONTAINER_CREDENTIALS_FULL_URI")?;
        validate_pod_identity_uri(&parsed).map_err(anyhow::Error::msg)?;
    }
    let container_authorization_token_file =
        parsers::parse_optional_trimmed(read("AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE"))
            .map(PathBuf::from);
    let container_authorization_token =
        read("AWS_CONTAINER_AUTHORIZATION_TOKEN").and_then(parsers::trim_to_secret);
    let container_credentials_relative_uri =
        parsers::parse_optional_trimmed(read("AWS_CONTAINER_CREDENTIALS_RELATIVE_URI"));
    let ec2_metadata_disabled = parse_aws_bool(
        read("AWS_EC2_METADATA_DISABLED"),
        "AWS_EC2_METADATA_DISABLED",
    )?;
    let region = parsers::parse_optional_trimmed(read("AWS_REGION"))
        .or_else(|| parsers::parse_optional_trimmed(read("AWS_DEFAULT_REGION")));
    let secrets_manager_secret_id =
        parsers::parse_optional_trimmed(read("SECRETS_MANAGER_SECRET_ID"));

    Ok(AwsEnvConfig {
        access_key_id,
        secret_access_key,
        session_token,
        web_identity_token_file,
        role_arn,
        role_session_name,
        container_credentials_full_uri,
        container_authorization_token_file,
        container_authorization_token,
        container_credentials_relative_uri,
        ec2_metadata_disabled,
        region,
        secrets_manager_secret_id,
        #[cfg(any(test, feature = "test-support"))]
        sts_endpoint_override: None,
        #[cfg(any(test, feature = "test-support"))]
        ecs_endpoint_override: None,
        #[cfg(any(test, feature = "test-support"))]
        imds_endpoint_override: None,
        #[cfg(any(test, feature = "test-support"))]
        kms_endpoint_override: None,
        #[cfg(any(test, feature = "test-support"))]
        secrets_manager_endpoint_override: None,
    })
}

fn parse_aws_bool(raw: Option<String>, key: &str) -> anyhow::Result<bool> {
    match parsers::parse_optional_trimmed(raw) {
        None => Ok(false),
        Some(v) if v.eq_ignore_ascii_case("true") || v == "1" => Ok(true),
        Some(v) if v.eq_ignore_ascii_case("false") || v == "0" => Ok(false),
        Some(other) => bail!("invalid boolean value for {key}: `{other}`"),
    }
}

pub(super) fn parse_crypto_config(
    map: &mut HashMap<String, String>,
) -> anyhow::Result<CryptoConfig> {
    let backend = match parsers::parse_optional_trimmed(map.remove("CRYPTO_BACKEND")) {
        None => CryptoBackend::MasterKey,
        Some(raw) if raw.eq_ignore_ascii_case("master_key") => CryptoBackend::MasterKey,
        Some(raw) if raw.eq_ignore_ascii_case("kms") => CryptoBackend::Kms,
        Some(other) => bail!("CRYPTO_BACKEND must be 'master_key' or 'kms' (got '{other}')"),
    };

    let master_encryption_key = match map.remove("MASTER_ENCRYPTION_KEY") {
        Some(mut raw) => {
            if raw.trim().is_empty() {
                raw.zeroize();
                None
            } else {
                let parsed = MasterEncryptionKey::parse_hex(&raw);
                raw.zeroize();
                Some(parsed?)
            }
        }
        None => None,
    };

    let mut keyring: BTreeMap<u16, MasterEncryptionKey> = BTreeMap::new();
    if let Some(mut raw_ring) = map.remove("ENCRYPTION_KEYRING_JSON") {
        let trimmed = Zeroizing::new(raw_ring.trim().to_owned());
        raw_ring.zeroize();
        if !trimmed.is_empty() {
            let parsed_map: HashMap<String, String> = serde_json::from_str(&trimmed)
                .context("ENCRYPTION_KEYRING_JSON must be a JSON object of version->hex_key")?;
            for (ver_str, mut hex_val) in parsed_map {
                let ver: u16 = ver_str.trim().parse().with_context(|| {
                    format!("ENCRYPTION_KEYRING_JSON version key '{ver_str}' must be u16 >= 1")
                })?;
                ensure!(ver >= 1, "ENCRYPTION_KEYRING_JSON version 0 is reserved");
                let key_res = MasterEncryptionKey::parse_hex(&hex_val);
                hex_val.zeroize();
                let key = key_res?;
                if ver == 1
                    && let Some(ref mk) = master_encryption_key
                {
                    ensure!(
                        mk.as_bytes() == key.as_bytes(),
                        "ENCRYPTION_KEYRING_JSON version '1' conflicts with MASTER_ENCRYPTION_KEY"
                    );
                }
                keyring.insert(ver, key);
            }
        }
    }

    let active_key_version =
        match parsers::parse_optional_trimmed(map.remove("ENCRYPTION_ACTIVE_KEY_VERSION")) {
            Some(raw) => {
                let ver: u16 = raw
                    .parse()
                    .context("ENCRYPTION_ACTIVE_KEY_VERSION must be a valid u16")?;
                ensure!(ver >= 1, "ENCRYPTION_ACTIVE_KEY_VERSION must be >= 1");
                ver
            }
            None => 1,
        };

    let kms_key_id = parsers::parse_optional_trimmed(map.remove("KMS_KEY_ID"));
    if let Some(ref kid) = kms_key_id {
        ensure!(
            kid.len() <= 2048
                && !kid
                    .bytes()
                    .any(|b| b.is_ascii_control() || b.is_ascii_whitespace()),
            "KMS_KEY_ID contains invalid whitespace or control characters"
        );
    }

    let cfg = CryptoConfig {
        backend,
        master_encryption_key,
        keyring,
        active_key_version,
        kms_key_id,
    };

    match backend {
        CryptoBackend::MasterKey => {
            ensure!(
                cfg.master_encryption_key.is_some(),
                "MASTER_ENCRYPTION_KEY is required when CRYPTO_BACKEND=master_key"
            );
            ensure!(
                cfg.local_key_for_version(active_key_version).is_some(),
                "ENCRYPTION_ACTIVE_KEY_VERSION {active_key_version} has no configured key in MASTER_ENCRYPTION_KEY / ENCRYPTION_KEYRING_JSON"
            );
        }
        CryptoBackend::Kms => {
            ensure!(
                cfg.kms_key_id.is_some(),
                "KMS_KEY_ID is required when CRYPTO_BACKEND=kms"
            );
        }
    }

    Ok(cfg)
}
