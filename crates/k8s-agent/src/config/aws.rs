//! Centralized AWS credential environment parsing for the edge agent (no `std::env::var` outside `config/`).

use core::fmt;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::PathBuf;

use common::DomainError;
use secrecy::{ExposeSecret, SecretString};
use url::{Host, Url};

/// Environment inputs driving the pure-Rust AWS credential resolution chain:
/// Static Env -> IRSA -> EKS Pod Identity -> ECS Task Role -> EC2 IMDSv2.
#[derive(Clone)]
pub struct AwsEnvConfig {
    pub access_key_id: Option<String>,
    pub secret_access_key: Option<SecretString>,
    pub session_token: Option<SecretString>,
    pub web_identity_token_file: Option<PathBuf>,
    pub role_arn: Option<String>,
    pub container_credentials_full_uri: Option<String>,
    pub container_authorization_token_file: Option<PathBuf>,
    pub container_authorization_token: Option<SecretString>,
    pub container_credentials_relative_uri: Option<String>,
    pub ec2_metadata_disabled: bool,
    pub region: Option<String>,
    pub endpoint_url: Option<String>,
    pub s3_part_size_bytes: usize,
    #[cfg(any(test, feature = "test-support"))]
    pub sts_endpoint_override: Option<String>,
    #[cfg(any(test, feature = "test-support"))]
    pub ecs_endpoint_override: Option<String>,
    #[cfg(any(test, feature = "test-support"))]
    pub imds_endpoint_override: Option<String>,
}

impl fmt::Debug for AwsEnvConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AwsEnvConfig")
            .field("has_static_key", &self.access_key_id.is_some())
            .field("has_session_token", &self.session_token.is_some())
            .field("web_identity_token_file", &self.web_identity_token_file)
            .field("role_arn", &self.role_arn)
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
            .field("endpoint_url", &self.endpoint_url)
            .field("s3_part_size_bytes", &self.s3_part_size_bytes)
            .finish()
    }
}

pub(crate) fn parse_aws_env_config(
    map: &mut HashMap<String, String>,
    raw_access_key_id: Option<String>,
    raw_secret_access_key: Option<String>,
    raw_region: Option<String>,
    raw_endpoint: Option<String>,
    s3_part_size_bytes: usize,
) -> Result<AwsEnvConfig, DomainError> {
    let access_key_id = trim_non_empty(raw_access_key_id);
    let secret_access_key = trim_non_empty(raw_secret_access_key).map(SecretString::from);
    let session_token = trim_non_empty(map.remove("AWS_SESSION_TOKEN")).map(SecretString::from);

    if access_key_id.is_some() != secret_access_key.is_some() {
        return Err(DomainError::InvalidInput(
            "AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY must both be set when providing static AWS credentials"
                .to_string(),
        ));
    }

    let web_identity_token_file =
        trim_non_empty(map.remove("AWS_WEB_IDENTITY_TOKEN_FILE")).map(PathBuf::from);
    let role_arn = trim_non_empty(map.remove("AWS_ROLE_ARN"));
    let container_credentials_full_uri =
        trim_non_empty(map.remove("AWS_CONTAINER_CREDENTIALS_FULL_URI"));
    if let Some(ref raw_uri) = container_credentials_full_uri {
        let parsed = Url::parse(raw_uri).map_err(|err| {
            DomainError::InvalidInput(format!("invalid AWS_CONTAINER_CREDENTIALS_FULL_URI: {err}"))
        })?;
        validate_pod_identity_uri(&parsed).map_err(DomainError::InvalidInput)?;
    }
    let container_authorization_token_file =
        trim_non_empty(map.remove("AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE")).map(PathBuf::from);
    let container_authorization_token =
        trim_non_empty(map.remove("AWS_CONTAINER_AUTHORIZATION_TOKEN")).map(SecretString::from);
    let container_credentials_relative_uri =
        trim_non_empty(map.remove("AWS_CONTAINER_CREDENTIALS_RELATIVE_URI"));
    let ec2_metadata_disabled = parse_bool_env(map.remove("AWS_EC2_METADATA_DISABLED"))?;

    let region =
        trim_non_empty(raw_region).or_else(|| trim_non_empty(map.remove("AWS_DEFAULT_REGION")));
    let endpoint_url = trim_non_empty(raw_endpoint);

    Ok(AwsEnvConfig {
        access_key_id,
        secret_access_key,
        session_token,
        web_identity_token_file,
        role_arn,
        container_credentials_full_uri,
        container_authorization_token_file,
        container_authorization_token,
        container_credentials_relative_uri,
        ec2_metadata_disabled,
        region,
        endpoint_url,
        s3_part_size_bytes,
        #[cfg(any(test, feature = "test-support"))]
        sts_endpoint_override: None,
        #[cfg(any(test, feature = "test-support"))]
        ecs_endpoint_override: None,
        #[cfg(any(test, feature = "test-support"))]
        imds_endpoint_override: None,
    })
}

/// Validates `AWS_CONTAINER_CREDENTIALS_FULL_URI` against SSRF, embedded userinfo,
/// IMDS endpoints (`169.254.169.254`, `fd00:ec2::254`), and unapproved hosts.
/// Permits ONLY `localhost` (case-insensitive) / loopback IPs or official ECS/EKS Pod Identity IPs
/// (`169.254.170.2`, `169.254.170.23`, `fd00:ec2::23`) over `https` or `http`.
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
                    "container credentials URI host `{domain}` not permitted (only localhost/loopback or AWS Pod Identity IPs)"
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

impl AwsEnvConfig {
    /// Returns true if static credentials, IRSA, container creds, or IMDSv2 is eligible.
    pub fn has_any_source(&self) -> bool {
        (self.access_key_id.is_some() && self.secret_access_key.is_some())
            || (self.web_identity_token_file.is_some() && self.role_arn.is_some())
            || self.container_credentials_full_uri.is_some()
            || self.container_credentials_relative_uri.is_some()
            || !self.ec2_metadata_disabled
    }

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
}

fn trim_non_empty(raw: Option<String>) -> Option<String> {
    raw.map(|v| v.trim().to_string()).filter(|v| !v.is_empty())
}

fn parse_bool_env(raw: Option<String>) -> Result<bool, DomainError> {
    match trim_non_empty(raw) {
        None => Ok(false),
        Some(v) if v.eq_ignore_ascii_case("true") || v == "1" => Ok(true),
        Some(v) if v.eq_ignore_ascii_case("false") || v == "0" => Ok(false),
        Some(other) => Err(DomainError::InvalidInput(format!(
            "invalid boolean value for AWS_EC2_METADATA_DISABLED: `{other}`"
        ))),
    }
}
