//! Centralized AWS credential environment parsing for the edge agent (no `std::env::var` outside `config/`).

use core::fmt;
use std::collections::HashMap;
use std::path::PathBuf;

use common::DomainError;
use secrecy::{ExposeSecret, SecretString};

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
    pub sts_endpoint_override: Option<String>,
    pub ecs_endpoint_override: Option<String>,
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
            .finish()
    }
}

pub(crate) fn parse_aws_env_config(
    map: &mut HashMap<String, String>,
    raw_access_key_id: Option<String>,
    raw_secret_access_key: Option<String>,
    raw_region: Option<String>,
    raw_endpoint: Option<String>,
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
        sts_endpoint_override: None,
        ecs_endpoint_override: None,
        imds_endpoint_override: None,
    })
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
