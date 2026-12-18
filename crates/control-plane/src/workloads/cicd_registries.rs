//! Stage 12 Private Container Registry HTTP API v2 Explorer REST handlers
//! (`/api/v1/cicd/registries/{sources,catalog,tags,manifest}`).
//!
//! Supports two strictly isolated execution modes:
//! - `node_local`: dispatches `AgentCommand::InspectDockerRegistryV2` over mTLS to an authorized
//!   edge node (auto-defaulting `endpoint_url` when `local_registry_5000 == true`), decrypting
//!   optional workspace registry credentials strictly outside DB TXs.
//! - `workspace_registry`: decrypts saved `container_registries` credentials outside DB TXs and
//!   queries the remote Docker Registry v2 API from the control plane with strict `common::ssrf`
//!   DNS-pinned HTTPS, `redirect(Policy::none())`, bounded timeout, `1 MiB` streaming body cap,
//!   and identical SSRF validation on any `WWW-Authenticate: Bearer` `realm` URL.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use axum::Json;
use axum::extract::State;
use axum::extract::rejection::JsonRejection;
use axum::response::IntoResponse;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use common::ssrf::{
    ValidatedUrl, is_ssrf_blocked_ip, validate_http_or_https_url_with_allowed_private,
    validate_https_url_with_allowed_private,
};
use common::{
    AgentCommand, AgentResponse, Capability, DEFAULT_REGISTRY_V2_LIMIT, DockerRegistryV2Result,
    EphemeralRegistryAuth, ErrorCode, InStreamRedactor, InspectDockerRegistryV2Request,
    MAX_REGISTRY_V2_BODY_BYTES, MAX_REGISTRY_V2_ITEMS, MAX_REGISTRY_V2_LAYERS,
    NodeDiscoveredCapabilities, NodeId, REGISTRY_V2_SENSITIVE_PORTS, RegistryLayerSummaryDto,
    RegistryV2Op, ensure_bearer_realm_https_if_required, normalize_registry_base_url,
    validate_oci_reference, validate_oci_repository, validate_registry_v2_endpoint_url,
    verify_registry_auth_origin_binding,
};
use reqwest::header::{ACCEPT, AUTHORIZATION, CONTENT_TYPE, HeaderValue, LINK, WWW_AUTHENTICATE};
use reqwest::{Client, Response, StatusCode};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::Row;
use tokio::sync::Semaphore;
use url::Url;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::AppState;
use crate::alerts::rules::map_json_rejection;
use crate::auth::{PolicyResource, WorkspaceRole};
use crate::db::begin_workspace_tx;
use crate::error::AppError;
use crate::http::ok_json;
use crate::inventory::NodeStatus;
use crate::inventory::sysops::{load_authorized_sysops_node, map_sysops_agent_err};
use crate::workloads::docker_exec::unexpected_resp_err;
use crate::workloads::rbac_scope::RequestAuditCtx;
use crate::workloads::registries::decrypt_registries_outside_tx;

const DEFAULT_LOCAL_REGISTRY_ENDPOINT: &str = "http://127.0.0.1:5000"; // hardcode-allow: standard OCI Distribution local loopback registry endpoint
const MAX_REGISTRY_SOURCES_ROWS: i64 = 200;
const REGISTRY_V2_MAX_TOKEN_BODY_BYTES: usize = 64 * 1024;
const REGISTRY_V2_MAX_CONFIG_BLOB_BYTES: usize = 256 * 1024;
const REGISTRY_V2_CP_MAX_CONCURRENCY: usize = 8;

const MANIFEST_ACCEPT_HEADER: &str = "application/vnd.docker.distribution.manifest.v2+json, \
    application/vnd.oci.image.manifest.v1+json, \
    application/vnd.docker.distribution.manifest.list.v2+json, \
    application/vnd.oci.image.index.v1+json";

static CP_REGISTRY_HTTP_SEM: Semaphore = Semaphore::const_new(REGISTRY_V2_CP_MAX_CONCURRENCY);

/// Non-secret authentication mode summary for a workspace container registry source.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RegistryAuthKindDto {
    None,
    Basic,
    Token,
}

/// Non-secret workspace container registry source metadata.
#[derive(Debug, Clone, Serialize)]
pub struct RegistrySourceWorkspaceDto {
    pub id: Uuid,
    pub name: String,
    pub registry_url: String,
    pub auth_kind: RegistryAuthKindDto,
    pub tls_verify: bool,
}

/// Node-local Docker Registry v2 source candidate derived from `nodes.discovered_capabilities`.
#[derive(Debug, Clone, Serialize)]
pub struct RegistrySourceNodeDto {
    pub node_id: NodeId,
    pub hostname: String,
    pub local_registry_5000: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub default_endpoint_url: Option<String>,
}

/// Response returned by `GET /api/v1/cicd/registries/sources`.
#[derive(Debug, Clone, Serialize)]
pub struct RegistrySourcesResponse {
    pub workspace_registries: Vec<RegistrySourceWorkspaceDto>,
    pub node_local_sources: Vec<RegistrySourceNodeDto>,
}

/// Execution transport selector for Registry v2 Explorer endpoints.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RegistryV2SourceKind {
    WorkspaceRegistry,
    NodeLocal,
}

/// Request body for `POST /api/v1/cicd/registries/catalog`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegistryCatalogHttpRequest {
    pub source_kind: RegistryV2SourceKind,
    #[serde(default)]
    pub registry_id: Option<Uuid>,
    #[serde(default)]
    pub node_id: Option<NodeId>,
    #[serde(default)]
    pub endpoint_url: Option<String>,
    #[serde(default)]
    pub allow_private_lan: bool,
    #[serde(default)]
    pub limit: Option<u16>,
}

/// Request body for `POST /api/v1/cicd/registries/tags`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegistryTagsHttpRequest {
    pub source_kind: RegistryV2SourceKind,
    #[serde(default)]
    pub registry_id: Option<Uuid>,
    #[serde(default)]
    pub node_id: Option<NodeId>,
    #[serde(default)]
    pub endpoint_url: Option<String>,
    #[serde(default)]
    pub allow_private_lan: bool,
    pub repository: String,
    #[serde(default)]
    pub limit: Option<u16>,
}

/// Request body for `POST /api/v1/cicd/registries/manifest`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegistryManifestHttpRequest {
    pub source_kind: RegistryV2SourceKind,
    #[serde(default)]
    pub registry_id: Option<Uuid>,
    #[serde(default)]
    pub node_id: Option<NodeId>,
    #[serde(default)]
    pub endpoint_url: Option<String>,
    #[serde(default)]
    pub allow_private_lan: bool,
    pub repository: String,
    pub reference: String,
}

struct RegistryTargetSpec {
    source_kind: RegistryV2SourceKind,
    registry_id: Option<Uuid>,
    node_id: Option<NodeId>,
    endpoint_url: Option<String>,
    allow_private_lan: bool,
}

fn sanitize_single_line(raw: &str, max_bytes: usize) -> String {
    let cleaned: String = raw
        .chars()
        .filter(|&c| c != '\0' && !c.is_control())
        .collect();
    let trimmed = cleaned.trim();
    if trimmed.len() <= max_bytes {
        return trimmed.to_owned();
    }
    let mut end = max_bytes;
    while end > 0 && !trimmed.is_char_boundary(end) {
        end -= 1;
    }
    trimmed[..end].to_owned()
}

/// `GET /api/v1/cicd/registries/sources` (`viewer+`, `docker:read | deploy:read`).
#[tracing::instrument(skip(state, ctx), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id))]
pub async fn list_registry_sources(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
) -> Result<impl IntoResponse, AppError> {
    ctx.policy.require_any_of_scopes(&[
        (Capability::DockerRead, WorkspaceRole::Viewer),
        (Capability::DeployRead, WorkspaceRole::Viewer),
    ])?;

    let can_list_workspace_regs = ctx.policy.allows(
        Capability::DockerRead,
        PolicyResource::Workspace,
        WorkspaceRole::Viewer,
    ) || ctx.policy.allows(
        Capability::DeployRead,
        PolicyResource::Workspace,
        WorkspaceRole::Viewer,
    );

    let mut tx = begin_workspace_tx(&state.pool, ctx.ws.workspace_id).await?;
    let reg_rows = if can_list_workspace_regs {
        sqlx::query(
            "SELECT id, name, server_address, username, \
                    (credentials_enc IS NOT NULL) AS has_credentials, tls_verify \
             FROM container_registries \
             WHERE workspace_id = $1 \
             ORDER BY name ASC, id ASC \
             LIMIT $2",
        )
        .bind(ctx.ws.workspace_id.as_uuid())
        .bind(MAX_REGISTRY_SOURCES_ROWS)
        .fetch_all(&mut *tx)
        .await?
    } else {
        Vec::new()
    };

    let node_rows = sqlx::query(
        "SELECT id, cluster_id, hostname, discovered_capabilities \
         FROM nodes \
         WHERE workspace_id = $1 AND status = $2 \
         ORDER BY hostname ASC, id ASC \
         LIMIT $3",
    )
    .bind(ctx.ws.workspace_id.as_uuid())
    .bind(NodeStatus::Online.as_str())
    .bind(MAX_REGISTRY_SOURCES_ROWS)
    .fetch_all(&mut *tx)
    .await?;
    tx.commit().await?;

    let mut workspace_registries = Vec::with_capacity(reg_rows.len());
    for row in reg_rows {
        let id: Uuid = row.try_get("id")?;
        let name: String = row.try_get("name")?;
        let server_address: String = row.try_get("server_address")?;
        let username: Option<String> = row.try_get("username")?;
        let has_credentials: bool = row.try_get("has_credentials")?;
        let tls_verify: bool = row.try_get("tls_verify")?;
        let auth_kind = if !has_credentials {
            RegistryAuthKindDto::None
        } else if username
            .as_deref()
            .map(str::trim)
            .is_some_and(|u| !u.is_empty())
        {
            RegistryAuthKindDto::Basic
        } else {
            RegistryAuthKindDto::Token
        };
        workspace_registries.push(RegistrySourceWorkspaceDto {
            id,
            name,
            registry_url: normalize_registry_base_url(&server_address),
            auth_kind,
            tls_verify,
        });
    }

    let mut node_local_sources = Vec::new();
    for row in node_rows {
        let node_id = NodeId::from_uuid(row.try_get::<Uuid, _>("id")?);
        let cluster_id = row
            .try_get::<Option<Uuid>, _>("cluster_id")?
            .map(common::ClusterId::from_uuid);
        if !ctx.policy.allows(
            Capability::DockerRead,
            PolicyResource::Node {
                node_id,
                cluster_id,
            },
            WorkspaceRole::Viewer,
        ) {
            continue;
        }
        let hostname: String = row.try_get("hostname")?;
        let raw_cap: sqlx::types::Json<serde_json::Value> =
            row.try_get("discovered_capabilities")?;
        let cap: NodeDiscoveredCapabilities = serde_json::from_value(raw_cap.0).unwrap_or_default();
        let default_endpoint_url = cap
            .local_registry_5000
            .then(|| DEFAULT_LOCAL_REGISTRY_ENDPOINT.to_owned());
        node_local_sources.push(RegistrySourceNodeDto {
            node_id,
            hostname,
            local_registry_5000: cap.local_registry_5000,
            default_endpoint_url,
        });
    }

    Ok(ok_json(
        &ctx.req_id,
        RegistrySourcesResponse {
            workspace_registries,
            node_local_sources,
        },
    ))
}

/// `POST /api/v1/cicd/registries/catalog` (`viewer+`, `docker:read`).
#[tracing::instrument(skip(state, ctx, payload), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id))]
pub async fn inspect_registry_catalog(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    payload: Result<Json<RegistryCatalogHttpRequest>, JsonRejection>,
) -> Result<impl IntoResponse, AppError> {
    let req = map_json_rejection(payload)?;
    let op = RegistryV2Op::Catalog {
        limit: req.limit.unwrap_or(DEFAULT_REGISTRY_V2_LIMIT),
    };
    op.validate()?;
    let target = RegistryTargetSpec {
        source_kind: req.source_kind,
        registry_id: req.registry_id,
        node_id: req.node_id,
        endpoint_url: req.endpoint_url,
        allow_private_lan: req.allow_private_lan,
    };
    let result = dispatch_registry_v2(&state, &ctx, target, op).await?;
    Ok(ok_json(&ctx.req_id, result))
}

/// `POST /api/v1/cicd/registries/tags` (`viewer+`, `docker:read`).
#[tracing::instrument(skip(state, ctx, payload), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id))]
pub async fn inspect_registry_tags(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    payload: Result<Json<RegistryTagsHttpRequest>, JsonRejection>,
) -> Result<impl IntoResponse, AppError> {
    let req = map_json_rejection(payload)?;
    validate_oci_repository(&req.repository)?;
    let op = RegistryV2Op::ListTags {
        repository: req.repository,
        limit: req.limit.unwrap_or(DEFAULT_REGISTRY_V2_LIMIT),
    };
    op.validate()?;
    let target = RegistryTargetSpec {
        source_kind: req.source_kind,
        registry_id: req.registry_id,
        node_id: req.node_id,
        endpoint_url: req.endpoint_url,
        allow_private_lan: req.allow_private_lan,
    };
    let result = dispatch_registry_v2(&state, &ctx, target, op).await?;
    Ok(ok_json(&ctx.req_id, result))
}

/// `POST /api/v1/cicd/registries/manifest` (`viewer+`, `docker:read`).
#[tracing::instrument(skip(state, ctx, payload), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id))]
pub async fn inspect_registry_manifest(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    payload: Result<Json<RegistryManifestHttpRequest>, JsonRejection>,
) -> Result<impl IntoResponse, AppError> {
    let req = map_json_rejection(payload)?;
    validate_oci_repository(&req.repository)?;
    validate_oci_reference(&req.reference)?;
    let op = RegistryV2Op::InspectManifest {
        repository: req.repository,
        reference: req.reference,
    };
    op.validate()?;
    let target = RegistryTargetSpec {
        source_kind: req.source_kind,
        registry_id: req.registry_id,
        node_id: req.node_id,
        endpoint_url: req.endpoint_url,
        allow_private_lan: req.allow_private_lan,
    };
    let result = dispatch_registry_v2(&state, &ctx, target, op).await?;
    Ok(ok_json(&ctx.req_id, result))
}

async fn dispatch_registry_v2(
    state: &AppState,
    ctx: &RequestAuditCtx,
    target: RegistryTargetSpec,
    op: RegistryV2Op,
) -> Result<DockerRegistryV2Result, AppError> {
    match target.source_kind {
        RegistryV2SourceKind::NodeLocal => {
            dispatch_node_local_registry(state, ctx, target, op).await
        }
        RegistryV2SourceKind::WorkspaceRegistry => {
            dispatch_workspace_registry(state, ctx, target, op).await
        }
    }
}

async fn dispatch_node_local_registry(
    state: &AppState,
    ctx: &RequestAuditCtx,
    target: RegistryTargetSpec,
    op: RegistryV2Op,
) -> Result<DockerRegistryV2Result, AppError> {
    ctx.policy
        .require_any_scope(Capability::DockerRead, WorkspaceRole::Viewer)?;
    if target.registry_id.is_some() {
        ctx.policy
            .require_workspace(Capability::DockerRead, WorkspaceRole::Viewer)?;
    }
    let node_id = target.node_id.ok_or_else(|| {
        AppError::new(
            ErrorCode::InvalidInput,
            "node_id is required when source_kind is 'node_local'",
        )
    })?;
    let _ = load_authorized_sysops_node(
        state,
        &ctx.policy,
        node_id,
        Capability::DockerRead,
        WorkspaceRole::Viewer,
    )
    .await?;

    let endpoint_url = match target
        .endpoint_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(explicit) => {
            validate_registry_v2_endpoint_url(explicit)?;
            explicit.to_owned()
        }
        None => {
            let mut tx = begin_workspace_tx(&state.pool, ctx.ws.workspace_id).await?;
            let raw_cap: Option<sqlx::types::Json<serde_json::Value>> = sqlx::query_scalar(
                "SELECT discovered_capabilities FROM nodes WHERE id = $1 AND workspace_id = $2",
            )
            .bind(node_id.as_uuid())
            .bind(ctx.ws.workspace_id.as_uuid())
            .fetch_optional(&mut *tx)
            .await?;
            tx.commit().await?;
            let has_local_5000 = raw_cap
                .and_then(|j| serde_json::from_value::<NodeDiscoveredCapabilities>(j.0).ok())
                .is_some_and(|c| c.local_registry_5000);
            if !has_local_5000 {
                return Err(AppError::new(
                    ErrorCode::InvalidInput,
                    "endpoint_url is required when local_registry_5000 is not detected on target node",
                ));
            }
            DEFAULT_LOCAL_REGISTRY_ENDPOINT.to_owned()
        }
    };

    let parsed_endpoint = validate_registry_v2_endpoint_url(&endpoint_url)?;
    let auth = match target.registry_id {
        Some(reg_id) => {
            let mut list =
                decrypt_registries_outside_tx(state, ctx.ws.workspace_id, &[reg_id]).await?;
            let reg_auth = list.pop().ok_or_else(|| {
                AppError::new(
                    ErrorCode::NotFound,
                    "referenced container registry not found in workspace",
                )
            })?;
            verify_registry_auth_origin_binding(&parsed_endpoint, &reg_auth)
                .map_err(|msg| AppError::new(ErrorCode::Forbidden, msg))?;
            Some(reg_auth)
        }
        None => None,
    };

    let rpc_req = InspectDockerRegistryV2Request {
        endpoint_url,
        auth,
        allow_private_lan: target.allow_private_lan,
        op,
    };
    rpc_req.validate()?;

    let resp = state
        .tunnel_hub
        .dispatch_rpc_in_workspace(
            ctx.ws.workspace_id,
            node_id,
            AgentCommand::InspectDockerRegistryV2(rpc_req),
            state.config.timings.host_ops_rpc_timeout(),
        )
        .await?;

    match resp {
        AgentResponse::DockerRegistryV2 { result } => {
            result.validate()?;
            Ok(*result)
        }
        AgentResponse::Error { code, message } => Err(map_sysops_agent_err(code, &message)),
        other => Err(unexpected_resp_err(other)),
    }
}

async fn dispatch_workspace_registry(
    state: &AppState,
    ctx: &RequestAuditCtx,
    target: RegistryTargetSpec,
    op: RegistryV2Op,
) -> Result<DockerRegistryV2Result, AppError> {
    ctx.policy
        .require_workspace(Capability::DockerRead, WorkspaceRole::Viewer)?;
    let reg_id = target.registry_id.ok_or_else(|| {
        AppError::new(
            ErrorCode::InvalidInput,
            "registry_id is required when source_kind is 'workspace_registry'",
        )
    })?;
    if target.node_id.is_some()
        || target
            .endpoint_url
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty())
    {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "node_id and endpoint_url must be omitted when source_kind is 'workspace_registry'",
        ));
    }

    let mut decrypted =
        decrypt_registries_outside_tx(state, ctx.ws.workspace_id, &[reg_id]).await?;
    let auth = decrypted.pop().ok_or_else(|| {
        AppError::new(
            ErrorCode::NotFound,
            "referenced container registry not found in workspace",
        )
    })?;

    let _permit = CP_REGISTRY_HTTP_SEM.try_acquire().map_err(|_| {
        AppError::new(
            ErrorCode::RateLimited,
            "control-plane container registry inspection concurrency limit reached",
        )
    })?;

    let base_url = normalize_registry_base_url(&auth.server_address);
    let http_timeout = state
        .config
        .timings
        .git_hub_http_connect_timeout
        .min(state.config.timings.http_request_timeout);

    let secret_opt = (!auth.secret.as_str().is_empty()).then(|| auth.secret.as_str());
    let (pinned, addrs) =
        resolve_and_pin_cp_registry_url(state, &base_url, auth.tls_verify, http_timeout)
            .await
            .map_err(|err| scrub_cp_registry_err(err, secret_opt))?;

    let client = build_cp_pinned_client(&pinned, &addrs, auth.tls_verify, http_timeout)
        .map_err(|err| scrub_cp_registry_err(err, secret_opt))?;

    let req_ctx = CpRegistryCtx {
        state,
        client: &client,
        base_url: &pinned.url,
        auth: &auth,
        timeout: http_timeout,
    };

    let result = match op {
        RegistryV2Op::Catalog { limit } => exec_cp_catalog(&req_ctx, limit).await,
        RegistryV2Op::ListTags { repository, limit } => {
            exec_cp_list_tags(&req_ctx, &repository, limit).await
        }
        RegistryV2Op::InspectManifest {
            repository,
            reference,
        } => exec_cp_inspect_manifest(&req_ctx, &repository, &reference).await,
    }
    .map_err(|err| scrub_cp_registry_err(err, secret_opt))?;

    result.validate()?;
    Ok(result)
}

struct CpRegistryCtx<'a> {
    state: &'a AppState,
    client: &'a Client,
    base_url: &'a Url,
    auth: &'a EphemeralRegistryAuth,
    timeout: Duration,
}

#[cfg(any(test, feature = "test-support"))]
fn allow_test_loopback(state: &AppState) -> bool {
    state.config.allow_insecure_s3_for_tests || state.config.allow_loopback_k8s_http_for_tests
}

fn validate_cp_registry_url(
    state: &AppState,
    raw: &str,
    require_https: bool,
) -> Result<ValidatedUrl, AppError> {
    #[cfg(any(test, feature = "test-support"))]
    let allow_loopback = allow_test_loopback(state);
    #[cfg(not(any(test, feature = "test-support")))]
    let allow_loopback = {
        let _ = state;
        false
    };
    validate_cp_registry_url_inner(allow_loopback, raw, require_https)
}

fn validate_cp_registry_url_inner(
    allow_loopback_for_test: bool,
    raw: &str,
    require_https: bool,
) -> Result<ValidatedUrl, AppError> {
    #[cfg(any(test, feature = "test-support"))]
    let validated = if allow_loopback_for_test {
        let check = if require_https {
            common::ssrf::validate_https_url_allowing_loopback_for_test(raw, None, &[])
        } else {
            common::ssrf::validate_url_allowing_http_loopback_for_test(raw, None, &[])
        };
        check.map_err(|err| {
            AppError::new(
                ErrorCode::Forbidden,
                format!("SSRF guard rejected container registry URL: {err}"),
            )
        })?
    } else {
        validate_cp_registry_url_prod(raw, require_https)?
    };
    #[cfg(not(any(test, feature = "test-support")))]
    let validated = {
        let _ = allow_loopback_for_test;
        validate_cp_registry_url_prod(raw, require_https)?
    };

    if require_https && validated.url.scheme() != "https" {
        return Err(AppError::new(
            ErrorCode::Forbidden,
            "container registry URL must use https:// (plaintext http:// downgrade forbidden)",
        ));
    }
    if REGISTRY_V2_SENSITIVE_PORTS.contains(&validated.port) {
        return Err(AppError::new(
            ErrorCode::Forbidden,
            format!(
                "container registry v2 blocked sensitive internal port :{}",
                validated.port
            ),
        ));
    }
    Ok(validated)
}

fn validate_cp_registry_url_prod(raw: &str, require_https: bool) -> Result<ValidatedUrl, AppError> {
    let check = if !require_https && raw.trim().to_ascii_lowercase().starts_with("http://") {
        validate_http_or_https_url_with_allowed_private(raw, None, &[], true)
    } else {
        validate_https_url_with_allowed_private(raw, None, &[])
    };
    check.map_err(|err| {
        AppError::new(
            ErrorCode::Forbidden,
            format!("SSRF guard rejected container registry URL: {err}"),
        )
    })
}

fn is_cp_registry_ip_blocked(state: &AppState, ip: IpAddr) -> bool {
    #[cfg(any(test, feature = "test-support"))]
    if allow_test_loopback(state) {
        return common::ssrf::is_ssrf_blocked_ip_allowing_loopback_for_test(ip, &[]);
    }
    #[cfg(not(any(test, feature = "test-support")))]
    let _ = state;
    is_ssrf_blocked_ip(ip, &[])
}

async fn resolve_and_pin_cp_registry_url(
    state: &AppState,
    raw_url: &str,
    require_https: bool,
    timeout: Duration,
) -> Result<(ValidatedUrl, Vec<SocketAddr>), AppError> {
    let validated = validate_cp_registry_url(state, raw_url, require_https)?;
    let addrs = if let Some(ip) = validated.ip {
        if is_cp_registry_ip_blocked(state, ip) {
            return Err(AppError::new(
                ErrorCode::Forbidden,
                "SSRF guard blocked container registry IP address",
            ));
        }
        vec![SocketAddr::new(ip, validated.port)]
    } else {
        let lookup = tokio::time::timeout(
            timeout,
            tokio::net::lookup_host((validated.host.as_str(), validated.port)),
        )
        .await
        .map_err(|_| {
            AppError::new(
                ErrorCode::UpstreamTimeout,
                "container registry DNS resolution timed out",
            )
        })?
        .map_err(|err| {
            AppError::new(
                ErrorCode::AgentUnreachable,
                format!("container registry DNS resolution failed: {err}"),
            )
        })?;
        let mut pinned = Vec::new();
        for addr in lookup.take(16) {
            if is_cp_registry_ip_blocked(state, addr.ip()) {
                return Err(AppError::new(
                    ErrorCode::Forbidden,
                    "SSRF guard blocked DNS-resolved container registry IP address",
                ));
            }
            pinned.push(addr);
        }
        if pinned.is_empty() {
            return Err(AppError::new(
                ErrorCode::AgentUnreachable,
                "container registry DNS returned zero addresses",
            ));
        }
        pinned
    };
    Ok((validated, addrs))
}

fn build_cp_pinned_client(
    validated: &ValidatedUrl,
    pinned_addrs: &[SocketAddr],
    tls_verify: bool,
    timeout: Duration,
) -> Result<Client, AppError> {
    let builder = Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(timeout)
        .timeout(timeout)
        .resolve_to_addrs(&validated.host, pinned_addrs);

    #[cfg(not(all(target_os = "windows", target_env = "gnu")))]
    let builder = if !tls_verify {
        builder.danger_accept_invalid_certs(true)
    } else {
        builder
    };
    #[cfg(all(target_os = "windows", target_env = "gnu"))]
    let _ = tls_verify;

    builder.build().map_err(|err| {
        AppError::new(
            ErrorCode::InternalError,
            format!("failed building container registry HTTP client: {err}"),
        )
    })
}

#[derive(Deserialize)]
struct CatalogResponseWire {
    #[serde(default)]
    repositories: Option<Vec<String>>,
}

#[derive(Deserialize)]
struct TagsListResponseWire {
    #[serde(default)]
    tags: Option<Vec<String>>,
}

#[derive(Deserialize)]
struct BearerTokenWire {
    #[serde(default)]
    token: Option<String>,
    #[serde(default)]
    access_token: Option<String>,
}

async fn exec_cp_catalog(
    ctx: &CpRegistryCtx<'_>,
    limit: u16,
) -> Result<DockerRegistryV2Result, AppError> {
    let effective_limit = usize::from(limit).clamp(1, MAX_REGISTRY_V2_ITEMS);
    let mut url = ctx.base_url.clone();
    url.set_path("/v2/_catalog");
    url.set_query(Some(&format!("n={}", effective_limit + 1)));

    let (resp, _token) = send_cp_registry_get(ctx, &url, None, None).await?;
    let has_link_next = resp.headers().contains_key(LINK);
    let body = read_bounded_body(resp, MAX_REGISTRY_V2_BODY_BYTES).await?;
    let parsed: CatalogResponseWire = serde_json::from_slice(&body).map_err(|err| {
        AppError::new(
            ErrorCode::InternalError,
            format!("invalid JSON from registry /v2/_catalog: {err}"),
        )
    })?;
    let mut repositories: Vec<String> = parsed
        .repositories
        .unwrap_or_default()
        .into_iter()
        .map(|r| sanitize_single_line(&r, 255))
        .filter(|r| !r.is_empty())
        .collect();
    let truncated = has_link_next || repositories.len() > effective_limit;
    repositories.truncate(effective_limit);

    Ok(DockerRegistryV2Result::Catalog {
        repositories,
        truncated,
    })
}

async fn exec_cp_list_tags(
    ctx: &CpRegistryCtx<'_>,
    repository: &str,
    limit: u16,
) -> Result<DockerRegistryV2Result, AppError> {
    let effective_limit = usize::from(limit).clamp(1, MAX_REGISTRY_V2_ITEMS);
    let mut url = ctx.base_url.clone();
    url.set_path(&format!("/v2/{repository}/tags/list"));
    url.set_query(Some(&format!("n={}", effective_limit + 1)));

    let (resp, _token) = send_cp_registry_get(ctx, &url, None, None).await?;
    let has_link_next = resp.headers().contains_key(LINK);
    let body = read_bounded_body(resp, MAX_REGISTRY_V2_BODY_BYTES).await?;
    let parsed: TagsListResponseWire = serde_json::from_slice(&body).map_err(|err| {
        AppError::new(
            ErrorCode::InternalError,
            format!("invalid JSON from registry /v2/{repository}/tags/list: {err}"),
        )
    })?;
    let mut tags: Vec<String> = parsed
        .tags
        .unwrap_or_default()
        .into_iter()
        .map(|t| sanitize_single_line(&t, 128))
        .filter(|t| !t.is_empty())
        .collect();
    let truncated = has_link_next || tags.len() > effective_limit;
    tags.truncate(effective_limit);

    Ok(DockerRegistryV2Result::Tags {
        repository: repository.to_owned(),
        tags,
        truncated,
    })
}

async fn exec_cp_inspect_manifest(
    ctx: &CpRegistryCtx<'_>,
    repository: &str,
    reference: &str,
) -> Result<DockerRegistryV2Result, AppError> {
    let mut url = ctx.base_url.clone();
    url.set_path(&format!("/v2/{repository}/manifests/{reference}"));
    url.set_query(None);

    let (resp, bearer_token) =
        send_cp_registry_get(ctx, &url, Some(MANIFEST_ACCEPT_HEADER), None).await?;
    let header_digest = resp
        .headers()
        .get("docker-content-digest")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|d| !d.is_empty() && d.len() <= 128)
        .map(str::to_owned);
    let header_media_type = resp
        .headers()
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .and_then(|ct| ct.split(';').next())
        .map(str::trim)
        .filter(|ct| !ct.is_empty())
        .map(str::to_owned);

    let body = read_bounded_body(resp, MAX_REGISTRY_V2_BODY_BYTES).await?;
    let digest =
        header_digest.unwrap_or_else(|| format!("sha256:{}", hex::encode(Sha256::digest(&body))));
    let doc: serde_json::Value = serde_json::from_slice(&body).map_err(|err| {
        AppError::new(
            ErrorCode::InternalError,
            format!("invalid manifest JSON from registry v2: {err}"),
        )
    })?;

    let schema_version = doc
        .get("schemaVersion")
        .and_then(serde_json::Value::as_u64)
        .and_then(|n| u32::try_from(n).ok())
        .unwrap_or(2);
    let media_type = doc
        .get("mediaType")
        .and_then(serde_json::Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .or(header_media_type)
        .unwrap_or_else(|| "application/vnd.docker.distribution.manifest.v2+json".to_owned());

    let mut layers: Vec<RegistryLayerSummaryDto> = Vec::new();
    let mut total_size_bytes: u64 = 0;
    let mut layer_count: u32 = 0;
    let mut architecture: Option<String> = None;
    let mut os: Option<String> = None;

    if let Some(layer_arr) = doc.get("layers").and_then(serde_json::Value::as_array) {
        layer_count = u32::try_from(layer_arr.len()).unwrap_or(u32::MAX);
        for item in layer_arr {
            let size = item
                .get("size")
                .and_then(serde_json::Value::as_u64)
                .unwrap_or(0);
            total_size_bytes = total_size_bytes.saturating_add(size);
            if layers.len() < MAX_REGISTRY_V2_LAYERS {
                let l_digest = item
                    .get("digest")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("");
                let l_media = item
                    .get("mediaType")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("");
                if !l_digest.is_empty() {
                    layers.push(RegistryLayerSummaryDto {
                        digest: sanitize_single_line(l_digest, 128),
                        media_type: sanitize_single_line(l_media, 256),
                        size_bytes: size,
                    });
                }
            }
        }
        if let Some(cfg_obj) = doc.get("config").and_then(serde_json::Value::as_object) {
            let cfg_size = cfg_obj
                .get("size")
                .and_then(serde_json::Value::as_u64)
                .unwrap_or(0);
            total_size_bytes = total_size_bytes.saturating_add(cfg_size);
            if cfg_size <= REGISTRY_V2_MAX_CONFIG_BLOB_BYTES as u64
                && let Some(cfg_digest) = cfg_obj.get("digest").and_then(serde_json::Value::as_str)
                && cfg_digest.starts_with("sha256:")
                && validate_oci_reference(cfg_digest).is_ok()
                && let Some((arch, image_os)) = fetch_cp_config_platform(
                    ctx,
                    repository,
                    cfg_digest,
                    bearer_token.as_deref().map(String::as_str),
                )
                .await
            {
                architecture = arch;
                os = image_os;
            }
        }
    } else if let Some(manifests_arr) = doc.get("manifests").and_then(serde_json::Value::as_array) {
        layer_count = u32::try_from(manifests_arr.len()).unwrap_or(u32::MAX);
        for item in manifests_arr {
            let size = item
                .get("size")
                .and_then(serde_json::Value::as_u64)
                .unwrap_or(0);
            total_size_bytes = total_size_bytes.saturating_add(size);
            if architecture.is_none()
                && let Some(platform) = item.get("platform").and_then(serde_json::Value::as_object)
            {
                architecture = platform
                    .get("architecture")
                    .and_then(serde_json::Value::as_str)
                    .map(|s| sanitize_single_line(s, 64))
                    .filter(|s| !s.is_empty());
                os = platform
                    .get("os")
                    .and_then(serde_json::Value::as_str)
                    .map(|s| sanitize_single_line(s, 64))
                    .filter(|s| !s.is_empty());
            }
            if layers.len() < MAX_REGISTRY_V2_LAYERS {
                let m_digest = item
                    .get("digest")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("");
                let m_media = item
                    .get("mediaType")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("");
                if !m_digest.is_empty() {
                    layers.push(RegistryLayerSummaryDto {
                        digest: sanitize_single_line(m_digest, 128),
                        media_type: sanitize_single_line(m_media, 256),
                        size_bytes: size,
                    });
                }
            }
        }
    }

    Ok(DockerRegistryV2Result::Manifest {
        repository: repository.to_owned(),
        reference: reference.to_owned(),
        digest: sanitize_single_line(&digest, 128),
        media_type: sanitize_single_line(&media_type, 256),
        schema_version,
        architecture,
        os,
        total_size_bytes,
        layer_count,
        layers,
    })
}

async fn fetch_cp_config_platform(
    ctx: &CpRegistryCtx<'_>,
    repository: &str,
    config_digest: &str,
    cached_bearer: Option<&str>,
) -> Option<(Option<String>, Option<String>)> {
    let mut url = ctx.base_url.clone();
    url.set_path(&format!("/v2/{repository}/blobs/{config_digest}"));
    url.set_query(None);

    let (resp, _token) = send_cp_registry_get(ctx, &url, None, cached_bearer)
        .await
        .ok()?;
    let body = read_bounded_body(resp, REGISTRY_V2_MAX_CONFIG_BLOB_BYTES)
        .await
        .ok()?;
    let doc: serde_json::Value = serde_json::from_slice(&body).ok()?;
    let arch = doc
        .get("architecture")
        .and_then(serde_json::Value::as_str)
        .map(|s| sanitize_single_line(s, 64))
        .filter(|s| !s.is_empty());
    let image_os = doc
        .get("os")
        .and_then(serde_json::Value::as_str)
        .map(|s| sanitize_single_line(s, 64))
        .filter(|s| !s.is_empty());
    Some((arch, image_os))
}

async fn send_cp_registry_get(
    ctx: &CpRegistryCtx<'_>,
    url: &Url,
    accept_header: Option<&str>,
    cached_bearer: Option<&str>,
) -> Result<(Response, Option<Zeroizing<String>>), AppError> {
    let initial_auth = match cached_bearer {
        Some(tok) => Some(Zeroizing::new(format!("Bearer {tok}"))),
        None => build_initial_auth_header(ctx.auth),
    };
    let resp = execute_single_get(
        ctx.client,
        url,
        accept_header,
        initial_auth.as_deref().map(String::as_str),
    )
    .await?;

    if resp.status().is_redirection() {
        return Err(AppError::new(
            ErrorCode::Forbidden,
            format!(
                "container registry returned HTTP {} redirect; redirects are forbidden by SSRF policy",
                resp.status().as_u16()
            ),
        ));
    }

    if resp.status() == StatusCode::UNAUTHORIZED
        && let Some(challenge) = resp
            .headers()
            .get(WWW_AUTHENTICATE)
            .and_then(|v| v.to_str().ok())
            .and_then(parse_bearer_challenge)
    {
        let token = exchange_cp_bearer_token(ctx, &challenge).await?;
        let bearer_hdr = Zeroizing::new(format!("Bearer {}", token.as_str()));
        let retry_resp =
            execute_single_get(ctx.client, url, accept_header, Some(bearer_hdr.as_str())).await?;
        if retry_resp.status().is_redirection() {
            return Err(AppError::new(
                ErrorCode::Forbidden,
                format!(
                    "container registry returned HTTP {} redirect after auth; redirects are forbidden",
                    retry_resp.status().as_u16()
                ),
            ));
        }
        check_registry_status(retry_resp.status())?;
        return Ok((retry_resp, Some(token)));
    }

    check_registry_status(resp.status())?;
    Ok((resp, cached_bearer.map(|s| Zeroizing::new(s.to_owned()))))
}

async fn execute_single_get(
    client: &Client,
    url: &Url,
    accept_header: Option<&str>,
    auth_header: Option<&str>,
) -> Result<Response, AppError> {
    let mut req = client.get(url.clone());
    if let Some(acc) = accept_header {
        req = req.header(ACCEPT, acc);
    }
    if let Some(auth_val) = auth_header {
        let mut hv = HeaderValue::from_str(auth_val).map_err(|_| {
            AppError::new(
                ErrorCode::InvalidInput,
                "invalid container registry Authorization header characters",
            )
        })?;
        hv.set_sensitive(true);
        req = req.header(AUTHORIZATION, hv);
    }
    req.send().await.map_err(|err| {
        if err.is_timeout() {
            AppError::new(
                ErrorCode::UpstreamTimeout,
                format!("container registry v2 request timed out: {err}"),
            )
        } else {
            AppError::new(
                ErrorCode::AgentUnreachable,
                format!("container registry v2 request failed: {err}"),
            )
        }
    })
}

fn check_registry_status(status: StatusCode) -> Result<(), AppError> {
    if status.is_success() {
        return Ok(());
    }
    let code = match status {
        StatusCode::UNAUTHORIZED => ErrorCode::Unauthorized,
        StatusCode::FORBIDDEN => ErrorCode::Forbidden,
        StatusCode::NOT_FOUND => ErrorCode::NotFound,
        StatusCode::TOO_MANY_REQUESTS => ErrorCode::RateLimited,
        _ => ErrorCode::AgentUnreachable,
    };
    Err(AppError::new(
        code,
        format!("container registry v2 returned HTTP {}", status.as_u16()),
    ))
}

fn build_initial_auth_header(auth: &EphemeralRegistryAuth) -> Option<Zeroizing<String>> {
    let secret = auth.secret.as_str();
    match auth
        .username
        .as_deref()
        .map(str::trim)
        .filter(|u| !u.is_empty())
    {
        Some(user) => {
            let raw = Zeroizing::new(format!("{user}:{secret}"));
            let encoded = Zeroizing::new(B64.encode(raw.as_bytes()));
            Some(Zeroizing::new(format!("Basic {}", encoded.as_str())))
        }
        None if !secret.is_empty() => Some(Zeroizing::new(format!("Bearer {secret}"))),
        None => None,
    }
}

struct BearerChallenge {
    realm: String,
    service: Option<String>,
    scope: Option<String>,
}

fn parse_bearer_challenge(header: &str) -> Option<BearerChallenge> {
    let trimmed = header.trim();
    if trimmed.len() < 7 || !trimmed[..7].eq_ignore_ascii_case("bearer ") {
        return None;
    }
    let rest = trimmed[7..].trim();
    let mut params: BTreeMap<String, String> = BTreeMap::new();
    let bytes = rest.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        while i < bytes.len() && matches!(bytes[i], b' ' | b',' | b'\t') {
            i += 1;
        }
        let key_start = i;
        while i < bytes.len() && bytes[i] != b'=' && bytes[i] != b',' {
            i += 1;
        }
        if i >= bytes.len() || bytes[i] != b'=' {
            break;
        }
        let key = rest[key_start..i].trim().to_ascii_lowercase();
        i += 1;
        if i >= bytes.len() {
            break;
        }
        let value = if bytes[i] == b'"' {
            i += 1;
            let mut val = String::new();
            while i < bytes.len() && bytes[i] != b'"' {
                if bytes[i] == b'\\' && i + 1 < bytes.len() {
                    i += 1;
                }
                val.push(bytes[i] as char);
                i += 1;
            }
            if i < bytes.len() && bytes[i] == b'"' {
                i += 1;
            }
            val
        } else {
            let val_start = i;
            while i < bytes.len() && bytes[i] != b',' {
                i += 1;
            }
            rest[val_start..i].trim().to_owned()
        };
        if !key.is_empty() {
            params.insert(key, value);
        }
    }
    let realm = params.remove("realm")?;
    if realm.is_empty() {
        return None;
    }
    Some(BearerChallenge {
        realm,
        service: params.remove("service").filter(|s| !s.is_empty()),
        scope: params.remove("scope").filter(|s| !s.is_empty()),
    })
}

async fn exchange_cp_bearer_token(
    ctx: &CpRegistryCtx<'_>,
    challenge: &BearerChallenge,
) -> Result<Zeroizing<String>, AppError> {
    let require_https = ctx.auth.tls_verify || ctx.base_url.scheme() == "https";
    if let Ok(parsed_realm) = Url::parse(challenge.realm.trim())
        && let Err(msg) =
            ensure_bearer_realm_https_if_required(ctx.base_url, &parsed_realm, ctx.auth.tls_verify)
    {
        return Err(AppError::new(ErrorCode::Forbidden, msg));
    }

    let (pinned_realm, realm_addrs) =
        resolve_and_pin_cp_registry_url(ctx.state, &challenge.realm, require_https, ctx.timeout)
            .await?;

    if let Err(msg) =
        ensure_bearer_realm_https_if_required(ctx.base_url, &pinned_realm.url, ctx.auth.tls_verify)
    {
        return Err(AppError::new(ErrorCode::Forbidden, msg));
    }

    let mut realm_url = pinned_realm.url.clone();
    {
        let mut pairs = realm_url.query_pairs_mut();
        if let Some(ref svc) = challenge.service {
            pairs.append_pair("service", svc);
        }
        if let Some(ref scope) = challenge.scope {
            pairs.append_pair("scope", scope);
        }
    }

    let realm_client = build_cp_pinned_client(
        &pinned_realm,
        &realm_addrs,
        ctx.auth.tls_verify,
        ctx.timeout,
    )?;
    let basic_auth = build_initial_auth_header(ctx.auth);
    let resp = execute_single_get(
        &realm_client,
        &realm_url,
        None,
        basic_auth.as_deref().map(String::as_str),
    )
    .await?;

    if resp.status().is_redirection() {
        return Err(AppError::new(
            ErrorCode::Forbidden,
            "container registry bearer realm returned redirect; redirects are forbidden by SSRF policy",
        ));
    }
    check_registry_status(resp.status())?;

    let body = read_bounded_body(resp, REGISTRY_V2_MAX_TOKEN_BODY_BYTES).await?;
    let parsed: BearerTokenWire = serde_json::from_slice(&body).map_err(|err| {
        AppError::new(
            ErrorCode::Unauthorized,
            format!("invalid JSON from registry bearer realm: {err}"),
        )
    })?;
    let raw_tok = parsed
        .token
        .or(parsed.access_token)
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            AppError::new(
                ErrorCode::Unauthorized,
                "registry bearer realm response omitted token",
            )
        })?;
    Ok(Zeroizing::new(raw_tok))
}

async fn read_bounded_body(mut resp: Response, max_bytes: usize) -> Result<Vec<u8>, AppError> {
    let mut buf = Vec::with_capacity(4096.min(max_bytes));
    while let Some(chunk) = resp.chunk().await.map_err(|err| {
        if err.is_timeout() {
            AppError::new(
                ErrorCode::UpstreamTimeout,
                format!("timed out reading registry v2 response body: {err}"),
            )
        } else {
            AppError::new(
                ErrorCode::AgentUnreachable,
                format!("error reading registry v2 response body: {err}"),
            )
        }
    })? {
        if buf.len().saturating_add(chunk.len()) > max_bytes {
            return Err(AppError::new(
                ErrorCode::InvalidInput,
                format!("registry v2 response body exceeded {max_bytes} byte cap"),
            ));
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(buf)
}

fn scrub_cp_registry_err(err: AppError, secret: Option<&str>) -> AppError {
    let mut scrubbed = InStreamRedactor::redact_str(err.message());
    if let Some(sec) = secret
        && !sec.is_empty()
    {
        scrubbed = scrubbed.replace(sec, "[REDACTED]");
    }
    AppError::new(err.code(), sanitize_single_line(&scrubbed, 512))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn cp_registry_url_validator_blocks_sensitive_ports_and_https_downgrade() {
        for &port in REGISTRY_V2_SENSITIVE_PORTS {
            let prod_err = validate_cp_registry_url_inner(
                false,
                &format!("https://registry.example.com:{port}"),
                true,
            )
            .unwrap_err();
            assert_eq!(
                prod_err.code(),
                ErrorCode::Forbidden,
                "prod CP validator must block sensitive port :{port}"
            );

            let lb_err =
                validate_cp_registry_url_inner(true, &format!("http://127.0.0.1:{port}"), false)
                    .unwrap_err();
            assert_eq!(
                lb_err.code(),
                ErrorCode::Forbidden,
                "loopback CP validator must block sensitive port :{port}"
            );
        }

        // Standard registry ports allowed.
        assert!(
            validate_cp_registry_url_inner(false, "https://registry.example.com:5000", true)
                .is_ok()
        );
        assert!(validate_cp_registry_url_inner(true, "http://127.0.0.1:5000", false).is_ok());

        // Plaintext http:// rejected whenever require_https=true (e.g. base_url=https:// or tls_verify=true).
        let downgrade_prod =
            validate_cp_registry_url_inner(false, "http://auth.example.com/token", true)
                .unwrap_err();
        assert_eq!(downgrade_prod.code(), ErrorCode::Forbidden);
        let downgrade_lb =
            validate_cp_registry_url_inner(true, "http://127.0.0.1:5000/token", true).unwrap_err();
        assert_eq!(downgrade_lb.code(), ErrorCode::Forbidden);

        // HTTPS base_url with tls_verify=false (self-signed cert) still forbids http:// Bearer realm.
        let https_base = Url::parse("https://registry.example.com:5000").unwrap();
        let http_realm = Url::parse("http://auth.example.com/token").unwrap();
        assert!(ensure_bearer_realm_https_if_required(&https_base, &http_realm, false).is_err());
    }
}
