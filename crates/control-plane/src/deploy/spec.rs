//! Domain spec validation, SSRF URL checks, RBAC scope enforcement, and DB row mapping for `deploy_apps`.

#![forbid(unsafe_code)]

use std::collections::HashSet;

use common::ssrf::validate_https_url_with_allowed_private;
use common::{
    ClusterId, DeployBuildKind, ErrorCode, NodeId, UserId, WorkspaceId, validate_deploy_slug,
    validate_git_branch, validate_relative_repo_path,
};
use rand::RngCore;
use rand::rngs::OsRng;
use secrecy::{ExposeSecret, SecretString};
use serde_json::json;
use sqlx::{Postgres, Row, Transaction};
use uuid::Uuid;

use crate::AppState;
use crate::approvals::{
    GovernanceApprovalAudit, canonical_payload_sha256,
    consume_mandatory_four_eyes_defer_audit_in_tx_with_governance,
};
use crate::auth::{AuthUser, StepUpVerified, WorkspaceRole};
use crate::db::begin_workspace_tx;
use crate::error::AppError;
use crate::workloads::k8s::validate_k8s_dns_label;
use crate::workloads::rbac_scope::{
    MemberRbacScope, RequestAuditCtx, check_docker_node_scope, load_member_rbac_scope,
};

use super::{DeployAppDto, DeployAppLastStatus, build_kind_as_str, parse_build_kind_db};

pub(crate) const DEPLOY_APP_COLS: &str = "id, workspace_id, name, slug, build_kind, node_id, \
    cluster_id, k8s_namespace, repo_url, branch, git_username, dockerfile_path, compose_path, \
    manifest_path, build_context_dir, target_port, host_port, public_domain, allow_bind_mounts, \
    auto_deploy, require_approval, (deploy_token_enc IS NOT NULL) AS has_deploy_token, \
    deploy_token_key_version, webhook_secret_key_version, active_release_id, last_status, \
    last_commit_sha, last_deployed_at, last_webhook_at, created_by, created_at, updated_at";

pub(crate) const DEFAULT_BRANCH: &str = "main";
pub(crate) const DEFAULT_CONTEXT_DIR: &str = ".";
const DEFAULT_DOCKERFILE_PATH: &str = "Dockerfile";
const DEFAULT_COMPOSE_PATH: &str = "docker-compose.yml";
const MAX_DEPLOY_TOKEN_BYTES: usize = 16_384;

pub(crate) struct RawAppSpec<'a> {
    pub name: &'a str,
    pub slug: &'a str,
    pub build_kind: DeployBuildKind,
    pub node_id: Option<NodeId>,
    pub cluster_id: Option<ClusterId>,
    pub k8s_namespace: Option<&'a str>,
    pub repo_url: &'a str,
    pub branch: &'a str,
    pub git_username: Option<&'a str>,
    pub dockerfile_path: Option<&'a str>,
    pub compose_path: Option<&'a str>,
    pub manifest_path: Option<&'a str>,
    pub build_context_dir: &'a str,
    pub target_port: Option<u16>,
    pub host_port: Option<u16>,
    pub public_domain: Option<&'a str>,
    pub allow_bind_mounts: bool,
    pub auto_deploy: bool,
    pub require_approval: bool,
}

pub(crate) struct NormalizedAppSpec {
    pub name: String,
    pub slug: String,
    pub build_kind: DeployBuildKind,
    pub node_id: Option<NodeId>,
    pub cluster_id: Option<ClusterId>,
    pub k8s_namespace: Option<String>,
    pub repo_url: String,
    pub branch: String,
    pub git_username: Option<String>,
    pub dockerfile_path: Option<String>,
    pub compose_path: Option<String>,
    pub manifest_path: Option<String>,
    pub build_context_dir: String,
    pub target_port: Option<u16>,
    pub host_port: Option<u16>,
    pub public_domain: Option<String>,
    pub allow_bind_mounts: bool,
    pub auto_deploy: bool,
    pub require_approval: bool,
}

impl NormalizedAppSpec {
    pub(crate) fn is_privileged(&self) -> bool {
        self.allow_bind_mounts
            || self.host_port.is_some_and(|p| p < 1024)
            || self
                .k8s_namespace
                .as_deref()
                .is_some_and(|ns| ns.eq_ignore_ascii_case("kube-system"))
    }
}

pub(crate) fn bad_in(msg: impl Into<String>) -> AppError {
    AppError::new(ErrorCode::InvalidInput, msg)
}

pub(crate) fn not_found() -> AppError {
    AppError::new(ErrorCode::NotFound, "deploy application not found")
}

pub(crate) fn map_unique_err(err: sqlx::Error) -> AppError {
    if let sqlx::Error::Database(ref db_err) = err
        && db_err.code().as_deref() == Some("23505")
    {
        return AppError::new(
            ErrorCode::Conflict,
            "a deploy application with this name or slug already exists in workspace",
        );
    }
    err.into()
}

pub(crate) fn generate_webhook_secret_hex() -> String {
    let mut raw = [0_u8; 32];
    OsRng.fill_bytes(&mut raw);
    hex::encode(raw)
}

/// Validates a Git repository URL via `common::ssrf` + `ALLOW_PRIVATE_GIT_CIDRS` (fail-closed).
pub fn validate_repo_url(state: &AppState, raw: &str) -> Result<String, AppError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 2048
        || trimmed.starts_with('-')
        || trimmed.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(bad_in("invalid repo_url"));
    }
    #[cfg(any(test, feature = "test-support"))]
    let res = if state.config.allow_loopback_git_http_for_tests {
        common::ssrf::validate_url_allowing_http_loopback_for_test(
            trimmed,
            None,
            &state.config.deploy.allow_private_git_cidrs,
        )
    } else {
        validate_https_url_with_allowed_private(
            trimmed,
            None,
            &state.config.deploy.allow_private_git_cidrs,
        )
    };
    #[cfg(not(any(test, feature = "test-support")))]
    let res = validate_https_url_with_allowed_private(
        trimmed,
        None,
        &state.config.deploy.allow_private_git_cidrs,
    );
    res.map_err(|err| bad_in(format!("SSRF guard rejected repo_url: {err}")))?;
    Ok(trimmed.to_owned())
}

pub(crate) fn validate_optional_deploy_token(
    tok: Option<&SecretString>,
) -> Result<Option<&str>, AppError> {
    let Some(secret) = tok else { return Ok(None) };
    let raw = secret.expose_secret();
    if raw.trim().is_empty()
        || raw.len() > MAX_DEPLOY_TOKEN_BYTES
        || raw.chars().any(char::is_control)
    {
        return Err(bad_in(
            "deploy_token must be 1..=16384 non-blank printable characters",
        ));
    }
    Ok(Some(raw))
}

fn validate_file_path(raw: &str, field: &str) -> Result<String, AppError> {
    let t = raw.trim();
    validate_relative_repo_path(t).map_err(|err| bad_in(format!("{field}: {err}")))?;
    if t == "." {
        return Err(bad_in(format!("{field} must be a file path, not '.'")));
    }
    Ok(t.to_owned())
}

pub(crate) fn normalize_app_spec(
    state: &AppState,
    raw: &RawAppSpec<'_>,
) -> Result<NormalizedAppSpec, AppError> {
    let name = raw.name.trim();
    if name.is_empty() || name.chars().count() > 128 || name.chars().any(char::is_control) {
        return Err(bad_in("app name must be 1..=128 printable characters"));
    }
    let slug = raw.slug.trim().to_owned();
    validate_deploy_slug(&slug)?;
    let repo_url = validate_repo_url(state, raw.repo_url)?;
    let branch = raw.branch.trim().to_owned();
    validate_git_branch(&branch)?;
    let git_username = match raw.git_username.map(str::trim).filter(|s| !s.is_empty()) {
        None => None,
        Some(u) if u.len() <= 256 && !u.contains(':') && !u.chars().any(char::is_control) => {
            Some(u.to_owned())
        }
        Some(_) => {
            return Err(bad_in(
                "git_username must be 1..=256 printable characters without ':'",
            ));
        }
    };
    let build_context_dir = raw.build_context_dir.trim().to_owned();
    validate_relative_repo_path(&build_context_dir)?;
    let public_domain = match raw.public_domain.map(str::trim).filter(|s| !s.is_empty()) {
        None => None,
        Some(d)
            if d.len() <= 253
                && !d.starts_with('.')
                && !d.ends_with('.')
                && !d.starts_with('-')
                && !d.contains("..")
                && d.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.')) =>
        {
            Some(d.to_ascii_lowercase())
        }
        Some(_) => return Err(bad_in("invalid public_domain hostname")),
    };
    if raw.target_port == Some(0) || raw.host_port == Some(0) {
        return Err(bad_in("target_port and host_port must be 1..=65535"));
    }
    if raw.host_port.is_some() && raw.target_port.is_none() {
        return Err(bad_in("host_port requires target_port"));
    }

    let (node_id, cluster_id, k8s_namespace, dockerfile_path, compose_path, manifest_path) =
        match raw.build_kind {
            DeployBuildKind::Dockerfile => {
                let nid = raw
                    .node_id
                    .ok_or_else(|| bad_in("dockerfile app requires node_id"))?;
                if raw.cluster_id.is_some()
                    || raw.k8s_namespace.is_some()
                    || raw.compose_path.is_some()
                    || raw.manifest_path.is_some()
                {
                    return Err(bad_in(
                        "dockerfile app forbids cluster_id, k8s_namespace, compose_path, manifest_path",
                    ));
                }
                let df = validate_file_path(
                    raw.dockerfile_path.unwrap_or(DEFAULT_DOCKERFILE_PATH),
                    "dockerfile_path",
                )?;
                (Some(nid), None, None, Some(df), None, None)
            }
            DeployBuildKind::Compose => {
                let nid = raw
                    .node_id
                    .ok_or_else(|| bad_in("compose app requires node_id"))?;
                if raw.cluster_id.is_some()
                    || raw.k8s_namespace.is_some()
                    || raw.dockerfile_path.is_some()
                    || raw.manifest_path.is_some()
                {
                    return Err(bad_in(
                        "compose app forbids cluster_id, k8s_namespace, dockerfile_path, manifest_path",
                    ));
                }
                let cmp = validate_file_path(
                    raw.compose_path.unwrap_or(DEFAULT_COMPOSE_PATH),
                    "compose_path",
                )?;
                (Some(nid), None, None, None, Some(cmp), None)
            }
            DeployBuildKind::K8sManifest => {
                let cid = raw
                    .cluster_id
                    .ok_or_else(|| bad_in("k8s_manifest app requires cluster_id"))?;
                let ns = validate_k8s_dns_label(
                    raw.k8s_namespace
                        .ok_or_else(|| bad_in("k8s_manifest app requires k8s_namespace"))?,
                    "namespace",
                )?;
                let man = validate_file_path(
                    raw.manifest_path
                        .ok_or_else(|| bad_in("k8s_manifest app requires manifest_path"))?,
                    "manifest_path",
                )?;
                if raw.dockerfile_path.is_some()
                    || raw.compose_path.is_some()
                    || raw.target_port.is_some()
                    || raw.host_port.is_some()
                    || raw.allow_bind_mounts
                {
                    return Err(bad_in(
                        "k8s_manifest app forbids dockerfile_path, compose_path, target_port, host_port, and allow_bind_mounts",
                    ));
                }
                (raw.node_id, Some(cid), Some(ns), None, None, Some(man))
            }
        };

    Ok(NormalizedAppSpec {
        name: name.to_owned(),
        slug,
        build_kind: raw.build_kind,
        node_id,
        cluster_id,
        k8s_namespace,
        repo_url,
        branch,
        git_username,
        dockerfile_path,
        compose_path,
        manifest_path,
        build_context_dir,
        target_port: raw.target_port,
        host_port: raw.host_port,
        public_domain,
        allow_bind_mounts: raw.allow_bind_mounts,
        auto_deploy: raw.auto_deploy,
        require_approval: raw.require_approval,
    })
}

pub(crate) fn row_to_app_dto(
    row: &sqlx::postgres::PgRow,
    webhook_secret: Option<String>,
) -> Result<DeployAppDto, AppError> {
    let id: Uuid = row.try_get("id")?;
    let ws = WorkspaceId::from_uuid(row.try_get("workspace_id")?);
    Ok(DeployAppDto {
        id,
        workspace_id: ws,
        name: row.try_get("name")?,
        slug: row.try_get("slug")?,
        build_kind: parse_build_kind_db(&row.try_get::<String, _>("build_kind")?)?,
        node_id: row
            .try_get::<Option<Uuid>, _>("node_id")?
            .map(NodeId::from_uuid),
        cluster_id: row
            .try_get::<Option<Uuid>, _>("cluster_id")?
            .map(ClusterId::from_uuid),
        k8s_namespace: row.try_get("k8s_namespace")?,
        repo_url: row.try_get("repo_url")?,
        branch: row.try_get("branch")?,
        git_username: row.try_get("git_username")?,
        dockerfile_path: row.try_get("dockerfile_path")?,
        compose_path: row.try_get("compose_path")?,
        manifest_path: row.try_get("manifest_path")?,
        build_context_dir: row.try_get("build_context_dir")?,
        target_port: row
            .try_get::<Option<i32>, _>("target_port")?
            .and_then(|p| u16::try_from(p).ok()),
        host_port: row
            .try_get::<Option<i32>, _>("host_port")?
            .and_then(|p| u16::try_from(p).ok()),
        public_domain: row.try_get("public_domain")?,
        allow_bind_mounts: row.try_get("allow_bind_mounts")?,
        auto_deploy: row.try_get("auto_deploy")?,
        require_approval: row.try_get("require_approval")?,
        has_deploy_token: row.try_get("has_deploy_token")?,
        deploy_token_key_version: row.try_get("deploy_token_key_version")?,
        webhook_secret_key_version: row.try_get("webhook_secret_key_version")?,
        webhook_url_path: format!("/api/v1/deploy/webhooks/{ws}/{id}"),
        active_release_id: row.try_get("active_release_id")?,
        last_status: DeployAppLastStatus::parse_db(&row.try_get::<String, _>("last_status")?)?,
        last_commit_sha: row.try_get("last_commit_sha")?,
        last_deployed_at: row.try_get("last_deployed_at")?,
        last_webhook_at: row.try_get("last_webhook_at")?,
        created_by: row
            .try_get::<Option<Uuid>, _>("created_by")?
            .map(UserId::from_uuid),
        created_at: row.try_get("created_at")?,
        updated_at: row.try_get("updated_at")?,
        webhook_secret,
    })
}

pub(crate) async fn check_app_member_scope(
    state: &AppState,
    ws_id: WorkspaceId,
    auth: &crate::auth::AuthUser,
    node_id: Option<NodeId>,
    cluster_id: Option<ClusterId>,
    k8s_namespace: Option<&str>,
) -> Result<MemberRbacScope, AppError> {
    let scope = load_member_rbac_scope(state, ws_id, auth).await?;
    if let Some(nid) = node_id {
        check_docker_node_scope(state, ws_id, auth, nid).await?;
    }
    if let Some(cid) = cluster_id {
        scope.check_cluster(cid)?;
    }
    if let Some(ns) = k8s_namespace {
        scope.check_namespace(ns)?;
    }
    Ok(scope)
}

pub(crate) fn app_visible_to_scope(
    dto: &DeployAppDto,
    scope: &MemberRbacScope,
    allowed_nodes: Option<&HashSet<NodeId>>,
) -> bool {
    dto.node_id
        .is_none_or(|nid| allowed_nodes.is_none_or(|set| set.contains(&nid)))
        && dto
            .cluster_id
            .is_none_or(|cid| scope.check_cluster(cid).is_ok())
        && dto
            .k8s_namespace
            .as_deref()
            .is_none_or(|ns| scope.check_namespace(ns).is_ok())
}

pub(crate) async fn verify_targets_exist_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    ws_id: WorkspaceId,
    node_id: Option<NodeId>,
    cluster_id: Option<ClusterId>,
) -> Result<(), AppError> {
    if let Some(nid) = node_id {
        let ok: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM nodes WHERE id = $1 AND workspace_id = $2)",
        )
        .bind(nid.as_uuid())
        .bind(ws_id.as_uuid())
        .fetch_one(&mut **tx)
        .await?;
        if !ok {
            return Err(bad_in("target node_id does not exist in active workspace"));
        }
    }
    if let Some(cid) = cluster_id {
        let ok: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM clusters WHERE id = $1 AND workspace_id = $2 AND kind = 'kubernetes')",
        )
        .bind(cid.as_uuid())
        .bind(ws_id.as_uuid())
        .fetch_one(&mut **tx)
        .await?;
        if !ok {
            return Err(bad_in(
                "target cluster_id does not exist as a Kubernetes cluster in active workspace",
            ));
        }
    }
    Ok(())
}

pub(crate) async fn load_deploy_app_for_member(
    state: &AppState,
    ctx: &RequestAuditCtx,
    app_id: Uuid,
) -> Result<(DeployAppDto, MemberRbacScope), AppError> {
    let mut tx = begin_workspace_tx(&state.pool, ctx.ws.workspace_id).await?;
    let sql =
        format!("SELECT {DEPLOY_APP_COLS} FROM deploy_apps WHERE id = $1 AND workspace_id = $2");
    let row = sqlx::query(&sql)
        .bind(app_id)
        .bind(ctx.ws.workspace_id.as_uuid())
        .fetch_optional(&mut *tx)
        .await?
        .ok_or_else(not_found)?;
    tx.commit().await?;
    let dto = row_to_app_dto(&row, None)?;
    let scope = check_app_member_scope(
        state,
        ctx.ws.workspace_id,
        &ctx.auth,
        dto.node_id,
        dto.cluster_id,
        dto.k8s_namespace.as_deref(),
    )
    .await?;
    Ok((dto, scope))
}

pub(crate) async fn load_deploy_app_for_update_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    ws_id: WorkspaceId,
    app_id: Uuid,
) -> Result<DeployAppDto, AppError> {
    let sql = format!(
        "SELECT {DEPLOY_APP_COLS} FROM deploy_apps WHERE id = $1 AND workspace_id = $2 FOR UPDATE"
    );
    let row = sqlx::query(&sql)
        .bind(app_id)
        .bind(ws_id.as_uuid())
        .fetch_optional(&mut **tx)
        .await?
        .ok_or_else(not_found)?;
    row_to_app_dto(&row, None)
}

/// Verifies live `users.is_active` and `workspace_members.role` inside an active write TX.
pub(crate) async fn verify_active_deploy_creator_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    ws_id: WorkspaceId,
    created_by: Option<UserId>,
    require_admin: bool,
) -> Result<(AuthUser, WorkspaceRole), AppError> {
    let Some(uid) = created_by else {
        return Err(AppError::new(
            ErrorCode::Forbidden,
            "deploy app has no active creator for webhook execution",
        ));
    };
    let row = sqlx::query(
        "SELECT m.role, u.is_active, u.is_superadmin \
         FROM workspace_members m \
         JOIN users u ON u.id = m.user_id \
         WHERE m.workspace_id = $1 AND m.user_id = $2",
    )
    .bind(ws_id.as_uuid())
    .bind(uid.as_uuid())
    .fetch_optional(&mut **tx)
    .await?;
    let Some(row) = row else {
        return Err(AppError::new(
            ErrorCode::Forbidden,
            "deploy app creator is no longer an active workspace member",
        ));
    };
    let is_active: bool = row.try_get("is_active")?;
    let is_superadmin: bool = row.try_get("is_superadmin")?;
    let role: WorkspaceRole = row.try_get::<String, _>("role")?.parse()?;
    let min_role = if require_admin {
        WorkspaceRole::Admin
    } else {
        WorkspaceRole::Operator
    };
    if !is_active || !role.satisfies(min_role) {
        return Err(AppError::new(
            ErrorCode::Forbidden,
            "deploy app creator lacks active permission for webhook auto-deploy",
        ));
    }
    Ok((
        AuthUser {
            user_id: uid,
            is_superadmin,
            session_id: None,
            token_session_id: None,
        },
        role,
    ))
}

/// Mandatory governance gate: consumes Step-Up first (atomically inside `tx`) and passes the
/// authoritative `step_up.used_totp` into 4-Eyes so `approval.consumed` always records accurate `step_up`.
pub(crate) async fn consume_deploy_mandatory_gov_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    state: &AppState,
    ctx: &RequestAuditCtx,
    action: &str,
    target_binding: &str,
    payload_sha: &[u8; 32],
) -> Result<(bool, GovernanceApprovalAudit), AppError> {
    let step_up = StepUpVerified::consume_with_governance_in_tx(
        tx,
        state,
        &ctx.headers,
        &ctx.auth,
        ctx.ws,
        Some((action, target_binding)),
    )
    .await?;
    let audit = consume_mandatory_four_eyes_defer_audit_in_tx_with_governance(
        tx,
        ctx.ws.workspace_id,
        ctx.auth.user_id,
        ctx.ws.role,
        ctx.auth.session_id.is_some(),
        ctx.req_id.as_uuid(),
        ctx.ip_addr,
        &ctx.headers,
        action,
        target_binding,
        payload_sha,
        step_up.used_totp,
    )
    .await?;
    Ok((step_up.used_totp, audit))
}

pub(crate) fn deploy_app_create_payload_sha(spec: &NormalizedAppSpec) -> [u8; 32] {
    canonical_payload_sha256(&json!({
        "slug": &spec.slug,
        "build_kind": build_kind_as_str(spec.build_kind),
        "node_id": spec.node_id,
        "cluster_id": spec.cluster_id,
        "k8s_namespace": &spec.k8s_namespace,
        "repo_url": &spec.repo_url,
        "branch": &spec.branch,
        "dockerfile_path": &spec.dockerfile_path,
        "compose_path": &spec.compose_path,
        "manifest_path": &spec.manifest_path,
        "build_context_dir": &spec.build_context_dir,
        "allow_bind_mounts": spec.allow_bind_mounts,
        "auto_deploy": spec.auto_deploy,
        "require_approval": spec.require_approval,
        "target_port": spec.target_port,
        "host_port": spec.host_port,
    }))
}

pub(crate) fn deploy_app_update_payload_sha(app_id: Uuid, spec: &NormalizedAppSpec) -> [u8; 32] {
    canonical_payload_sha256(&json!({
        "app_id": app_id,
        "slug": &spec.slug,
        "build_kind": build_kind_as_str(spec.build_kind),
        "node_id": spec.node_id,
        "cluster_id": spec.cluster_id,
        "k8s_namespace": &spec.k8s_namespace,
        "repo_url": &spec.repo_url,
        "branch": &spec.branch,
        "dockerfile_path": &spec.dockerfile_path,
        "compose_path": &spec.compose_path,
        "manifest_path": &spec.manifest_path,
        "build_context_dir": &spec.build_context_dir,
        "allow_bind_mounts": spec.allow_bind_mounts,
        "auto_deploy": spec.auto_deploy,
        "require_approval": spec.require_approval,
        "target_port": spec.target_port,
        "host_port": spec.host_port,
    }))
}

pub(crate) fn deploy_env_mutate_payload_sha(
    app_id: Uuid,
    sorted_keys: &[String],
    op: &str,
) -> [u8; 32] {
    canonical_payload_sha256(&json!({
        "app_id": app_id,
        "op": op,
        "keys": sorted_keys,
    }))
}

/// Shared canonical payload digest used by BOTH `POST /deploy` and webhook-queued `change_requests`.
pub(crate) fn deploy_trigger_payload_sha(
    app: &DeployAppDto,
    branch: &str,
    commit_sha: Option<&str>,
    registry_ids: &[Uuid],
) -> [u8; 32] {
    let mut sorted_registries = registry_ids.to_vec();
    sorted_registries.sort();
    canonical_payload_sha256(&json!({
        "app_id": app.id,
        "repo_url": &app.repo_url,
        "branch": branch,
        "commit_sha": commit_sha,
        "build_kind": build_kind_as_str(app.build_kind),
        "node_id": app.node_id,
        "cluster_id": app.cluster_id,
        "k8s_namespace": &app.k8s_namespace,
        "dockerfile_path": &app.dockerfile_path,
        "compose_path": &app.compose_path,
        "manifest_path": &app.manifest_path,
        "build_context_dir": &app.build_context_dir,
        "allow_bind_mounts": app.allow_bind_mounts,
        "registry_ids": sorted_registries,
    }))
}

pub(crate) fn deploy_rollback_payload_sha(
    app: &DeployAppDto,
    release_id: Uuid,
    commit_sha: Option<&str>,
    image_tag: Option<&str>,
) -> [u8; 32] {
    canonical_payload_sha256(&json!({
        "app_id": app.id,
        "release_id": release_id,
        "commit_sha": commit_sha,
        "image_tag": image_tag,
        "repo_url": &app.repo_url,
        "build_kind": build_kind_as_str(app.build_kind),
        "node_id": app.node_id,
        "cluster_id": app.cluster_id,
        "k8s_namespace": &app.k8s_namespace,
        "dockerfile_path": &app.dockerfile_path,
        "compose_path": &app.compose_path,
        "manifest_path": &app.manifest_path,
        "build_context_dir": &app.build_context_dir,
        "allow_bind_mounts": app.allow_bind_mounts,
    }))
}
