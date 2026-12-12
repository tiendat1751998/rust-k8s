//! Helm Chart Repository CRUD (`EnvelopeCipher` v2 + PG16 `FORCE`-RLS), SSRF-pinned Sync, Search, and `.tgz` Chart Inspection.

use axum::Json;
use axum::extract::rejection::{JsonRejection, QueryRejection};
use axum::extract::{Path, Query, State};
use axum::response::IntoResponse;
use chrono::{DateTime, Utc};
use common::{
    Capability, DomainError, ErrorCode, InStreamRedactor, PageCursor, WorkspaceId, clamp_limit,
    sha256_hex, validate_public_ca_pem_only,
};
use http::StatusCode;
use serde::{Deserialize, Serialize};
use serde_json::json;
use sqlx::Row;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::AppState;
use crate::alerts::rules::map_json_rejection;
use crate::approvals::{
    ACTION_HELM_REPO_DELETE, ACTION_HELM_REPO_MUTATE, canonical_payload_sha256,
};
use crate::auth::{StepUpVerified, WorkspaceRole};
use crate::db::{AuditEventInsert, begin_workspace_tx, record_audit_event};
use crate::error::AppError;
use crate::http::{ok_json, paginated_json};
use crate::workloads::k8s_helm_archive::{
    DecryptedHelmRepoAuth, HelmRepoAuthKind, download_verified_chart_tgz,
    extract_chart_metadata_files, fetch_and_parse_helm_index, validate_helm_repo_url,
};
use crate::workloads::rbac_scope::{RequestAuditCtx, consume_governance_gates_on_tx};

pub const STEP_UP_HELM_REPO_MUTATE: &str = "helm.repo.mutate";
pub const STEP_UP_HELM_REPO_DELETE: &str = "helm.repo.delete";
const MAX_CA_CERT_PEM_BYTES: usize = 65_536;
const MAX_REPO_SECRET_BYTES: usize = 16_384;
const DEFAULT_CHART_SEARCH_LIMIT: u16 = 50;
const MAX_CHART_SEARCH_LIMIT: u16 = 100;

const HELM_REPO_COLS: &str = "id, workspace_id, name, url, auth_kind, username, \
    (auth_enc IS NOT NULL) AS has_auth, auth_key_version, \
    (ca_cert_pem IS NOT NULL) AS has_ca_cert, last_synced_at, last_sync_status, \
    last_sync_error, charts_count, index_etag, index_sha256, created_at, updated_at";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HelmRepoSyncStatus {
    Ok,
    Error,
}

impl HelmRepoSyncStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Error => "error",
        }
    }

    fn parse_opt(raw: Option<String>) -> Result<Option<Self>, AppError> {
        match raw.as_deref() {
            None => Ok(None),
            Some("ok") => Ok(Some(Self::Ok)),
            Some("error") => Ok(Some(Self::Error)),
            Some(other) => Err(AppError::new(
                ErrorCode::InternalError,
                format!("corrupt helm_repositories.last_sync_status '{other}'"),
            )),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct HelmRepoDto {
    pub id: Uuid,
    pub workspace_id: WorkspaceId,
    pub name: String,
    pub url: String,
    pub auth_kind: HelmRepoAuthKind,
    pub username: Option<String>,
    pub has_auth: bool,
    pub auth_key_version: i16,
    pub has_ca_cert: bool,
    pub last_synced_at: Option<DateTime<Utc>>,
    pub last_sync_status: Option<HelmRepoSyncStatus>,
    pub last_sync_error: Option<String>,
    pub charts_count: i32,
    pub index_etag: Option<String>,
    pub index_sha256: Option<String>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ListHelmReposQuery {
    #[serde(default)]
    pub cursor: Option<String>,
    #[serde(default)]
    pub limit: Option<u16>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SearchHelmChartsQuery {
    #[serde(default)]
    pub q: Option<String>,
    #[serde(default)]
    pub limit: Option<u16>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateHelmRepoRequest {
    pub name: String,
    pub url: String,
    #[serde(default = "default_auth_none")]
    pub auth_kind: HelmRepoAuthKind,
    #[serde(default)]
    pub username: Option<String>,
    #[serde(default)]
    pub secret: Option<String>,
    #[serde(default)]
    pub ca_cert_pem: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateHelmRepoRequest {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub auth_kind: Option<HelmRepoAuthKind>,
    #[serde(default)]
    pub username: Option<String>,
    #[serde(default)]
    pub secret: Option<String>,
    #[serde(default)]
    pub ca_cert_pem: Option<String>,
    #[serde(default)]
    pub clear_ca_cert: bool,
}

pub(crate) struct LoadedHelmRepo {
    pub id: Uuid,
    pub name: String,
    pub url: String,
    pub auth: DecryptedHelmRepoAuth,
    pub ca_cert_pem: Option<String>,
}

fn default_auth_none() -> HelmRepoAuthKind {
    HelmRepoAuthKind::None
}

fn helm_repo_aad(repo_id: Uuid) -> String {
    format!("helm_repo:{repo_id}:auth")
}

fn bad_input(msg: impl Into<String>) -> AppError {
    AppError::new(ErrorCode::InvalidInput, msg)
}

fn not_found() -> AppError {
    AppError::new(
        ErrorCode::NotFound,
        "Helm repository not found in workspace",
    )
}

async fn record_repo_audit_on_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    state: &AppState,
    ctx: &RequestAuditCtx,
    step_up: bool,
    action: &str,
    target_id: &str,
    metadata: serde_json::Value,
) -> Result<(), AppError> {
    record_audit_event(
        tx,
        state.audit_chain_key.as_bytes(),
        AuditEventInsert {
            workspace_id: ctx.ws.workspace_id,
            actor_user_id: Some(ctx.auth.user_id),
            request_id: ctx.req_id.as_uuid(),
            step_up,
            action,
            target_type: "helm_repository",
            target_id,
            metadata,
            ip_addr: ctx.ip_addr,
        },
    )
    .await?;
    Ok(())
}

fn map_query_err(err: QueryRejection) -> AppError {
    bad_input(format!("invalid query parameters: {err}"))
}

fn map_pg_unique_or_err(err: sqlx::Error) -> AppError {
    if let sqlx::Error::Database(ref db_err) = err
        && db_err.code().as_deref() == Some("23505")
    {
        return AppError::new(
            ErrorCode::Conflict,
            "a Helm repository with this name already exists in workspace",
        );
    }
    err.into()
}

fn validate_repo_name(raw: &str) -> Result<String, AppError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 64
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(bad_input(
            "Helm repository name must be 1..=64 ASCII alphanumeric, '-', '_', or '.' characters",
        ));
    }
    Ok(trimmed.to_owned())
}

fn validate_chart_or_version_ident(raw: &str, field: &str) -> Result<String, AppError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 128
        || trimmed.contains("..")
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.chars().any(char::is_control)
    {
        return Err(bad_input(format!("invalid Helm {field}")));
    }
    Ok(trimmed.to_owned())
}

fn validate_optional_ca_pem(raw: Option<&str>) -> Result<Option<String>, AppError> {
    match raw.map(str::trim).filter(|s| !s.is_empty()) {
        None => Ok(None),
        Some(pem) => {
            if pem.len() > MAX_CA_CERT_PEM_BYTES {
                return Err(bad_input("ca_cert_pem exceeds maximum 65536 byte limit"));
            }
            validate_public_ca_pem_only(pem)?;
            Ok(Some(pem.to_owned()))
        }
    }
}

fn validate_repo_auth_inputs(
    kind: HelmRepoAuthKind,
    username: Option<&str>,
    secret: Option<&str>,
    allow_preserve_secret: bool,
) -> Result<(Option<String>, Option<Zeroizing<String>>), AppError> {
    let clean_user = username.map(str::trim).filter(|s| !s.is_empty());
    if let Some(raw_sec) = secret
        && raw_sec.trim().is_empty()
    {
        return Err(bad_input(
            "Helm repository auth secret must not be empty or whitespace-only",
        ));
    }
    let clean_sec = secret;
    if let Some(s) = clean_sec
        && (s.len() > MAX_REPO_SECRET_BYTES || s.chars().any(char::is_control))
    {
        return Err(bad_input(
            "Helm repository auth secret must be <= 16384 printable characters",
        ));
    }
    match kind {
        HelmRepoAuthKind::None => {
            if clean_user.is_some() || clean_sec.is_some() {
                return Err(bad_input(
                    "auth_kind 'none' must not supply username or secret",
                ));
            }
            Ok((None, None))
        }
        HelmRepoAuthKind::Basic => {
            let user = clean_user
                .ok_or_else(|| bad_input("auth_kind 'basic' requires a non-empty username"))?;
            if user.len() > 255 || user.chars().any(char::is_control) {
                return Err(bad_input(
                    "Helm repository username must be 1..=255 printable characters",
                ));
            }
            let sec = match clean_sec {
                Some(s) => Some(Zeroizing::new(s.to_owned())),
                None if allow_preserve_secret => None,
                None => return Err(bad_input("auth_kind 'basic' requires a non-empty secret")),
            };
            Ok((Some(user.to_owned()), sec))
        }
        HelmRepoAuthKind::Bearer => {
            if clean_user.is_some() {
                return Err(bad_input("auth_kind 'bearer' must not supply username"));
            }
            let sec = match clean_sec {
                Some(s) => Some(Zeroizing::new(s.to_owned())),
                None if allow_preserve_secret => None,
                None => {
                    return Err(bad_input(
                        "auth_kind 'bearer' requires a non-empty bearer token secret",
                    ));
                }
            };
            Ok((None, sec))
        }
    }
}

fn row_to_helm_repo_dto(row: &sqlx::postgres::PgRow) -> Result<HelmRepoDto, AppError> {
    let auth_raw: String = row.try_get("auth_kind")?;
    let sync_raw: Option<String> = row.try_get("last_sync_status")?;
    Ok(HelmRepoDto {
        id: row.try_get("id")?,
        workspace_id: WorkspaceId::from_uuid(row.try_get("workspace_id")?),
        name: row.try_get("name")?,
        url: row.try_get("url")?,
        auth_kind: HelmRepoAuthKind::parse_db(&auth_raw)?,
        username: row.try_get("username")?,
        has_auth: row.try_get("has_auth")?,
        auth_key_version: row.try_get("auth_key_version")?,
        has_ca_cert: row.try_get("has_ca_cert")?,
        last_synced_at: row.try_get("last_synced_at")?,
        last_sync_status: HelmRepoSyncStatus::parse_opt(sync_raw)?,
        last_sync_error: row.try_get("last_sync_error")?,
        charts_count: row.try_get("charts_count")?,
        index_etag: row.try_get("index_etag")?,
        index_sha256: row.try_get("index_sha256")?,
        created_at: row.try_get("created_at")?,
        updated_at: row.try_get("updated_at")?,
    })
}

/// Loads and decrypts a workspace-scoped Helm repository strictly outside any open DB transaction.
pub(crate) async fn load_decrypted_helm_repo(
    state: &AppState,
    workspace_id: WorkspaceId,
    repo_id: Uuid,
) -> Result<LoadedHelmRepo, AppError> {
    let mut tx = begin_workspace_tx(&state.pool, workspace_id).await?;
    let row = sqlx::query(
        "SELECT id, name, url, auth_kind, username, auth_enc, ca_cert_pem \
         FROM helm_repositories WHERE workspace_id = $1 AND id = $2",
    )
    .bind(workspace_id.as_uuid())
    .bind(repo_id)
    .fetch_optional(&mut *tx)
    .await?;
    tx.commit().await?;

    let row = row.ok_or_else(not_found)?;
    let id: Uuid = row.try_get("id")?;
    let auth_kind = HelmRepoAuthKind::parse_db(&row.try_get::<String, _>("auth_kind")?)?;
    let username: Option<String> = row.try_get("username")?;
    let auth_enc: Option<Vec<u8>> = row.try_get("auth_enc")?;
    let secret = match auth_enc {
        Some(blob) => {
            let raw = state
                .crypto
                .decrypt(workspace_id, &helm_repo_aad(id), &blob)
                .await?;
            let text = String::from_utf8(raw.to_vec()).map_err(|_| {
                AppError::new(ErrorCode::InternalError, "decrypted Helm auth is not UTF-8")
            })?;
            Some(Zeroizing::new(text))
        }
        None => None,
    };
    Ok(LoadedHelmRepo {
        id,
        name: row.try_get("name")?,
        url: row.try_get("url")?,
        auth: DecryptedHelmRepoAuth {
            kind: auth_kind,
            username,
            secret,
        },
        ca_cert_pem: row.try_get("ca_cert_pem")?,
    })
}

/// `GET /api/v1/workloads/helm/repos` (`viewer+`, keyset paginated `limit <= 100`, zero auth plaintext).
#[tracing::instrument(skip(state, ctx, query), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id))]
pub async fn list_helm_repos(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    query: Result<Query<ListHelmReposQuery>, QueryRejection>,
) -> Result<impl IntoResponse, AppError> {
    ctx.policy
        .require_workspace(Capability::K8sRead, WorkspaceRole::Viewer)?;
    let Query(q) = query.map_err(map_query_err)?;
    let limit = clamp_limit(q.limit)?;
    let cursor = match q.cursor.as_deref() {
        Some(raw) => {
            let decoded = PageCursor::decode(raw)?;
            let ts = decoded.ts.ok_or_else(|| {
                DomainError::InvalidCursor("helm_repos cursor missing timestamp".to_owned())
            })?;
            Some((ts, decoded.id))
        }
        None => None,
    };
    let fetch_limit = i64::from(limit) + 1;
    let mut tx = begin_workspace_tx(&state.pool, ctx.ws.workspace_id).await?;
    let sql = format!(
        "SELECT {HELM_REPO_COLS} FROM helm_repositories \
         WHERE workspace_id = $1 AND ($2::timestamptz IS NULL OR (created_at, id) < ($2, $3)) \
         ORDER BY created_at DESC, id DESC LIMIT $4"
    );
    let rows = sqlx::query(&sql)
        .bind(ctx.ws.workspace_id.as_uuid())
        .bind(cursor.map(|(ts, _)| ts))
        .bind(cursor.map(|(_, id)| id))
        .bind(fetch_limit)
        .fetch_all(&mut *tx)
        .await?;
    tx.commit().await?;

    let mut items: Vec<HelmRepoDto> = rows
        .iter()
        .map(row_to_helm_repo_dto)
        .collect::<Result<_, _>>()?;
    let has_more = items.len() > usize::from(limit);
    items.truncate(usize::from(limit));
    let next_cursor = if has_more {
        items
            .last()
            .map(|r| {
                PageCursor {
                    ts: Some(r.created_at),
                    sort_key: None,
                    id: r.id,
                }
                .encode()
            })
            .transpose()?
    } else {
        None
    };
    Ok(paginated_json(
        &ctx.req_id,
        items,
        next_cursor,
        has_more,
        limit,
    ))
}

/// `POST /api/v1/workloads/helm/repos` (`admin`, SSRF-validated HTTPS URL, `EnvelopeCipher` v2).
#[tracing::instrument(skip(state, ctx, payload), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id))]
pub async fn create_helm_repo(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    payload: Result<Json<CreateHelmRepoRequest>, JsonRejection>,
) -> Result<impl IntoResponse, AppError> {
    ctx.policy
        .require_workspace(Capability::K8sWrite, WorkspaceRole::Admin)?;
    let req = map_json_rejection(payload)?;
    let name = validate_repo_name(&req.name)?;
    let validated_url = validate_helm_repo_url(&state, &req.url)?;
    let normalized_url = validated_url.url.as_str().trim_end_matches('/').to_owned();
    let ca_cert_pem = validate_optional_ca_pem(req.ca_cert_pem.as_deref())?;
    let (username, secret) = validate_repo_auth_inputs(
        req.auth_kind,
        req.username.as_deref(),
        req.secret.as_deref(),
        false,
    )?;

    let id = Uuid::new_v4();
    let sealed = match secret {
        Some(sec) => Some(
            state
                .crypto
                .encrypt(ctx.ws.workspace_id, &helm_repo_aad(id), sec.as_bytes())
                .await?,
        ),
        None => None,
    };
    let key_version = sealed.as_ref().map_or(1_i16, |s| s.key_version);
    let enc_bytes = sealed.as_ref().map(|s| s.ciphertext.as_slice());

    let mut tx = begin_workspace_tx(&state.pool, ctx.ws.workspace_id).await?;
    let sql = format!(
        "INSERT INTO helm_repositories \
         (id, workspace_id, name, url, auth_kind, username, auth_enc, auth_key_version, ca_cert_pem, created_by) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10) RETURNING {HELM_REPO_COLS}"
    );
    let row = match sqlx::query(&sql)
        .bind(id)
        .bind(ctx.ws.workspace_id.as_uuid())
        .bind(&name)
        .bind(&normalized_url)
        .bind(req.auth_kind.as_str())
        .bind(&username)
        .bind(enc_bytes)
        .bind(key_version)
        .bind(&ca_cert_pem)
        .bind(ctx.auth.user_id.as_uuid())
        .fetch_one(&mut *tx)
        .await
    {
        Ok(r) => r,
        Err(err) => {
            let _ = tx.rollback().await;
            return Err(map_pg_unique_or_err(err));
        }
    };
    let dto = row_to_helm_repo_dto(&row)?;
    record_repo_audit_on_tx(
        &mut tx,
        &state,
        &ctx,
        false,
        "helm.repo.created",
        &id.to_string(),
        json!({ "name": name, "url": normalized_url, "auth_kind": req.auth_kind.as_str(), "has_ca_cert": ca_cert_pem.is_some() }),
    )
    .await?;
    tx.commit().await?;
    Ok((StatusCode::CREATED, ok_json(&ctx.req_id, dto)))
}

/// `PUT /api/v1/workloads/helm/repos/{id}` (`admin` + Step-Up `helm.repo.mutate` + 4-Eyes `ACTION_HELM_REPO_MUTATE`).
#[tracing::instrument(skip(state, ctx, payload), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id, repo_id = %repo_id))]
pub async fn update_helm_repo(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    Path(repo_id): Path<Uuid>,
    payload: Result<Json<UpdateHelmRepoRequest>, JsonRejection>,
) -> Result<impl IntoResponse, AppError> {
    ctx.policy
        .require_workspace(Capability::K8sWrite, WorkspaceRole::Admin)?;
    let req = map_json_rejection(payload)?;
    let target_id = repo_id.to_string();

    let peek = StepUpVerified::peek_with_governance(
        &state,
        &ctx.headers,
        &ctx.auth,
        ctx.ws,
        Some((STEP_UP_HELM_REPO_MUTATE, &target_id)),
    )
    .await?;

    let mut tx_load = begin_workspace_tx(&state.pool, ctx.ws.workspace_id).await?;
    let cur = sqlx::query(
        "SELECT name, url, auth_kind, username, auth_enc, auth_key_version, ca_cert_pem \
         FROM helm_repositories WHERE workspace_id = $1 AND id = $2",
    )
    .bind(ctx.ws.workspace_id.as_uuid())
    .bind(repo_id)
    .fetch_optional(&mut *tx_load)
    .await?;
    tx_load.commit().await?;
    let cur = cur.ok_or_else(not_found)?;

    let cur_url: String = cur.try_get("url")?;
    let cur_kind = HelmRepoAuthKind::parse_db(&cur.try_get::<String, _>("auth_kind")?)?;
    let cur_user: Option<String> = cur.try_get("username")?;
    let cur_enc: Option<Vec<u8>> = cur.try_get("auth_enc")?;
    let cur_kv: i16 = cur.try_get("auth_key_version")?;
    let next_name = match req.name.as_deref() {
        Some(n) => validate_repo_name(n)?,
        None => cur.try_get("name")?,
    };
    let next_url = match req.url.as_deref() {
        Some(u) => validate_helm_repo_url(&state, u)?
            .url
            .as_str()
            .trim_end_matches('/')
            .to_owned(),
        None => cur_url.clone(),
    };
    let next_kind = req.auth_kind.unwrap_or(cur_kind);
    let eff_user = match next_kind {
        HelmRepoAuthKind::Basic => req.username.as_deref().or(cur_user.as_deref()),
        HelmRepoAuthKind::None | HelmRepoAuthKind::Bearer => req.username.as_deref(),
    };
    let (next_user, new_secret) = validate_repo_auth_inputs(
        next_kind,
        eff_user,
        req.secret.as_deref(),
        cur_enc.is_some() && next_kind == cur_kind,
    )?;
    let secret_changed = new_secret.is_some();
    if !common::origins_match(&cur_url, &next_url)
        && cur_enc.is_some()
        && !secret_changed
        && next_kind != HelmRepoAuthKind::None
    {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "changing Helm repository origin while preserving existing credentials is forbidden; supply a new secret or set auth_kind='none'",
        ));
    }
    let next_ca = if req.clear_ca_cert {
        None
    } else if req.ca_cert_pem.is_some() {
        validate_optional_ca_pem(req.ca_cert_pem.as_deref())?
    } else {
        cur.try_get("ca_cert_pem")?
    };

    let new_secret_sha256 = new_secret.as_deref().map(|s| sha256_hex(s.as_bytes()));
    let (next_enc, next_kv) = match (next_kind, new_secret) {
        (HelmRepoAuthKind::None, _) => (None, 1_i16),
        (_, Some(sec)) => {
            let sealed = state
                .crypto
                .encrypt(ctx.ws.workspace_id, &helm_repo_aad(repo_id), sec.as_bytes())
                .await?;
            (Some(sealed.ciphertext), sealed.key_version)
        }
        (_, None) => (cur_enc, cur_kv),
    };

    let approval_sha = canonical_payload_sha256(&json!({
        "repo_id": repo_id, "name": next_name, "url": next_url,
        "auth_kind": next_kind.as_str(), "username": next_user,
        "secret_changed": secret_changed,
        "secret_sha256": new_secret_sha256,
        "has_ca_cert": next_ca.is_some(),
        "ca_cert_sha256": next_ca.as_deref().map(|p| sha256_hex(p.as_bytes())),
    }));
    let mut tx = begin_workspace_tx(&state.pool, ctx.ws.workspace_id).await?;
    let locked = sqlx::query(
        "SELECT url, (auth_enc IS NOT NULL) AS has_auth \
         FROM helm_repositories WHERE workspace_id = $1 AND id = $2 FOR UPDATE",
    )
    .bind(ctx.ws.workspace_id.as_uuid())
    .bind(repo_id)
    .fetch_optional(&mut *tx)
    .await?;
    let Some(locked_row) = locked else {
        if let Err(rb_err) = tx.rollback().await {
            tracing::warn!(error = ?rb_err, "helm repo update not-found rollback failed");
        }
        return Err(not_found());
    };
    let locked_url: String = locked_row.try_get("url")?;
    let locked_has_auth: bool = locked_row.try_get("has_auth")?;
    if !common::origins_match(&locked_url, &next_url)
        && locked_has_auth
        && !secret_changed
        && next_kind != HelmRepoAuthKind::None
    {
        if let Err(rb_err) = tx.rollback().await {
            tracing::warn!(error = ?rb_err, "helm repo update origin-guard rollback failed");
        }
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "changing Helm repository origin while preserving existing credentials is forbidden; supply a new secret or set auth_kind='none'",
        ));
    }
    let (used_totp, approval_audit) = match consume_governance_gates_on_tx(
        &mut tx,
        &state,
        &ctx,
        STEP_UP_HELM_REPO_MUTATE,
        &target_id,
        Some((ACTION_HELM_REPO_MUTATE, &approval_sha)),
        peek.used_totp,
    )
    .await
    {
        Ok(res) => res,
        Err(err) => {
            let _ = tx.rollback().await;
            return Err(err);
        }
    };

    let sql = format!(
        "UPDATE helm_repositories SET name = $3, url = $4, auth_kind = $5, username = $6, \
         auth_enc = $7, auth_key_version = $8, ca_cert_pem = $9, updated_at = NOW() \
         WHERE workspace_id = $1 AND id = $2 RETURNING {HELM_REPO_COLS}"
    );
    let row = match sqlx::query(&sql)
        .bind(ctx.ws.workspace_id.as_uuid())
        .bind(repo_id)
        .bind(&next_name)
        .bind(&next_url)
        .bind(next_kind.as_str())
        .bind(&next_user)
        .bind(next_enc.as_deref())
        .bind(next_kv)
        .bind(&next_ca)
        .fetch_one(&mut *tx)
        .await
    {
        Ok(r) => r,
        Err(err) => {
            let _ = tx.rollback().await;
            return Err(map_pg_unique_or_err(err));
        }
    };
    let dto = row_to_helm_repo_dto(&row)?;
    if let Some(audit) = approval_audit {
        audit
            .record(&mut tx, state.audit_chain_key.as_bytes())
            .await?;
    }
    record_repo_audit_on_tx(
        &mut tx,
        &state,
        &ctx,
        used_totp,
        "helm.repo.updated",
        &target_id,
        json!({ "name": next_name, "url": next_url, "auth_kind": next_kind.as_str(), "secret_changed": secret_changed }),
    )
    .await?;
    tx.commit().await?;
    Ok(ok_json(&ctx.req_id, dto))
}

/// `DELETE /api/v1/workloads/helm/repos/{id}` (`admin` + Step-Up `helm.repo.delete` + 4-Eyes `ACTION_HELM_REPO_DELETE`).
#[tracing::instrument(skip(state, ctx), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id, repo_id = %repo_id))]
pub async fn delete_helm_repo(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    Path(repo_id): Path<Uuid>,
) -> Result<impl IntoResponse, AppError> {
    ctx.policy
        .require_workspace(Capability::K8sWrite, WorkspaceRole::Admin)?;
    let target_id = repo_id.to_string();
    let peek = StepUpVerified::peek_with_governance(
        &state,
        &ctx.headers,
        &ctx.auth,
        ctx.ws,
        Some((STEP_UP_HELM_REPO_DELETE, &target_id)),
    )
    .await?;

    let mut tx_check = begin_workspace_tx(&state.pool, ctx.ws.workspace_id).await?;
    let existing: Option<String> = sqlx::query_scalar(
        "SELECT name FROM helm_repositories WHERE workspace_id = $1 AND id = $2",
    )
    .bind(ctx.ws.workspace_id.as_uuid())
    .bind(repo_id)
    .fetch_optional(&mut *tx_check)
    .await?;
    tx_check.commit().await?;
    let name = existing.ok_or_else(not_found)?;

    let approval_sha = canonical_payload_sha256(&json!({ "repo_id": repo_id }));
    let mut tx = begin_workspace_tx(&state.pool, ctx.ws.workspace_id).await?;
    let (used_totp, approval_audit) = match consume_governance_gates_on_tx(
        &mut tx,
        &state,
        &ctx,
        STEP_UP_HELM_REPO_DELETE,
        &target_id,
        Some((ACTION_HELM_REPO_DELETE, &approval_sha)),
        peek.used_totp,
    )
    .await
    {
        Ok(res) => res,
        Err(err) => {
            let _ = tx.rollback().await;
            return Err(err);
        }
    };
    sqlx::query("DELETE FROM helm_repositories WHERE workspace_id = $1 AND id = $2")
        .bind(ctx.ws.workspace_id.as_uuid())
        .bind(repo_id)
        .execute(&mut *tx)
        .await?;
    if let Some(audit) = approval_audit {
        audit
            .record(&mut tx, state.audit_chain_key.as_bytes())
            .await?;
    }
    record_repo_audit_on_tx(
        &mut tx,
        &state,
        &ctx,
        used_totp,
        "helm.repo.deleted",
        &target_id,
        json!({ "name": name }),
    )
    .await?;
    tx.commit().await?;
    Ok(ok_json(
        &ctx.req_id,
        json!({ "deleted": true, "id": repo_id }),
    ))
}

/// `POST /api/v1/workloads/helm/repos/{id}/sync` (`long_ops_router()`, `operator+`, SSRF-pinned `index.yaml` sync).
#[tracing::instrument(skip(state, ctx), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id, repo_id = %repo_id))]
pub async fn sync_helm_repo(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    Path(repo_id): Path<Uuid>,
) -> Result<impl IntoResponse, AppError> {
    ctx.policy
        .require_workspace(Capability::K8sWrite, WorkspaceRole::Operator)?;
    let repo = load_decrypted_helm_repo(&state, ctx.ws.workspace_id, repo_id).await?;
    match fetch_and_parse_helm_index(&state, &repo.url, &repo.auth, repo.ca_cert_pem.as_deref())
        .await
    {
        Ok(parsed) => {
            let charts_count = i32::try_from(parsed.charts.len()).unwrap_or(i32::MAX);
            let mut tx = begin_workspace_tx(&state.pool, ctx.ws.workspace_id).await?;
            let sql = format!(
                "UPDATE helm_repositories \
                 SET last_synced_at = NOW(), last_sync_status = $3, last_sync_error = NULL, \
                     charts_count = $4, index_etag = $5, index_sha256 = $6, updated_at = NOW() \
                 WHERE workspace_id = $1 AND id = $2 RETURNING {HELM_REPO_COLS}"
            );
            let row = sqlx::query(&sql)
                .bind(ctx.ws.workspace_id.as_uuid())
                .bind(repo_id)
                .bind(HelmRepoSyncStatus::Ok.as_str())
                .bind(charts_count)
                .bind(&parsed.index_etag)
                .bind(&parsed.index_sha256)
                .fetch_one(&mut *tx)
                .await?;
            let dto = row_to_helm_repo_dto(&row)?;
            record_repo_audit_on_tx(
                &mut tx,
                &state,
                &ctx,
                false,
                "helm.repo.synced",
                &repo_id.to_string(),
                json!({
                    "name": repo.name, "charts_count": charts_count,
                    "total_versions": parsed.total_versions, "index_sha256": parsed.index_sha256,
                }),
            )
            .await?;
            tx.commit().await?;
            Ok(ok_json(
                &ctx.req_id,
                json!({ "repo": dto, "charts_count": charts_count, "total_versions": parsed.total_versions }),
            ))
        }
        Err(err) => {
            let safe_err: String = InStreamRedactor::redact_str(err.message())
                .chars()
                .take(1024)
                .collect();
            match begin_workspace_tx(&state.pool, ctx.ws.workspace_id).await {
                Ok(mut tx) => {
                    if let Err(db_err) = sqlx::query(
                        "UPDATE helm_repositories \
                         SET last_synced_at = NOW(), last_sync_status = $3, last_sync_error = $4, updated_at = NOW() \
                         WHERE workspace_id = $1 AND id = $2",
                    )
                    .bind(ctx.ws.workspace_id.as_uuid())
                    .bind(repo_id)
                    .bind(HelmRepoSyncStatus::Error.as_str())
                    .bind(&safe_err)
                    .execute(&mut *tx)
                    .await
                    {
                        tracing::warn!(repo_id = %repo_id, error = ?db_err, "failed to record Helm repo sync error");
                    } else if let Err(db_err) = tx.commit().await {
                        tracing::warn!(repo_id = %repo_id, error = ?db_err, "failed to commit Helm repo sync error");
                    }
                }
                Err(db_err) => {
                    tracing::warn!(repo_id = %repo_id, error = ?db_err, "failed to open tx for Helm repo sync error");
                }
            }
            Err(err)
        }
    }
}

/// `GET /api/v1/workloads/helm/repos/{id}/charts?q=&limit=` (`viewer+`).
#[tracing::instrument(skip(state, ctx, query), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id, repo_id = %repo_id))]
pub async fn list_helm_repo_charts(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    Path(repo_id): Path<Uuid>,
    query: Result<Query<SearchHelmChartsQuery>, QueryRejection>,
) -> Result<impl IntoResponse, AppError> {
    ctx.policy
        .require_workspace(Capability::K8sRead, WorkspaceRole::Viewer)?;
    let Query(q) = query.map_err(map_query_err)?;
    let limit = q
        .limit
        .unwrap_or(DEFAULT_CHART_SEARCH_LIMIT)
        .clamp(1, MAX_CHART_SEARCH_LIMIT) as usize;
    let needle =
        q.q.as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_ascii_lowercase);

    let repo = load_decrypted_helm_repo(&state, ctx.ws.workspace_id, repo_id).await?;
    let parsed =
        fetch_and_parse_helm_index(&state, &repo.url, &repo.auth, repo.ca_cert_pem.as_deref())
            .await?;

    let mut filtered: Vec<_> = parsed
        .charts
        .into_iter()
        .filter(|c| match needle.as_deref() {
            None => true,
            Some(term) => {
                c.name.to_ascii_lowercase().contains(term)
                    || c.description
                        .as_deref()
                        .is_some_and(|d| d.to_ascii_lowercase().contains(term))
            }
        })
        .collect();
    let total = filtered.len();
    filtered.truncate(limit);
    Ok(ok_json(
        &ctx.req_id,
        json!({
            "repo_id": repo.id,
            "repo_name": repo.name,
            "total": total,
            "charts": filtered,
        }),
    ))
}

/// `GET /api/v1/workloads/helm/repos/{id}/charts/{chart}/{version}` (`viewer+`, double-SSRF `.tgz` inspect).
#[tracing::instrument(skip(state, ctx), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id, repo_id = %repo_id, chart = %raw_chart, version = %raw_version))]
pub async fn inspect_helm_repo_chart(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    Path((repo_id, raw_chart, raw_version)): Path<(Uuid, String, String)>,
) -> Result<impl IntoResponse, AppError> {
    ctx.policy
        .require_workspace(Capability::K8sRead, WorkspaceRole::Viewer)?;
    let chart_name = validate_chart_or_version_ident(&raw_chart, "chart name")?;
    let chart_version = validate_chart_or_version_ident(&raw_version, "chart version")?;

    let repo = load_decrypted_helm_repo(&state, ctx.ws.workspace_id, repo_id).await?;
    let parsed =
        fetch_and_parse_helm_index(&state, &repo.url, &repo.auth, repo.ca_cert_pem.as_deref())
            .await?;
    let chart = parsed
        .charts
        .iter()
        .find(|c| c.name == chart_name)
        .ok_or_else(|| {
            AppError::new(
                ErrorCode::NotFound,
                format!("Helm chart '{chart_name}' not found"),
            )
        })?;
    let entry = chart
        .versions
        .iter()
        .find(|v| v.version == chart_version)
        .ok_or_else(|| {
            AppError::new(
                ErrorCode::NotFound,
                format!("Helm chart '{chart_name}' version '{chart_version}' not found"),
            )
        })?;
    let (tgz_bytes, digest_sha256) = download_verified_chart_tgz(
        &state,
        &repo.url,
        entry,
        &repo.auth,
        repo.ca_cert_pem.as_deref(),
    )
    .await?;
    let extracted = tokio::task::spawn_blocking(move || {
        extract_chart_metadata_files(&tgz_bytes, digest_sha256)
    })
    .await
    .map_err(|err| {
        AppError::new(
            ErrorCode::InternalError,
            format!("chart worker panicked: {err}"),
        )
    })??;

    Ok(ok_json(
        &ctx.req_id,
        json!({
            "repo_id": repo.id, "chart": chart_name, "version": chart_version,
            "app_version": entry.app_version, "description": entry.description,
            "digest_sha256": extracted.digest_sha256, "size_bytes": extracted.size_bytes,
            "chart_yaml": extracted.chart_yaml, "values_yaml": extracted.values_yaml,
            "readme_md": extracted.readme_md,
        }),
    ))
}
