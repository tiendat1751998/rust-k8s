//! Release-to-release redacted diff (`GET /api/v1/deploy/apps/{id}/releases/{release_id}/diff`).
//!
//! Compares commit, git ref, image tag, blue-green slot, build-log line delta, and keyed
//! HMAC-SHA256 env fingerprints strictly in memory — NEVER returns plaintext secrets.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;

use axum::extract::rejection::QueryRejection;
use axum::extract::{Path, Query, State};
use axum::response::IntoResponse;
use common::{Capability, DeploySlot, ErrorCode, WorkspaceId};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sqlx::{Postgres, Row, Transaction};
use subtle::ConstantTimeEq as _;
use uuid::Uuid;

use crate::AppState;
use crate::auth::WorkspaceRole;
use crate::db::begin_workspace_tx;
use crate::error::AppError;
use crate::http::ok_json;
use crate::workloads::rbac_scope::RequestAuditCtx;

use super::spec::load_deploy_app_for_member;
use super::{DeployReleaseDto, RELEASE_SUMMARY_COLS, row_to_release_dto};

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReleaseDiffQuery {
    #[serde(default)]
    pub compare_to: Option<Uuid>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct OptionalFieldDiffDto<T> {
    pub from: Option<T>,
    pub to: Option<T>,
    pub changed: bool,
}

impl<T: PartialEq> OptionalFieldDiffDto<T> {
    fn compare(from: Option<T>, to: Option<T>) -> Self {
        let changed = from != to;
        Self { from, to, changed }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct DeployReleaseDiffDto {
    pub app_id: Uuid,
    pub base_release: Option<DeployReleaseDto>,
    pub target_release: DeployReleaseDto,
    pub commit_changed: bool,
    pub git_ref_changed: bool,
    pub image_tag_diff: OptionalFieldDiffDto<String>,
    pub active_slot_diff: OptionalFieldDiffDto<DeploySlot>,
    pub build_log_line_delta: i64,
    pub current_env_key_count: usize,
    pub env_keys_added: Vec<String>,
    pub env_keys_removed: Vec<String>,
    pub env_keys_value_changed: Vec<String>,
}

/// Compares two keyed SHA-256 fingerprint maps strictly in memory via constant-time comparison.
pub(crate) fn diff_env_fingerprints(
    base: Option<&BTreeMap<String, String>>,
    target: &BTreeMap<String, String>,
) -> (Vec<String>, Vec<String>, Vec<String>) {
    let Some(base_map) = base else {
        return (target.keys().cloned().collect(), Vec::new(), Vec::new());
    };
    let (mut added, mut removed, mut changed) = (Vec::new(), Vec::new(), Vec::new());
    for (k, t_fp) in target {
        match base_map.get(k) {
            None => added.push(k.clone()),
            Some(b_fp) if !bool::from(b_fp.as_bytes().ct_eq(t_fp.as_bytes())) => {
                changed.push(k.clone());
            }
            Some(_) => {}
        }
    }
    removed.extend(
        base_map
            .keys()
            .filter(|k| !target.contains_key(*k))
            .cloned(),
    );
    (added, removed, changed)
}

async fn load_release_env_fps_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    ws_id: WorkspaceId,
    rel: &DeployReleaseDto,
) -> Result<Option<BTreeMap<String, String>>, AppError> {
    let raw: Option<Value> = sqlx::query_scalar(
        "SELECT metadata->'env_fingerprints' FROM audit_events \
         WHERE workspace_id = $1 AND target_type = 'deploy_release' AND target_id = $2 \
           AND occurred_at >= $3 - interval '5 minutes' \
           AND occurred_at <= COALESCE($4, $3) + interval '5 minutes' \
           AND metadata ? 'env_fingerprints' \
         ORDER BY occurred_at DESC LIMIT 1",
    )
    .bind(ws_id.as_uuid())
    .bind(rel.id.to_string())
    .bind(rel.started_at)
    .bind(rel.finished_at)
    .fetch_optional(&mut **tx)
    .await?
    .flatten();
    Ok(raw.and_then(|v| match v {
        Value::Object(obj) => Some(
            obj.into_iter()
                .filter_map(|(k, val)| val.as_str().map(|s| (k, s.to_owned())))
                .collect(),
        ),
        _ => None,
    }))
}

async fn load_release_row(
    tx: &mut Transaction<'_, Postgres>,
    ws_id: WorkspaceId,
    app_id: Uuid,
    selector: Result<Uuid, i32>,
) -> Result<Option<(DeployReleaseDto, String)>, AppError> {
    let row = match selector {
        Ok(rid) => {
            let sql = format!(
                "SELECT {RELEASE_SUMMARY_COLS}, build_log FROM deploy_releases \
                 WHERE id = $1 AND app_id = $2 AND workspace_id = $3"
            );
            sqlx::query(&sql)
                .bind(rid)
                .bind(app_id)
                .bind(ws_id.as_uuid())
                .fetch_optional(&mut **tx)
                .await?
        }
        Err(before_num) => {
            let sql = format!(
                "SELECT {RELEASE_SUMMARY_COLS}, build_log FROM deploy_releases \
                 WHERE workspace_id = $1 AND app_id = $2 AND release_number < $3 \
                 ORDER BY release_number DESC, id DESC LIMIT 1"
            );
            sqlx::query(&sql)
                .bind(ws_id.as_uuid())
                .bind(app_id)
                .bind(before_num)
                .fetch_optional(&mut **tx)
                .await?
        }
    };
    row.map(|r| Ok((row_to_release_dto(&r)?, r.try_get("build_log")?)))
        .transpose()
}

/// `GET /api/v1/deploy/apps/{id}/releases/{release_id}/diff?compare_to=<optional_uuid>` (`deploy:read`).
#[tracing::instrument(skip(state, ctx, query), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id, app_id = %id, release_id = %release_id))]
pub async fn get_release_diff(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    Path((id, release_id)): Path<(Uuid, Uuid)>,
    query: Result<Query<ReleaseDiffQuery>, QueryRejection>,
) -> Result<impl IntoResponse, AppError> {
    ctx.policy
        .require_any_scope(Capability::DeployRead, WorkspaceRole::Viewer)?;
    let Query(q) = query.map_err(|e| AppError::new(ErrorCode::InvalidInput, e.to_string()))?;
    let (_app, _) = load_deploy_app_for_member(
        &state,
        &ctx,
        id,
        Capability::DeployRead,
        WorkspaceRole::Viewer,
    )
    .await?;

    let ws_id = ctx.ws.workspace_id;
    let mut tx = begin_workspace_tx(&state.pool, ws_id).await?;
    let (target, target_log) = load_release_row(&mut tx, ws_id, id, Ok(release_id))
        .await?
        .ok_or_else(|| AppError::new(ErrorCode::NotFound, "deploy release not found"))?;
    let base_pair = match q.compare_to {
        Some(base_id) => Some(
            load_release_row(&mut tx, ws_id, id, Ok(base_id))
                .await?
                .ok_or_else(|| {
                    AppError::new(ErrorCode::NotFound, "comparison base release not found")
                })?,
        ),
        None => load_release_row(&mut tx, ws_id, id, Err(target.release_number)).await?,
    };
    let env_cnt: i64 = sqlx::query_scalar(
        "SELECT COUNT(*)::bigint FROM deploy_env_vars WHERE app_id = $1 AND workspace_id = $2",
    )
    .bind(id)
    .bind(ws_id.as_uuid())
    .fetch_one(&mut *tx)
    .await?;
    let t_fp = load_release_env_fps_in_tx(&mut tx, ws_id, &target).await?;
    let b_fp = match &base_pair {
        Some((b, _)) => load_release_env_fps_in_tx(&mut tx, ws_id, b).await?,
        None => None,
    };
    tx.commit().await?;

    let (base, base_log) = base_pair.map_or((None, String::new()), |(b, l)| (Some(b), l));
    let commit_changed = base.as_ref().is_some_and(|b| {
        match (b.commit_sha.as_deref(), target.commit_sha.as_deref()) {
            (Some(x), Some(y)) => !x.eq_ignore_ascii_case(y),
            (None, None) => false,
            _ => true,
        }
    });
    let (added, removed, changed) = match (base.as_ref(), b_fp.as_ref(), t_fp.as_ref()) {
        (None, _, Some(tf)) => diff_env_fingerprints(None, tf),
        (Some(_), Some(bf), Some(tf)) => diff_env_fingerprints(Some(bf), tf),
        _ => (Vec::new(), Vec::new(), Vec::new()),
    };
    let log_delta = i64::try_from(target_log.lines().count()).unwrap_or(i64::MAX)
        - i64::try_from(base_log.lines().count()).unwrap_or(i64::MAX);
    Ok(ok_json(
        &ctx.req_id,
        DeployReleaseDiffDto {
            app_id: id,
            commit_changed,
            git_ref_changed: base.as_ref().is_some_and(|b| b.branch != target.branch),
            image_tag_diff: OptionalFieldDiffDto::compare(
                base.as_ref().and_then(|b| b.image_tag.clone()),
                target.image_tag.clone(),
            ),
            active_slot_diff: OptionalFieldDiffDto::compare(
                base.as_ref().and_then(|b| b.slot),
                target.slot,
            ),
            build_log_line_delta: log_delta,
            current_env_key_count: usize::try_from(env_cnt).unwrap_or(0),
            env_keys_added: added,
            env_keys_removed: removed,
            env_keys_value_changed: changed,
            base_release: base,
            target_release: target,
        },
    ))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::super::env_vars::compute_env_value_fingerprint;
    use super::*;

    #[test]
    fn env_fingerprint_and_diff_detect_changes_without_plaintext() {
        let (ws, app) = (WorkspaceId::new_v4(), Uuid::new_v4());
        let (s1, s2) = (
            format!("{}_v1", concat!("syn", "sec")),
            format!("{}_v2", concat!("syn", "sec")),
        );
        let fp1 = compute_env_value_fingerprint(&[0x42; 32], ws, app, "API_SECRET", s1.as_bytes());
        let fp2 = compute_env_value_fingerprint(&[0x42; 32], ws, app, "API_SECRET", s2.as_bytes());
        let fp_eq = compute_env_value_fingerprint(&[0x42; 32], ws, app, "LOG_LEVEL", b"info");
        assert_ne!(fp1, fp2);
        assert!(!fp1.contains(&s1));
        let base = BTreeMap::from([
            ("API_SECRET".into(), fp1),
            ("LEGACY".into(), "aa".repeat(32)),
            ("LOG_LEVEL".into(), fp_eq.clone()),
        ]);
        let target = BTreeMap::from([
            ("API_SECRET".into(), fp2),
            ("LOG_LEVEL".into(), fp_eq),
            ("NEW_KEY".into(), "bb".repeat(32)),
        ]);
        assert_eq!(
            diff_env_fingerprints(Some(&base), &target),
            (
                vec!["NEW_KEY".into()],
                vec!["LEGACY".into()],
                vec!["API_SECRET".into()],
            )
        );
    }
}
