//! Immutable PG16 `host_nginx_revisions` SQLx repository, DTOs, and revision-kind enum.

use std::str::FromStr;

use chrono::{DateTime, Utc};
use common::{
    DomainError, ErrorCode, HostNginxVhostApplied, HostNginxVhostContent, HostNginxVhostDeleted,
    NginxVhostLayout, NodeId, UserId, WorkspaceId, sha256_hex,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sqlx::{Postgres, QueryBuilder, Row, Transaction, postgres::PgRow};
use uuid::Uuid;

use crate::AppState;
use crate::db::begin_workspace_tx;
use crate::error::AppError;

use super::{AcquiredSysOpsLease, AuditContextOwned, record_sysops_audit_in_tx};

/// Closed `host_nginx_revisions.change_kind` discriminator matching Migration `0016` CHECK constraint.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NginxStoredRevisionKind {
    Apply,
    Rollback,
    Delete,
    Snapshot,
}

impl NginxStoredRevisionKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Apply => "apply",
            Self::Rollback => "rollback",
            Self::Delete => "delete",
            Self::Snapshot => "snapshot",
        }
    }
}

impl FromStr for NginxStoredRevisionKind {
    type Err = DomainError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim() {
            "apply" => Ok(Self::Apply),
            "rollback" => Ok(Self::Rollback),
            "delete" => Ok(Self::Delete),
            "snapshot" => Ok(Self::Snapshot),
            other => Err(DomainError::InvalidInput(format!(
                "invalid nginx stored revision change_kind '{other}'"
            ))),
        }
    }
}

/// Shared revision header fields flattened into both summary and detail DTOs.
#[derive(Debug, Clone, Serialize)]
pub struct NginxRevisionHeader {
    pub id: Uuid,
    pub workspace_id: WorkspaceId,
    pub node_id: NodeId,
    pub layout: NginxVhostLayout,
    pub vhost_name: String,
    pub revision_num: i32,
    pub change_kind: NginxStoredRevisionKind,
    pub enabled: bool,
    pub content_sha256: String,
    pub actor_user_id: Option<UserId>,
    pub restored_from_revision_id: Option<Uuid>,
    pub created_at: DateTime<Utc>,
}

/// Summary DTO returned by `GET /api/v1/hosts/{id}/nginx/revisions` (`Viewer+`, omits `content_utf8`).
#[derive(Debug, Clone, Serialize)]
pub struct NginxRevisionSummaryDto {
    #[serde(flatten)]
    pub header: NginxRevisionHeader,
    pub content_bytes: i32,
}

/// Full revision DTO returned by `GET /api/v1/hosts/{id}/nginx/revisions/{rev_id}` (`Admin` only).
#[derive(Debug, Clone, Serialize)]
pub struct NginxRevisionDetailDto {
    #[serde(flatten)]
    pub header: NginxRevisionHeader,
    pub content_utf8: String,
}

fn parse_header(r: &PgRow) -> Result<NginxRevisionHeader, AppError> {
    Ok(NginxRevisionHeader {
        id: r.try_get("id")?,
        workspace_id: WorkspaceId::from_uuid(r.try_get("workspace_id")?),
        node_id: NodeId::from_uuid(r.try_get("node_id")?),
        layout: r.try_get::<String, _>("layout")?.parse()?,
        vhost_name: r.try_get("vhost_name")?,
        revision_num: r.try_get("revision_num")?,
        change_kind: r.try_get::<String, _>("change_kind")?.parse()?,
        enabled: r.try_get("enabled")?,
        content_sha256: r.try_get("content_sha256")?,
        actor_user_id: r
            .try_get::<Option<Uuid>, _>("actor_user_id")?
            .map(UserId::from_uuid),
        restored_from_revision_id: r.try_get("restored_from_revision_id")?,
        created_at: r.try_get("created_at")?,
    })
}

struct StoredRevisionMeta {
    revision_num: i32,
    change_kind: NginxStoredRevisionKind,
    content_sha256: String,
}

struct RevTarget<'a> {
    audit: AuditContextOwned,
    node: NodeId,
    layout: NginxVhostLayout,
    vhost: &'a str,
}

struct RevRow<'a> {
    rev_num: i32,
    kind: NginxStoredRevisionKind,
    enabled: bool,
    content: &'a str,
    sha256: &'a str,
    restored_from: Option<Uuid>,
}

async fn lock_and_load_latest(
    tx: &mut Transaction<'_, Postgres>,
    t: &RevTarget<'_>,
) -> Result<Option<StoredRevisionMeta>, AppError> {
    let found: Option<Uuid> =
        sqlx::query_scalar("SELECT id FROM nodes WHERE id = $1 AND workspace_id = $2 FOR UPDATE")
            .bind(t.node.as_uuid())
            .bind(t.audit.workspace_id.as_uuid())
            .fetch_optional(&mut **tx)
            .await?;
    if found.is_none() {
        return Err(AppError::new(ErrorCode::NotFound, "node not found"));
    }
    let row = sqlx::query(
        "SELECT revision_num, change_kind, content_sha256 FROM host_nginx_revisions \
         WHERE workspace_id = $1 AND node_id = $2 AND layout = $3 AND vhost_name = $4 \
         ORDER BY revision_num DESC LIMIT 1",
    )
    .bind(t.audit.workspace_id.as_uuid())
    .bind(t.node.as_uuid())
    .bind(t.layout.as_str())
    .bind(t.vhost)
    .fetch_optional(&mut **tx)
    .await?;
    row.map(|r| {
        Ok(StoredRevisionMeta {
            revision_num: r.try_get("revision_num")?,
            change_kind: r.try_get::<String, _>("change_kind")?.parse()?,
            content_sha256: r.try_get("content_sha256")?,
        })
    })
    .transpose()
}

async fn insert_row(
    tx: &mut Transaction<'_, Postgres>,
    t: &RevTarget<'_>,
    r: RevRow<'_>,
) -> Result<Uuid, AppError> {
    let id: Uuid = sqlx::query_scalar(
        "INSERT INTO host_nginx_revisions \
         (workspace_id, node_id, layout, vhost_name, revision_num, change_kind, enabled, \
          content_utf8, content_sha256, actor_user_id, restored_from_revision_id) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11) RETURNING id",
    )
    .bind(t.audit.workspace_id.as_uuid())
    .bind(t.node.as_uuid())
    .bind(t.layout.as_str())
    .bind(t.vhost)
    .bind(r.rev_num)
    .bind(r.kind.as_str())
    .bind(r.enabled)
    .bind(r.content)
    .bind(r.sha256)
    .bind(t.audit.actor_user_id.as_uuid())
    .bind(r.restored_from)
    .fetch_one(&mut **tx)
    .await?;
    Ok(id)
}

pub(crate) struct AppliedRevisionCommit<'a> {
    pub audit: AuditContextOwned,
    pub node: NodeId,
    pub lease: &'a AcquiredSysOpsLease,
    pub kind: NginxStoredRevisionKind,
    pub restored_from: Option<Uuid>,
    pub ok_action: &'static str,
    pub content: &'a str,
    pub applied: &'a HostNginxVhostApplied,
}

/// Persists a monotonic `apply`/`rollback` revision row + signed audit event in one RLS transaction.
pub(crate) async fn commit_applied_revision(
    state: &AppState,
    c: AppliedRevisionCommit<'_>,
) -> Result<(Uuid, i32), AppError> {
    let target = RevTarget {
        audit: c.audit,
        node: c.node,
        layout: c.applied.layout,
        vhost: &c.applied.name,
    };
    let mut tx = begin_workspace_tx(&state.pool, c.audit.workspace_id).await?;
    let next_rev = lock_and_load_latest(&mut tx, &target)
        .await?
        .map_or(1, |r| r.revision_num + 1);
    let rev_id = insert_row(
        &mut tx,
        &target,
        RevRow {
            rev_num: next_rev,
            kind: c.kind,
            enabled: c.applied.enabled,
            content: c.content,
            sha256: &c.applied.sha256,
            restored_from: c.restored_from,
        },
    )
    .await?;
    let meta = json!({
        "hostname": c.lease.hostname, "vhost_name": c.applied.name, "layout": c.applied.layout,
        "enabled": c.applied.enabled, "sha256": c.applied.sha256,
        "bytes_written": c.applied.bytes_written, "revision_id": rev_id, "revision_num": next_rev,
        "revision_change_kind": c.kind.as_str(), "restored_from_revision_id": c.restored_from,
        "governance_mode": c.lease.governance_mode.as_str(),
    });
    record_sysops_audit_in_tx(
        &mut tx,
        state.audit_chain_key.as_bytes(),
        c.audit,
        c.node,
        c.lease.step_up_used,
        c.ok_action,
        meta,
    )
    .await?;
    tx.commit().await?;
    Ok((rev_id, next_rev))
}

/// Persists optional pre-delete `snapshot` + `delete` tombstone + signed audit in one RLS transaction.
pub(crate) async fn commit_deleted_revisions(
    state: &AppState,
    audit: AuditContextOwned,
    node: NodeId,
    lease: &AcquiredSysOpsLease,
    pre_read: &HostNginxVhostContent,
    deleted: &HostNginxVhostDeleted,
) -> Result<(Uuid, i32, Option<Uuid>), AppError> {
    let target = RevTarget {
        audit,
        node,
        layout: deleted.layout,
        vhost: &deleted.name,
    };
    let mut tx = begin_workspace_tx(&state.pool, audit.workspace_id).await?;
    let latest = lock_and_load_latest(&mut tx, &target).await?;
    let mut next_rev = latest.as_ref().map_or(1, |r| r.revision_num + 1);
    let already_recorded = latest.as_ref().is_some_and(|r| {
        r.change_kind != NginxStoredRevisionKind::Delete
            && r.content_sha256
                .eq_ignore_ascii_case(&deleted.previous_sha256)
    });
    let snapshot_id = if already_recorded {
        None
    } else {
        let id = insert_row(
            &mut tx,
            &target,
            RevRow {
                rev_num: next_rev,
                kind: NginxStoredRevisionKind::Snapshot,
                enabled: pre_read.enabled,
                content: &pre_read.content,
                sha256: &pre_read.sha256,
                restored_from: None,
            },
        )
        .await?;
        next_rev += 1;
        Some(id)
    };
    let empty_sha = sha256_hex(b"");
    let rev_id = insert_row(
        &mut tx,
        &target,
        RevRow {
            rev_num: next_rev,
            kind: NginxStoredRevisionKind::Delete,
            enabled: false,
            content: "",
            sha256: &empty_sha,
            restored_from: None,
        },
    )
    .await?;
    let meta = json!({
        "hostname": lease.hostname, "vhost_name": deleted.name, "layout": deleted.layout,
        "previous_sha256": deleted.previous_sha256, "revision_id": rev_id,
        "revision_num": next_rev, "snapshot_revision_id": snapshot_id,
        "governance_mode": lease.governance_mode.as_str(),
    });
    record_sysops_audit_in_tx(
        &mut tx,
        state.audit_chain_key.as_bytes(),
        audit,
        node,
        lease.step_up_used,
        "host.nginx.deleted",
        meta,
    )
    .await?;
    tx.commit().await?;
    Ok((rev_id, next_rev, snapshot_id))
}

pub(crate) async fn list_revision_summaries(
    state: &AppState,
    ws: WorkspaceId,
    node: NodeId,
    vhost: Option<&str>,
    layout: Option<NginxVhostLayout>,
    limit: i64,
) -> Result<Vec<NginxRevisionSummaryDto>, AppError> {
    let mut qb: QueryBuilder<'_, Postgres> = QueryBuilder::new(
        "SELECT id, workspace_id, node_id, layout, vhost_name, revision_num, change_kind, \
                enabled, content_sha256, octet_length(content_utf8) AS content_bytes, \
                actor_user_id, restored_from_revision_id, created_at \
         FROM host_nginx_revisions WHERE workspace_id = ",
    );
    qb.push_bind(ws.as_uuid());
    qb.push(" AND node_id = ");
    qb.push_bind(node.as_uuid());
    if let Some(vhost) = vhost {
        qb.push(" AND vhost_name = ");
        qb.push_bind(vhost);
    }
    if let Some(layout) = layout {
        qb.push(" AND layout = ");
        qb.push_bind(layout.as_str());
    }
    qb.push(" ORDER BY created_at DESC, revision_num DESC, id DESC LIMIT ");
    qb.push_bind(limit);

    let mut tx = begin_workspace_tx(&state.pool, ws).await?;
    let rows = qb.build().fetch_all(&mut *tx).await?;
    tx.commit().await?;

    let mut items = Vec::with_capacity(rows.len());
    for r in &rows {
        items.push(NginxRevisionSummaryDto {
            header: parse_header(r)?,
            content_bytes: r.try_get("content_bytes")?,
        });
    }
    Ok(items)
}

pub(crate) async fn load_revision_detail(
    state: &AppState,
    ws: WorkspaceId,
    node: NodeId,
    rev_id: Uuid,
) -> Result<NginxRevisionDetailDto, AppError> {
    let mut tx = begin_workspace_tx(&state.pool, ws).await?;
    let row = sqlx::query(
        "SELECT id, workspace_id, node_id, layout, vhost_name, revision_num, change_kind, \
                enabled, content_utf8, content_sha256, actor_user_id, restored_from_revision_id, created_at \
         FROM host_nginx_revisions WHERE id = $1 AND node_id = $2 AND workspace_id = $3",
    )
    .bind(rev_id)
    .bind(node.as_uuid())
    .bind(ws.as_uuid())
    .fetch_optional(&mut *tx)
    .await?;
    tx.commit().await?;
    let r = row.ok_or_else(|| AppError::new(ErrorCode::NotFound, "nginx revision not found"))?;
    Ok(NginxRevisionDetailDto {
        header: parse_header(&r)?,
        content_utf8: r.try_get("content_utf8")?,
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn stored_revision_kind_round_trips_and_rejects_unknown() {
        for kind in [
            NginxStoredRevisionKind::Apply,
            NginxStoredRevisionKind::Rollback,
            NginxStoredRevisionKind::Delete,
            NginxStoredRevisionKind::Snapshot,
        ] {
            assert_eq!(
                kind.as_str().parse::<NginxStoredRevisionKind>().unwrap(),
                kind
            );
        }
        assert!("unknown".parse::<NginxStoredRevisionKind>().is_err());
    }
}
