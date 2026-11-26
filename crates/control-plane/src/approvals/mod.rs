//! 4-Eyes Change Approval workflow (`POST/GET /api/v1/approvals*`) & strict payload-hash enforcement.

pub mod dto;
pub mod handlers;
pub mod service;

use axum::Router;
use axum::routing::{get, post};

use crate::AppState;

pub use dto::{
    ACTION_BACKUP_POLICY_DELETE, ACTION_BACKUP_RESTORE, ACTION_HOST_DRAIN, ACTION_HOST_PTY,
    ACTION_K8S_KUBE_SYSTEM_MUTATE, ACTION_MEMBER_PROMOTE_ADMIN, ACTION_PLAYBOOK_TRIGGER,
    ApprovalActionStatus, ChangeRequestDto, CreateApprovalRequest, X_APPROVAL_REQUEST_ID_HEADER,
    canonical_payload_sha256,
};
pub use service::{consume_four_eyes_if_enabled, consume_four_eyes_in_tx, is_four_eyes_enabled};

/// Timeout-protected Group 3/9 REST routes for 4-Eyes approvals (`/api/v1/approvals*`).
pub fn router() -> Router<AppState> {
    Router::new()
        .route(
            "/api/v1/approvals",
            get(handlers::list_approvals).post(handlers::create_approval),
        )
        .route(
            "/api/v1/approvals/{id}/approve",
            post(handlers::approve_approval),
        )
        .route(
            "/api/v1/approvals/{id}/reject",
            post(handlers::reject_approval),
        )
}
