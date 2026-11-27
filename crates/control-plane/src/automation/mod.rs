//! Automation domain module (`Route Group 9`: playbooks, runner, workspace settings, members, read-only audit).

pub mod audit;
pub mod audit_siem;
pub mod dispatch;
pub mod invitations;
pub mod members;
pub mod playbooks;
pub mod runner;
pub mod settings;

use axum::Router;
use axum::routing::{get, patch, post};
use tokio::task::JoinHandle;

use crate::AppState;

pub use audit::AuditEventDto;
pub use audit_siem::{AuditSiemExporter, spawn_audit_siem_worker};
pub use dispatch::{
    ChannelKind, ChannelTestOutcome, PLAYBOOK_RPC_TIMEOUT, PlaybookExecutionDto,
    TestChannelRequest, execute_channel_test, execute_playbook_command,
};
pub use invitations::{
    AcceptInvitationRequest, AcceptInvitationResponse, InviteMemberRequest, InviteMemberResponse,
};
pub use members::{AddWorkspaceMemberRequest, WorkspaceMemberDto, WorkspaceMemberUpdate};
pub use playbooks::{
    CreatePlaybookRequest, DEFAULT_COOLDOWN_SECS, MAX_COOLDOWN_SECS, MIN_COOLDOWN_SECS,
    PlaybookCommand, PlaybookDto, PlaybookTriggerKind, UpdatePlaybookRequest,
    ValidatedPlaybookInput, validate_create_playbook_request,
};
pub use runner::{
    ClaimedCronPlaybook, claim_due_playbooks_for_workspace, cron_cycle_once, handle_system_event,
    spawn_runner_worker,
};
pub use settings::{
    EffectiveWorkspacePolicy, RetentionPolicySummary, UpdateWorkspaceSettingsRequest,
    WorkspaceSettingsDto, load_effective_workspace_policy,
    load_effective_workspace_policy_for_state, load_effective_workspace_policy_in_tx,
    mask_workspace_settings_with_policy, merge_settings_json_with_config,
};
#[cfg(any(test, feature = "test-support"))]
pub use settings::{mask_workspace_settings, merge_settings_json};

/// Timeout-protected Group 9 REST routes (`/api/v1/automation/*`, `/api/v1/settings*`, `/api/v1/workspaces/members*`, `/api/v1/audit`).
pub fn router() -> Router<AppState> {
    Router::new()
        .route(
            "/api/v1/automation/playbooks",
            get(playbooks::list_playbooks).post(playbooks::create_playbook),
        )
        .route(
            "/api/v1/automation/playbooks/{id}",
            get(playbooks::get_playbook)
                .put(playbooks::update_playbook)
                .delete(playbooks::delete_playbook),
        )
        .route(
            "/api/v1/settings",
            get(settings::get_settings).put(settings::update_settings),
        )
        .route(
            "/api/v1/settings/channels/test",
            post(dispatch::test_channel),
        )
        .route(
            "/api/v1/workspaces/members",
            get(members::list_members).post(members::add_member),
        )
        .route(
            "/api/v1/workspaces/members/{user_id}",
            patch(members::update_member_role).delete(members::remove_member),
        )
        .route("/api/v1/members/invite", post(invitations::invite_member))
        .route(
            "/api/v1/invitations/accept",
            post(invitations::accept_invitation),
        )
        .route("/api/v1/audit", get(audit::list_audit_events))
        .route("/api/v1/audit/verify-chain", get(audit::verify_audit_chain))
}

/// Long-running (`300s`-timeout) Group 9 manual playbook trigger route.
pub fn long_ops_router() -> Router<AppState> {
    Router::new().route(
        "/api/v1/automation/playbooks/{id}/trigger",
        post(playbooks::trigger_playbook),
    )
}

/// Spawns the `SystemEvent` subscriber and `FOR UPDATE SKIP LOCKED` cron runner bound to `state.shutdown`.
pub fn spawn_runner(state: &AppState) -> JoinHandle<()> {
    spawn_runner_worker(
        state.clone(),
        state.config.timings.automation_runner_interval,
        state.shutdown.child_token(),
    )
}
