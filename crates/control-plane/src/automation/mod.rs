//! Automation domain module (`Route Group 9`: playbooks, runner, workspace settings, members, read-only audit).

pub mod audit;
pub mod audit_export;
pub mod audit_siem;
pub mod dispatch;
pub mod effective_policy;
pub mod gitops;
pub mod invitations;
pub mod members;
pub mod playbooks;
pub mod runner;
pub mod schedule_matrix;
pub mod schedule_matrix_actions;
pub mod script_runner;
pub mod script_scheduler;
pub mod script_stream;
pub mod script_templates;
pub mod scripts;
pub mod settings;
pub mod settings_channels;
pub mod telegram_bot;

use axum::Router;
use axum::extract::DefaultBodyLimit;
use axum::routing::{delete, get, patch, post, put};
use tokio::task::JoinHandle;

use crate::AppState;

pub use audit::AuditEventDto;
pub use audit_siem::{AuditSiemExporter, spawn_audit_siem_worker};
pub use dispatch::{
    ChannelKind, ChannelTestOutcome, PLAYBOOK_RPC_TIMEOUT, PlaybookExecutionDto,
    TestChannelRequest, execute_channel_test, execute_playbook_command,
};
pub use effective_policy::{
    EffectiveWorkspacePolicy, RetentionPolicySummary, load_effective_workspace_policy,
    load_effective_workspace_policy_for_state, load_effective_workspace_policy_in_tx,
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
pub use schedule_matrix::{
    FleetScheduleCountsDto, FleetScheduleItemDto, FleetScheduleMatrixResponse,
    MAX_SCHEDULE_ITEMS_PER_SOURCE, ScheduleSourceKind,
};
pub use schedule_matrix_actions::{ScheduleMatrixAction, ScheduleMatrixActionResponse};
pub use script_scheduler::{run_due_scheduled_scripts_once, spawn_script_scheduler_worker};
pub use settings::{
    UpdateWorkspaceSettingsRequest, WorkspaceSettingsDto, mask_workspace_settings_with_policy,
    merge_settings_json_with_config,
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
            "/api/v1/automation/schedules/matrix",
            get(schedule_matrix::get_schedule_matrix),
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
        .route(
            "/api/v1/audit/export",
            get(audit_export::export_audit_events),
        )
        .route(
            "/api/v1/settings/audit/export",
            get(audit_export::export_audit_events),
        )
        .route("/api/v1/audit/verify-chain", get(audit::verify_audit_chain))
        .route(
            "/api/v1/automation/gitops/webhooks",
            get(gitops::list_webhooks).post(gitops::create_webhook),
        )
        .route(
            "/api/v1/automation/gitops/webhooks/{id}",
            delete(gitops::delete_webhook),
        )
        .route(
            "/api/v1/automation/gitops/webhooks/{id}/execute",
            post(gitops::execute_webhook),
        )
        .route(
            "/api/v1/automation/gitops/webhooks/{workspace_id}/{id}/ingest",
            post(gitops::ingest_webhook),
        )
        .route(
            "/api/v1/automation/telegram/members",
            get(telegram_bot::list_telegram_members),
        )
        .route(
            "/api/v1/automation/telegram/members/{user_id}",
            put(telegram_bot::bind_telegram_member),
        )
        .route(
            "/api/v1/automation/telegram/webhook",
            post(telegram_bot::handle_telegram_webhook),
        )
        .route(
            "/api/v1/automation/scripts/templates",
            get(scripts::list_script_templates)
                .post(scripts::create_script_template)
                .layer(DefaultBodyLimit::max(256 * 1024)),
        )
        .route(
            "/api/v1/automation/scripts/templates/{id}",
            put(scripts::update_script_template)
                .delete(scripts::delete_script_template)
                .layer(DefaultBodyLimit::max(256 * 1024)),
        )
        .route(
            "/api/v1/automation/scripts/run",
            post(scripts::run_script).layer(DefaultBodyLimit::max(256 * 1024)),
        )
        .route(
            "/api/v1/automation/scripts/runs",
            get(scripts::list_script_runs),
        )
        .route(
            "/api/v1/automation/scripts/runs/{id}",
            get(scripts::get_script_run),
        )
        .route(
            "/api/v1/automation/scripts/runs/{id}/cancel",
            post(scripts::cancel_script_run),
        )
        .route(
            "/api/v1/hosts/{id}/scripts/{run_id}/cancel",
            post(script_stream::cancel_host_script_run),
        )
}

/// Timeout-exempt SSE routes for live per-host script streaming (`/api/v1/hosts/{id}/scripts/{run_id}/stream`).
pub fn stream_router() -> Router<AppState> {
    Router::new().route(
        "/api/v1/hosts/{id}/scripts/{run_id}/stream",
        get(script_stream::stream_host_script_run),
    )
}

/// Long-running (`300s`-timeout) Group 9 manual playbook & interactive fleet schedule action routes.
pub fn long_ops_router() -> Router<AppState> {
    Router::new()
        .route(
            "/api/v1/automation/playbooks/{id}/trigger",
            post(playbooks::trigger_playbook),
        )
        .route(
            "/api/v1/automation/schedules/{source_kind}/{id}/{action}",
            post(schedule_matrix_actions::execute_schedule_matrix_action),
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
