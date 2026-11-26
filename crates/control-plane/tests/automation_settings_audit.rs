#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use common::{ErrorCode, NodeId, PolicyId, WorkspaceId};
use control_plane::automation::{
    CreatePlaybookRequest, PlaybookCommand, PlaybookTriggerKind, UpdateWorkspaceSettingsRequest,
    mask_workspace_settings, merge_settings_json, validate_create_playbook_request,
};
use control_plane::config::{RetentionConfig, SloConfig};
use rand::RngCore;
use rand::rngs::OsRng;
use serde_json::json;
use uuid::Uuid;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

#[test]
fn playbook_command_rejects_dangerous_variants_unknown_fields_and_bounds() {
    let nid = NodeId::new_v4();
    let pid = PolicyId::new_v4();

    let allowed = [
        json!({ "kind": "restart_container", "node_id": nid, "container_id": "web-api_01" }),
        json!({ "kind": "scale_swarm_service", "node_id": nid, "service_id": "svc-worker", "replicas": 500 }),
        json!({ "kind": "run_backup", "policy_id": pid }),
        json!({ "kind": "inspect_host", "node_id": nid }),
        json!({ "kind": "read_journal", "node_id": nid, "unit": "docker.service", "lines": 200 }),
    ];
    for val in allowed {
        assert!(
            PlaybookCommand::parse_and_validate(&val).is_ok(),
            "expected valid PlaybookCommand for {val}"
        );
    }

    let forbidden = [
        json!({ "kind": "open_host_pty", "cols": 80, "rows": 24 }),
        json!({ "kind": "OpenHostPty", "cols": 80, "rows": 24 }),
        json!({ "kind": "run_restore", "run_id": Uuid::new_v4() }),
        json!({ "kind": "drain_node", "node_id": nid, "target_node": "n1" }),
        json!({ "kind": "exec_container", "node_id": nid, "container_id": "c1", "cmd": ["sh"] }),
        json!({ "kind": "inspect_host", "node_id": nid, "shell": "id" }),
        json!("rm -rf /"),
        json!({ "kind": "restart_container", "node_id": nid, "container_id": "../etc" }),
        json!({ "kind": "restart_container", "node_id": nid, "container_id": "-rf" }),
        json!({ "kind": "scale_swarm_service", "node_id": nid, "service_id": "web", "replicas": 501 }),
        json!({ "kind": "read_journal", "node_id": nid, "unit": "nginx;rm", "lines": 10 }),
        json!({ "kind": "read_journal", "node_id": nid, "unit": "docker.service", "lines": 0 }),
        json!({ "kind": "read_journal", "node_id": nid, "unit": "docker.service", "lines": 201 }),
    ];
    for val in forbidden {
        let err = PlaybookCommand::parse_and_validate(&val).unwrap_err();
        assert_eq!(
            err.code(),
            ErrorCode::InvalidInput,
            "expected INVALID_INPUT for {val}"
        );
    }
}

#[test]
fn playbook_validation_enforces_trigger_kind_cron_and_cooldown_min_60() {
    let nid = NodeId::new_v4();
    let valid_cmd = json!({ "kind": "inspect_host", "node_id": nid });

    let ok_incident = CreatePlaybookRequest {
        name: "inspect-on-crit".into(),
        trigger_kind: "incident".into(),
        trigger_filter: Some(json!({ "severity": "critical" })),
        cron_expr: None,
        compiled_command: valid_cmd.clone(),
        pre_approved: Some(true),
        enabled: Some(true),
    };
    let v = validate_create_playbook_request(&ok_incident).unwrap();
    assert_eq!(v.trigger_kind, PlaybookTriggerKind::Incident);
    assert_eq!(v.trigger_filter["cooldown_secs"], 300);
    assert!(v.next_run_at.is_none());

    let ok_cron = CreatePlaybookRequest {
        name: "nightly-inspect".into(),
        trigger_kind: "cron".into(),
        trigger_filter: Some(json!({ "cron_expr": "*/10 * * * *", "cooldown_secs": 60 })),
        cron_expr: None,
        compiled_command: valid_cmd.clone(),
        pre_approved: Some(false),
        enabled: Some(true),
    };
    let v_cron = validate_create_playbook_request(&ok_cron).unwrap();
    assert_eq!(v_cron.trigger_kind, PlaybookTriggerKind::Cron);
    assert!(v_cron.next_run_at.is_some());

    for bad_trigger in ["manual", "event", "webhook", ""] {
        let mut req = ok_incident.clone();
        req.trigger_kind = bad_trigger.into();
        assert_eq!(
            validate_create_playbook_request(&req).unwrap_err().code(),
            ErrorCode::InvalidInput,
            "expected rejection for trigger_kind={bad_trigger}"
        );
    }

    for bad_cooldown in [
        json!(0),
        json!(59),
        json!(-10),
        json!(86401),
        json!("60"),
        json!(60.5),
    ] {
        let mut req = ok_incident.clone();
        req.trigger_filter = Some(json!({ "cooldown_secs": bad_cooldown }));
        assert_eq!(
            validate_create_playbook_request(&req).unwrap_err().code(),
            ErrorCode::InvalidInput,
            "expected rejection for cooldown={bad_cooldown}"
        );
    }

    let missing_cron = CreatePlaybookRequest {
        name: "bad-cron".into(),
        trigger_kind: "cron".into(),
        trigger_filter: Some(json!({ "cooldown_secs": 120 })),
        cron_expr: None,
        compiled_command: valid_cmd,
        pre_approved: Some(false),
        enabled: Some(true),
    };
    assert_eq!(
        validate_create_playbook_request(&missing_cron)
            .unwrap_err()
            .code(),
        ErrorCode::InvalidInput
    );
}

#[test]
fn settings_masking_secret_preservation_and_x25519_key_validation() {
    let mut raw_priv = Zeroizing::new([0u8; 32]);
    OsRng.fill_bytes(raw_priv.as_mut());
    let pub_hex = hex::encode(PublicKey::from(&StaticSecret::from(*raw_priv)).as_bytes());

    let stored = json!({
        "x25519_public_key": pub_hex,
        "webhook_url": "https://hooks.example.com/alerts",
        "webhook_secret": "whsec_long_secret_value_9876",
        "telegram_bot_token": "123456:ABC-DEF-BOT-TOKEN-XYZ9",
        "telegram_chat_id": "-100999888"
    });
    let dto = mask_workspace_settings(
        WorkspaceId::new_v4(),
        "Default",
        &stored,
        &RetentionConfig::for_test(),
        &SloConfig::for_test(),
    );
    assert_eq!(dto.webhook_secret_masked.as_deref(), Some("[CONFIGURED]"));
    assert_eq!(
        dto.telegram_bot_token_masked.as_deref(),
        Some("[CONFIGURED]")
    );
    assert!(
        !serde_json::to_string(&dto)
            .unwrap()
            .contains("whsec_long_secret_value_9876")
    );
    assert!(
        !serde_json::to_string(&dto)
            .unwrap()
            .contains("ABC-DEF-BOT-TOKEN")
    );

    // Preserve secrets when masked placeholders submitted unchanged
    let preserve_req: UpdateWorkspaceSettingsRequest = serde_json::from_value(json!({
        "webhook_url": "https://hooks.example.com/alerts",
        "webhook_secret": "[CONFIGURED]",
        "telegram_chat_id": "-100999888",
        "telegram_bot_token": "[REDACTED]"
    }))
    .unwrap();
    let merged = merge_settings_json(&stored, &preserve_req).unwrap();
    assert_eq!(merged["webhook_secret"], "whsec_long_secret_value_9876");
    assert_eq!(
        merged["telegram_bot_token"],
        "123456:ABC-DEF-BOT-TOKEN-XYZ9"
    );

    // Reject masked placeholder if URL/chat changed without re-supplying secret
    let changed_url_masked: UpdateWorkspaceSettingsRequest = serde_json::from_value(json!({
        "webhook_url": "https://hooks.other.example.com/alerts",
        "webhook_secret": "[CONFIGURED]"
    }))
    .unwrap();
    assert_eq!(
        merge_settings_json(&stored, &changed_url_masked)
            .unwrap_err()
            .code(),
        ErrorCode::InvalidInput
    );

    // Reject masked placeholder when no secret was stored
    let no_stored_masked: UpdateWorkspaceSettingsRequest = serde_json::from_value(json!({
        "webhook_url": "https://hooks.example.com/alerts",
        "webhook_secret": "****1234"
    }))
    .unwrap();
    assert_eq!(
        merge_settings_json(&json!({}), &no_stored_masked)
            .unwrap_err()
            .code(),
        ErrorCode::InvalidInput
    );

    // Reject PEM private key or all-zero key in x25519_public_key
    for bad_key in [
        "-----BEGIN PRIVATE KEY-----\nMC4CAQAwBQYDK2VuBCIEIA==\n-----END PRIVATE KEY-----",
        "0000000000000000000000000000000000000000000000000000000000000000",
    ] {
        let req: UpdateWorkspaceSettingsRequest = serde_json::from_value(json!({
            "x25519_public_key": bad_key
        }))
        .unwrap();
        assert_eq!(
            merge_settings_json(&stored, &req).unwrap_err().code(),
            ErrorCode::InvalidInput
        );
    }

    // Reject invalid Telegram bot token characters
    for bad_tok in [
        "123:bad token",
        "123:bad/path",
        "123:bad?q=1",
        "123:bad#frag",
        "123:bad@host",
    ] {
        let req: UpdateWorkspaceSettingsRequest = serde_json::from_value(json!({
            "telegram_chat_id": "-100999888",
            "telegram_bot_token": bad_tok
        }))
        .unwrap();
        assert_eq!(
            merge_settings_json(&stored, &req).unwrap_err().code(),
            ErrorCode::InvalidInput
        );
    }
}
