#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use chrono::Utc;
use common::{
    ApplyHostNginxVhostRequest, DeleteHostNginxVhostRequest, HostNginxVhostApplied,
    HostNginxVhostContent, HostNginxVhostDeleted, NginxConfigTestFailed, NginxRevisionChangeKind,
    NginxVhostLayout, NginxVhostSummaryDto, ReadHostNginxVhostRequest,
    validate_nginx_vhost_for_layout,
};

#[test]
fn conf_d_layout_requires_dot_conf_suffix_across_requests_and_responses() {
    let sha = "a".repeat(64);
    let now = Utc::now();

    assert!(validate_nginx_vhost_for_layout("app.conf", Some(NginxVhostLayout::ConfD)).is_ok());
    assert!(validate_nginx_vhost_for_layout("app", Some(NginxVhostLayout::ConfD)).is_err());
    assert!(
        validate_nginx_vhost_for_layout("default", Some(NginxVhostLayout::SitesAvailable)).is_ok()
    );
    assert!(validate_nginx_vhost_for_layout("default", None).is_ok());

    let bad_apply = ApplyHostNginxVhostRequest {
        name: "app".into(),
        layout: Some(NginxVhostLayout::ConfD),
        content: "server { listen 80; }\n".into(),
        enabled: true,
        expected_sha256: None,
    };
    assert!(bad_apply.validate().is_err());

    let bad_read = ReadHostNginxVhostRequest {
        name: "app".into(),
        layout: Some(NginxVhostLayout::ConfD),
    };
    assert!(bad_read.validate().is_err());

    let bad_del = DeleteHostNginxVhostRequest {
        name: "app".into(),
        layout: Some(NginxVhostLayout::ConfD),
        expected_sha256: None,
    };
    assert!(bad_del.validate().is_err());

    let bad_summary = NginxVhostSummaryDto {
        name: "app".into(),
        layout: NginxVhostLayout::ConfD,
        path: "/etc/nginx/conf.d/app".into(),
        enabled: true,
        size_bytes: 20,
        sha256: sha.clone(),
        server_names: Vec::new(),
        listens: Vec::new(),
        proxy_passes: Vec::new(),
        ssl_certs: Vec::new(),
        modified_at: None,
    };
    assert!(bad_summary.validate().is_err());

    let bad_content = HostNginxVhostContent {
        name: "app".into(),
        layout: NginxVhostLayout::ConfD,
        path: "/etc/nginx/conf.d/app".into(),
        enabled: true,
        content: "server { listen 80; }\n".into(),
        sha256: sha.clone(),
        size_bytes: 22,
        server_names: Vec::new(),
        listens: Vec::new(),
        proxy_passes: Vec::new(),
        ssl_certs: Vec::new(),
    };
    assert!(bad_content.validate().is_err());

    let bad_applied = HostNginxVhostApplied {
        name: "app".into(),
        layout: NginxVhostLayout::ConfD,
        path: "/etc/nginx/conf.d/app".into(),
        enabled: true,
        change_kind: NginxRevisionChangeKind::Create,
        sha256: sha.clone(),
        previous_sha256: None,
        bytes_written: 22,
        test_output: "ok".into(),
        reloaded: true,
        applied_at: now,
    };
    assert!(bad_applied.validate().is_err());

    let bad_deleted = HostNginxVhostDeleted {
        name: "app".into(),
        layout: NginxVhostLayout::ConfD,
        path: "/etc/nginx/conf.d/app".into(),
        previous_sha256: sha,
        test_output: "ok".into(),
        reloaded: true,
        deleted_at: now,
    };
    assert!(bad_deleted.validate().is_err());

    let bad_failed = NginxConfigTestFailed {
        name: "app".into(),
        layout: NginxVhostLayout::ConfD,
        path: "/etc/nginx/conf.d/app".into(),
        exit_code: 1,
        stderr: "syntax error".into(),
        rolled_back: true,
        restore_error: None,
    };
    assert!(bad_failed.validate().is_err());
}
