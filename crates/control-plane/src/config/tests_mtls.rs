//! Unit tests for `AGENT_MTLS_PROXY_HEADER_MODE` parsing and `TRUSTED_PROXY_CIDRS` coupling.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use super::*;

fn base_vars() -> Vec<(&'static str, &'static str)> {
    vec![
        (
            "DATABASE_URL",
            "postgres://app_user:super-secret-db-pass@127.0.0.1:5432/k8sagents",
        ),
        ("CONTROL_PLANE_ADDR", "127.0.0.1:8080"),
        ("JWT_SECRET", "jwt-secret-must-be-at-least-32-bytes-long"),
        (
            "MASTER_ENCRYPTION_KEY",
            "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff",
        ),
    ]
}

#[test]
fn parses_proxy_header_modes_and_enforces_trusted_proxy_cidrs() {
    // Unset and empty/whitespace default to Off without requiring TRUSTED_PROXY_CIDRS.
    for raw in [None, Some(""), Some("   "), Some("off"), Some(" OFF ")] {
        let mut vars = base_vars();
        if let Some(val) = raw {
            vars.push(("AGENT_MTLS_PROXY_HEADER_MODE", val));
        }
        let cfg = AppConfig::from_vars(vars).unwrap();
        assert_eq!(
            cfg.agent_pki.proxy_header_mode,
            AgentMtlsProxyHeaderMode::Off
        );
    }

    // Valid active modes (case-insensitive trimmed) succeed with non-empty TRUSTED_PROXY_CIDRS.
    for (raw, expected) in [
        ("amzn_leaf", AgentMtlsProxyHeaderMode::AmznLeaf),
        ("  Amzn_Leaf ", AgentMtlsProxyHeaderMode::AmznLeaf),
        (
            "amzn_passthrough",
            AgentMtlsProxyHeaderMode::AmznPassthrough,
        ),
        (
            "AMZN_PASSTHROUGH",
            AgentMtlsProxyHeaderMode::AmznPassthrough,
        ),
        ("custom_pem", AgentMtlsProxyHeaderMode::CustomPem),
        (" Custom_Pem\t", AgentMtlsProxyHeaderMode::CustomPem),
    ] {
        let mut vars = base_vars();
        vars.push(("AGENT_MTLS_PROXY_HEADER_MODE", raw));
        vars.push(("TRUSTED_PROXY_CIDRS", "10.0.0.0/8"));
        let cfg = AppConfig::from_vars(vars).unwrap();
        assert_eq!(cfg.agent_pki.proxy_header_mode, expected);
        assert!(format!("{cfg:?}").contains("proxy_header_mode"));
    }

    // Non-Off modes fail fast when TRUSTED_PROXY_CIDRS is missing or empty.
    for active in ["amzn_leaf", "amzn_passthrough", "custom_pem"] {
        let mut missing_cidrs = base_vars();
        missing_cidrs.push(("AGENT_MTLS_PROXY_HEADER_MODE", active));
        let err = AppConfig::from_vars(missing_cidrs).unwrap_err().to_string();
        assert!(
            err.contains("TRUSTED_PROXY_CIDRS"),
            "expected TRUSTED_PROXY_CIDRS error for {active}, got: {err}"
        );

        let mut blank_cidrs = base_vars();
        blank_cidrs.push(("AGENT_MTLS_PROXY_HEADER_MODE", active));
        blank_cidrs.push(("TRUSTED_PROXY_CIDRS", "   "));
        assert!(AppConfig::from_vars(blank_cidrs).is_err());
    }
}

#[test]
fn rejects_invalid_proxy_header_mode_and_requires_trusted_proxy_cidrs() {
    let mut bad = base_vars();
    bad.push(("AGENT_MTLS_PROXY_HEADER_MODE", "invalid_mode"));
    assert!(
        AppConfig::from_vars(bad).is_err(),
        "invalid AGENT_MTLS_PROXY_HEADER_MODE must fail fast"
    );

    let mut missing_cidrs = base_vars();
    missing_cidrs.push(("AGENT_MTLS_PROXY_HEADER_MODE", "amzn_leaf"));
    let err = AppConfig::from_vars(missing_cidrs).unwrap_err().to_string();
    assert!(
        err.contains("TRUSTED_PROXY_CIDRS"),
        "expected TRUSTED_PROXY_CIDRS error, got: {err}"
    );
}
