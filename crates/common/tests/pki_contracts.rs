#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use chrono::Utc;
use common::{
    AgentEnrollRequest, AgentEnrollResponse, AgentRenewRequest, NodeId, P256SigningKey, PkiError,
    WorkspaceId, extract_cert_metadata, format_enroll_spiffe_uri, format_node_spiffe_uri,
    generate_agent_csr, generate_ca_cert, parse_enroll_spiffe_uri, parse_enroll_token,
    parse_node_spiffe_uri, sign_agent_leaf_cert, verify_agent_csr, verify_cert_matches_key,
};
use rcgen::PublicKeyData;

#[test]
fn parse_enroll_token_accepts_valid_and_rejects_malformed() {
    let ws = WorkspaceId::new_v4();
    let token = format!("k8se_{ws}_{}", "a".repeat(64));
    assert_eq!(parse_enroll_token(&token).unwrap(), ws);

    assert!(matches!(
        parse_enroll_token(&format!("k8sa_{ws}_{}", "a".repeat(64))),
        Err(PkiError::InvalidEnrollToken(_))
    ));
    assert!(matches!(
        parse_enroll_token(&format!("k8se_{ws}_{}", "a".repeat(63))),
        Err(PkiError::InvalidEnrollToken(_))
    ));
    assert!(matches!(
        parse_enroll_token(&format!("k8se_not-a-uuid_{}", "a".repeat(64))),
        Err(PkiError::InvalidEnrollToken(_))
    ));
    assert!(matches!(
        parse_enroll_token(&format!("k8se_{ws}_{}", "z".repeat(64))),
        Err(PkiError::InvalidEnrollToken(_))
    ));
}

#[test]
fn spiffe_uri_round_trips_and_rejects_bad_paths() {
    let ws = WorkspaceId::new_v4();
    let node = NodeId::new_v4();

    let enroll_uri = format_enroll_spiffe_uri(ws, "edge-node-01.internal").unwrap();
    assert_eq!(
        parse_enroll_spiffe_uri(&enroll_uri).unwrap(),
        (ws, "edge-node-01.internal".to_string())
    );
    assert!(format_enroll_spiffe_uri(ws, "../bad").is_err());

    let node_uri = format_node_spiffe_uri(ws, node);
    assert_eq!(parse_node_spiffe_uri(&node_uri).unwrap(), (ws, node));
    assert!(parse_node_spiffe_uri(&enroll_uri).is_err());
    assert!(parse_node_spiffe_uri("spiffe://other/ws/a/node/b").is_err());
}

#[test]
fn pure_rust_ca_csr_and_leaf_cert_lifecycle() {
    let ws = WorkspaceId::new_v4();
    let node = NodeId::new_v4();

    let ca = generate_ca_cert("k8sagents-test-ca", 365).unwrap();
    assert!(ca.cert_pem.contains("BEGIN CERTIFICATE"));
    assert!(ca.key_pem.contains("BEGIN PRIVATE KEY"));
    assert!(!format!("{ca:?}").contains(&*ca.key_pem));

    let agent_key = P256SigningKey::generate().unwrap();
    let key_pem = agent_key.to_pkcs8_pem().unwrap();
    assert!(key_pem.contains("BEGIN PRIVATE KEY"));
    let reloaded_key = P256SigningKey::from_pkcs8_pem(&key_pem).unwrap();
    assert_eq!(
        agent_key.subject_public_key_info(),
        reloaded_key.subject_public_key_info()
    );
    assert!(!format!("{agent_key:?}").contains(&*key_pem));

    let enroll_uri = format_enroll_spiffe_uri(ws, "edge-host-01").unwrap();
    let csr_pem = generate_agent_csr(&reloaded_key, "edge-host-01", &enroll_uri).unwrap();
    let verified = verify_agent_csr(&csr_pem).unwrap();
    assert_eq!(verified.spiffe_uris, vec![enroll_uri]);
    assert_eq!(verified.common_name.as_deref(), Some("edge-host-01"));

    // Flipping a base64 character inside the CSR body must fail cryptographic verification.
    let mut bytes = csr_pem.as_bytes().to_vec();
    let body_pos = csr_pem.find('\n').unwrap() + 12;
    bytes[body_pos] = if bytes[body_pos] == b'A' { b'B' } else { b'A' };
    let tampered_csr = String::from_utf8(bytes).unwrap();
    assert!(verify_agent_csr(&tampered_csr).is_err());

    let (leaf_pem, meta) =
        sign_agent_leaf_cert(&ca.cert_pem, &ca.key_pem, &verified, ws, node, 30).unwrap();
    assert!(!meta.serial.is_empty());
    assert_eq!(meta.spiffe_ids, vec![format_node_spiffe_uri(ws, node)]);
    assert!(meta.not_before <= Utc::now());
    assert!(meta.not_after > meta.not_before);

    let extracted = extract_cert_metadata(&leaf_pem).unwrap();
    assert_eq!(extracted, meta);
    let (parsed_ws, parsed_node) = parse_node_spiffe_uri(&extracted.spiffe_ids[0]).unwrap();
    assert_eq!((parsed_ws, parsed_node), (ws, node));
}

#[test]
fn mtls_wire_dtos_serialize_and_deserialize() {
    let ws = WorkspaceId::new_v4();
    let node = NodeId::new_v4();
    let enroll_req = AgentEnrollRequest {
        hostname: "worker-01".to_string(),
        csr_pem: "PEM".to_string(),
        agent_version: "0.1.0".to_string(),
    };
    let round_req: AgentEnrollRequest =
        serde_json::from_str(&serde_json::to_string(&enroll_req).unwrap()).unwrap();
    assert_eq!(round_req, enroll_req);

    let renew_req = AgentRenewRequest {
        csr_pem: "PEM".to_string(),
    };
    let round_renew: AgentRenewRequest =
        serde_json::from_str(&serde_json::to_string(&renew_req).unwrap()).unwrap();
    assert_eq!(round_renew, renew_req);

    let resp = AgentEnrollResponse {
        node_id: node,
        workspace_id: ws,
        serial: "01ab".to_string(),
        spiffe_id: format_node_spiffe_uri(ws, node),
        cert_pem: "CERT".to_string(),
        ca_chain_pem: "CA".to_string(),
        not_before: Utc::now(),
        not_after: Utc::now(),
    };
    let round_resp: AgentEnrollResponse =
        serde_json::from_str(&serde_json::to_string(&resp).unwrap()).unwrap();
    assert_eq!(round_resp.node_id, node);
    assert_eq!(round_resp.workspace_id, ws);
}

#[test]
fn pki_rejects_trailing_pem_and_non_ca_leaf_used_as_ca() {
    let ws = WorkspaceId::new_v4();
    let node = NodeId::new_v4();
    let ca = generate_ca_cert("ca-01", 30).unwrap();
    let leaf_key = P256SigningKey::generate().unwrap();
    let leaf_key_pem = leaf_key.to_pkcs8_pem().unwrap();
    let uri = format_enroll_spiffe_uri(ws, "edge-01").unwrap();
    let csr = generate_agent_csr(&leaf_key, "edge-01", &uri).unwrap();
    let verified = verify_agent_csr(&csr).unwrap();
    let (leaf_pem, _) =
        sign_agent_leaf_cert(&ca.cert_pem, &ca.key_pem, &verified, ws, node, 30).unwrap();

    // Trailing PEM block on leaf certificate must be rejected.
    let trailing_leaf = format!("{leaf_pem}\n{}", ca.cert_pem);
    assert!(
        extract_cert_metadata(&trailing_leaf).is_err(),
        "trailing PEM block after certificate must fail"
    );

    // Trailing PEM block on CA certificate must be rejected.
    let trailing_ca = format!("{}\n{leaf_pem}", ca.cert_pem);
    assert!(
        sign_agent_leaf_cert(&trailing_ca, &ca.key_pem, &verified, ws, node, 30).is_err(),
        "trailing PEM block after CA certificate must fail"
    );

    // Leaf certificate (BasicConstraints ca=false) must be rejected as a signing CA.
    assert!(
        sign_agent_leaf_cert(&leaf_pem, &leaf_key_pem, &verified, ws, node, 30).is_err(),
        "non-CA leaf certificate must not sign other leaf certificates"
    );

    // SPKI match succeeds for leaf key and fails for unrelated key.
    assert!(verify_cert_matches_key(&leaf_pem, &leaf_key).is_ok());
    let wrong_key = P256SigningKey::generate().unwrap();
    assert!(verify_cert_matches_key(&leaf_pem, &wrong_key).is_err());
}
