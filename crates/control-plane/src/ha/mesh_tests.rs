use super::*;

fn headers_from_signed(s: &SignedAuthHeaders) -> anyhow::Result<HeaderMap> {
    let mut h = HeaderMap::new();
    for (k, v) in [
        (HDR_INTERNAL_TS, &s.ts),
        (HDR_INTERNAL_NONCE, &s.nonce),
        (HDR_INTERNAL_SIG, &s.sig),
        (HDR_INTERNAL_WORKSPACE_ID, &s.workspace_id),
        (HDR_INTERNAL_GENERATION, &s.generation),
    ] {
        h.insert(
            HeaderName::from_bytes(k.as_bytes()).map_err(|e| anyhow::anyhow!("{e}"))?,
            HeaderValue::from_str(v)?,
        );
    }
    Ok(h)
}

#[test]
fn rpc_timeout_allows_4h_ceiling_for_multi_hour_backups() {
    assert_eq!(clamp_rpc_timeout(1), Duration::from_millis(100));
    assert_eq!(clamp_rpc_timeout(300_000), Duration::from_secs(300));
    assert_eq!(clamp_rpc_timeout(14_400_000), Duration::from_secs(14_400));
    assert_eq!(clamp_rpc_timeout(99_999_999), Duration::from_secs(14_400));
}

#[test]
fn verifier_rejects_bad_hmac_expired_ts_and_replayed_nonce() -> anyhow::Result<()> {
    let secret = SecretString::from("0123456789abcdef0123456789abcdef".to_owned());
    let client = MeshClient::new(Some(secret.clone()))?;
    let verifier = MeshVerifier::new(Some(secret));
    let (ws, node, body) = (WorkspaceId::new_v4(), NodeId::new_v4(), b"{}");
    let path = format!("/internal/v1/nodes/{node}/rpc");

    let signed = client
        .sign("POST", &path, ws, 7, body)
        .map_err(|e| anyhow::anyhow!("{e:?}"))?;
    let headers = headers_from_signed(&signed)?;
    assert!(
        verifier
            .verify_headers("POST", &path, &headers, body)
            .is_ok()
    );
    assert!(
        verifier
            .verify_headers("POST", &path, &headers, body)
            .is_err()
    );

    let mut bad_sig = headers_from_signed(
        &client
            .sign("POST", &path, ws, 7, body)
            .map_err(|e| anyhow::anyhow!("{e:?}"))?,
    )?;
    bad_sig.insert(
        HDR_INTERNAL_SIG,
        HeaderValue::from_static(
            "0000000000000000000000000000000000000000000000000000000000000000",
        ),
    );
    assert!(
        verifier
            .verify_headers("POST", &path, &bad_sig, body)
            .is_err()
    );

    let mut min_ts = headers;
    min_ts.insert(
        HDR_INTERNAL_TS,
        HeaderValue::from_static("-9223372036854775808"),
    );
    let Err(err) = verifier.verify_headers("POST", &path, &min_ts, body) else {
        anyhow::bail!("expected Unauthorized for i64::MIN timestamp");
    };
    assert_eq!(err.code(), ErrorCode::Unauthorized);
    Ok(())
}

#[test]
fn nonce_cache_enforces_65s_ttl_and_rejects_when_full_without_eviction() {
    let mut cache = NonceReplayCache::new();
    for (ts, nonce, expected) in [
        (1000, "skewed-nonce", NonceCheck::Fresh),
        (1064, "skewed-nonce", NonceCheck::Replayed),
        (1001, "live-2", NonceCheck::Fresh),
        (1002, "new-3", NonceCheck::CacheFull),
        (1002, "skewed-nonce", NonceCheck::Replayed),
        (1067, "after-ttl", NonceCheck::Fresh),
    ] {
        assert_eq!(cache.insert_if_fresh(ts, nonce.into(), 2), expected);
    }
}

#[test]
fn wire_cmd_preserves_run_restore_secrets_and_validates_urls() -> anyhow::Result<()> {
    use common::{BackupDestKind, BackupDriver, BackupRunId, SecretRefName};
    let cmd = AgentCommand::RunRestore {
        run_id: BackupRunId::new_v4(),
        source_run_id: BackupRunId::new_v4(),
        driver: BackupDriver::Postgres,
        target_path_or_db: "db".into(),
        secret_ref: SecretRefName::parse("env:PG_DSN")?,
        dest_kind: BackupDestKind::S3Worm,
        artifact_uri: "s3://b/k".into(),
        dry_run: true,
        x25519_private_key: SecretString::from("AGE-SECRET-KEY-1TESTPRIVATEKEY"),
        presigned_get_url: Some(SecretString::from("https://s3.example.com/obj?sig=1")),
        expected_sha256_manifest: Some("a".repeat(64)),
        bwlimit_kbps: None,
        timeout_secs: None,
        driver_options: Default::default(),
    };
    assert!(serde_json::to_string(&cmd)?.contains("[REDACTED]"));
    let raw = encode_wire_cmd_b64(&cmd).map_err(|e| anyhow::anyhow!("{e:?}"))?;
    let AgentCommand::RunRestore {
        x25519_private_key: k,
        presigned_get_url: p,
        ..
    } = decode_wire_cmd_b64(&raw).map_err(|e| anyhow::anyhow!("{e:?}"))?
    else {
        anyhow::bail!("expected RunRestore");
    };
    assert_eq!(k.expose_secret(), "AGE-SECRET-KEY-1TESTPRIVATEKEY");
    assert_eq!(
        p.as_ref().map(ExposeSecret::expose_secret),
        Some("https://s3.example.com/obj?sig=1")
    );
    assert!(validate_internal_base_url("http://10.0.1.5:8081").is_ok());
    for bad in [
        "https://u:p@h:8081",
        "http://h:8081/p",
        "http://h:8081?q=1",
        "http://h:0",
        "ftp://h:8081",
    ] {
        assert!(validate_internal_base_url(bad).is_err(), "{bad}");
    }
    Ok(())
}

#[test]
fn terminate_ws_stream_mesh_enforces_hmac_and_strict_dto() -> anyhow::Result<()> {
    let server_secret = SecretString::from("0123456789abcdef0123456789abcdef".to_owned());
    let bad_json = r#"{"stream_id":"00000000-0000-0000-0000-000000000001","actor_user_id":"00000000-0000-0000-0000-000000000002","is_superadmin":false,"extra":1}"#;
    assert!(serde_json::from_str::<TerminateWsStreamMeshReq>(bad_json).is_err());

    let verifier = MeshVerifier::new(Some(server_secret));
    let wrong_client = MeshClient::new(Some(SecretString::from(
        "wrong-secret-00000000000000000000000".to_owned(),
    )))?;
    let ws = WorkspaceId::new_v4();
    let req_bytes = serde_json::to_vec(&TerminateWsStreamMeshReq {
        stream_id: Uuid::new_v4(),
        actor_user_id: UserId::new_v4(),
        is_superadmin: false,
    })?;
    let signed = wrong_client
        .sign("POST", "/internal/ws/terminate", ws, 0, &req_bytes)
        .map_err(|e| anyhow::anyhow!("{e:?}"))?;
    let hdrs = headers_from_signed(&signed)?;

    match verifier.verify_headers("POST", "/internal/ws/terminate", &hdrs, &req_bytes) {
        Err(err) => assert_eq!(err.code(), ErrorCode::Unauthorized),
        Ok(_) => anyhow::bail!("expected forged mesh HMAC to fail with Unauthorized"),
    }
    Ok(())
}
