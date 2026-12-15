#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::net::IpAddr;

use chrono::{TimeZone, Utc};
use common::IpCidr;
#[cfg(feature = "test-support")]
use common::validate_url_allowing_http_loopback_for_test;
use common::{
    AgentCommand, BackupDestKind, BackupDriver, BackupRunId, RpcRequest, SecretRefName,
    SigV4Credentials, SigV4Request, SigV4Scope, TunnelFrame, aws_pct_encode, build_s3_object_url,
    build_sigv4_presigned_query, canonicalize_sigv4_headers, canonicalize_sigv4_query_pairs,
    is_ssrf_blocked_ip, parse_s3_uri_parts, sign_sigv4_headers, sign_sigv4_presigned_get_url,
    validate_https_url_and_port, validate_s3_bucket,
};
use secrecy::{ExposeSecret, SecretString};
use uuid::Uuid;

#[test]
fn ip_cidr_parses_v4_v6_roundtrips_and_checks_containment() {
    let v4 = IpCidr::parse("10.0.0.0/8").unwrap();
    assert!(v4.contains("10.1.2.3".parse::<IpAddr>().unwrap()));
    assert!(v4.contains("::ffff:10.1.2.3".parse::<IpAddr>().unwrap()));
    assert!(!v4.contains("11.0.0.1".parse::<IpAddr>().unwrap()));
    assert_eq!(v4.to_string(), "10.0.0.0/8");

    let bare_v4 = IpCidr::parse("192.168.1.5").unwrap();
    assert_eq!(bare_v4.to_string(), "192.168.1.5/32");
    assert!(bare_v4.contains("192.168.1.5".parse::<IpAddr>().unwrap()));
    assert!(!bare_v4.contains("192.168.1.6".parse::<IpAddr>().unwrap()));

    let v6 = IpCidr::parse("2001:db8::/32").unwrap();
    assert!(v6.contains("2001:db8::1".parse::<IpAddr>().unwrap()));
    assert!(!v6.contains("2001:db9::1".parse::<IpAddr>().unwrap()));
    assert_eq!(IpCidr::parse("::1").unwrap().to_string(), "::1/128");

    let zero_v4 = IpCidr::parse("0.0.0.0/0").unwrap();
    assert!(zero_v4.contains("8.8.8.8".parse::<IpAddr>().unwrap()));
    let zero_v6 = IpCidr::parse("::/0").unwrap();
    assert!(zero_v6.contains("2606:4700:4700::1111".parse::<IpAddr>().unwrap()));

    let json = serde_json::to_string(&v4).unwrap();
    assert_eq!(json, r#""10.0.0.0/8""#);
    assert_eq!(serde_json::from_str::<IpCidr>(&json).unwrap(), v4);

    for bad in [
        "",
        "/8",
        "10.0.0.0/",
        "10.0.0.0/33",
        "10.0.0.0/+8",
        "::1/129",
        "bad/8",
    ] {
        assert!(IpCidr::parse(bad).is_err(), "expected error for {bad}");
    }
}

#[test]
fn ssrf_blocks_imds_v6_nat64_cgnat_loopback_and_honors_safe_private_cidrs() {
    for blocked in [
        "169.254.169.254",
        "fd00:ec2::254",
        "fc00::1",
        "::ffff:169.254.169.254",
        "::169.254.169.254",
        "64:ff9b::a9fe:a9fe",
        "64:ff9b::169.254.169.254",
        "64:ff9b:1::1",
        "100.64.0.1",
        "127.0.0.1",
        "::1",
        "::",
        "0.0.0.0",
        "0.1.2.3",
        "fe80::1",
        "ff02::1",
        "2001::1",
        "2002::1",
        "2001:db8::1",
        "224.0.0.1",
        "240.0.0.1",
        "255.255.255.255",
        "192.0.2.1",
        "198.18.0.1",
        "198.51.100.1",
        "203.0.113.1",
        "10.0.0.5",
        "172.16.0.1",
        "192.168.1.10",
    ] {
        let ip: IpAddr = blocked.parse().unwrap();
        assert!(is_ssrf_blocked_ip(ip, &[]), "expected block for {blocked}");
    }

    for public in [
        "1.1.1.1",
        "93.184.216.34",
        "2001:4860:4860::8888",
        "2606:4700:4700::1111",
    ] {
        let ip: IpAddr = public.parse().unwrap();
        assert!(!is_ssrf_blocked_ip(ip, &[]), "expected allow for {public}");
    }

    // Allowed private RFC1918 CIDR permits 10.0.0.5, yet poisoned IMDS/ULA/loopback CIDRs must NEVER unblock metadata/loopback.
    let poisoned = [
        IpCidr::parse("10.0.0.0/8").unwrap(),
        IpCidr::parse("169.254.0.0/16").unwrap(),
        IpCidr::parse("fd00::/8").unwrap(),
        IpCidr::parse("fc00::/7").unwrap(),
        IpCidr::parse("127.0.0.0/8").unwrap(),
        IpCidr::parse("0.0.0.0/0").unwrap(),
    ];
    assert!(!is_ssrf_blocked_ip("10.0.0.5".parse().unwrap(), &poisoned));
    assert!(!is_ssrf_blocked_ip(
        "::ffff:10.0.0.5".parse().unwrap(),
        &poisoned
    ));
    for still_blocked in [
        "169.254.169.254",
        "fd00:ec2::254",
        "fc00::1",
        "::ffff:169.254.169.254",
        "64:ff9b::a9fe:a9fe",
        "fe80::1",
        "127.0.0.1",
        "::1",
    ] {
        assert!(
            is_ssrf_blocked_ip(still_blocked.parse().unwrap(), &poisoned),
            "{still_blocked} must remain blocked even with poisoned allowlist"
        );
    }
}

#[test]
fn validate_https_url_and_port_enforces_scheme_ports_and_ssrf() {
    let ok = validate_https_url_and_port("https://hooks.example.com/alert", Some(&[443])).unwrap();
    assert_eq!(ok.host, "hooks.example.com");
    assert_eq!(ok.port, 443);

    for bad in [
        "",
        "http://hooks.example.com/alert",
        "http://127.0.0.1:8080/alert",
        "https://hooks.example.com:8443/alert",
        "https://hooks.example.com:0/alert",
        "https://user:pass@hooks.example.com/alert",
        "https://@hooks.example.com/alert",
        "https://169.254.169.254/latest/meta-data",
        "https://[fd00:ec2::254]/latest/meta-data",
        "https://[64:ff9b::a9fe:a9fe]/latest",
        "https://0x7f000001/alert",
        "https://localhost/alert",
        "https://metadata.google.internal/computeMetadata/v1/",
    ] {
        assert!(
            validate_https_url_and_port(bad, Some(&[443])).is_err(),
            "expected URL rejection for {bad}"
        );
    }
}

#[cfg(feature = "test-support")]
#[test]
fn validate_url_allowing_http_loopback_for_test_permits_only_loopback_http() {
    let ok =
        validate_url_allowing_http_loopback_for_test("http://127.0.0.1:9000/bucket", None, &[])
            .unwrap();
    assert_eq!(ok.authority, "127.0.0.1:9000");
    assert!(
        validate_url_allowing_http_loopback_for_test("http://169.254.169.254/latest", None, &[])
            .is_err()
    );
    assert!(
        validate_url_allowing_http_loopback_for_test("http://example.com/hook", None, &[]).is_err()
    );
}

#[test]
fn sigv4_credentials_redacts_secrets_and_signs_with_and_without_sts_token() {
    let creds_no_sts = SigV4Credentials {
        access_key_id: "AKIAEXAMPLE123".to_owned(),
        secret_access_key: SecretString::from("super-secret-signing-key"),
        session_token: None,
    };
    let creds_sts = SigV4Credentials {
        access_key_id: "ASIAEXAMPLE456".to_owned(),
        secret_access_key: SecretString::from("temp-secret-signing-key"),
        session_token: Some(SecretString::from("FwoGZXIvYXdz/token+with=chars")),
    };

    let dbg = format!("{creds_sts:?}");
    assert!(dbg.contains("ASIAEXAMPLE456"));
    assert!(!dbg.contains("temp-secret-signing-key"));
    assert!(!dbg.contains("FwoGZXIvYXdz"));

    let (canon_hdrs, signed_hdrs) = canonicalize_sigv4_headers(
        &[
            ("host", "s3.us-east-1.amazonaws.com"),
            ("x-amz-date", "20261126T000000Z"),
        ],
        creds_sts.session_token.as_ref(),
    )
    .unwrap();
    assert_eq!(signed_hdrs, "host;x-amz-date;x-amz-security-token");
    assert!(canon_hdrs.contains("x-amz-security-token:FwoGZXIvYXdz/token+with=chars\n"));

    let (canon_no_sts, signed_no_sts) = canonicalize_sigv4_headers(
        &[
            ("host", "s3.us-east-1.amazonaws.com"),
            ("x-amz-date", "20261126T000000Z"),
        ],
        None,
    )
    .unwrap();
    assert_eq!(signed_no_sts, "host;x-amz-date");
    assert!(!canon_no_sts.contains("x-amz-security-token"));

    assert_eq!(aws_pct_encode("a+b/c=d~e_f-g.h"), "a%2Bb%2Fc%3Dd~e_f-g.h");
    let q = canonicalize_sigv4_query_pairs([
        ("X-Amz-SignedHeaders", "host"),
        ("X-Amz-Security-Token", "a+b/c=d"),
        ("X-Amz-Algorithm", "AWS4-HMAC-SHA256"),
    ]);
    assert_eq!(
        q,
        "X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Security-Token=a%2Bb%2Fc%3Dd&X-Amz-SignedHeaders=host"
    );

    let now = Utc.with_ymd_and_hms(2026, 11, 26, 0, 0, 0).unwrap();
    let scope = SigV4Scope {
        region: "us-east-1",
        service: "s3",
        now,
    };
    let head_req = SigV4Request {
        method: "HEAD",
        host: "s3.us-east-1.amazonaws.com",
        canonical_uri: "/bucket/key",
        raw_query: "",
        payload_sha256_hex: common::EMPTY_SHA256,
    };
    let signed_h_no_sts = sign_sigv4_headers(&creds_no_sts, scope, &head_req, &[]).unwrap();
    assert!(signed_h_no_sts.security_token.is_none());
    assert!(
        signed_h_no_sts
            .authorization
            .contains("SignedHeaders=host;x-amz-content-sha256;x-amz-date,")
    );

    let get_req = SigV4Request {
        method: "GET",
        ..head_req
    };
    let signed_h_sts = sign_sigv4_headers(&creds_sts, scope, &get_req, &[]).unwrap();
    assert_eq!(
        signed_h_sts
            .security_token
            .as_ref()
            .unwrap()
            .expose_secret(),
        "FwoGZXIvYXdz/token+with=chars"
    );
    assert!(
        signed_h_sts
            .authorization
            .contains("SignedHeaders=host;x-amz-content-sha256;x-amz-date;x-amz-security-token,")
    );

    let presigned_q = build_sigv4_presigned_query(
        &creds_sts,
        scope,
        "s3.us-east-1.amazonaws.com",
        "/bucket/key",
        300,
        &[],
    )
    .unwrap();
    let pq_str = presigned_q.expose_secret();
    assert!(pq_str.contains("X-Amz-Security-Token=FwoGZXIvYXdz%2Ftoken%2Bwith%3Dchars"));
    assert!(pq_str.contains("&X-Amz-Signature="));

    let full_url = sign_sigv4_presigned_get_url(
        None,
        "us-east-1",
        "worm-bucket",
        "nightly/backup+(1).enc",
        &creds_sts,
        300,
        now,
    )
    .unwrap();
    assert!(full_url.expose_secret().starts_with(
        "https://worm-bucket.s3.us-east-1.amazonaws.com/nightly/backup%2B%281%29.enc?"
    ));
    assert!(
        full_url
            .expose_secret()
            .contains("X-Amz-Security-Token=FwoGZXIvYXdz%2Ftoken%2Bwith%3Dchars")
    );

    // Untrimmed control characters in secret_access_key and reserved x-amz-security-token in extra_headers must fail.
    let bad_secret = SigV4Credentials {
        access_key_id: "AKIAEXAMPLE123".to_owned(),
        secret_access_key: SecretString::from("secret-with-trailing-newline\n"),
        session_token: None,
    };
    assert!(bad_secret.validate().is_err());
    assert!(
        sign_sigv4_headers(
            &creds_no_sts,
            scope,
            &head_req,
            &[("x-amz-security-token", "spoofed")],
        )
        .is_err()
    );
}

#[test]
fn sigv4_matches_official_aws_reference_test_vectors() {
    let creds = SigV4Credentials {
        access_key_id: "AKIAIOSFODNN7EXAMPLE".to_owned(),
        secret_access_key: SecretString::from("wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"),
        session_token: None,
    };
    let now = Utc.with_ymd_and_hms(2013, 5, 24, 0, 0, 0).unwrap();
    let scope = SigV4Scope {
        region: "us-east-1",
        service: "s3",
        now,
    };
    let req = SigV4Request {
        method: "GET",
        host: "examplebucket.s3.amazonaws.com",
        canonical_uri: "/test.txt",
        raw_query: "",
        payload_sha256_hex: common::EMPTY_SHA256,
    };
    let signed_hdr = sign_sigv4_headers(&creds, scope, &req, &[("Range", "bytes=0-9")]).unwrap();
    assert_eq!(
        signed_hdr.authorization,
        "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request, SignedHeaders=host;range;x-amz-content-sha256;x-amz-date, Signature=f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41"
    );

    let presigned = build_sigv4_presigned_query(
        &creds,
        scope,
        "examplebucket.s3.amazonaws.com",
        "/test.txt",
        86_400,
        &[],
    )
    .unwrap();
    assert_eq!(
        presigned.expose_secret(),
        "X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=AKIAIOSFODNN7EXAMPLE%2F20130524%2Fus-east-1%2Fs3%2Faws4_request&X-Amz-Date=20130524T000000Z&X-Amz-Expires=86400&X-Amz-SignedHeaders=host&X-Amz-Signature=aeeed9bbccd4d02ee5c0109b86d86835f995330da4c265957d157751f604d404"
    );
}

#[test]
fn s3_uri_builder_and_traversal_guards_match_contracts() {
    assert_eq!(validate_s3_bucket("worm-bucket").unwrap(), "worm-bucket");
    for bad_bucket in ["", "ab", "BadUpper", "bad..bucket", "bad/bucket"] {
        assert!(validate_s3_bucket(bad_bucket).is_err());
        assert!(build_s3_object_url(None, "us-east-1", bad_bucket, "k").is_err());
    }
    for bad in [
        r"s3://worm-bucket/prefix/..\..\other",
        r"s3://worm-bucket/sub\key",
        "s3://worm-bucket/prefix/../secret",
        "s3://worm-bucket/prefix/./secret",
        "s3://worm-bucket/prefix?x=1",
        "s3://worm-bucket/prefix#frag",
        "s3://user@worm-bucket/prefix",
    ] {
        assert!(parse_s3_uri_parts(bad, false).is_err(), "accepted {bad}");
    }
    assert!(parse_s3_uri_parts("s3://worm-bucket", true).is_err());
    assert_eq!(
        parse_s3_uri_parts("s3://worm-bucket/nightly/backup+(1).enc", true)
            .map_err(|err| err.to_string()),
        Ok((
            "worm-bucket".to_owned(),
            "nightly/backup+(1).enc".to_owned()
        ))
    );
}

#[test]
fn run_restore_expected_sha256_manifest_roundtrips_tunnel_frame_and_omits_none() {
    let sha_hex = "0123456789abcdef".repeat(4);
    let mk_cmd = |expected_sha256_manifest: Option<String>| AgentCommand::RunRestore {
        run_id: BackupRunId::new_v4(),
        source_run_id: BackupRunId::new_v4(),
        driver: BackupDriver::Postgres,
        target_path_or_db: "prod_db".into(),
        secret_ref: SecretRefName::parse("env:PG_BACKUP_DSN").unwrap(),
        dest_kind: BackupDestKind::LocalNfs,
        artifact_uri: "/mnt/backups/run-1.k8sbk".into(),
        dry_run: true,
        x25519_private_key: SecretString::from("AGE-SECRET-KEY-1TEST"),
        presigned_get_url: None,
        expected_sha256_manifest,
        bwlimit_kbps: None,
        timeout_secs: None,
        driver_options: Default::default(),
    };

    let req_with_sha = RpcRequest {
        id: Uuid::new_v4(),
        cmd: mk_cmd(Some(sha_hex.clone())),
        auth: None,
    };
    let wire_bytes = TunnelFrame::encode_rpc_request(&req_with_sha)
        .unwrap()
        .encode()
        .unwrap();
    let decoded = TunnelFrame::decode(&wire_bytes)
        .unwrap()
        .decode_rpc_request()
        .unwrap();
    match decoded.cmd {
        AgentCommand::RunRestore {
            expected_sha256_manifest,
            ..
        } => assert_eq!(expected_sha256_manifest.as_deref(), Some(sha_hex.as_str())),
        _ => panic!("expected RunRestore"),
    }

    let req_none = RpcRequest {
        id: Uuid::new_v4(),
        cmd: mk_cmd(None),
        auth: None,
    };
    let wire_none_frame = TunnelFrame::encode_rpc_request(&req_none).unwrap();
    let wire_none_json = String::from_utf8(wire_none_frame.payload.clone()).unwrap();
    assert!(!wire_none_json.contains("expected_sha256_manifest"));
    assert!(
        !serde_json::to_string(&req_none.cmd)
            .unwrap()
            .contains("expected_sha256_manifest")
    );
}

#[test]
fn run_restore_expected_sha256_manifest_defaults_none_and_rejects_invalid_hex() {
    let legacy_json = serde_json::json!({
        "kind": "run_restore",
        "run_id": uuid::Uuid::new_v4(),
        "source_run_id": uuid::Uuid::new_v4(),
        "driver": "postgres",
        "target_path_or_db": "prod_db",
        "secret_ref": "env:PG_BACKUP_DSN",
        "dest_kind": "local_nfs",
        "artifact_uri": "/mnt/backups/run-1.k8sbk",
        "dry_run": true,
        "x25519_private_key": "AGE-SECRET-KEY-1TEST"
    });
    let cmd: AgentCommand = serde_json::from_value(legacy_json).unwrap();
    match cmd {
        AgentCommand::RunRestore {
            expected_sha256_manifest,
            ..
        } => assert!(expected_sha256_manifest.is_none()),
        _ => panic!("expected RunRestore"),
    }

    let bad_sha_json = serde_json::json!({
        "kind": "run_restore",
        "run_id": uuid::Uuid::new_v4(),
        "source_run_id": uuid::Uuid::new_v4(),
        "driver": "postgres",
        "target_path_or_db": "prod_db",
        "secret_ref": "env:PG_BACKUP_DSN",
        "dest_kind": "local_nfs",
        "artifact_uri": "/mnt/backups/run-1.k8sbk",
        "dry_run": true,
        "x25519_private_key": "AGE-SECRET-KEY-1TEST",
        "expected_sha256_manifest": "not-a-sha256"
    });
    assert!(serde_json::from_value::<AgentCommand>(bad_sha_json).is_err());
}

#[test]
fn ssrf_resolve_and_validate_host_blocks_loopback_in_prod_and_allows_https_loopback_for_test() {
    use common::{resolve_and_validate_host, validate_resolved_addrs};
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};

    assert!(resolve_and_validate_host("127.0.0.1", 443, &[]).is_err());
    assert!(resolve_and_validate_host("169.254.169.254", 443, &[]).is_err());

    let loopback = [SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8443)];
    assert!(validate_resolved_addrs(&loopback, &[]).is_err());

    #[cfg(feature = "test-support")]
    {
        use common::{
            resolve_and_validate_host_allowing_loopback_for_test,
            validate_https_url_allowing_loopback_for_test,
        };
        let resolved =
            resolve_and_validate_host_allowing_loopback_for_test("127.0.0.1", 8443, &[]).unwrap();
        assert_eq!(resolved, loopback);
        assert!(
            resolve_and_validate_host_allowing_loopback_for_test("169.254.169.254", 443, &[])
                .is_err()
        );
        assert!(
            validate_https_url_allowing_loopback_for_test(
                "https://127.0.0.1:8443/certs",
                None,
                &[],
            )
            .is_ok()
        );
        assert!(
            validate_https_url_allowing_loopback_for_test(
                "http://127.0.0.1:8443/certs",
                None,
                &[],
            )
            .is_err()
        );
    }
}
