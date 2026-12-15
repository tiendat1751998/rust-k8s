#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod pg_test_helpers;

use std::collections::HashMap;
use std::sync::{Arc, atomic::AtomicBool};

use axum::extract::{Form, State as AxumState};
use axum::http::{HeaderMap, Method, StatusCode, header};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::Utc;
use common::{UserId, WorkspaceId};
use control_plane::auth::oidc_jwks::{JwkKey, JwkSet, verify_oidc_id_token};
use control_plane::auth::password::hash_password;
use control_plane::config::{AppConfig, RetentionConfig};
use control_plane::db::{begin_workspace_tx, ensure_upcoming_partitions};
use control_plane::http::probes::ReadinessSnapshot;
use control_plane::{AppState, build_router};
use ed25519_dalek::{Signer as _, SigningKey};
use pg_test_helpers::{
    live_db_urls, live_pg_pools, run_with_lifo_cleanup, setup_ws_and_user, teardown_lifo,
};
use reqwest::Client;
use rsa::RsaPrivateKey;
use rsa::pkcs1v15::SigningKey as RsaSigningKey;
use rsa::signature::SignatureEncoding;
use rsa::traits::PublicKeyParts;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::net::SocketAddr;
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;
use totp_rs::{Algorithm, Secret, TOTP};
use tower::ServiceExt;
use uuid::Uuid;

#[derive(Clone)]
struct MockIdpState {
    issuer: String,
    jwks_json: Value,
    next_id_token: Arc<tokio::sync::Mutex<String>>,
    expected_challenge: Arc<tokio::sync::Mutex<Option<String>>>,
}

fn sign_rs256_id_token(rsa_priv: &RsaPrivateKey, kid: &str, claims: &Value) -> String {
    let hdr =
        URL_SAFE_NO_PAD.encode(serde_json::to_vec(&json!({"alg":"RS256","kid":kid})).unwrap());
    let pl = URL_SAFE_NO_PAD.encode(serde_json::to_vec(claims).unwrap());
    let input = format!("{hdr}.{pl}");
    let signing_key = RsaSigningKey::<Sha256>::new(rsa_priv.clone());
    let sig = rsa::signature::Signer::sign(&signing_key, input.as_bytes()).to_bytes();
    format!("{input}.{}", URL_SAFE_NO_PAD.encode(sig))
}

fn sign_eddsa_id_token(ed_sk: &SigningKey, kid: &str, claims: &Value) -> String {
    let hdr =
        URL_SAFE_NO_PAD.encode(serde_json::to_vec(&json!({"alg":"EdDSA","kid":kid})).unwrap());
    let pl = URL_SAFE_NO_PAD.encode(serde_json::to_vec(claims).unwrap());
    let input = format!("{hdr}.{pl}");
    let sig = ed_sk.sign(input.as_bytes());
    format!("{input}.{}", URL_SAFE_NO_PAD.encode(sig.to_bytes()))
}

async fn req_http(
    app: &Router,
    uri: &str,
    headers: Vec<(&str, &str)>,
) -> (StatusCode, HeaderMap, Value) {
    let mut builder = axum::http::Request::builder().method(Method::GET).uri(uri);
    for (k, v) in headers {
        builder = builder.header(k, v);
    }
    let resp = app
        .clone()
        .oneshot(builder.body(axum::body::Body::empty()).unwrap())
        .await
        .unwrap();
    let st = resp.status();
    let hdrs = resp.headers().clone();
    let raw = axum::body::to_bytes(resp.into_body(), 1_048_576)
        .await
        .unwrap();
    (
        st,
        hdrs,
        serde_json::from_slice(&raw).unwrap_or(Value::Null),
    )
}

fn extract_cookie_pair(hdrs: &HeaderMap, name: &str) -> String {
    let prefix = format!("{name}=");
    for val in hdrs.get_all(header::SET_COOKIE) {
        if let Ok(s) = val.to_str()
            && let Some(first_part) = s.split(';').next()
            && first_part.trim().starts_with(&prefix)
        {
            return first_part.trim().to_owned();
        }
    }
    panic!("missing Set-Cookie header for {name}");
}

#[tokio::test]
async fn pg16_oidc_pkce_rs256_eddsa_provision_and_audit_flow() {
    let (_, app_url) = live_db_urls();
    let (migrator_pool, app_pool) = live_pg_pools().await;

    let (suffix, ws) = (Uuid::new_v4(), WorkspaceId::new_v4());
    let oidc_email = format!("oidc-user-{suffix}@corp.test");
    let rsa_priv = RsaPrivateKey::new(&mut rand::rngs::OsRng, 2048).unwrap();
    let ed_sk = SigningKey::from_bytes(&[0x44u8; 32]);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let idp_addr = listener.local_addr().unwrap();
    let issuer = format!("http://{idp_addr}");
    let jwks_json = json!({
        "keys": [
            {
                "kty": "RSA", "kid": "rsa-k1", "alg": "RS256", "use": "sig",
                "n": URL_SAFE_NO_PAD.encode(rsa_priv.n().to_bytes_be()),
                "e": URL_SAFE_NO_PAD.encode(rsa_priv.e().to_bytes_be())
            },
            {
                "kty": "OKP", "kid": "ed-k1", "alg": "EdDSA", "crv": "Ed25519", "use": "sig",
                "x": URL_SAFE_NO_PAD.encode(ed_sk.verifying_key().as_bytes())
            }
        ]
    });
    let idp_state = MockIdpState {
        issuer: issuer.clone(),
        jwks_json,
        next_id_token: Arc::new(tokio::sync::Mutex::new(String::new())),
        expected_challenge: Arc::new(tokio::sync::Mutex::new(None)),
    };
    let idp_router = Router::new()
        .route(
            "/.well-known/openid-configuration",
            get(|AxumState(s): AxumState<MockIdpState>| async move {
                Json(json!({
                    "issuer": s.issuer,
                    "authorization_endpoint": format!("{}/authorize", s.issuer),
                    "token_endpoint": format!("{}/token", s.issuer),
                    "jwks_uri": format!("{}/jwks", s.issuer)
                }))
            }),
        )
        .route(
            "/jwks",
            get(|AxumState(s): AxumState<MockIdpState>| async move { Json(s.jwks_json) }),
        )
        .route(
            "/token",
            post(
                |AxumState(s): AxumState<MockIdpState>,
                 Form(form): Form<HashMap<String, String>>| async move {
                    let verifier = form.get("code_verifier").unwrap();
                    let got_chal = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
                    assert_eq!(
                        s.expected_challenge.lock().await.as_deref(),
                        Some(got_chal.as_str())
                    );
                    let tok = s.next_id_token.lock().await.clone();
                    Json(json!({ "id_token": tok, "token_type": "Bearer" }))
                },
            ),
        )
        .with_state(idp_state.clone());
    let idp_srv = tokio::spawn(async move {
        let _ = axum::serve(listener, idp_router).await;
    });

    let cleanup_email = oidc_email.clone();
    let cleanup_pool = migrator_pool.clone();
    run_with_lifo_cleanup(
        || async {
            setup_ws_and_user(&migrator_pool, ws, &format!("oidc-{suffix}"), None).await?;
            ensure_upcoming_partitions(&migrator_pool, Utc::now(), &RetentionConfig::for_test())
                .await
                .map_err(|e| format!("partitions: {e}"))?;
            sqlx::query("DELETE FROM auth_rate_limits WHERE bucket_key = 'ip:0.0.0.0'")
                .execute(&app_pool)
                .await
                .unwrap();

            let providers_json = json!([{
                "slug": "corp",
                "display_name": "Corp OIDC",
                "issuer_url": issuer,
                "client_id": "cp-oidc-client",
                "client_secret": "oidc-client-secret-top",
                "scopes": ["profile", "email"],
                "auto_provision_workspace_id": ws
            }])
            .to_string();
            let cfg = Arc::new(
                AppConfig::from_vars([
                    ("DATABASE_URL", app_url.as_str()),
                    ("JWT_SECRET", "test-jwt-secret-must-be-at-least-32-bytes"),
                    (
                        "MASTER_ENCRYPTION_KEY",
                        "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff",
                    ),
                    ("PUBLIC_CONTROL_PLANE_URL", "https://cp.example.com"),
                    ("OIDC_PROVIDERS_JSON", providers_json.as_str()),
                ])
                .unwrap(),
            );
            let (_rtx, readiness) = watch::channel(ReadinessSnapshot::initial());
            let state = AppState::try_new(
                app_pool.clone(),
                cfg,
                readiness,
                Arc::new(AtomicBool::new(true)),
                CancellationToken::new(),
            )
            .unwrap();
            let app = build_router(state.clone());

            let (st_list, _, list_body) =
                req_http(&app, "/api/v1/auth/oidc/providers", vec![]).await;
            assert_eq!(st_list, StatusCode::OK);
            assert_eq!(list_body["data"][0]["slug"], "corp");
            assert!(!list_body.to_string().contains("oidc-client-secret-top"));

            let (st_start, hdr_start, _) =
                req_http(&app, "/api/v1/auth/oidc/corp/start", vec![]).await;
            assert_eq!(st_start, StatusCode::SEE_OTHER);
            let oidc_cookie = extract_cookie_pair(&hdr_start, "k8sagents_oidc_state");
            let loc = url::Url::parse(hdr_start.get(header::LOCATION).unwrap().to_str().unwrap())
                .unwrap();
            let qp: HashMap<String, String> = loc.query_pairs().into_owned().collect();
            assert_eq!(
                qp.get("code_challenge_method").map(String::as_str),
                Some("S256")
            );
            *idp_state.expected_challenge.lock().await = qp.get("code_challenge").cloned();

            let now = Utc::now().timestamp();
            let rs_claims = json!({
                "iss": idp_state.issuer, "sub": format!("sub-{suffix}"), "aud": "cp-oidc-client",
                "nonce": qp.get("nonce").unwrap(), "exp": now + 300,
                "email": &oidc_email, "email_verified": true, "name": "OIDC Alice"
            });
            *idp_state.next_id_token.lock().await =
                sign_rs256_id_token(&rsa_priv, "rsa-k1", &rs_claims);

            let cb_uri = format!(
                "/api/v1/auth/oidc/corp/callback?code=c1&state={}",
                qp.get("state").unwrap()
            );
            // Login CSRF check: missing/mismatched state cookie fails 401 WITHOUT burning OidcState
            let (st_no_cookie, _, _) = req_http(&app, &cb_uri, vec![]).await;
            assert_eq!(st_no_cookie, StatusCode::UNAUTHORIZED);
            let (st_bad_cookie, _, _) = req_http(
                &app,
                &cb_uri,
                vec![("cookie", "k8sagents_oidc_state=forged_state")],
            )
            .await;
            assert_eq!(st_bad_cookie, StatusCode::UNAUTHORIZED);

            // Real browser carrying HttpOnly state cookie completes flow and clears OIDC state cookie
            let (st_cb, hdr_cb, cb_body) =
                req_http(&app, &cb_uri, vec![("cookie", &oidc_cookie)]).await;
            assert_eq!(st_cb, StatusCode::OK);
            assert!(cb_body["data"]["access_token"].as_str().is_some());
            assert!(
                hdr_cb
                    .get_all(header::SET_COOKIE)
                    .iter()
                    .any(|c| c.to_str().unwrap_or("").contains("k8sagents_refresh="))
            );
            assert!(hdr_cb.get_all(header::SET_COOKIE).iter().any(|c| {
                let s = c.to_str().unwrap_or("");
                s.contains("k8sagents_oidc_state=;") && s.contains("Max-Age=0")
            }));

            let linked_cnt: i64 = sqlx::query_scalar(
                "SELECT COUNT(*) FROM user_identities WHERE issuer = $1 AND subject = $2",
            )
            .bind(&idp_state.issuer)
            .bind(format!("sub-{suffix}"))
            .fetch_one(&migrator_pool)
            .await
            .unwrap();
            assert_eq!(linked_cnt, 1);

            let (st_replay, _, _) = req_http(&app, &cb_uri, vec![("cookie", &oidc_cookie)]).await;
            assert_eq!(st_replay, StatusCode::UNAUTHORIZED);

            let (_, hdr2, _) = req_http(&app, "/api/v1/auth/oidc/corp/start", vec![]).await;
            let oidc_cookie2 = extract_cookie_pair(&hdr2, "k8sagents_oidc_state");
            let loc2 =
                url::Url::parse(hdr2.get(header::LOCATION).unwrap().to_str().unwrap()).unwrap();
            let qp2: HashMap<String, String> = loc2.query_pairs().into_owned().collect();
            *idp_state.expected_challenge.lock().await = qp2.get("code_challenge").cloned();
            let ed_claims = json!({
                "iss": idp_state.issuer, "sub": format!("sub-{suffix}"), "aud": "cp-oidc-client",
                "nonce": qp2.get("nonce").unwrap(), "exp": Utc::now().timestamp() + 300
            });
            *idp_state.next_id_token.lock().await =
                sign_eddsa_id_token(&ed_sk, "ed-k1", &ed_claims);
            let cb_uri2 = format!(
                "/api/v1/auth/oidc/corp/callback?code=c2&state={}",
                qp2.get("state").unwrap()
            );
            let (st_cb2, _, body2) =
                req_http(&app, &cb_uri2, vec![("cookie", &oidc_cookie2)]).await;
            assert_eq!(st_cb2, StatusCode::OK);
            assert_eq!(body2["data"]["user"]["id"], cb_body["data"]["user"]["id"]);

            state.shutdown.cancel();
            idp_srv.abort();
            Ok(())
        },
        || async move {
            let uids =
                sqlx::query_scalar::<_, Uuid>("SELECT id FROM users WHERE lower(email) = $1")
                    .bind(cleanup_email.to_ascii_lowercase())
                    .fetch_all(&cleanup_pool)
                    .await
                    .unwrap_or_default()
                    .into_iter()
                    .map(UserId::from_uuid)
                    .collect();
            teardown_lifo(cleanup_pool, vec![ws], uids).await;
        },
    )
    .await;
}

async fn start_and_callback_with_state(
    app: &Router,
    idp: &MockIdpState,
    slug: &str,
    rsa_priv: &RsaPrivateKey,
    sub: &str,
    email: Option<&str>,
) -> (StatusCode, HeaderMap, Value) {
    let (st_start, hdr_start, _) =
        req_http(app, &format!("/api/v1/auth/oidc/{slug}/start"), vec![]).await;
    assert_eq!(st_start, StatusCode::SEE_OTHER);
    let cookie = extract_cookie_pair(&hdr_start, "k8sagents_oidc_state");
    let loc = url::Url::parse(hdr_start.get(header::LOCATION).unwrap().to_str().unwrap()).unwrap();
    let qp: HashMap<String, String> = loc.query_pairs().into_owned().collect();
    *idp.expected_challenge.lock().await = qp.get("code_challenge").cloned();

    let now = Utc::now().timestamp();
    let mut claims = json!({
        "iss": idp.issuer,
        "sub": sub,
        "aud": format!("client-{slug}"),
        "nonce": qp.get("nonce").unwrap(),
        "exp": now + 300
    });
    if let Some(em) = email {
        claims["email"] = json!(em);
        claims["email_verified"] = json!(true);
    }
    *idp.next_id_token.lock().await = sign_rs256_id_token(rsa_priv, "rsa-k1", &claims);

    let cb_uri = format!(
        "/api/v1/auth/oidc/{slug}/callback?code=c1&state={}",
        qp.get("state").unwrap()
    );
    req_http(app, &cb_uri, vec![("cookie", &cookie)]).await
}

#[test]
fn jwks_rejects_short_or_padded_rsa_key_and_enforces_azp_on_single_aud() {
    let rsa_1024 = RsaPrivateKey::new(&mut rand::rngs::OsRng, 1024).unwrap();
    let rsa_2048 = RsaPrivateKey::new(&mut rand::rngs::OsRng, 2048).unwrap();
    let provider_json = json!([{
        "slug": "corp",
        "display_name": "Corp",
        "issuer_url": "https://idp.example.com",
        "client_id": "client-a",
        "client_secret": "oidc-secret-xyz"
    }])
    .to_string();
    let cfg = AppConfig::from_vars([
        ("DATABASE_URL", "postgres://app:secret@127.0.0.1:5432/k8s"),
        ("JWT_SECRET", "test-jwt-secret-must-be-at-least-32-bytes"),
        (
            "MASTER_ENCRYPTION_KEY",
            "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff",
        ),
        ("OIDC_PROVIDERS_JSON", provider_json.as_str()),
    ])
    .unwrap();
    let prov = &cfg.oidc_providers[0];
    let now = Utc::now().timestamp();

    let mut padded_1024_n = vec![0u8; 128];
    padded_1024_n.extend_from_slice(&rsa_1024.n().to_bytes_be());
    assert_eq!(padded_1024_n.len(), 256);

    let jwks = JwkSet {
        keys: vec![
            JwkKey {
                kty: "RSA".to_owned(),
                kid: Some("short-k".to_owned()),
                key_use: Some("sig".to_owned()),
                alg: Some("RS256".to_owned()),
                crv: None,
                n: Some(URL_SAFE_NO_PAD.encode(rsa_1024.n().to_bytes_be())),
                e: Some(URL_SAFE_NO_PAD.encode(rsa_1024.e().to_bytes_be())),
                x: None,
                y: None,
            },
            JwkKey {
                kty: "RSA".to_owned(),
                kid: Some("padded-k".to_owned()),
                key_use: Some("sig".to_owned()),
                alg: Some("RS256".to_owned()),
                crv: None,
                n: Some(URL_SAFE_NO_PAD.encode(padded_1024_n)),
                e: Some(URL_SAFE_NO_PAD.encode(rsa_1024.e().to_bytes_be())),
                x: None,
                y: None,
            },
            JwkKey {
                kty: "RSA".to_owned(),
                kid: Some("valid-k".to_owned()),
                key_use: Some("sig".to_owned()),
                alg: Some("RS256".to_owned()),
                crv: None,
                n: Some(URL_SAFE_NO_PAD.encode(rsa_2048.n().to_bytes_be())),
                e: Some(URL_SAFE_NO_PAD.encode(rsa_2048.e().to_bytes_be())),
                x: None,
                y: None,
            },
        ],
    };

    let base_claims = |kid_fn: Value| sign_rs256_id_token(&rsa_1024, "short-k", &kid_fn);
    let tok_short = base_claims(
        json!({"iss":"https://idp.example.com","sub":"s1","aud":"client-a","nonce":"n1","exp":now+300}),
    );
    assert!(verify_oidc_id_token(&tok_short, prov, "n1", &jwks, now).is_err());

    let tok_padded = sign_rs256_id_token(
        &rsa_1024,
        "padded-k",
        &json!({"iss":"https://idp.example.com","sub":"s1","aud":"client-a","nonce":"n1","exp":now+300}),
    );
    assert!(verify_oidc_id_token(&tok_padded, prov, "n1", &jwks, now).is_err());

    let tok_single_bad_azp = sign_rs256_id_token(
        &rsa_2048,
        "valid-k",
        &json!({"iss":"https://idp.example.com","sub":"s1","aud":"client-a","azp":"other-app","nonce":"n1","exp":now+300}),
    );
    assert!(verify_oidc_id_token(&tok_single_bad_azp, prov, "n1", &jwks, now).is_err());

    let tok_one_elem_bad_azp = sign_rs256_id_token(
        &rsa_2048,
        "valid-k",
        &json!({"iss":"https://idp.example.com","sub":"s1","aud":["client-a"],"azp":"other-app","nonce":"n1","exp":now+300}),
    );
    assert!(verify_oidc_id_token(&tok_one_elem_bad_azp, prov, "n1", &jwks, now).is_err());

    let tok_one_elem_good_azp = sign_rs256_id_token(
        &rsa_2048,
        "valid-k",
        &json!({"iss":"https://idp.example.com","sub":"s1","aud":["client-a"],"azp":"client-a","nonce":"n1","exp":now+300}),
    );
    assert!(verify_oidc_id_token(&tok_one_elem_good_azp, prov, "n1", &jwks, now).is_ok());
}

#[tokio::test]
async fn pg16_oidc_hardening_guards_host_linking_superadmin_cross_ws_lockout_and_mfa() {
    let (_, app_url) = live_db_urls();
    let (migrator_pool, app_pool) = live_pg_pools().await;

    let (suffix, ws_a, ws_b) = (Uuid::new_v4(), WorkspaceId::new_v4(), WorkspaceId::new_v4());
    let (u_unlinked, u_sa, u_cross, u_orphan) = (
        UserId::new_v4(),
        UserId::new_v4(),
        UserId::new_v4(),
        UserId::new_v4(),
    );
    let rsa_priv = RsaPrivateKey::new(&mut rand::rngs::OsRng, 2048).unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let idp_addr = listener.local_addr().unwrap();
    let issuer = format!("http://{idp_addr}");
    let idp = MockIdpState {
        issuer: issuer.clone(),
        jwks_json: json!({"keys": [{"kty": "RSA", "kid": "rsa-k1", "alg": "RS256", "use": "sig", "n": URL_SAFE_NO_PAD.encode(rsa_priv.n().to_bytes_be()), "e": URL_SAFE_NO_PAD.encode(rsa_priv.e().to_bytes_be())}]}),
        next_id_token: Arc::new(tokio::sync::Mutex::new(String::new())),
        expected_challenge: Arc::new(tokio::sync::Mutex::new(None)),
    };
    let idp_router = Router::new()
        .route("/.well-known/openid-configuration", get(|AxumState(s): AxumState<MockIdpState>| async move {
            Json(json!({"issuer": s.issuer, "authorization_endpoint": format!("{}/authorize", s.issuer), "token_endpoint": format!("{}/token", s.issuer), "jwks_uri": format!("{}/jwks", s.issuer)}))
        }))
        .route("/jwks", get(|AxumState(s): AxumState<MockIdpState>| async move { Json(s.jwks_json) }))
        .route("/token", post(|AxumState(s): AxumState<MockIdpState>, Form(_f): Form<HashMap<String, String>>| async move {
            Json(json!({ "id_token": s.next_id_token.lock().await.clone(), "token_type": "Bearer" }))
        }))
        .with_state(idp.clone());
    let idp_srv = tokio::spawn(async move {
        let _ = axum::serve(listener, idp_router).await;
    });

    let cleanup_pool = migrator_pool.clone();
    run_with_lifo_cleanup(
        || async {
            let em_unlinked = format!("unlinked-{suffix}@corp.test");
            let em_sa = format!("sa-{suffix}@corp.test");
            let em_cross = format!("cross-{suffix}@corp.test");
            let em_orphan = format!("orphan-{suffix}@corp.test");

            setup_ws_and_user(&migrator_pool, ws_a, &format!("wsa-{suffix}"), Some((u_unlinked, &em_unlinked))).await?;
            setup_ws_and_user(&migrator_pool, ws_b, &format!("wsb-{suffix}"), Some((u_cross, &em_cross))).await?;
            let pw = hash_password("HardeningPass!123").await.unwrap();
            sqlx::query("INSERT INTO users (id, email, display_name, password_hash, is_superadmin, is_active) VALUES ($1, $2, 'SA', $3, true, true)")
                .bind(u_sa.as_uuid()).bind(&em_sa).bind(&pw).execute(&migrator_pool).await.unwrap();
            sqlx::query("INSERT INTO users (id, email, display_name, password_hash, is_superadmin, is_active) VALUES ($1, $2, 'Orphan', $3, false, true)")
                .bind(u_orphan.as_uuid()).bind(&em_orphan).bind(&pw).execute(&migrator_pool).await.unwrap();
            ensure_upcoming_partitions(&migrator_pool, Utc::now(), &RetentionConfig::for_test()).await.unwrap();
            sqlx::query("DELETE FROM auth_rate_limits WHERE bucket_key = 'ip:0.0.0.0'").execute(&app_pool).await.unwrap();

            let providers_json = json!([
                {"slug": "unlinked", "display_name": "Unlinked", "issuer_url": issuer, "client_id": "client-unlinked", "client_secret": "sec-1", "auto_provision_workspace_id": ws_a},
                {"slug": "linked", "display_name": "Linked", "issuer_url": issuer, "client_id": "client-linked", "client_secret": "sec-2", "auto_provision_workspace_id": ws_a, "allow_email_linking": true}
            ]).to_string();

            let cfg = Arc::new(AppConfig::from_vars([
                ("DATABASE_URL", app_url.as_str()),
                ("JWT_SECRET", "test-jwt-secret-must-be-at-least-32-bytes"),
                ("MASTER_ENCRYPTION_KEY", "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"),
                ("AUTH_RATE_LIMIT_LOGIN_IP_MAX", "50"),
                ("OIDC_PROVIDERS_JSON", providers_json.as_str()),
            ]).unwrap());
            let (_rtx, readiness) = watch::channel(ReadinessSnapshot::initial());
            let state = AppState::try_new(app_pool.clone(), cfg, readiness, Arc::new(AtomicBool::new(true)), CancellationToken::new()).unwrap();
            let app = build_router(state.clone());

            // 1. Poisoned Host headers rejected when PUBLIC_CONTROL_PLANE_URL is unset
            for bad_host in ["user@evil.test", "evil.com/path", "evil.com?x=1", "evil.com#frag"] {
                let (st, _, _) = req_http(&app, "/api/v1/auth/oidc/linked/start", vec![("host", bad_host)]).await;
                assert_eq!(st, StatusCode::BAD_REQUEST, "Host={bad_host}");
            }

            // 2. allow_email_linking=false blocks email match
            let (st_unlinked, _, _) = start_and_callback_with_state(&app, &idp, "unlinked", &rsa_priv, &format!("sub-u-{suffix}"), Some(&em_unlinked)).await;
            assert_eq!(st_unlinked, StatusCode::FORBIDDEN);
            assert_eq!(sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM user_identities WHERE user_id = $1").bind(u_unlinked.as_uuid()).fetch_one(&migrator_pool).await.unwrap(), 0);

            // 3. allow_email_linking=true NEVER links is_superadmin=true
            let (st_sa, _, _) = start_and_callback_with_state(&app, &idp, "linked", &rsa_priv, &format!("sub-sa-{suffix}"), Some(&em_sa)).await;
            assert_eq!(st_sa, StatusCode::FORBIDDEN);
            assert_eq!(sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM user_identities WHERE user_id = $1").bind(u_sa.as_uuid()).fetch_one(&migrator_pool).await.unwrap(), 0);

            // 4. Orphan user with 0 memberships fails workspace resolution WITHOUT leaving orphan user_identities row
            let (st_orphan, _, _) = start_and_callback_with_state(&app, &idp, "linked", &rsa_priv, &format!("sub-orp-{suffix}"), Some(&em_orphan)).await;
            assert_eq!(st_orphan, StatusCode::FORBIDDEN);
            assert_eq!(sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM user_identities WHERE user_id = $1").bind(u_orphan.as_uuid()).fetch_one(&migrator_pool).await.unwrap(), 0);

            // 5. Cross-workspace user (ws_b) logs into ws_b despite provider auto_provision_workspace_id = ws_a
            let (st_cross, _, body_cross) = start_and_callback_with_state(&app, &idp, "linked", &rsa_priv, &format!("sub-cross-{suffix}"), Some(&em_cross)).await;
            assert_eq!(st_cross, StatusCode::OK);
            assert_eq!(body_cross["data"]["user"]["workspace_id"], ws_b.to_string());

            // 6. Locked account rejected with 429 on OIDC callback
            sqlx::query("UPDATE users SET locked_until = now() + interval '10 minutes', failed_login_count = 5 WHERE id = $1")
                .bind(u_cross.as_uuid()).execute(&migrator_pool).await.unwrap();
            let (st_locked, _, _) = start_and_callback_with_state(&app, &idp, "linked", &rsa_priv, &format!("sub-cross-{suffix}"), None).await;
            assert_eq!(st_locked, StatusCode::TOO_MANY_REQUESTS);

            // 7. totp_enabled=true returns MfaRequired (401 + MFA_REQUIRED) + mfa_challenge_token
            sqlx::query("UPDATE users SET locked_until = NULL, failed_login_count = 0, totp_enabled = true WHERE id = $1")
                .bind(u_cross.as_uuid()).execute(&migrator_pool).await.unwrap();
            let (st_mfa, _, body_mfa) = start_and_callback_with_state(&app, &idp, "linked", &rsa_priv, &format!("sub-cross-{suffix}"), None).await;
            assert_eq!(st_mfa, StatusCode::UNAUTHORIZED);
            assert_eq!(body_mfa["error"]["code"], "MFA_REQUIRED");
            assert!(body_mfa["error"]["details"]["mfa_challenge_token"].as_str().is_some());

            // 8. Workspace require_mfa returns mfa_enrollment_required=true + mfa_token
            sqlx::query("UPDATE users SET totp_enabled = false WHERE id = $1").bind(u_cross.as_uuid()).execute(&migrator_pool).await.unwrap();
            sqlx::query("UPDATE workspaces SET settings = jsonb_set(settings, '{require_mfa}', 'true'::jsonb) WHERE id = $1")
                .bind(ws_b.as_uuid()).execute(&migrator_pool).await.unwrap();
            let (st_enr, hdr_enr, body_enr) = start_and_callback_with_state(&app, &idp, "linked", &rsa_priv, &format!("sub-cross-{suffix}"), None).await;
            assert_eq!(st_enr, StatusCode::OK);
            assert_eq!(body_enr["data"]["mfa_enrollment_required"], true);
            assert!(body_enr["data"]["mfa_token"].as_str().is_some());
            assert!(!hdr_enr.get_all(header::SET_COOKIE).iter().any(|c| c.to_str().unwrap_or("").contains("k8sagents_refresh=")));

            // 9. OIDC endpoints enforce login_ip rate limit
            let rl_cfg = Arc::new(AppConfig::from_vars([
                ("DATABASE_URL", app_url.as_str()),
                ("JWT_SECRET", "test-jwt-secret-must-be-at-least-32-bytes"),
                ("MASTER_ENCRYPTION_KEY", "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"),
                ("AUTH_RATE_LIMIT_LOGIN_IP_MAX", "2"),
                ("OIDC_PROVIDERS_JSON", providers_json.as_str()),
            ]).unwrap());
            let (_r2, readiness2) = watch::channel(ReadinessSnapshot::initial());
            let rl_state = AppState::try_new(app_pool.clone(), rl_cfg, readiness2, Arc::new(AtomicBool::new(true)), CancellationToken::new()).unwrap();
            let rl_app = build_router(rl_state.clone());
            sqlx::query("DELETE FROM auth_rate_limits WHERE bucket_key = 'ip:0.0.0.0'").execute(&app_pool).await.unwrap();
            let (st_rl1, hdr_rl1, _) =
                req_http(&rl_app, "/api/v1/auth/oidc/linked/start", vec![]).await;
            assert_eq!(st_rl1, StatusCode::SEE_OTHER);
            let rl_loc = url::Url::parse(
                hdr_rl1.get(header::LOCATION).unwrap().to_str().unwrap(),
            )
            .unwrap();
            let rl_state_tok = rl_loc
                .query_pairs()
                .find(|(k, _)| k == "state")
                .map(|(_, v)| v.into_owned())
                .unwrap();
            assert_eq!(req_http(&rl_app, "/api/v1/auth/oidc/linked/callback", vec![]).await.0, StatusCode::UNAUTHORIZED);
            assert_eq!(req_http(&rl_app, "/api/v1/auth/oidc/linked/start", vec![]).await.0, StatusCode::TOO_MANY_REQUESTS);
            assert!(
                rl_state
                    .ephemeral_tokens
                    .consume_async(&rl_state_tok, control_plane::EphemeralTokenKind::OidcState)
                    .await
                    .is_some()
            );

            rl_state.shutdown.cancel();
            state.shutdown.cancel();
            idp_srv.abort();
            Ok(())
        },
        || {
            let pool = cleanup_pool.clone();
            async move {
                let _ = sqlx::query("DELETE FROM auth_rate_limits WHERE bucket_key = 'ip:0.0.0.0'")
                    .execute(&pool)
                    .await;
                teardown_lifo(pool, vec![ws_a, ws_b], vec![u_unlinked, u_sa, u_cross, u_orphan])
                    .await;
            }
        },
    ).await;
}

fn spawn_test_idp(issuer_port_key: &RsaPrivateKey) -> (MockIdpState, TcpListener, Router) {
    let std_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    std_listener.set_nonblocking(true).unwrap();
    let listener = TcpListener::from_std(std_listener).unwrap();
    let idp_addr = listener.local_addr().unwrap();
    let issuer = format!("http://{idp_addr}");
    let jwks_json = json!({
        "keys": [{
            "kty": "RSA",
            "kid": "rsa-k1",
            "alg": "RS256",
            "use": "sig",
            "n": URL_SAFE_NO_PAD.encode(issuer_port_key.n().to_bytes_be()),
            "e": URL_SAFE_NO_PAD.encode(issuer_port_key.e().to_bytes_be())
        }]
    });
    let idp = MockIdpState {
        issuer: issuer.clone(),
        jwks_json,
        next_id_token: Arc::new(tokio::sync::Mutex::new(String::new())),
        expected_challenge: Arc::new(tokio::sync::Mutex::new(None)),
    };
    let router = Router::new()
        .route(
            "/.well-known/openid-configuration",
            get(|AxumState(s): AxumState<MockIdpState>| async move {
                Json(json!({
                    "issuer": s.issuer,
                    "authorization_endpoint": format!("{}/authorize", s.issuer),
                    "token_endpoint": format!("{}/token", s.issuer),
                    "jwks_uri": format!("{}/jwks", s.issuer)
                }))
            }),
        )
        .route(
            "/jwks",
            get(|AxumState(s): AxumState<MockIdpState>| async move { Json(s.jwks_json) }),
        )
        .route(
            "/token",
            post(
                |AxumState(s): AxumState<MockIdpState>,
                 Form(form): Form<HashMap<String, String>>| async move {
                    if let Some(expected) = s.expected_challenge.lock().await.as_deref() {
                        let verifier = form.get("code_verifier").unwrap();
                        let got = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
                        assert_eq!(got, expected);
                    }
                    Json(json!({
                        "id_token": s.next_id_token.lock().await.clone(),
                        "token_type": "Bearer"
                    }))
                },
            ),
        )
        .with_state(idp.clone());
    (idp, listener, router)
}

fn has_cleared_oidc_state_cookie(hdrs: &HeaderMap) -> bool {
    hdrs.get_all(header::SET_COOKIE).iter().any(|c| {
        let s = c.to_str().unwrap_or("");
        s.contains("k8sagents_oidc_state=;") && s.contains("Max-Age=0")
    })
}

fn has_refresh_cookie(hdrs: &HeaderMap) -> bool {
    hdrs.get_all(header::SET_COOKIE)
        .iter()
        .any(|c| c.to_str().unwrap_or("").contains("k8sagents_refresh="))
}

async fn begin_oidc_flow_http(
    client: &Client,
    cp_addr: SocketAddr,
    test_ip: &str,
    slug: &str,
    query: &str,
) -> (String, HashMap<String, String>) {
    let url = if query.is_empty() {
        format!("http://{cp_addr}/api/v1/auth/oidc/{slug}/start")
    } else {
        format!("http://{cp_addr}/api/v1/auth/oidc/{slug}/start?{query}")
    };
    let resp = client
        .get(url)
        .header("x-forwarded-for", test_ip)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    let cookie = extract_cookie_pair(resp.headers(), "k8sagents_oidc_state");
    let loc = url::Url::parse(
        resp.headers()
            .get(header::LOCATION)
            .unwrap()
            .to_str()
            .unwrap(),
    )
    .unwrap();
    let qp = loc.query_pairs().into_owned().collect();
    (cookie, qp)
}

#[tokio::test]
async fn pg16_oidc_browser_flow_redirect_mfa_enroll_and_refresh_contract() {
    let (_, app_url) = live_db_urls();
    let (migrator_pool, app_pool) = live_pg_pools().await;

    let (suffix, ws) = (Uuid::new_v4(), WorkspaceId::new_v4());
    let oidc_email = format!("browser-oidc-{suffix}@corp.test");
    let rsa_priv = RsaPrivateKey::new(&mut rand::rngs::OsRng, 2048).unwrap();
    let (idp, idp_listener, idp_router) = spawn_test_idp(&rsa_priv);
    let idp_srv = tokio::spawn(async move {
        let _ = axum::serve(idp_listener, idp_router).await;
    });

    let test_ip = "198.51.100.11";
    let cleanup_email = oidc_email.clone();
    let cleanup_pool = migrator_pool.clone();
    run_with_lifo_cleanup(
        || async {
            setup_ws_and_user(&migrator_pool, ws, &format!("boidc-{suffix}"), None).await?;
            ensure_upcoming_partitions(&migrator_pool, Utc::now(), &RetentionConfig::for_test())
                .await
                .map_err(|e| format!("partitions: {e}"))?;
            sqlx::query("DELETE FROM auth_rate_limits WHERE bucket_key = $1")
                .bind(format!("ip:{test_ip}"))
                .execute(&app_pool)
                .await
                .unwrap();

            let providers_json = json!([{
                "slug": "corp",
                "display_name": "Corp OIDC",
                "issuer_url": idp.issuer,
                "client_id": "cp-oidc-client",
                "client_secret": "oidc-browser-secret",
                "scopes": ["profile", "email"],
                "auto_provision_workspace_id": ws
            }])
            .to_string();
            let cfg = Arc::new(
                AppConfig::from_vars([
                    ("DATABASE_URL", app_url.as_str()),
                    ("JWT_SECRET", "test-jwt-secret-must-be-at-least-32-bytes"),
                    (
                        "MASTER_ENCRYPTION_KEY",
                        "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff",
                    ),
                    ("TRUSTED_PROXY_CIDRS", "127.0.0.1/32"),
                    ("PUBLIC_CONTROL_PLANE_URL", "https://cp.example.com"),
                    ("AUTH_RATE_LIMIT_LOGIN_IP_MAX", "100"),
                    ("OIDC_PROVIDERS_JSON", providers_json.as_str()),
                ])
                .unwrap(),
            );
            let (_rtx, readiness) = watch::channel(ReadinessSnapshot::initial());
            let state = AppState::try_new(
                app_pool.clone(),
                cfg,
                readiness,
                Arc::new(AtomicBool::new(true)),
                CancellationToken::new(),
            )
            .unwrap();
            let app = build_router(state.clone());

            let cp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let cp_addr = cp_listener.local_addr().unwrap();
            let sh = state.shutdown.child_token();
            let cp_srv = tokio::spawn(async move {
                let _ = axum::serve(
                    cp_listener,
                    app.into_make_service_with_connect_info::<SocketAddr>(),
                )
                .with_graceful_shutdown(sh.cancelled_owned())
                .await;
            });
            let client = Client::builder()
                .no_proxy()
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .unwrap();

            // 1. Browser mode full login with redirect=/hosts
            let (oidc_cookie, qp) = begin_oidc_flow_http(
                &client,
                cp_addr,
                test_ip,
                "corp",
                "mode=browser&redirect=%2Fhosts",
            )
            .await;
            let state_tok = qp.get("state").unwrap().clone();
            *idp.expected_challenge.lock().await = qp.get("code_challenge").cloned();

            let stored = state
                .ephemeral_tokens
                .peek_async(&state_tok, control_plane::EphemeralTokenKind::OidcState)
                .await
                .unwrap();
            assert_eq!(stored.metadata["browser_mode"], true);
            assert_eq!(stored.metadata["return_to"], "/hosts");

            let sub = format!("browser-sub-{suffix}");
            let now = Utc::now().timestamp();
            *idp.next_id_token.lock().await = sign_rs256_id_token(
                &rsa_priv,
                "rsa-k1",
                &json!({
                    "iss": idp.issuer, "sub": &sub, "aud": "cp-oidc-client",
                    "nonce": qp.get("nonce").unwrap(), "exp": now + 300,
                    "email": &oidc_email, "email_verified": true, "name": "Browser Alice"
                }),
            );

            let cb_resp = client
                .get(format!(
                    "http://{cp_addr}/api/v1/auth/oidc/corp/callback?code=c1&state={state_tok}"
                ))
                .header("cookie", &oidc_cookie)
                .header("accept", "text/html,application/xhtml+xml")
                .header("x-forwarded-for", test_ip)
                .send()
                .await
                .unwrap();
            assert_eq!(cb_resp.status(), StatusCode::SEE_OTHER);
            assert_eq!(
                cb_resp.headers().get(header::LOCATION).unwrap(),
                "/hosts"
            );
            assert_eq!(
                cb_resp.headers().get(header::CACHE_CONTROL).unwrap(),
                "no-store"
            );
            assert!(has_refresh_cookie(cb_resp.headers()));
            assert!(has_cleared_oidc_state_cookie(cb_resp.headers()));
            let refresh_cookie = extract_cookie_pair(cb_resp.headers(), "k8sagents_refresh");

            let mut audit_tx = begin_workspace_tx(&app_pool, ws).await.unwrap();
            let audit_cnt: i64 = sqlx::query_scalar(
                "SELECT COUNT(*) FROM audit_events WHERE workspace_id = $1 AND action = 'auth.oidc.login'",
            )
            .bind(ws.as_uuid())
            .fetch_one(&mut *audit_tx)
            .await
            .unwrap();
            audit_tx.commit().await.unwrap();
            assert_eq!(audit_cnt, 1);

            // Issued refresh cookie exchanges cleanly via POST /api/v1/auth/refresh
            let ref_resp = client
                .post(format!("http://{cp_addr}/api/v1/auth/refresh"))
                .header("cookie", &refresh_cookie)
                .header("x-csrf-protection", "1")
                .header("x-forwarded-for", test_ip)
                .send()
                .await
                .unwrap();
            assert_eq!(ref_resp.status(), StatusCode::OK);
            let ref_json: Value = ref_resp.json().await.unwrap();
            let access_token = ref_json["data"]["access_token"].as_str().unwrap().to_owned();

            let user_uuid: Uuid = sqlx::query_scalar(
                "SELECT user_id FROM user_identities WHERE issuer = $1 AND subject = $2",
            )
            .bind(&idp.issuer)
            .bind(&sub)
            .fetch_one(&migrator_pool)
            .await
            .unwrap();

            // 2. Omitted redirect defaults to "/"
            let (cookie_def, qp_def) =
                begin_oidc_flow_http(&client, cp_addr, test_ip, "corp", "mode=browser").await;
            *idp.expected_challenge.lock().await = qp_def.get("code_challenge").cloned();
            *idp.next_id_token.lock().await = sign_rs256_id_token(
                &rsa_priv,
                "rsa-k1",
                &json!({
                    "iss": idp.issuer, "sub": &sub, "aud": "cp-oidc-client",
                    "nonce": qp_def.get("nonce").unwrap(), "exp": Utc::now().timestamp() + 300
                }),
            );
            let cb_def = client
                .get(format!(
                    "http://{cp_addr}/api/v1/auth/oidc/corp/callback?code=c2&state={}",
                    qp_def.get("state").unwrap()
                ))
                .header("cookie", &cookie_def)
                .header("accept", "text/html")
                .header("x-forwarded-for", test_ip)
                .send()
                .await
                .unwrap();
            assert_eq!(cb_def.status(), StatusCode::SEE_OTHER);
            assert_eq!(cb_def.headers().get(header::LOCATION).unwrap(), "/");
            assert_eq!(
                cb_def.headers().get(header::CACHE_CONTROL).unwrap(),
                "no-store"
            );
            assert!(has_refresh_cookie(cb_def.headers()));
            assert!(has_cleared_oidc_state_cookie(cb_def.headers()));

            // 3. Enroll real TOTP, then verify browser callback -> 303 /login#oidc_mfa=<jwt>
            let enr_setup: Value = client
                .post(format!("http://{cp_addr}/api/v1/auth/totp/enroll"))
                .header("authorization", format!("Bearer {access_token}"))
                .header("x-forwarded-for", test_ip)
                .send()
                .await
                .unwrap()
                .json()
                .await
                .unwrap();
            let secret_b32 = enr_setup["data"]["secret_base32"].as_str().unwrap();
            let totp = TOTP::new(
                Algorithm::SHA1,
                6,
                1,
                30,
                Secret::Encoded(secret_b32.to_owned()).to_bytes().unwrap(),
                None,
                String::new(),
            )
            .unwrap();
            let code_init = totp.generate_current().unwrap();
            let ver_st = client
                .post(format!("http://{cp_addr}/api/v1/auth/totp/verify"))
                .header("authorization", format!("Bearer {access_token}"))
                .header("x-workspace-id", ws.to_string())
                .header("x-forwarded-for", test_ip)
                .json(&json!({ "code": code_init }))
                .send()
                .await
                .unwrap()
                .status();
            assert_eq!(ver_st, StatusCode::OK);

            let (cookie_mfa, qp_mfa) = begin_oidc_flow_http(
                &client,
                cp_addr,
                test_ip,
                "corp",
                "mode=browser&redirect=%2Fworkloads",
            )
            .await;
            *idp.expected_challenge.lock().await = qp_mfa.get("code_challenge").cloned();
            *idp.next_id_token.lock().await = sign_rs256_id_token(
                &rsa_priv,
                "rsa-k1",
                &json!({
                    "iss": idp.issuer, "sub": &sub, "aud": "cp-oidc-client",
                    "nonce": qp_mfa.get("nonce").unwrap(), "exp": Utc::now().timestamp() + 300
                }),
            );
            let cb_mfa = client
                .get(format!(
                    "http://{cp_addr}/api/v1/auth/oidc/corp/callback?code=c3&state={}",
                    qp_mfa.get("state").unwrap()
                ))
                .header("cookie", &cookie_mfa)
                .header("accept", "text/html")
                .header("x-forwarded-for", test_ip)
                .send()
                .await
                .unwrap();
            assert_eq!(cb_mfa.status(), StatusCode::SEE_OTHER);
            assert_eq!(
                cb_mfa.headers().get(header::CACHE_CONTROL).unwrap(),
                "no-store"
            );
            assert!(!has_refresh_cookie(cb_mfa.headers()));
            assert!(has_cleared_oidc_state_cookie(cb_mfa.headers()));
            let mfa_loc = cb_mfa
                .headers()
                .get(header::LOCATION)
                .unwrap()
                .to_str()
                .unwrap();
            let mfa_challenge = mfa_loc
                .strip_prefix("/login#oidc_mfa=")
                .expect("expected /login#oidc_mfa= redirect");

            // Move totp_last_step back 1 step so the challenge completes immediately without sleeping 30s
            sqlx::query("UPDATE users SET totp_last_step = totp_last_step - 1 WHERE id = $1")
                .bind(user_uuid)
                .execute(&migrator_pool)
                .await
                .unwrap();
            let code_mfa = totp.generate_current().unwrap();
            let mfa_complete = client
                .post(format!("http://{cp_addr}/api/v1/auth/login/mfa"))
                .header("x-forwarded-for", test_ip)
                .json(&json!({ "mfa_challenge_token": mfa_challenge, "code": code_mfa }))
                .send()
                .await
                .unwrap();
            assert_eq!(mfa_complete.status(), StatusCode::OK);

            // 4. require_mfa -> 303 /login#oidc_enroll=<jwt>
            sqlx::query("UPDATE users SET totp_enabled = false WHERE id = $1")
                .bind(user_uuid)
                .execute(&migrator_pool)
                .await
                .unwrap();
            sqlx::query(
                "UPDATE workspaces SET settings = jsonb_set(settings, '{require_mfa}', 'true'::jsonb) WHERE id = $1",
            )
            .bind(ws.as_uuid())
            .execute(&migrator_pool)
            .await
            .unwrap();

            let (cookie_enr, qp_enr) = begin_oidc_flow_http(
                &client,
                cp_addr,
                test_ip,
                "corp",
                "mode=browser&redirect=%2Fsettings",
            )
            .await;
            *idp.expected_challenge.lock().await = qp_enr.get("code_challenge").cloned();
            *idp.next_id_token.lock().await = sign_rs256_id_token(
                &rsa_priv,
                "rsa-k1",
                &json!({
                    "iss": idp.issuer, "sub": &sub, "aud": "cp-oidc-client",
                    "nonce": qp_enr.get("nonce").unwrap(), "exp": Utc::now().timestamp() + 300
                }),
            );
            let cb_enr = client
                .get(format!(
                    "http://{cp_addr}/api/v1/auth/oidc/corp/callback?code=c4&state={}",
                    qp_enr.get("state").unwrap()
                ))
                .header("cookie", &cookie_enr)
                .header("accept", "text/html")
                .header("x-forwarded-for", test_ip)
                .send()
                .await
                .unwrap();
            assert_eq!(cb_enr.status(), StatusCode::SEE_OTHER);
            assert_eq!(
                cb_enr.headers().get(header::CACHE_CONTROL).unwrap(),
                "no-store"
            );
            assert!(!has_refresh_cookie(cb_enr.headers()));
            assert!(has_cleared_oidc_state_cookie(cb_enr.headers()));
            let enr_loc = cb_enr
                .headers()
                .get(header::LOCATION)
                .unwrap()
                .to_str()
                .unwrap();
            let enroll_tok = enr_loc
                .strip_prefix("/login#oidc_enroll=")
                .expect("expected /login#oidc_enroll= redirect");
            let enr_api = client
                .post(format!("http://{cp_addr}/api/v1/auth/totp/enroll"))
                .header("authorization", format!("Bearer {enroll_tok}"))
                .header("x-forwarded-for", test_ip)
                .send()
                .await
                .unwrap();
            assert_eq!(enr_api.status(), StatusCode::OK);

            // 5. Explicit mode=json preserves JSON response even when redirect param is provided
            sqlx::query(
                "UPDATE workspaces SET settings = jsonb_set(settings, '{require_mfa}', 'false'::jsonb) WHERE id = $1",
            )
            .bind(ws.as_uuid())
            .execute(&migrator_pool)
            .await
            .unwrap();
            let (cookie_json, qp_json) = begin_oidc_flow_http(
                &client,
                cp_addr,
                test_ip,
                "corp",
                "mode=json&redirect=%2Fhosts",
            )
            .await;
            *idp.expected_challenge.lock().await = qp_json.get("code_challenge").cloned();
            *idp.next_id_token.lock().await = sign_rs256_id_token(
                &rsa_priv,
                "rsa-k1",
                &json!({
                    "iss": idp.issuer, "sub": &sub, "aud": "cp-oidc-client",
                    "nonce": qp_json.get("nonce").unwrap(), "exp": Utc::now().timestamp() + 300
                }),
            );
            let cb_json = client
                .get(format!(
                    "http://{cp_addr}/api/v1/auth/oidc/corp/callback?code=c5&state={}",
                    qp_json.get("state").unwrap()
                ))
                .header("cookie", &cookie_json)
                .header("x-forwarded-for", test_ip)
                .send()
                .await
                .unwrap();
            assert_eq!(cb_json.status(), StatusCode::OK);
            let body_json: Value = cb_json.json().await.unwrap();
            assert!(body_json["data"]["access_token"].as_str().is_some());

            state.shutdown.cancel();
            let _ = cp_srv.await;
            idp_srv.abort();
            Ok(())
        },
        || async move {
            let _ = sqlx::query("DELETE FROM auth_rate_limits WHERE bucket_key = $1")
                .bind(format!("ip:{test_ip}"))
                .execute(&cleanup_pool)
                .await;
            let uids =
                sqlx::query_scalar::<_, Uuid>("SELECT id FROM users WHERE lower(email) = $1")
                    .bind(cleanup_email.to_ascii_lowercase())
                    .fetch_all(&cleanup_pool)
                    .await
                    .unwrap_or_default()
                    .into_iter()
                    .map(UserId::from_uuid)
                    .collect();
            teardown_lifo(cleanup_pool, vec![ws], uids).await;
        },
    )
    .await;
}

#[tokio::test]
async fn pg16_oidc_browser_adversarial_redirects_csrf_errors_and_tamper_fallback() {
    let (_, app_url) = live_db_urls();
    let (migrator_pool, app_pool) = live_pg_pools().await;

    let (suffix, ws, existing_uid) = (Uuid::new_v4(), WorkspaceId::new_v4(), UserId::new_v4());
    let existing_email = format!("unlinked-adv-{suffix}@corp.test");
    let browser_email = format!("browser-adv-{suffix}@corp.test");
    let rsa_priv = RsaPrivateKey::new(&mut rand::rngs::OsRng, 2048).unwrap();
    let (idp, idp_listener, idp_router) = spawn_test_idp(&rsa_priv);
    let idp_srv = tokio::spawn(async move {
        let _ = axum::serve(idp_listener, idp_router).await;
    });

    let test_ip = "198.51.100.22";
    let cleanup_email = browser_email.clone();
    let cleanup_pool = migrator_pool.clone();
    run_with_lifo_cleanup(
        || async {
            setup_ws_and_user(
                &migrator_pool,
                ws,
                &format!("badv-{suffix}"),
                Some((existing_uid, &existing_email)),
            )
            .await?;
            ensure_upcoming_partitions(&migrator_pool, Utc::now(), &RetentionConfig::for_test())
                .await
                .map_err(|e| format!("partitions: {e}"))?;
            sqlx::query("DELETE FROM auth_rate_limits WHERE bucket_key = $1")
                .bind(format!("ip:{test_ip}"))
                .execute(&app_pool)
                .await
                .unwrap();

            let providers_json = json!([
                {
                    "slug": "corp",
                    "display_name": "Corp",
                    "issuer_url": idp.issuer,
                    "client_id": "cp-oidc-client",
                    "client_secret": "oidc-adv-secret",
                    "auto_provision_workspace_id": ws
                },
                {
                    "slug": "strict",
                    "display_name": "Strict",
                    "issuer_url": idp.issuer,
                    "client_id": "cp-strict-client",
                    "client_secret": "oidc-strict-secret",
                    "auto_provision_workspace_id": ws,
                    "allow_email_linking": false
                }
            ])
            .to_string();
            let cfg = Arc::new(
                AppConfig::from_vars([
                    ("DATABASE_URL", app_url.as_str()),
                    ("JWT_SECRET", "test-jwt-secret-must-be-at-least-32-bytes"),
                    (
                        "MASTER_ENCRYPTION_KEY",
                        "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff",
                    ),
                    ("TRUSTED_PROXY_CIDRS", "127.0.0.1/32"),
                    ("PUBLIC_CONTROL_PLANE_URL", "https://cp.example.com"),
                    ("AUTH_RATE_LIMIT_LOGIN_IP_MAX", "200"),
                    ("OIDC_PROVIDERS_JSON", providers_json.as_str()),
                ])
                .unwrap(),
            );
            let (_rtx, readiness) = watch::channel(ReadinessSnapshot::initial());
            let state = AppState::try_new(
                app_pool.clone(),
                cfg,
                readiness,
                Arc::new(AtomicBool::new(true)),
                CancellationToken::new(),
            )
            .unwrap();
            let app = build_router(state.clone());

            let cp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let cp_addr = cp_listener.local_addr().unwrap();
            let sh = state.shutdown.child_token();
            let cp_srv = tokio::spawn(async move {
                let _ = axum::serve(
                    cp_listener,
                    app.into_make_service_with_connect_info::<SocketAddr>(),
                )
                .with_graceful_shutdown(sh.cancelled_owned())
                .await;
            });
            let client = Client::builder()
                .no_proxy()
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .unwrap();

            // 1. Mode & open-redirect validation probes -> 400 INVALID_INPUT
            let over_len = format!("/{}", "a".repeat(256));
            let bad_starts = [
                "mode=bogus".to_owned(),
                "mode=".to_owned(),
                "mode=BROWSER".to_owned(),
                "mode=browser&redirect=//evil.example".to_owned(),
                "mode=browser&redirect=https://evil.example".to_owned(),
                "mode=browser&redirect=/%5cevil.example".to_owned(),
                "mode=browser&redirect=/api".to_owned(),
                "mode=browser&redirect=/api/v1/auth/me".to_owned(),
                "mode=browser&redirect=/api%3Fx=1".to_owned(),
                "mode=browser&redirect=/ws".to_owned(),
                "mode=browser&redirect=/ws/stream".to_owned(),
                "mode=browser&redirect=/login".to_owned(),
                "mode=browser&redirect=/login%3Fnext=/hosts".to_owned(),
                "mode=browser&redirect=/login%23frag".to_owned(),
                "mode=browser&redirect=".to_owned(),
                "mode=browser&redirect=/hosts%0d%0aSet-Cookie:%20x=1".to_owned(),
                "mode=browser&redirect=/hosts/%C3%A9".to_owned(),
                format!("mode=browser&redirect={over_len}"),
            ];
            for qs in bad_starts {
                let resp = client
                    .get(format!("http://{cp_addr}/api/v1/auth/oidc/corp/start?{qs}"))
                    .header("x-forwarded-for", test_ip)
                    .send()
                    .await
                    .unwrap();
                assert_eq!(resp.status(), StatusCode::BAD_REQUEST, "qs={qs}");
                let body: Value = resp.json().await.unwrap();
                assert_eq!(body["error"]["code"], "INVALID_INPUT", "qs={qs}");
            }

            // Boundary: exact 256-byte relative redirect succeeds
            let exact_256 = format!("/{}", "a".repeat(255));
            let ok_256 = client
                .get(format!(
                    "http://{cp_addr}/api/v1/auth/oidc/corp/start?mode=browser&redirect={exact_256}"
                ))
                .header("x-forwarded-for", test_ip)
                .send()
                .await
                .unwrap();
            assert_eq!(ok_256.status(), StatusCode::SEE_OTHER);
            let ok_256_loc = url::Url::parse(
                ok_256
                    .headers()
                    .get(header::LOCATION)
                    .unwrap()
                    .to_str()
                    .unwrap(),
            )
            .unwrap();
            let ok_256_state = ok_256_loc
                .query_pairs()
                .find(|(k, _)| k == "state")
                .map(|(_, v)| v.into_owned())
                .unwrap();
            assert!(
                state
                    .ephemeral_tokens
                    .consume_async(&ok_256_state, control_plane::EphemeralTokenKind::OidcState)
                    .await
                    .is_some()
            );

            // 2. Forged/missing cookie with Accept: text/html -> 303 /login?oidc_error=auth_failed WITHOUT burning OidcState
            let (real_cookie, qp_csrf) = begin_oidc_flow_http(
                &client,
                cp_addr,
                test_ip,
                "corp",
                "mode=browser&redirect=/hosts",
            )
            .await;
            let state_csrf = qp_csrf.get("state").unwrap().clone();
            *idp.expected_challenge.lock().await = qp_csrf.get("code_challenge").cloned();

            let missing_cookie_html = client
                .get(format!(
                    "http://{cp_addr}/api/v1/auth/oidc/corp/callback?code=c1&state={state_csrf}"
                ))
                .header("accept", "text/html")
                .header("x-forwarded-for", test_ip)
                .send()
                .await
                .unwrap();
            assert_eq!(missing_cookie_html.status(), StatusCode::SEE_OTHER);
            assert_eq!(
                missing_cookie_html.headers().get(header::LOCATION).unwrap(),
                "/login?oidc_error=auth_failed"
            );
            assert_eq!(
                missing_cookie_html
                    .headers()
                    .get(header::CACHE_CONTROL)
                    .unwrap(),
                "no-store"
            );
            assert!(has_cleared_oidc_state_cookie(missing_cookie_html.headers()));

            let forged_cookie_html = client
                .get(format!(
                    "http://{cp_addr}/api/v1/auth/oidc/corp/callback?code=c1&state={state_csrf}"
                ))
                .header("cookie", "k8sagents_oidc_state=forged_val")
                .header("accept", "text/html")
                .header("x-forwarded-for", test_ip)
                .send()
                .await
                .unwrap();
            assert_eq!(forged_cookie_html.status(), StatusCode::SEE_OTHER);
            assert_eq!(
                forged_cookie_html.headers().get(header::LOCATION).unwrap(),
                "/login?oidc_error=auth_failed"
            );

            // query.error WITHOUT matching cookie must also NOT burn OidcState
            let forged_err_html = client
                .get(format!(
                    "http://{cp_addr}/api/v1/auth/oidc/corp/callback?error=access_denied&state={state_csrf}"
                ))
                .header("cookie", "k8sagents_oidc_state=forged_val")
                .header("accept", "text/html")
                .header("x-forwarded-for", test_ip)
                .send()
                .await
                .unwrap();
            assert_eq!(forged_err_html.status(), StatusCode::SEE_OTHER);
            assert_eq!(
                forged_err_html.headers().get(header::LOCATION).unwrap(),
                "/login?oidc_error=auth_failed"
            );

            // Missing code with Accept: text/html redirects cleanly without burning OidcState
            let missing_code_html = client
                .get(format!(
                    "http://{cp_addr}/api/v1/auth/oidc/corp/callback?state={state_csrf}"
                ))
                .header("cookie", &real_cookie)
                .header("accept", "text/html")
                .header("x-forwarded-for", test_ip)
                .send()
                .await
                .unwrap();
            assert_eq!(missing_code_html.status(), StatusCode::SEE_OTHER);
            assert_eq!(
                missing_code_html.headers().get(header::LOCATION).unwrap(),
                "/login?oidc_error=auth_failed"
            );

            // Unknown/expired OidcState with Accept: text/html -> 303 /login?oidc_error=auth_failed
            let unknown_state_html = client
                .get(format!(
                    "http://{cp_addr}/api/v1/auth/oidc/corp/callback?code=c1&state=oidcs_nonexistent"
                ))
                .header("cookie", "k8sagents_oidc_state=oidcs_nonexistent")
                .header("accept", "text/html")
                .header("x-forwarded-for", test_ip)
                .send()
                .await
                .unwrap();
            assert_eq!(unknown_state_html.status(), StatusCode::SEE_OTHER);
            assert_eq!(
                unknown_state_html.headers().get(header::LOCATION).unwrap(),
                "/login?oidc_error=auth_failed"
            );
            assert_eq!(
                unknown_state_html
                    .headers()
                    .get(header::CACHE_CONTROL)
                    .unwrap(),
                "no-store"
            );
            assert!(has_cleared_oidc_state_cookie(unknown_state_html.headers()));

            // Real callback still succeeds -> 303 /hosts
            *idp.next_id_token.lock().await = sign_rs256_id_token(
                &rsa_priv,
                "rsa-k1",
                &json!({
                    "iss": idp.issuer, "sub": format!("adv-sub-{suffix}"), "aud": "cp-oidc-client",
                    "nonce": qp_csrf.get("nonce").unwrap(), "exp": Utc::now().timestamp() + 300,
                    "email": &browser_email, "email_verified": true
                }),
            );
            let real_cb = client
                .get(format!(
                    "http://{cp_addr}/api/v1/auth/oidc/corp/callback?code=c1&state={state_csrf}"
                ))
                .header("cookie", &real_cookie)
                .header("accept", "text/html")
                .header("x-forwarded-for", test_ip)
                .send()
                .await
                .unwrap();
            assert_eq!(real_cb.status(), StatusCode::SEE_OTHER);
            assert_eq!(real_cb.headers().get(header::LOCATION).unwrap(), "/hosts");
            assert!(has_refresh_cookie(real_cb.headers()));

            // 3. query.error WITH matching cookie consumes OidcState, redirects in browser mode, and blocks replay
            let (err_cookie, qp_err) = begin_oidc_flow_http(
                &client,
                cp_addr,
                test_ip,
                "corp",
                "mode=browser&redirect=/hosts",
            )
            .await;
            let err_state = qp_err.get("state").unwrap().clone();

            let cb_err = client
                .get(format!(
                    "http://{cp_addr}/api/v1/auth/oidc/corp/callback?error=access_denied&state={err_state}"
                ))
                .header("cookie", &err_cookie)
                .header("x-forwarded-for", test_ip)
                .send()
                .await
                .unwrap();
            assert_eq!(cb_err.status(), StatusCode::SEE_OTHER);
            assert_eq!(
                cb_err.headers().get(header::LOCATION).unwrap(),
                "/login?oidc_error=auth_failed"
            );
            assert_eq!(
                cb_err.headers().get(header::CACHE_CONTROL).unwrap(),
                "no-store"
            );
            assert!(has_cleared_oidc_state_cookie(cb_err.headers()));
            assert!(
                state
                    .ephemeral_tokens
                    .peek_async(&err_state, control_plane::EphemeralTokenKind::OidcState)
                    .await
                    .is_none()
            );

            // JSON mode query.error with matching cookie returns 401 JSON and consumes OidcState
            let (jerr_cookie, qp_jerr) =
                begin_oidc_flow_http(&client, cp_addr, test_ip, "corp", "").await;
            let jerr_state = qp_jerr.get("state").unwrap().clone();
            let cb_jerr = client
                .get(format!(
                    "http://{cp_addr}/api/v1/auth/oidc/corp/callback?error=access_denied&state={jerr_state}"
                ))
                .header("cookie", &jerr_cookie)
                .header("x-forwarded-for", test_ip)
                .send()
                .await
                .unwrap();
            assert_eq!(cb_jerr.status(), StatusCode::UNAUTHORIZED);
            assert!(
                state
                    .ephemeral_tokens
                    .peek_async(&jerr_state, control_plane::EphemeralTokenKind::OidcState)
                    .await
                    .is_none()
            );

            // 4. Post-consume identity error in browser_mode -> 303 /login?oidc_error=auth_failed
            let (post_cookie, qp_post) = begin_oidc_flow_http(
                &client,
                cp_addr,
                test_ip,
                "strict",
                "mode=browser&redirect=/hosts",
            )
            .await;
            *idp.expected_challenge.lock().await = qp_post.get("code_challenge").cloned();
            *idp.next_id_token.lock().await = sign_rs256_id_token(
                &rsa_priv,
                "rsa-k1",
                &json!({
                    "iss": idp.issuer, "sub": format!("unlinked-sub-{suffix}"), "aud": "cp-strict-client",
                    "nonce": qp_post.get("nonce").unwrap(), "exp": Utc::now().timestamp() + 300,
                    "email": &existing_email, "email_verified": true
                }),
            );
            let cb_post = client
                .get(format!(
                    "http://{cp_addr}/api/v1/auth/oidc/strict/callback?code=c-bad&state={}",
                    qp_post.get("state").unwrap()
                ))
                .header("cookie", &post_cookie)
                .header("accept", "text/html")
                .header("x-forwarded-for", test_ip)
                .send()
                .await
                .unwrap();
            assert_eq!(cb_post.status(), StatusCode::SEE_OTHER);
            assert_eq!(
                cb_post.headers().get(header::LOCATION).unwrap(),
                "/login?oidc_error=auth_failed"
            );
            assert_eq!(
                cb_post.headers().get(header::CACHE_CONTROL).unwrap(),
                "no-store"
            );
            assert!(has_cleared_oidc_state_cookie(cb_post.headers()));
            assert!(!has_refresh_cookie(cb_post.headers()));

            // 5. Tampered return_to in ephemeral_tokens falls back safely to "/"
            let (tamper_cookie, qp_tamper) = begin_oidc_flow_http(
                &client,
                cp_addr,
                test_ip,
                "corp",
                "mode=browser&redirect=/hosts",
            )
            .await;
            let tamper_state = qp_tamper.get("state").unwrap().clone();
            let tamper_hash = Sha256::digest(tamper_state.as_bytes());
            sqlx::query(
                "UPDATE ephemeral_tokens SET payload = jsonb_set(payload, '{metadata,return_to}', '\"//evil.example\"'::jsonb) WHERE token_hash = $1",
            )
            .bind(&tamper_hash[..])
            .execute(&migrator_pool)
            .await
            .unwrap();
            *idp.expected_challenge.lock().await = qp_tamper.get("code_challenge").cloned();
            *idp.next_id_token.lock().await = sign_rs256_id_token(
                &rsa_priv,
                "rsa-k1",
                &json!({
                    "iss": idp.issuer, "sub": format!("adv-sub-{suffix}"), "aud": "cp-oidc-client",
                    "nonce": qp_tamper.get("nonce").unwrap(), "exp": Utc::now().timestamp() + 300
                }),
            );
            let cb_tamper = client
                .get(format!(
                    "http://{cp_addr}/api/v1/auth/oidc/corp/callback?code=c-tamper&state={tamper_state}"
                ))
                .header("cookie", &tamper_cookie)
                .header("accept", "text/html")
                .header("x-forwarded-for", test_ip)
                .send()
                .await
                .unwrap();
            assert_eq!(cb_tamper.status(), StatusCode::SEE_OTHER);
            assert_eq!(cb_tamper.headers().get(header::LOCATION).unwrap(), "/");
            assert!(has_refresh_cookie(cb_tamper.headers()));

            state.shutdown.cancel();
            let _ = cp_srv.await;
            idp_srv.abort();
            Ok(())
        },
        || async move {
            let _ = sqlx::query("DELETE FROM auth_rate_limits WHERE bucket_key = $1")
                .bind(format!("ip:{test_ip}"))
                .execute(&cleanup_pool)
                .await;
            let mut uids =
                sqlx::query_scalar::<_, Uuid>("SELECT id FROM users WHERE lower(email) = $1")
                    .bind(cleanup_email.to_ascii_lowercase())
                    .fetch_all(&cleanup_pool)
                    .await
                    .unwrap_or_default()
                    .into_iter()
                    .map(UserId::from_uuid)
                    .collect::<Vec<_>>();
            uids.push(existing_uid);
            teardown_lifo(cleanup_pool, vec![ws], uids).await;
        },
    )
    .await;
}

#[tokio::test]
async fn pg16_oidc_browser_concurrent_replay_single_winner() {
    let (_, app_url) = live_db_urls();
    let (migrator_pool, app_pool) = live_pg_pools().await;

    let (suffix, ws) = (Uuid::new_v4(), WorkspaceId::new_v4());
    let oidc_email = format!("race-browser-{suffix}@corp.test");
    let rsa_priv = RsaPrivateKey::new(&mut rand::rngs::OsRng, 2048).unwrap();
    let (idp, idp_listener, idp_router) = spawn_test_idp(&rsa_priv);
    let idp_srv = tokio::spawn(async move {
        let _ = axum::serve(idp_listener, idp_router).await;
    });

    let test_ip = "198.51.100.33";
    let cleanup_email = oidc_email.clone();
    let cleanup_pool = migrator_pool.clone();
    run_with_lifo_cleanup(
        || async {
            setup_ws_and_user(&migrator_pool, ws, &format!("brace-{suffix}"), None).await?;
            ensure_upcoming_partitions(&migrator_pool, Utc::now(), &RetentionConfig::for_test())
                .await
                .map_err(|e| format!("partitions: {e}"))?;
            sqlx::query("DELETE FROM auth_rate_limits WHERE bucket_key = $1")
                .bind(format!("ip:{test_ip}"))
                .execute(&app_pool)
                .await
                .unwrap();

            let providers_json = json!([{
                "slug": "corp",
                "display_name": "Corp OIDC",
                "issuer_url": idp.issuer,
                "client_id": "cp-oidc-client",
                "client_secret": "oidc-race-secret",
                "auto_provision_workspace_id": ws
            }])
            .to_string();
            let cfg = Arc::new(
                AppConfig::from_vars([
                    ("DATABASE_URL", app_url.as_str()),
                    ("JWT_SECRET", "test-jwt-secret-must-be-at-least-32-bytes"),
                    (
                        "MASTER_ENCRYPTION_KEY",
                        "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff",
                    ),
                    ("TRUSTED_PROXY_CIDRS", "127.0.0.1/32"),
                    ("PUBLIC_CONTROL_PLANE_URL", "https://cp.example.com"),
                    ("AUTH_RATE_LIMIT_LOGIN_IP_MAX", "100"),
                    ("OIDC_PROVIDERS_JSON", providers_json.as_str()),
                ])
                .unwrap(),
            );
            let (_rtx, readiness) = watch::channel(ReadinessSnapshot::initial());
            let state = AppState::try_new(
                app_pool.clone(),
                cfg,
                readiness,
                Arc::new(AtomicBool::new(true)),
                CancellationToken::new(),
            )
            .unwrap();
            let app = build_router(state.clone());

            let cp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let cp_addr = cp_listener.local_addr().unwrap();
            let sh = state.shutdown.child_token();
            let cp_srv = tokio::spawn(async move {
                let _ = axum::serve(
                    cp_listener,
                    app.into_make_service_with_connect_info::<SocketAddr>(),
                )
                .with_graceful_shutdown(sh.cancelled_owned())
                .await;
            });
            let client = Client::builder()
                .no_proxy()
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .unwrap();

            let (oidc_cookie, qp) = begin_oidc_flow_http(
                &client,
                cp_addr,
                test_ip,
                "corp",
                "mode=browser&redirect=/hosts",
            )
            .await;
            *idp.expected_challenge.lock().await = qp.get("code_challenge").cloned();
            *idp.next_id_token.lock().await = sign_rs256_id_token(
                &rsa_priv,
                "rsa-k1",
                &json!({
                    "iss": idp.issuer, "sub": format!("race-sub-{suffix}"), "aud": "cp-oidc-client",
                    "nonce": qp.get("nonce").unwrap(), "exp": Utc::now().timestamp() + 300,
                    "email": &oidc_email, "email_verified": true
                }),
            );

            let cb_url = format!(
                "http://{cp_addr}/api/v1/auth/oidc/corp/callback?code=c-race&state={}",
                qp.get("state").unwrap()
            );
            let (r1, r2) = tokio::join!(
                client
                    .get(&cb_url)
                    .header("cookie", &oidc_cookie)
                    .header("accept", "text/html")
                    .header("x-forwarded-for", test_ip)
                    .send(),
                client
                    .get(&cb_url)
                    .header("cookie", &oidc_cookie)
                    .header("accept", "text/html")
                    .header("x-forwarded-for", test_ip)
                    .send(),
            );
            let resp1 = r1.unwrap();
            let resp2 = r2.unwrap();
            assert_eq!(resp1.status(), StatusCode::SEE_OTHER);
            assert_eq!(resp2.status(), StatusCode::SEE_OTHER);
            assert!(has_cleared_oidc_state_cookie(resp1.headers()));
            assert!(has_cleared_oidc_state_cookie(resp2.headers()));
            assert_eq!(
                resp1.headers().get(header::CACHE_CONTROL).unwrap(),
                "no-store"
            );
            assert_eq!(
                resp2.headers().get(header::CACHE_CONTROL).unwrap(),
                "no-store"
            );

            let mut locs = [
                resp1
                    .headers()
                    .get(header::LOCATION)
                    .unwrap()
                    .to_str()
                    .unwrap()
                    .to_owned(),
                resp2
                    .headers()
                    .get(header::LOCATION)
                    .unwrap()
                    .to_str()
                    .unwrap()
                    .to_owned(),
            ];
            locs.sort();
            assert_eq!(locs, ["/hosts", "/login?oidc_error=auth_failed"]);

            let refresh_cnt = usize::from(has_refresh_cookie(resp1.headers()))
                + usize::from(has_refresh_cookie(resp2.headers()));
            assert_eq!(refresh_cnt, 1);

            let sess_cnt: i64 =
                sqlx::query_scalar("SELECT COUNT(*) FROM auth_sessions WHERE workspace_id = $1")
                    .bind(ws.as_uuid())
                    .fetch_one(&migrator_pool)
                    .await
                    .unwrap();
            assert_eq!(sess_cnt, 1);

            state.shutdown.cancel();
            let _ = cp_srv.await;
            idp_srv.abort();
            Ok(())
        },
        || async move {
            let _ = sqlx::query("DELETE FROM auth_rate_limits WHERE bucket_key = $1")
                .bind(format!("ip:{test_ip}"))
                .execute(&cleanup_pool)
                .await;
            let uids =
                sqlx::query_scalar::<_, Uuid>("SELECT id FROM users WHERE lower(email) = $1")
                    .bind(cleanup_email.to_ascii_lowercase())
                    .fetch_all(&cleanup_pool)
                    .await
                    .unwrap_or_default()
                    .into_iter()
                    .map(UserId::from_uuid)
                    .collect();
            teardown_lifo(cleanup_pool, vec![ws], uids).await;
        },
    )
    .await;
}
