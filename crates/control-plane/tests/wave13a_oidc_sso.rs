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
use control_plane::db::ensure_upcoming_partitions;
use control_plane::http::probes::ReadinessSnapshot;
use control_plane::{AppState, build_router};
use ed25519_dalek::{Signer as _, SigningKey};
use pg_test_helpers::{
    live_db_urls, live_pg_pools, run_with_lifo_cleanup, setup_ws_and_user, teardown_lifo,
};
use rsa::RsaPrivateKey;
use rsa::pkcs1v15::SigningKey as RsaSigningKey;
use rsa::signature::SignatureEncoding;
use rsa::traits::PublicKeyParts;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;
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
            assert_eq!(req_http(&rl_app, "/api/v1/auth/oidc/linked/start", vec![]).await.0, StatusCode::SEE_OTHER);
            assert_eq!(req_http(&rl_app, "/api/v1/auth/oidc/linked/callback", vec![]).await.0, StatusCode::UNAUTHORIZED);
            assert_eq!(req_http(&rl_app, "/api/v1/auth/oidc/linked/start", vec![]).await.0, StatusCode::TOO_MANY_REQUESTS);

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
