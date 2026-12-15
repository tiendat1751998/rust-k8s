//! Agent X.509 mTLS peer certificate extraction (direct TLS or trusted-proxy header) and PG CRL check.

use core::convert::Infallible;
use std::net::{IpAddr, SocketAddr};

use axum::extract::{ConnectInfo, FromRequestParts};
use axum::http::request::Parts;
use axum::http::{HeaderMap, header};
use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use chrono::{DateTime, Utc};
use common::pki::{
    AgentEnrollResponse, CertMetadata, VerifiedCsr, format_node_spiffe_uri, sign_agent_leaf_cert,
    verify_agent_node_cert_against_ca, verify_agent_node_cert_der_against_ca,
};
use common::{ErrorCode, NodeId, UserId, WorkspaceId};
use sqlx::{PgPool, Postgres, Row, Transaction};
use uuid::Uuid;

use crate::AppState;
use crate::config::{AgentMtlsProxyHeaderMode, IpCidr};
use crate::db::{AuditEventInsert, begin_workspace_tx, record_audit_event};
use crate::error::AppError;
use crate::http::server::DirectMtlsPeerCert;
use crate::inventory::RuntimeKind;
use crate::inventory::tokens::AuthenticatedNode;

const X_AMZN_MTLS_CLIENTCERT_LEAF_HEADER: &str = "x-amzn-mtls-clientcert-leaf";
const X_AMZN_MTLS_CLIENTCERT_HEADER: &str = "x-amzn-mtls-clientcert";
const X_CLIENT_CERT_PEM_HEADER: &str = "x-client-cert-pem";

#[derive(Debug, Clone)]
pub struct AgentMtlsPeer {
    pub peer_ip: Option<IpAddr>,
    pub direct_cert: Option<DirectMtlsPeerCert>,
}

impl<S: Send + Sync> FromRequestParts<S> for AgentMtlsPeer {
    type Rejection = Infallible;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        let peer_ip = parts
            .extensions
            .get::<ConnectInfo<SocketAddr>>()
            .map(|c| c.0.ip());
        let direct_cert = parts.extensions.get::<DirectMtlsPeerCert>().cloned();
        Ok(Self {
            peer_ip,
            direct_cert,
        })
    }
}

#[derive(Debug, Clone)]
pub(crate) struct VerifiedAgentMtls {
    pub meta: CertMetadata,
    pub node: AuthenticatedNode,
    pub host_shell_approved: bool,
}

/// Authenticates an agent's X.509 mTLS peer cert from direct TLS or trusted-proxy headers + PG CRL check.
pub(crate) async fn authenticate_agent_mtls_peer(
    state: &AppState,
    peer: &AgentMtlsPeer,
    headers: &HeaderMap,
) -> Result<Option<VerifiedAgentMtls>, AppError> {
    let ca_cert_opt = state.config.agent_pki.ca_cert_pem.as_deref();
    let (meta, ws_id, node_id) = if let Some(der) = peer.direct_cert.as_ref() {
        let ca = ca_cert_opt.ok_or_else(|| {
            AppError::new(ErrorCode::Unauthorized, "agent mTLS CA is not configured")
        })?;
        verify_agent_node_cert_der_against_ca(&der.0, ca)
            .map_err(|err| AppError::new(ErrorCode::Unauthorized, err.to_string()))?
    } else if let Some(raw_str) = extract_single_proxy_cert_header(
        headers,
        peer.peer_ip,
        &state.config.trusted_proxy_cidrs,
        state.config.agent_pki.proxy_header_mode,
    )? {
        let ca = ca_cert_opt.ok_or_else(|| {
            AppError::new(ErrorCode::Unauthorized, "agent mTLS CA is not configured")
        })?;
        let leaf_pem = decode_proxy_leaf_pem(raw_str)?;
        verify_agent_node_cert_against_ca(&leaf_pem, ca)
            .map_err(|err| AppError::new(ErrorCode::Unauthorized, err.to_string()))?
    } else {
        return Ok(None);
    };

    let mut tx = begin_workspace_tx(&state.pool, ws_id).await?;
    let row = sqlx::query(
        "SELECT c.revoked_at, c.not_after, n.hostname, n.runtime_kind, n.host_shell_approved \
         FROM node_certificates c \
         JOIN nodes n ON n.id = c.node_id AND n.workspace_id = c.workspace_id \
         WHERE c.serial = $1 AND c.workspace_id = $2 AND c.node_id = $3",
    )
    .bind(&meta.serial)
    .bind(ws_id.as_uuid())
    .bind(node_id.as_uuid())
    .fetch_optional(&mut *tx)
    .await?;
    tx.commit().await?;

    let Some(row) = row else {
        return Err(AppError::new(
            ErrorCode::Unauthorized,
            "unknown agent certificate serial",
        ));
    };
    let revoked_at: Option<DateTime<Utc>> = row.try_get("revoked_at")?;
    let not_after: DateTime<Utc> = row.try_get("not_after")?;
    if revoked_at.is_some() || not_after <= Utc::now() {
        return Err(AppError::new(
            ErrorCode::Unauthorized,
            "agent certificate is revoked or expired",
        ));
    }

    let hostname: String = row.try_get("hostname")?;
    let runtime_kind: RuntimeKind = row.try_get::<String, _>("runtime_kind")?.parse()?;
    let host_shell_approved: bool = row.try_get("host_shell_approved")?;
    Ok(Some(VerifiedAgentMtls {
        meta,
        node: AuthenticatedNode {
            node_id,
            workspace_id: ws_id,
            hostname,
            runtime_kind,
        },
        host_shell_approved,
    }))
}

/// Verifies an mTLS leaf certificate serial is still unrevoked and unexpired in `node_certificates`.
pub(crate) async fn is_agent_cert_active_pg(
    pool: &PgPool,
    ws_id: WorkspaceId,
    node_id: NodeId,
    serial: &str,
) -> Result<bool, AppError> {
    let mut tx = begin_workspace_tx(pool, ws_id).await?;
    let active: bool = sqlx::query_scalar(
        "SELECT EXISTS(\
            SELECT 1 FROM node_certificates \
            WHERE serial = $1 AND workspace_id = $2 AND node_id = $3 \
              AND revoked_at IS NULL AND not_after > now()\
         )",
    )
    .bind(serial)
    .bind(ws_id.as_uuid())
    .bind(node_id.as_uuid())
    .fetch_one(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(active)
}

/// Tunnel auth entrypoint: verifies presented mTLS cert (including CRL) or falls back to `k8sa_` if allowed.
pub(crate) struct AuthenticatedTunnelPeer {
    pub node: AuthenticatedNode,
    pub host_shell_approved: Option<bool>,
    pub cert_serial: Option<String>,
    pub mtls_subject_dn: Option<String>,
    pub bearer_token_digest: Option<String>,
}

pub(crate) async fn authenticate_tunnel_connection(
    state: &AppState,
    peer: &AgentMtlsPeer,
    headers: &HeaderMap,
) -> Result<AuthenticatedTunnelPeer, AppError> {
    if let Some(verified) = authenticate_agent_mtls_peer(state, peer, headers).await? {
        let subject_dn = verified
            .meta
            .spiffe_ids
            .first()
            .map(|uri| format!("URI:{uri}"))
            .unwrap_or_else(|| {
                format!(
                    "CN=node:{},serial={}",
                    verified.node.node_id, verified.meta.serial
                )
            });
        let bounded_dn = if subject_dn.len() > 512 {
            subject_dn.chars().take(512).collect()
        } else {
            subject_dn
        };
        return Ok(AuthenticatedTunnelPeer {
            node: verified.node,
            host_shell_approved: Some(verified.host_shell_approved),
            cert_serial: Some(verified.meta.serial),
            mtls_subject_dn: Some(bounded_dn),
            bearer_token_digest: None,
        });
    }
    if state.config.agent_pki.require_mtls {
        return Err(AppError::new(
            ErrorCode::Unauthorized,
            "agent mTLS client certificate is required (AGENT_REQUIRE_MTLS=true)",
        ));
    }
    let token = extract_bearer_raw(headers)?;
    let auth =
        crate::inventory::tokens::authenticate_agent_token_with_meta_pg(&state.pool, token).await?;
    Ok(AuthenticatedTunnelPeer {
        node: auth.node,
        host_shell_approved: None,
        cert_serial: None,
        mtls_subject_dn: None,
        bearer_token_digest: Some(auth.matched_token_digest),
    })
}

fn extract_single_proxy_cert_header<'a>(
    headers: &'a HeaderMap,
    peer_ip: Option<IpAddr>,
    trusted: &[IpCidr],
    mode: AgentMtlsProxyHeaderMode,
) -> Result<Option<&'a str>, AppError> {
    let allowed_header = match mode {
        AgentMtlsProxyHeaderMode::Off => return Ok(None),
        AgentMtlsProxyHeaderMode::AmznLeaf => X_AMZN_MTLS_CLIENTCERT_LEAF_HEADER,
        AgentMtlsProxyHeaderMode::AmznPassthrough => X_AMZN_MTLS_CLIENTCERT_HEADER,
        AgentMtlsProxyHeaderMode::CustomPem => X_CLIENT_CERT_PEM_HEADER,
    };
    let count = headers.get_all(allowed_header).iter().count();
    if count == 0 {
        return Ok(None);
    }
    if !is_trusted_proxy(peer_ip, trusted) {
        return Err(AppError::new(
            ErrorCode::Unauthorized,
            "mTLS client cert proxy header rejected from untrusted source IP",
        ));
    }
    if count > 1 {
        return Err(AppError::new(
            ErrorCode::Unauthorized,
            "ambiguous or duplicate client cert proxy headers",
        ));
    }
    let raw_hdr = headers
        .get(allowed_header)
        .ok_or_else(|| AppError::new(ErrorCode::Unauthorized, "missing client cert header"))?;
    let raw_str = raw_hdr
        .to_str()
        .map_err(|_| AppError::new(ErrorCode::Unauthorized, "invalid client cert header bytes"))?;
    Ok(Some(raw_str))
}

pub(crate) fn extract_bearer_raw(headers: &HeaderMap) -> Result<&str, AppError> {
    let raw = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .ok_or_else(|| AppError::new(ErrorCode::Unauthorized, "missing Authorization header"))?;
    let (scheme, tok) = raw
        .split_once(' ')
        .ok_or_else(|| AppError::new(ErrorCode::Unauthorized, "invalid Authorization header"))?;
    if !scheme.eq_ignore_ascii_case("Bearer") || tok.trim().is_empty() {
        return Err(AppError::new(
            ErrorCode::Unauthorized,
            "Authorization header must use Bearer scheme",
        ));
    }
    Ok(tok.trim())
}

fn is_trusted_proxy(peer_ip: Option<IpAddr>, trusted: &[IpCidr]) -> bool {
    let Some(ip) = peer_ip else {
        return false;
    };
    !trusted.is_empty() && trusted.iter().any(|cidr| cidr.contains(ip))
}

fn decode_proxy_leaf_pem(raw: &str) -> Result<String, AppError> {
    let trimmed = raw.trim();
    let decoded = if trimmed.contains('%') {
        percent_decode_utf8(trimmed)?
    } else if trimmed.contains("-----BEGIN CERTIFICATE-----") {
        trimmed.to_owned()
    } else if let Ok(bytes) = B64.decode(trimmed)
        && let Ok(text) = String::from_utf8(bytes)
    {
        text
    } else {
        trimmed.to_owned()
    };
    let clean = decoded.trim();
    const BEGIN: &str = "-----BEGIN CERTIFICATE-----";
    const END: &str = "-----END CERTIFICATE-----";
    if !clean.starts_with(BEGIN) || !clean.ends_with(END) {
        return Err(AppError::new(
            ErrorCode::Unauthorized,
            "client cert header must contain a single exact PEM certificate",
        ));
    }
    Ok(clean.to_owned())
}

fn percent_decode_utf8(input: &str) -> Result<String, AppError> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err(AppError::new(
                    ErrorCode::Unauthorized,
                    "truncated percent encoding in client cert header",
                ));
            }
            let hi = hex_nibble(bytes[i + 1])?;
            let lo = hex_nibble(bytes[i + 2])?;
            out.push((hi << 4) | lo);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out)
        .map_err(|_| AppError::new(ErrorCode::Unauthorized, "non-UTF8 client cert header"))
}

fn hex_nibble(b: u8) -> Result<u8, AppError> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(AppError::new(
            ErrorCode::Unauthorized,
            "invalid hex escape in client cert header",
        )),
    }
}

pub(crate) fn require_ca_signer(state: &AppState) -> Result<(&str, &str), AppError> {
    let cert = state
        .config
        .agent_pki
        .ca_cert_pem
        .as_deref()
        .ok_or_else(|| {
            AppError::new(
                ErrorCode::InvalidInput,
                "AGENT_CA_CERT_PEM/PATH is not configured on control-plane",
            )
        })?;
    let key = state.config.agent_pki.ca_key_pem().ok_or_else(|| {
        AppError::new(
            ErrorCode::InvalidInput,
            "AGENT_CA_KEY_PEM/PATH is not configured on control-plane",
        )
    })?;
    Ok((cert, key))
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn issue_signed_leaf_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    state: &AppState,
    verified_csr: &VerifiedCsr,
    ws_id: WorkspaceId,
    node_id: NodeId,
    audit_action: &'static str,
    mut audit_extra: serde_json::Value,
    request_id: Option<Uuid>,
    ip_addr: Option<IpAddr>,
) -> Result<AgentEnrollResponse, AppError> {
    let (ca_cert_pem, ca_key_pem) = require_ca_signer(state)?;
    let (cert_pem, meta) = sign_agent_leaf_cert(
        ca_cert_pem,
        ca_key_pem,
        verified_csr,
        ws_id,
        node_id,
        state.config.agent_pki.cert_ttl_days,
    )
    .map_err(|err| {
        AppError::new(
            ErrorCode::InternalError,
            format!("signing leaf cert: {err}"),
        )
    })?;
    let spiffe_id = format_node_spiffe_uri(ws_id, node_id);

    sqlx::query(
        "INSERT INTO node_certificates \
         (serial, workspace_id, node_id, spiffe_id, not_before, not_after) \
         VALUES ($1, $2, $3, $4, $5, $6)",
    )
    .bind(&meta.serial)
    .bind(ws_id.as_uuid())
    .bind(node_id.as_uuid())
    .bind(&spiffe_id)
    .bind(meta.not_before)
    .bind(meta.not_after)
    .execute(&mut **tx)
    .await?;

    if let Some(obj) = audit_extra.as_object_mut() {
        obj.insert("serial".to_string(), serde_json::json!(meta.serial));
        obj.insert("spiffe_id".to_string(), serde_json::json!(spiffe_id));
    }
    let target_str = node_id.to_string();
    record_pki_audit(
        tx,
        state,
        ws_id,
        None,
        false,
        audit_action,
        "node",
        &target_str,
        audit_extra,
        request_id,
        ip_addr,
    )
    .await?;

    Ok(AgentEnrollResponse {
        node_id,
        workspace_id: ws_id,
        serial: meta.serial,
        spiffe_id,
        cert_pem,
        ca_chain_pem: ca_cert_pem.to_owned(),
        not_before: meta.not_before,
        not_after: meta.not_after,
    })
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn record_pki_audit(
    tx: &mut Transaction<'_, Postgres>,
    state: &AppState,
    workspace_id: WorkspaceId,
    actor_user_id: Option<UserId>,
    step_up: bool,
    action: &'static str,
    target_type: &'static str,
    target_id: &str,
    metadata: serde_json::Value,
    request_id: Option<Uuid>,
    ip_addr: Option<IpAddr>,
) -> Result<(), AppError> {
    record_audit_event(
        tx,
        state.audit_chain_key.as_bytes(),
        AuditEventInsert {
            workspace_id,
            actor_user_id,
            request_id,
            step_up,
            action,
            target_type,
            target_id,
            metadata,
            ip_addr,
        },
    )
    .await?;
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};

    use axum::http::{HeaderMap, HeaderName, HeaderValue};
    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD as B64;

    use super::{
        X_AMZN_MTLS_CLIENTCERT_HEADER, X_AMZN_MTLS_CLIENTCERT_LEAF_HEADER,
        X_CLIENT_CERT_PEM_HEADER, decode_proxy_leaf_pem, extract_single_proxy_cert_header,
    };
    use crate::config::{AgentMtlsProxyHeaderMode, IpCidr};

    fn trusted_loopback() -> Vec<IpCidr> {
        vec![IpCidr::parse("127.0.0.1/32").unwrap()]
    }

    fn trusted_ip() -> Option<IpAddr> {
        Some(IpAddr::V4(Ipv4Addr::LOCALHOST))
    }

    fn untrusted_ip() -> Option<IpAddr> {
        Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 9)))
    }

    fn pct_encode_all(raw: &str) -> String {
        let mut out = String::with_capacity(raw.len() * 3);
        for &b in raw.as_bytes() {
            if b.is_ascii_alphanumeric() {
                out.push(b as char);
            } else {
                out.push_str(&format!("%{b:02X}"));
            }
        }
        out
    }

    #[test]
    fn off_mode_unconditionally_ignores_all_proxy_cert_headers_even_from_trusted_ip() {
        let trusted = trusted_loopback();
        let mut headers = HeaderMap::new();
        headers.insert(X_CLIENT_CERT_PEM_HEADER, HeaderValue::from_static("pem-a"));
        headers.insert(
            X_AMZN_MTLS_CLIENTCERT_HEADER,
            HeaderValue::from_static("pem-b"),
        );
        headers.insert(
            X_AMZN_MTLS_CLIENTCERT_LEAF_HEADER,
            HeaderValue::from_static("pem-c"),
        );

        assert_eq!(
            extract_single_proxy_cert_header(
                &headers,
                trusted_ip(),
                &trusted,
                AgentMtlsProxyHeaderMode::Off
            )
            .unwrap(),
            None
        );
        assert_eq!(
            extract_single_proxy_cert_header(
                &headers,
                untrusted_ip(),
                &trusted,
                AgentMtlsProxyHeaderMode::Off
            )
            .unwrap(),
            None
        );
    }

    #[test]
    fn each_active_mode_accepts_only_its_configured_header_and_ignores_spoofed_peers() {
        let trusted = trusted_loopback();

        let mut forged_only = HeaderMap::new();
        forged_only.insert(X_CLIENT_CERT_PEM_HEADER, HeaderValue::from_static("forged"));
        forged_only.insert(
            X_AMZN_MTLS_CLIENTCERT_HEADER,
            HeaderValue::from_static("passthrough"),
        );
        assert_eq!(
            extract_single_proxy_cert_header(
                &forged_only,
                trusted_ip(),
                &trusted,
                AgentMtlsProxyHeaderMode::AmznLeaf
            )
            .unwrap(),
            None
        );

        let mut leaf_plus_forged = forged_only.clone();
        leaf_plus_forged.insert(
            X_AMZN_MTLS_CLIENTCERT_LEAF_HEADER,
            HeaderValue::from_static("alb-leaf-cert"),
        );
        assert_eq!(
            extract_single_proxy_cert_header(
                &leaf_plus_forged,
                trusted_ip(),
                &trusted,
                AgentMtlsProxyHeaderMode::AmznLeaf
            )
            .unwrap(),
            Some("alb-leaf-cert")
        );
        assert!(
            extract_single_proxy_cert_header(
                &leaf_plus_forged,
                untrusted_ip(),
                &trusted,
                AgentMtlsProxyHeaderMode::AmznLeaf
            )
            .is_err()
        );

        let mut only_custom = HeaderMap::new();
        only_custom.insert(X_CLIENT_CERT_PEM_HEADER, HeaderValue::from_static("forged"));
        only_custom.insert(
            X_AMZN_MTLS_CLIENTCERT_LEAF_HEADER,
            HeaderValue::from_static("leaf"),
        );
        assert_eq!(
            extract_single_proxy_cert_header(
                &only_custom,
                trusted_ip(),
                &trusted,
                AgentMtlsProxyHeaderMode::AmznPassthrough
            )
            .unwrap(),
            None
        );
        assert_eq!(
            extract_single_proxy_cert_header(
                &forged_only,
                trusted_ip(),
                &trusted,
                AgentMtlsProxyHeaderMode::AmznPassthrough
            )
            .unwrap(),
            Some("passthrough")
        );

        let mut only_amzn = HeaderMap::new();
        only_amzn.insert(
            X_AMZN_MTLS_CLIENTCERT_HEADER,
            HeaderValue::from_static("pass"),
        );
        only_amzn.insert(
            X_AMZN_MTLS_CLIENTCERT_LEAF_HEADER,
            HeaderValue::from_static("leaf"),
        );
        assert_eq!(
            extract_single_proxy_cert_header(
                &only_amzn,
                trusted_ip(),
                &trusted,
                AgentMtlsProxyHeaderMode::CustomPem
            )
            .unwrap(),
            None
        );
        assert_eq!(
            extract_single_proxy_cert_header(
                &forged_only,
                trusted_ip(),
                &trusted,
                AgentMtlsProxyHeaderMode::CustomPem
            )
            .unwrap(),
            Some("forged")
        );
    }

    #[test]
    fn duplicate_allowed_header_fails_401() {
        let trusted = trusted_loopback();
        for (mode, hdr_name) in [
            (
                AgentMtlsProxyHeaderMode::AmznLeaf,
                X_AMZN_MTLS_CLIENTCERT_LEAF_HEADER,
            ),
            (
                AgentMtlsProxyHeaderMode::AmznPassthrough,
                X_AMZN_MTLS_CLIENTCERT_HEADER,
            ),
            (
                AgentMtlsProxyHeaderMode::CustomPem,
                X_CLIENT_CERT_PEM_HEADER,
            ),
        ] {
            let mut headers = HeaderMap::new();
            let name = HeaderName::from_static(hdr_name);
            headers.append(name.clone(), HeaderValue::from_static("first"));
            headers.append(name, HeaderValue::from_static("second"));
            let err = extract_single_proxy_cert_header(&headers, trusted_ip(), &trusted, mode)
                .unwrap_err();
            assert_eq!(err.code(), common::ErrorCode::Unauthorized);
        }
    }

    #[test]
    fn decode_proxy_leaf_pem_supports_alb_url_encoded_base64_and_raw_pem() {
        let sample_pem =
            "-----BEGIN CERTIFICATE-----\nMIIBIjANBgkqhkiG+w0BAQEFAA==\n-----END CERTIFICATE-----";
        let alb_encoded = pct_encode_all(sample_pem);
        assert!(alb_encoded.starts_with("%2D%2D%2D%2D%2DBEGIN%20CERTIFICATE%2D%2D%2D%2D%2D"));
        assert_eq!(decode_proxy_leaf_pem(&alb_encoded).unwrap(), sample_pem);

        let b64 = B64.encode(sample_pem.as_bytes());
        assert_eq!(decode_proxy_leaf_pem(&b64).unwrap(), sample_pem);

        assert_eq!(decode_proxy_leaf_pem(sample_pem).unwrap(), sample_pem);

        assert!(decode_proxy_leaf_pem(&format!("{sample_pem}EXTRA")).is_err());
    }
}
