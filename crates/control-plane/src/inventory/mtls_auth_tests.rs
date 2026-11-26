//! Unit tests for fail-closed mTLS proxy header extraction and leaf PEM decoding.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::net::{IpAddr, Ipv4Addr};

use axum::http::{HeaderMap, HeaderName, HeaderValue};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;

use super::{
    X_AMZN_MTLS_CLIENTCERT_HEADER, X_AMZN_MTLS_CLIENTCERT_LEAF_HEADER, X_CLIENT_CERT_PEM_HEADER,
    decode_proxy_leaf_pem, extract_single_proxy_cert_header,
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

    // AmznLeaf reads only x-amzn-mtls-clientcert-leaf; forged x-client-cert-pem is ignored.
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

    // AmznPassthrough reads only x-amzn-mtls-clientcert; forged x-client-cert-pem is ignored.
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

    // CustomPem reads only x-client-cert-pem; x-amzn-mtls-* headers are ignored.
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
        let err =
            extract_single_proxy_cert_header(&headers, trusted_ip(), &trusted, mode).unwrap_err();
        assert_eq!(err.code(), common::ErrorCode::Unauthorized);
    }
}

#[test]
fn decode_proxy_leaf_pem_supports_alb_url_encoded_base64_and_raw_pem() {
    let sample_pem =
        "-----BEGIN CERTIFICATE-----\nMIIBIjANBgkqhkiG+w0BAQEFAA==\n-----END CERTIFICATE-----";
    // Full RFC3986 percent encoding (%2D%2D... as emitted by AWS ALB X-Amzn-Mtls-Clientcert-Leaf)
    let alb_encoded = pct_encode_all(sample_pem);
    assert!(alb_encoded.starts_with("%2D%2D%2D%2D%2DBEGIN%20CERTIFICATE%2D%2D%2D%2D%2D"));
    assert_eq!(decode_proxy_leaf_pem(&alb_encoded).unwrap(), sample_pem);

    // Base64-encoded PEM
    let b64 = B64.encode(sample_pem.as_bytes());
    assert_eq!(decode_proxy_leaf_pem(&b64).unwrap(), sample_pem);

    // Raw PEM
    assert_eq!(decode_proxy_leaf_pem(sample_pem).unwrap(), sample_pem);

    // Trailing data rejected
    assert!(decode_proxy_leaf_pem(&format!("{sample_pem}EXTRA")).is_err());
}
