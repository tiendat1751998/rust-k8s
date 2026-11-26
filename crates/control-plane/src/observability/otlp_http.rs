//! SSRF-pinned pure-Rust OTLP/HTTP JSON trace batch sender.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use common::ssrf::IpCidr;
#[cfg(not(any(test, feature = "test-support")))]
use common::ssrf::is_ssrf_blocked_ip;
#[cfg(any(test, feature = "test-support"))]
use common::ssrf::is_ssrf_blocked_ip_allowing_loopback_for_test;
use serde::Serialize;
use url::Url;

use super::otlp::FinishedSpan;

const OTLP_CONNECT_TIMEOUT: Duration = Duration::from_secs(3);
const OTLP_REQUEST_TIMEOUT: Duration = Duration::from_secs(5);
const OTLP_CLIENT_CACHE_TTL: Duration = Duration::from_secs(60);

#[derive(Default)]
pub(super) struct OtlpClientCache {
    cached: Option<(reqwest::Client, Instant)>,
    pub(super) client_builds: u64,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ExportTraceRequest<'a> {
    resource_spans: [ResourceSpans<'a>; 1],
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ResourceSpans<'a> {
    resource: OtlpResource<'a>,
    scope_spans: [ScopeSpans<'a>; 1],
}

#[derive(Serialize)]
struct OtlpResource<'a> {
    attributes: [OtlpAttr<'a>; 2],
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ScopeSpans<'a> {
    scope: OtlpScope<'a>,
    spans: Vec<OtlpSpan>,
}

#[derive(Serialize)]
struct OtlpScope<'a> {
    name: &'a str,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct OtlpSpan {
    trace_id: String,
    span_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    parent_span_id: Option<String>,
    name: String,
    kind: u8,
    start_time_unix_nano: String,
    end_time_unix_nano: String,
    attributes: Vec<OwnedOtlpAttr>,
    status: OtlpStatus,
}

#[derive(Serialize)]
struct OtlpStatus {
    code: u8,
}

#[derive(Serialize)]
struct OtlpAttr<'a> {
    key: &'a str,
    value: OtlpAnyVal<'a>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct OtlpAnyVal<'a> {
    string_value: &'a str,
}

#[derive(Serialize)]
struct OwnedOtlpAttr {
    key: String,
    value: OwnedOtlpAnyVal,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct OwnedOtlpAnyVal {
    string_value: String,
}

pub(super) async fn send_batch(
    endpoint: &str,
    allow_private_cidrs: &[IpCidr],
    client_cache: &mut OtlpClientCache,
    batch: &mut Vec<FinishedSpan>,
    exported: &AtomicU64,
) {
    if batch.is_empty() {
        return;
    }
    let spans: Vec<OtlpSpan> = batch
        .drain(..)
        .map(|s| OtlpSpan {
            trace_id: s.trace_id,
            span_id: s.span_id,
            parent_span_id: s.parent_span_id,
            name: s.name,
            kind: 2,
            start_time_unix_nano: s.start_unix_nano.to_string(),
            end_time_unix_nano: s.end_unix_nano.max(s.start_unix_nano).to_string(),
            attributes: s
                .attrs
                .into_iter()
                .map(|(k, v)| OwnedOtlpAttr {
                    key: k,
                    value: OwnedOtlpAnyVal { string_value: v },
                })
                .collect(),
            status: OtlpStatus {
                code: if s.error_status { 2 } else { 1 },
            },
        })
        .collect();

    let payload = ExportTraceRequest {
        resource_spans: [ResourceSpans {
            resource: OtlpResource {
                attributes: [
                    OtlpAttr {
                        key: "service.name",
                        value: OtlpAnyVal {
                            string_value: "control-plane",
                        },
                    },
                    OtlpAttr {
                        key: "service.version",
                        value: OtlpAnyVal {
                            string_value: env!("CARGO_PKG_VERSION"),
                        },
                    },
                ],
            },
            scope_spans: [ScopeSpans {
                scope: OtlpScope {
                    name: "k8sagents.control_plane",
                },
                spans,
            }],
        }],
    };

    let client = match get_or_build_otlp_client(endpoint, allow_private_cidrs, client_cache).await {
        Ok(c) => c,
        Err(err) => {
            tracing::debug!(error = %err, "OTLP SSRF/DNS check blocked batch export");
            return;
        }
    };
    match client
        .post(endpoint)
        .header("content-type", "application/json")
        .json(&payload)
        .send()
        .await
    {
        Ok(resp) if resp.status().is_success() => {
            exported.fetch_add(1, Ordering::Relaxed);
        }
        Ok(resp) => {
            tracing::debug!(status = %resp.status(), "OTLP trace export returned non-2xx");
        }
        Err(err) => {
            client_cache.cached = None;
            tracing::debug!(error = %err, "OTLP trace export request failed");
        }
    }
}

async fn get_or_build_otlp_client(
    endpoint: &str,
    allow_private_cidrs: &[IpCidr],
    cache: &mut OtlpClientCache,
) -> Result<reqwest::Client, String> {
    if let Some((ref client, expires_at)) = cache.cached
        && Instant::now() < expires_at
    {
        return Ok(client.clone());
    }
    let client = build_pinned_otlp_client(endpoint, allow_private_cidrs).await?;
    cache.client_builds = cache.client_builds.saturating_add(1);
    cache.cached = Some((client.clone(), Instant::now() + OTLP_CLIENT_CACHE_TTL));
    Ok(client)
}

async fn build_pinned_otlp_client(
    endpoint: &str,
    allow_private_cidrs: &[IpCidr],
) -> Result<reqwest::Client, String> {
    let parsed = Url::parse(endpoint).map_err(|e| format!("invalid OTLP URL: {e}"))?;
    let host = parsed
        .host_str()
        .ok_or_else(|| "OTLP URL missing host".to_owned())?
        .trim_matches(|c| c == '[' || c == ']')
        .to_owned();
    let port = parsed
        .port_or_known_default()
        .ok_or_else(|| "OTLP URL missing port".to_owned())?;
    let resolved: Vec<SocketAddr> = tokio::net::lookup_host((host.as_str(), port))
        .await
        .map_err(|e| format!("DNS lookup failed: {e}"))?
        .collect();
    if resolved.is_empty() {
        return Err("OTLP endpoint resolved zero addresses".to_owned());
    }
    for addr in &resolved {
        #[cfg(any(test, feature = "test-support"))]
        let blocked = is_ssrf_blocked_ip_allowing_loopback_for_test(addr.ip(), allow_private_cidrs);
        #[cfg(not(any(test, feature = "test-support")))]
        let blocked = is_ssrf_blocked_ip(addr.ip(), allow_private_cidrs);
        if blocked {
            return Err(format!(
                "OTLP endpoint DNS resolution hit SSRF-blocked IP {}",
                addr.ip()
            ));
        }
    }

    reqwest::Client::builder()
        .resolve_to_addrs(&host, &resolved)
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(OTLP_CONNECT_TIMEOUT)
        .timeout(OTLP_REQUEST_TIMEOUT)
        .build()
        .map_err(|e| format!("building OTLP HTTP client failed: {e}"))
}
