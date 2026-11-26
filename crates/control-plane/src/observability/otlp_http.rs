//! SSRF-pinned pure-Rust OTLP/HTTP JSON trace batch sender.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

#[cfg(not(any(test, feature = "test-support")))]
use common::ssrf::is_ssrf_blocked_ip;
#[cfg(any(test, feature = "test-support"))]
use common::ssrf::is_ssrf_blocked_ip_allowing_loopback_for_test;
use serde::Serialize;
use url::Url;

use super::otlp::FinishedSpan;

const OTLP_CONNECT_TIMEOUT: Duration = Duration::from_secs(3);
const OTLP_REQUEST_TIMEOUT: Duration = Duration::from_secs(5);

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

    let client = match build_pinned_otlp_client(endpoint).await {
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
            tracing::debug!(error = %err, "OTLP trace export request failed");
        }
    }
}

async fn build_pinned_otlp_client(endpoint: &str) -> Result<reqwest::Client, String> {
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
    let pinned = resolved
        .into_iter()
        .find(|addr| {
            #[cfg(any(test, feature = "test-support"))]
            {
                !is_ssrf_blocked_ip_allowing_loopback_for_test(addr.ip(), &[])
            }
            #[cfg(not(any(test, feature = "test-support")))]
            {
                !is_ssrf_blocked_ip(addr.ip(), &[])
            }
        })
        .ok_or_else(|| "OTLP endpoint resolved only to SSRF-blocked IPs".to_owned())?;

    reqwest::Client::builder()
        .resolve(&host, pinned)
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(OTLP_CONNECT_TIMEOUT)
        .timeout(OTLP_REQUEST_TIMEOUT)
        .build()
        .map_err(|e| format!("building OTLP HTTP client failed: {e}"))
}
