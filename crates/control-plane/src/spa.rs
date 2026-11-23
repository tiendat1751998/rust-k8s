//! Embedded Vue 3 SPA asset server and strict HTTP fallback routing parity.

use std::borrow::Cow;

use axum::body::Body;
use axum::http::{HeaderValue, Method, StatusCode, Uri, header};
use axum::response::{IntoResponse, Response};
use common::ErrorCode;
use rust_embed::{EmbeddedFile, RustEmbed};

use crate::error::AppError;

const INDEX_HTML: &str = "index.html";
const CACHE_IMMUTABLE: &str = "public, max-age=31536000, immutable";
const CACHE_NO_CACHE: &str = "no-cache";
const CACHE_NO_STORE: &str = "no-store";
const STATIC_EXTENSIONS: &str = "js|mjs|cjs|css|map|woff|woff2|ttf|otf|eot|png|jpg|jpeg|gif|webp|svg|ico|wasm|json|txt|xml|webmanifest|html";

#[derive(RustEmbed)]
#[folder = "../../frontend-vue/dist"]
struct UiAssets;

/// Axum fallback handler serving embedded Vite assets, SPA routes, and strict 404 boundaries.
pub async fn spa_fallback(method: Method, uri: Uri) -> Response {
    serve_with_lookup(&method, uri.path(), UiAssets::get)
}

fn serve_with_lookup(
    method: &Method,
    raw_path: &str,
    lookup: fn(&str) -> Option<EmbeddedFile>,
) -> Response {
    if raw_path == "/api" || raw_path.starts_with("/api/") {
        return not_found_json(method, "API route not found");
    }
    if raw_path == "/ws" || raw_path.starts_with("/ws/") {
        return not_found_json(method, "WebSocket route not found");
    }
    if matches!(raw_path, "/healthz" | "/readyz" | "/metrics")
        || (*method != Method::GET && *method != Method::HEAD)
    {
        return not_found_json(method, "route not found");
    }

    let Some(rel_path) = normalize_rel_path(raw_path) else {
        return not_found_asset(method);
    };
    if rel_path == "assets" || rel_path.starts_with("assets/") {
        return match lookup(rel_path) {
            Some(file) => file_response(method, &file, CACHE_IMMUTABLE),
            None => not_found_asset(method),
        };
    }
    if rel_path.is_empty() || rel_path == INDEX_HTML {
        return serve_index_html(method, lookup);
    }
    if let Some(file) = lookup(rel_path) {
        return file_response(method, &file, CACHE_NO_CACHE);
    }
    if has_static_file_extension(rel_path) {
        return not_found_asset(method);
    }
    serve_index_html(method, lookup)
}

fn serve_index_html(method: &Method, lookup: fn(&str) -> Option<EmbeddedFile>) -> Response {
    match lookup(INDEX_HTML) {
        Some(file) => bytes_response(
            method,
            StatusCode::OK,
            "text/html; charset=utf-8",
            CACHE_NO_CACHE,
            file.data,
        ),
        None => not_found_asset(method),
    }
}

fn file_response(method: &Method, file: &EmbeddedFile, cache_control: &'static str) -> Response {
    let mime = file.metadata.mimetype();
    let content_type = if mime == "text/html" {
        "text/html; charset=utf-8"
    } else {
        mime
    };
    bytes_response(
        method,
        StatusCode::OK,
        content_type,
        cache_control,
        file.data.clone(),
    )
}

fn not_found_asset(method: &Method) -> Response {
    bytes_response(
        method,
        StatusCode::NOT_FOUND,
        "text/plain; charset=utf-8",
        CACHE_NO_STORE,
        Cow::Borrowed(b"not found"),
    )
}

fn bytes_response(
    method: &Method,
    status: StatusCode,
    content_type: &str,
    cache_control: &'static str,
    data: Cow<'static, [u8]>,
) -> Response {
    let len = data.len();
    let body = if *method == Method::HEAD {
        Body::empty()
    } else {
        Body::from(data)
    };
    let mut resp = Response::new(body);
    *resp.status_mut() = status;
    let ct_val = HeaderValue::from_str(content_type)
        .unwrap_or_else(|_| HeaderValue::from_static("application/octet-stream"));
    resp.headers_mut().insert(header::CONTENT_TYPE, ct_val);
    resp.headers_mut().insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static(cache_control),
    );
    if let Ok(len_val) = HeaderValue::from_str(&len.to_string()) {
        resp.headers_mut().insert(header::CONTENT_LENGTH, len_val);
    }
    resp
}

fn not_found_json(method: &Method, message: &str) -> Response {
    let mut resp = AppError::new(ErrorCode::NotFound, message).into_response();
    resp.headers_mut().insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static(CACHE_NO_STORE),
    );
    if *method == Method::HEAD {
        *resp.body_mut() = Body::empty();
    }
    resp
}

fn normalize_rel_path(raw_path: &str) -> Option<&str> {
    let blocked = raw_path.contains('\0')
        || raw_path.contains('\\')
        || raw_path.contains("..")
        || ["%00", "%2e", "%2f", "%5c"]
            .iter()
            .any(|needle| contains_ascii_ci(raw_path, needle));
    (!blocked).then(|| raw_path.trim_start_matches('/'))
}

fn contains_ascii_ci(haystack: &str, needle_lower: &str) -> bool {
    let needle = needle_lower.as_bytes();
    haystack
        .as_bytes()
        .windows(needle.len())
        .any(|window| window.eq_ignore_ascii_case(needle))
}

fn has_static_file_extension(rel_path: &str) -> bool {
    let last_segment = rel_path.rsplit('/').next().unwrap_or(rel_path);
    let Some((_, ext)) = last_segment.rsplit_once('.') else {
        return false;
    };
    STATIC_EXTENSIONS
        .split('|')
        .any(|candidate| ext.eq_ignore_ascii_case(candidate))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use rust_embed::Metadata;

    fn favicon_lookup(path: &str) -> Option<EmbeddedFile> {
        (path == "favicon.svg").then(|| EmbeddedFile {
            data: Cow::Borrowed(b"<svg/>"),
            metadata: Metadata::__rust_embed_new([0; 32], None, None, "image/svg+xml"),
        })
    }

    #[test]
    fn missing_index_html_returns_clean_404_without_panicking() {
        let resp = serve_with_lookup(&Method::GET, "/hosts", |_| None);
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
        assert_eq!(
            resp.headers().get(header::CACHE_CONTROL).unwrap(),
            "no-store"
        );
    }

    #[test]
    fn static_root_file_serves_no_cache_and_accurate_mime() {
        let resp = serve_with_lookup(&Method::GET, "/favicon.svg", favicon_lookup);
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers().get(header::CONTENT_TYPE).unwrap(),
            "image/svg+xml"
        );
        assert_eq!(
            resp.headers().get(header::CACHE_CONTROL).unwrap(),
            "no-cache"
        );
    }

    #[test]
    fn reserved_probes_and_traversal_are_rejected() {
        for bad in [
            "/healthz",
            "/readyz",
            "/metrics",
            "/../etc/passwd",
            "/assets/..\\secret.js",
            "/assets/bad\0.js",
            "/assets/%2e%2e/secret.js",
            "/assets/%2Fsecret.js",
            "/assets/%5csecret.js",
            "/assets/bad%00.js",
        ] {
            let resp = serve_with_lookup(&Method::GET, bad, favicon_lookup);
            assert_eq!(resp.status(), StatusCode::NOT_FOUND, "path {bad}");
            assert_eq!(
                resp.headers().get(header::CACHE_CONTROL).unwrap(),
                "no-store"
            );
        }
    }
}
