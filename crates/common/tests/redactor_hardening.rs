#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use common::{InStreamRedactor, REDACTOR_TAIL_CAPACITY};

fn stream_chunks(chunks: &[&[u8]]) -> String {
    let mut r = InStreamRedactor::new();
    let mut out = Vec::new();
    for c in chunks {
        out.extend_from_slice(&r.redact_chunk(c));
        assert!(r.tail_len() <= REDACTOR_TAIL_CAPACITY);
    }
    out.extend_from_slice(&r.finish());
    String::from_utf8(out).unwrap()
}

#[test]
fn scrubs_embedded_db_urls_single_userinfo_and_midvalue_aws_github_tokens() {
    let ext = concat!(
        "DATABASE_URL=https://db-proxy.internal/prod ",
        "REDIS_URL=\"redis-cluster:6379\" ",
        "cache=redis://onlypass@redis.internal:6379 ",
        "temp=ASIAIOSFODNN7EXAMPLE ",
        "pat1=prefix:ghp_1234567890abcdef ",
        "pat2=github_pat_abc123XYZ_999 ",
        "ok=normal_text\n"
    );
    let ext_scrubbed = stream_chunks(&ext.as_bytes().chunks(8192).collect::<Vec<_>>());
    assert!(ext_scrubbed.contains("DATABASE_URL=[REDACTED]"));
    assert!(ext_scrubbed.contains("REDIS_URL=\"[REDACTED]\""));
    assert!(ext_scrubbed.contains("cache=redis://[REDACTED]@redis.internal:6379"));
    assert!(ext_scrubbed.contains("temp=[REDACTED]"));
    assert!(ext_scrubbed.contains("pat1=prefix:[REDACTED]"));
    assert!(ext_scrubbed.contains("pat2=[REDACTED]"));
    assert!(ext_scrubbed.contains("ok=normal_text"));
    assert_eq!(InStreamRedactor::redact_str(&ext_scrubbed), ext_scrubbed);
    for secret in [
        "db-proxy.internal",
        "redis-cluster",
        "onlypass",
        "ASIAIOSFODNN7EXAMPLE",
        "ghp_1234567890abcdef",
        "github_pat_abc123XYZ_999",
    ] {
        assert!(!ext_scrubbed.contains(secret), "leaked {secret}");
    }

    assert_eq!(
        stream_chunks(&[
            b"DATABASE_",
            b"URL=s3cr3t ",
            b"redis://pw",
            b"_part@cache ",
            b"github_pat",
            b"_split_tok\n"
        ]),
        "DATABASE_URL=[REDACTED] redis://[REDACTED]@cache [REDACTED]\n"
    );
}
