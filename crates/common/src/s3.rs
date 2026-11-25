//! Pure S3 object URL builder, strict S3 URI validator, and AWS SigV4 encoder shared across crates.

/// Percent-encodes a single S3 path segment or query token per AWS SigV4 rules (`A-Za-z0-9-_.~` unencoded).
pub fn aws_pct_encode(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for &b in raw.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// Validates an S3 object key (rejecting `\`, `.`, `..`, `?`, `#`, `@`, and control chars).
pub fn validate_s3_key(raw_key: &str, require_non_empty: bool) -> Result<String, &'static str> {
    if raw_key.contains('\\')
        || raw_key.contains('?')
        || raw_key.contains('#')
        || raw_key.contains('@')
        || raw_key.contains('\0')
        || raw_key.chars().any(char::is_control)
    {
        return Err("S3 key contains forbidden characters");
    }
    let clean_key = raw_key.trim_matches('/');
    if clean_key.split('/').any(|seg| seg == "." || seg == "..")
        || (require_non_empty && clean_key.is_empty())
    {
        return Err("S3 URI object key is empty or contains '.'/'..' traversal segments");
    }
    Ok(clean_key.to_owned())
}

/// Strictly parses `s3://bucket[/key]`, rejecting invalid bucket names, traversal, `\`, query, fragment, and control chars.
pub fn parse_s3_uri_parts(raw: &str, require_key: bool) -> Result<(String, String), &'static str> {
    let trimmed = raw.trim();
    let rest = trimmed
        .strip_prefix("s3://")
        .ok_or("S3 URI must start with s3://")?;
    if rest.contains('@')
        || rest.contains('?')
        || rest.contains('#')
        || rest.contains(':')
        || rest.contains('\\')
        || rest.contains('\0')
        || rest.chars().any(char::is_control)
    {
        return Err(
            "S3 URI contains forbidden query, fragment, port, userinfo, backslash, or control bytes",
        );
    }
    let (bucket, raw_key) = rest.split_once('/').unwrap_or((rest, ""));
    let b = bucket.as_bytes();
    let valid_bucket = (3..=63).contains(&b.len())
        && !bucket.contains("..")
        && b.first()
            .is_some_and(|c| matches!(c, b'a'..=b'z' | b'0'..=b'9'))
        && b.last()
            .is_some_and(|c| matches!(c, b'a'..=b'z' | b'0'..=b'9'))
        && b.iter()
            .all(|c| matches!(c, b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.'));
    if !valid_bucket {
        return Err("S3 bucket name is invalid");
    }
    let clean_key = validate_s3_key(raw_key, require_key)?;
    Ok((bucket.to_owned(), clean_key))
}

/// Formats an S3 object URL using AWS virtual-hosted style when `endpoint` is unset or blank,
/// or path-style when a custom S3-compatible `endpoint` is provided, encoding each key segment per SigV4.
pub fn build_s3_object_url(
    endpoint: Option<&str>,
    region: &str,
    bucket: &str,
    key: &str,
) -> String {
    let trimmed_bucket = bucket.trim().trim_matches('/');
    let trimmed_region = region.trim();
    let encoded_key: String = key
        .split('/')
        .filter(|s| !s.is_empty())
        .map(aws_pct_encode)
        .collect::<Vec<_>>()
        .join("/");
    let custom_endpoint = endpoint
        .map(str::trim)
        .map(|ep| ep.trim_end_matches('/'))
        .filter(|ep| !ep.is_empty());

    match custom_endpoint {
        Some(ep) if encoded_key.is_empty() => format!("{ep}/{trimmed_bucket}"),
        Some(ep) => format!("{ep}/{trimmed_bucket}/{encoded_key}"),
        None => format!("https://{trimmed_bucket}.s3.{trimmed_region}.amazonaws.com/{encoded_key}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_aws_virtual_hosted_urls_when_endpoint_is_absent_or_blank() {
        assert_eq!(
            build_s3_object_url(None, "us-east-1", "worm-bucket", "nightly/run-1.k8sbk"),
            "https://worm-bucket.s3.us-east-1.amazonaws.com/nightly/run-1.k8sbk"
        );
        assert_eq!(
            build_s3_object_url(Some(""), "eu-west-1", "worm-bucket", "/leading/slash.k8sbk"),
            "https://worm-bucket.s3.eu-west-1.amazonaws.com/leading/slash.k8sbk"
        );
        assert_eq!(
            build_s3_object_url(Some("   "), "ap-southeast-1", "worm-bucket", "///"),
            "https://worm-bucket.s3.ap-southeast-1.amazonaws.com/"
        );
        assert_eq!(
            build_s3_object_url(None, "us-east-1", "worm-bucket", "nightly/backup+(1).enc"),
            "https://worm-bucket.s3.us-east-1.amazonaws.com/nightly/backup%2B%281%29.enc"
        );
    }

    #[test]
    fn builds_custom_path_style_urls_and_normalizes_slashes() {
        assert_eq!(
            build_s3_object_url(
                Some("https://minio.internal:9000"),
                "us-east-1",
                "worm-bucket",
                "nightly/run-1.k8sbk"
            ),
            "https://minio.internal:9000/worm-bucket/nightly/run-1.k8sbk"
        );
        assert_eq!(
            build_s3_object_url(
                Some("  https://ceph.internal/rgw///  "),
                "us-east-1",
                "worm-bucket",
                "///nested/run.k8sbk"
            ),
            "https://ceph.internal/rgw/worm-bucket/nested/run.k8sbk"
        );
        assert_eq!(
            build_s3_object_url(
                Some("https://minio.internal:9000/"),
                "us-east-1",
                "worm-bucket",
                ""
            ),
            "https://minio.internal:9000/worm-bucket"
        );
        assert_eq!(
            build_s3_object_url(
                Some("https://minio.internal:9000/"),
                "us-east-1",
                "worm-bucket",
                "///"
            ),
            "https://minio.internal:9000/worm-bucket"
        );
    }

    #[test]
    fn rejects_backslash_traversal_dot_segments_and_reserved_chars() {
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
}
