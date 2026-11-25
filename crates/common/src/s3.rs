//! Pure S3 object URL builder shared across `common`, `k8s-agent`, and `control-plane`.

/// Formats an S3 object URL using AWS virtual-hosted style when `endpoint` is unset or blank,
/// or path-style when a custom S3-compatible `endpoint` (MinIO, Ceph, etc.) is provided.
pub fn build_s3_object_url(
    endpoint: Option<&str>,
    region: &str,
    bucket: &str,
    key: &str,
) -> String {
    let trimmed_bucket = bucket.trim().trim_matches('/');
    let trimmed_region = region.trim();
    let trimmed_key = key.trim_start_matches('/');
    let custom_endpoint = endpoint
        .map(str::trim)
        .map(|ep| ep.trim_end_matches('/'))
        .filter(|ep| !ep.is_empty());

    match custom_endpoint {
        Some(ep) if trimmed_key.is_empty() => format!("{ep}/{trimmed_bucket}"),
        Some(ep) => format!("{ep}/{trimmed_bucket}/{trimmed_key}"),
        None => format!("https://{trimmed_bucket}.s3.{trimmed_region}.amazonaws.com/{trimmed_key}"),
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
}
