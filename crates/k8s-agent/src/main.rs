//! Wave 0 k8s-agent binary entrypoint (single-threaded Tokio runtime, zero inbound ports).

use tracing_subscriber::EnvFilter;

#[tokio::main(flavor = "current_thread")]
async fn main() -> anyhow::Result<()> {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    tracing_subscriber::fmt().with_env_filter(filter).init();

    tracing::info!(
        service = "k8s-agent",
        version = env!("CARGO_PKG_VERSION"),
        max_frame_bytes = common::MAX_TUNNEL_FRAME_BYTES,
        "k8s-agent Wave 0 shell initialized"
    );

    Ok(())
}
