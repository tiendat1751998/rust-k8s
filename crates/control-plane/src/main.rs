//! Wave 0 control-plane binary entrypoint.

use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    tracing_subscriber::fmt().with_env_filter(filter).init();

    let (service, version) = control_plane::service_info();
    let default_ws = common::WorkspaceId::default_workspace();
    tracing::info!(
        service,
        version,
        default_workspace = %default_ws,
        "control-plane Wave 0 shell initialized"
    );

    Ok(())
}
