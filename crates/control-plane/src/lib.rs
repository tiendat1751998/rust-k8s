//! Wave 0 control-plane library shell.

pub use common;

/// Returns the service metadata string used during bootstrap diagnostics.
pub fn service_info() -> (&'static str, &'static str) {
    ("control-plane", env!("CARGO_PKG_VERSION"))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn links_common_default_workspace() {
        let (service, _version) = service_info();
        assert_eq!(service, "control-plane");
        assert_eq!(
            common::WorkspaceId::default_workspace().to_string(),
            "00000000-0000-0000-0000-000000000001"
        );
    }
}
