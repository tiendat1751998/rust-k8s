#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use super::*;
use uuid::Uuid;

#[tokio::test]
async fn inspect_and_process_list_use_configured_proc_os_release_and_page_size() {
    let dir = std::env::temp_dir().join(format!("host-ops-cfg-{}", Uuid::new_v4()));
    std::fs::create_dir_all(dir.join("sys/kernel")).unwrap();
    std::fs::create_dir_all(dir.join("421")).unwrap();
    let os_release = dir.join("custom-os-release");
    std::fs::write(&os_release, "PRETTY_NAME=\"Custom Linux 9.4\"\n").unwrap();
    std::fs::write(dir.join("sys/kernel/osrelease"), "6.8.12-custom\n").unwrap();
    std::fs::write(dir.join("uptime"), "987.65 1200.00\n").unwrap();
    std::fs::write(
        dir.join("421/stat"),
        "421 (worker-proc) S 1 421 421 0 -1 0 0 0 0 0 1 2 0 0 20 0 1 0 10 1024 10 0",
    )
    .unwrap();

    let resp = inspect_host(
        "node-x".into(),
        dir.clone(),
        os_release,
        Instant::now(),
        false,
        false,
        false,
    )
    .await;
    match resp {
        AgentResponse::HostInspect(info) => {
            assert_eq!(info.os_name, "Custom Linux 9.4");
            assert_eq!(info.kernel_version, "6.8.12-custom");
            assert_eq!(info.uptime_secs, 987);
        }
        other => panic!("unexpected inspect_host response: {other:?}"),
    }

    let procs = list_host_processes(dir.clone(), 16384, 10).await;
    match procs {
        AgentResponse::ProcessesList { processes } => {
            assert_eq!(processes.len(), 1);
            assert_eq!(processes[0].pid, 421);
            assert_eq!(processes[0].rss_bytes, 10 * 16384);
        }
        other => panic!("unexpected list_host_processes response: {other:?}"),
    }

    let _ = std::fs::remove_dir_all(&dir);
}
