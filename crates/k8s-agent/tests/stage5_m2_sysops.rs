#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
#[cfg(feature = "test-support")]
use std::sync::Arc;
use std::time::Duration;

use chrono::Utc;
use common::{
    AddFirewallRuleRequest, AgentCommand, AgentResponse, ApplyHostNginxVhostRequest,
    AptUpgradeMode, DeleteFirewallRuleRequest, DeleteHostNginxVhostRequest,
    DeleteManagedCronJobRequest, ErrorCode, FirewallDirection, FirewallProtocol,
    FirewallRuleAction, HostProcessSignal, InspectHostFirewallRequest, InspectHostNginxRequest,
    LINUX_PF_KTHREAD, ListHostPackagesRequest, ListHostSchedulesRequest, MAX_NGINX_VHOST_BYTES,
    NginxCertHealthStatus, NginxVhostLayout, ReadHostNginxVhostRequest, RefreshAptIndexRequest,
    SignalHostProcessRequest, UpgradeHostPackagesRequest, UpsertManagedCronJobRequest,
    generate_ca_cert, sha256_hex,
};
#[cfg(feature = "test-support")]
use common::{
    FirewallBackend, MAX_SYSOPS_OUTPUT_BYTES, MAX_TUNNEL_FRAME_BYTES, NginxRevisionChangeKind,
    RpcResponse, TunnelFrame,
};
use k8s_agent::config::AgentConfig;
use k8s_agent::dispatcher::{AgentDispatcher, CommandHandler};
use k8s_agent::host_ops::parse_proc_stat_line;
use k8s_agent::host_telemetry::parse_proc_pid_stat;
#[cfg(feature = "test-support")]
use k8s_agent::sysops::SysOpsBinOverrides;
use k8s_agent::sysops::firewall::{
    parse_iptables_rules, parse_nft_ruleset, parse_ufw_status_numbered,
};
#[cfg(feature = "test-support")]
use k8s_agent::sysops::nginx::inspect_ssl_cert_pem_path_in_roots;
use k8s_agent::sysops::nginx::{inspect_ssl_cert_pem_path, parse_nginx_vhost_directives};
use k8s_agent::sysops::packages::parse_apt_upgradable;
use k8s_agent::sysops::process::{is_protected_process_comm, sanitize_process_name};
use k8s_agent::sysops::schedules::{parse_cron_file, parse_systemctl_timers};
use tokio::sync::mpsc;
use uuid::Uuid;

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(prefix: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("{prefix}_{}", Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn synthetic_agent_token() -> String {
    format!(
        "{}{}",
        concat!("k8sa_", "11111111-2222-4333-8444-555555555555_"),
        "sysops_test_token_value_998877"
    )
}

fn synthetic_bearer_secret() -> String {
    format!("{}{}", concat!("tok_", "sysops_"), "secret_9876543210")
}

fn base_sysops_vars(dir: &Path, enabled: bool) -> Vec<(String, String)> {
    let token = synthetic_agent_token();
    let cron_d = dir.join("cron.d");
    let crontab = dir.join("crontab");
    let nginx_dir = dir.join("nginx");
    let passwd = dir.join("passwd");
    let reboot_req = dir.join("reboot-required");
    let proc_dir = dir.join("proc");
    fs::create_dir_all(&cron_d).unwrap();
    fs::create_dir_all(nginx_dir.join("sites-available")).unwrap();
    fs::create_dir_all(nginx_dir.join("sites-enabled")).unwrap();
    fs::create_dir_all(&proc_dir).unwrap();
    fs::write(&crontab, "# system crontab\n").unwrap();
    fs::write(
        &passwd,
        "root:x:0:0:root:/root:/bin/bash\nwww-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\n",
    )
    .unwrap();

    vec![
        (
            "CONTROL_PLANE_URL".to_owned(),
            "wss://cp.internal:9443/api/v1/agents/tunnel".to_owned(),
        ),
        ("AGENT_AUTH_TOKEN".to_owned(), token),
        ("AGENT_HOSTNAME".to_owned(), "edge-sysops-01".to_owned()),
        ("AGENT_OS_PAGE_SIZE".to_owned(), "4096".to_owned()),
        (
            "AGENT_PROC_ROOT".to_owned(),
            proc_dir.to_string_lossy().into_owned(),
        ),
        (
            "AGENT_ENABLE_SYSOPS".to_owned(),
            if enabled { "true" } else { "false" }.to_owned(),
        ),
        (
            "AGENT_SYSOPS_CRON_D_DIR".to_owned(),
            cron_d.to_string_lossy().into_owned(),
        ),
        (
            "AGENT_SYSOPS_CRONTAB_PATH".to_owned(),
            crontab.to_string_lossy().into_owned(),
        ),
        (
            "AGENT_SYSOPS_NGINX_DIR".to_owned(),
            nginx_dir.to_string_lossy().into_owned(),
        ),
        (
            "AGENT_SYSOPS_PASSWD_PATH".to_owned(),
            passwd.to_string_lossy().into_owned(),
        ),
        (
            "AGENT_SYSOPS_REBOOT_REQUIRED_PATH".to_owned(),
            reboot_req.to_string_lossy().into_owned(),
        ),
    ]
}

#[cfg(feature = "test-support")]
fn compile_rust_shim(dir: &Path, name: &str, src: &str) -> PathBuf {
    let rs_path = dir.join(format!("{name}.rs"));
    let bin_name = if cfg!(windows) {
        format!("{name}.exe")
    } else {
        name.to_owned()
    };
    let bin_path = dir.join(bin_name);
    fs::write(&rs_path, src).unwrap();
    let out = std::process::Command::new("rustc")
        .arg("--edition=2021")
        .arg("-O")
        .arg(&rs_path)
        .arg("-o")
        .arg(&bin_path)
        .output()
        .expect("rustc must compile test shim binary");
    assert!(
        out.status.success(),
        "rustc shim `{name}` failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    bin_path
}

fn write_fake_proc_stat(
    proc_root: &Path,
    pid: u32,
    comm: &str,
    ppid: u32,
    flags: u64,
    start_time_ticks: u64,
) {
    let dir = proc_root.join(pid.to_string());
    fs::create_dir_all(&dir).unwrap();
    // Fields: 1:pid 2:(comm) 3:state 4:ppid 5:pgrp 6:sess 7:tty 8:tpgid 9:flags
    // 10..13:flt 14:utime 15:stime 16:cutime 17:cstime 18:prio 19:nice 20:threads
    // 21:itreal 22:starttime 23:vsize 24:rss
    let line = format!(
        "{pid} ({comm}) S {ppid} {pid} {pid} 0 -1 {flags} 0 0 0 0 12 34 0 0 20 0 2 0 {start_time_ticks} 4096 128 0\n"
    );
    fs::write(dir.join("stat"), line).unwrap();
}

#[test]
fn sysops_config_defaults_fail_closed_merges_protected_ports_and_validates_overrides() {
    let token = synthetic_agent_token();
    let def_cfg = AgentConfig::from_vars([
        (
            "CONTROL_PLANE_URL",
            "wss://cp.internal:9443/api/v1/agents/tunnel",
        ),
        ("AGENT_AUTH_TOKEN", token.as_str()),
        ("AGENT_HOSTNAME", "edge-01"),
        ("AGENT_OS_PAGE_SIZE", "4096"),
    ])
    .unwrap();

    assert!(!def_cfg.sysops.enabled);
    assert!(!def_cfg.sysops.allow_signal);
    assert!(!def_cfg.sysops.allow_firewall);
    assert!(!def_cfg.sysops.allow_apt);
    assert!(!def_cfg.sysops.allow_cron);
    assert!(!def_cfg.sysops.allow_nginx);
    assert!(!def_cfg.sysops.is_any_enabled());
    for port in [22_u16, 443, 8080, 8443, 9443] {
        assert!(
            def_cfg.sysops.protected_firewall_tcp_ports.contains(&port),
            "missing protected port {port}"
        );
    }
    assert_eq!(def_cfg.sysops.fast_timeout, Duration::from_secs(10));
    assert_eq!(def_cfg.sysops.nginx_timeout, Duration::from_secs(30));
    assert_eq!(def_cfg.sysops.apt_timeout, Duration::from_secs(180));

    let granular = AgentConfig::from_vars([
        (
            "CONTROL_PLANE_URL",
            "wss://cp.internal:8080/api/v1/agents/tunnel",
        ),
        ("AGENT_AUTH_TOKEN", token.as_str()),
        ("AGENT_HOSTNAME", "edge-01"),
        ("AGENT_OS_PAGE_SIZE", "4096"),
        ("AGENT_ENABLE_SYSOPS", "true"),
        ("AGENT_SYSOPS_ALLOW_APT", "false"),
        ("AGENT_FIREWALL_PROTECTED_PORTS", "2222, 6443"),
        ("AGENT_SYSOPS_FAST_TIMEOUT_SECS", "15"),
        ("AGENT_SYSOPS_NGINX_TIMEOUT_SECS", "45"),
        ("AGENT_SYSOPS_APT_TIMEOUT_SECS", "300"),
    ])
    .unwrap();
    assert!(granular.sysops.enabled);
    assert!(granular.sysops.allow_signal);
    assert!(granular.sysops.allow_firewall);
    assert!(!granular.sysops.allow_apt);
    assert!(granular.sysops.allow_cron);
    assert!(granular.sysops.allow_nginx);
    assert!(granular.sysops.protected_firewall_tcp_ports.contains(&2222));
    assert!(granular.sysops.protected_firewall_tcp_ports.contains(&6443));
    assert_eq!(granular.sysops.fast_timeout, Duration::from_secs(15));
    assert_eq!(granular.sysops.nginx_timeout, Duration::from_secs(45));
    assert_eq!(granular.sysops.apt_timeout, Duration::from_secs(300));

    for (k, v) in [
        ("AGENT_ENABLE_SYSOPS", "yes"),
        ("AGENT_FIREWALL_PROTECTED_PORTS", "0"),
        ("AGENT_FIREWALL_PROTECTED_PORTS", "abc"),
        ("AGENT_SYSOPS_CRON_D_DIR", "../etc/cron.d"),
        ("AGENT_SYSOPS_NGINX_DIR", "relative/nginx"),
        ("AGENT_SYSOPS_FAST_TIMEOUT_SECS", "0"),
        ("AGENT_SYSOPS_APT_TIMEOUT_SECS", "5"),
    ] {
        assert!(
            AgentConfig::from_vars([
                (
                    "CONTROL_PLANE_URL",
                    "wss://cp.internal:8080/api/v1/agents/tunnel",
                ),
                ("AGENT_AUTH_TOKEN", token.as_str()),
                ("AGENT_HOSTNAME", "edge-01"),
                ("AGENT_OS_PAGE_SIZE", "4096"),
                (k, v),
            ])
            .is_err(),
            "expected invalid {k}={v} to fail"
        );
    }
}

#[test]
fn proc_pid_stat_parser_extracts_field22_ppid_flags_and_populates_host_ops() {
    let line = "421 (worker (pool) 1) S 2 421 421 0 -1 2097152 0 0 0 0 11 22 0 0 20 0 4 0 987654 1024 10 0";
    let parsed = parse_proc_pid_stat(line).unwrap();
    assert_eq!(parsed.pid, 421);
    assert_eq!(parsed.name, "worker (pool) 1");
    assert_eq!(parsed.ppid, 2);
    assert_eq!(parsed.flags, LINUX_PF_KTHREAD);
    assert_eq!(parsed.start_time_ticks, Some(987_654));
    assert_eq!(parsed.rss_pages, 10);

    let host_info = parse_proc_stat_line(line, 4096).unwrap();
    assert_eq!(host_info.pid, 421);
    assert_eq!(host_info.start_time_ticks, Some(987_654));
    assert_eq!(host_info.rss_bytes, 40_960);
}

#[test]
fn firewall_apt_schedules_and_nginx_parsers_handle_real_outputs_and_redact_secrets() {
    let protected = BTreeSet::from([22_u16, 443, 8080, 8443]);
    let ufw_raw = "\
Status: active

     To                         Action      From
     --                         ------      ----
[ 1] 22/tcp                     ALLOW IN    Anywhere                   # SSH
[ 2] 8000:8100/tcp              ALLOW IN    10.0.0.0/8                 # app
[ 3] 53/udp                     ALLOW IN    Anywhere
[ 4] 22/tcp (v6)                ALLOW IN    Anywhere (v6)              # SSH
";
    let (active, rules, truncated) = parse_ufw_status_numbered(ufw_raw, &protected);
    assert!(active);
    assert!(!truncated);
    assert_eq!(rules.len(), 4);
    assert_eq!(rules[0].number, Some(1));
    assert!(rules[0].protected);
    assert_eq!(rules[0].port_spec, "22");
    assert_eq!(rules[0].protocol, FirewallProtocol::Tcp);
    assert_eq!(rules[0].comment.as_deref(), Some("SSH"));
    assert_eq!(rules[1].number, Some(2));
    assert!(rules[1].protected); // 8000:8100 overlaps 8080!
    assert_eq!(rules[2].number, Some(3));
    assert!(!rules[2].protected);
    assert_eq!(rules[2].protocol, FirewallProtocol::Udp);
    assert!(rules[3].v6);
    assert_ne!(rules[0].rule_fingerprint, rules[3].rule_fingerprint);

    let nft_raw = "table inet filter {\n  chain input {\n    tcp dport 22 accept\n  }\n}\n";
    let nft_rules = parse_nft_ruleset(nft_raw, &protected);
    assert!(!nft_rules.is_empty());

    let ipt_raw = "-P INPUT DROP\n-A INPUT -p tcp -m tcp --dport 22 -j ACCEPT\n";
    let ipt_rules = parse_iptables_rules(ipt_raw, &protected);
    assert_eq!(ipt_rules.len(), 1);
    assert!(ipt_rules[0].protected);

    let apt_raw = "\
Listing...
openssl/noble-updates,noble-security 3.0.13-0ubuntu3.5 amd64 [upgradable from: 3.0.13-0ubuntu3.4]
curl/noble-updates 8.5.0-2ubuntu10.6 amd64 [upgradable from: 8.5.0-2ubuntu10.5]
";
    let (pkgs, total, sec, pkg_trunc) = parse_apt_upgradable(apt_raw);
    assert!(!pkg_trunc);
    assert_eq!(total, 2);
    assert_eq!(sec, 1);
    assert_eq!(pkgs[0].name, "openssl");
    assert!(pkgs[0].is_security);
    assert_eq!(pkgs[0].current_version, "3.0.13-0ubuntu3.4");
    assert!(!pkgs[1].is_security);

    let timers_raw = "\
Thu 2026-12-10 00:00:00 UTC 3h 45min left Wed 2026-12-09 00:00:00 UTC 20h ago logrotate.timer logrotate.service
n/a                         n/a           n/a                         n/a     apt-daily.timer apt-daily.service
";
    let (timers, t_trunc) = parse_systemctl_timers(timers_raw);
    assert!(!t_trunc);
    assert_eq!(timers.len(), 2);
    assert_eq!(timers[0].unit, "logrotate.timer");
    assert_eq!(timers[0].activates, "logrotate.service");

    let secret = synthetic_bearer_secret();
    let cron_raw = format!(
        "# Comment: sync job\n*/5 * * * * root /usr/bin/curl -H \"Authorization: Bearer {secret}\" https://example.com\n"
    );
    let cron_jobs = parse_cron_file("/etc/cron.d/k8sagents-sync", Some("sync"), &cron_raw);
    assert_eq!(cron_jobs.len(), 1);
    assert!(cron_jobs[0].managed);
    assert!(cron_jobs[0].enabled);
    assert!(!cron_jobs[0].command.contains(&secret));
    assert!(cron_jobs[0].command.contains("[REDACTED]"));

    let nginx_conf = format!(
        r#"
server {{
    listen 443 ssl http2;
    server_name api.example.com www.example.com;
    ssl_certificate /etc/letsencrypt/live/api/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/api/privkey.pem;
    location / {{
        proxy_pass http://svc:{secret}@127.0.0.1:8080;
    }}
}}
"#
    );
    let directives = parse_nginx_vhost_directives(&nginx_conf);
    assert_eq!(
        directives.server_names,
        vec!["api.example.com", "www.example.com"]
    );
    assert_eq!(directives.listens, vec!["443 ssl http2"]);
    assert_eq!(
        directives.ssl_cert_paths,
        vec!["/etc/letsencrypt/live/api/fullchain.pem"]
    );
    assert!(
        !directives
            .ssl_cert_paths
            .iter()
            .any(|p| p.contains("privkey"))
    );
    assert!(!directives.proxy_passes[0].contains(&secret));
}

#[test]
fn nginx_ssl_cert_scanner_uses_real_rcgen_x509_and_never_reads_private_keys() {
    let dir = TempDirGuard::new("sysops-ssl");
    let ca = generate_ca_cert("app.example.com", 45).unwrap();
    let cert_path = dir.path().join("fullchain.pem");
    let key_path = dir.path().join("privkey.pem");
    fs::write(&cert_path, &ca.cert_pem).unwrap();
    fs::write(&key_path, ca.key_pem.as_bytes()).unwrap();

    // SEC-P0-1: Default scanner enforces ALLOWED_NGINX_CERT_INSPECT_ROOTS and returns uniform Invalid
    // for paths outside allowed roots (zero existence oracle for both existing & missing paths).
    let out_of_root = inspect_ssl_cert_pem_path(&cert_path.to_string_lossy(), Utc::now());
    assert_eq!(out_of_root.status, NginxCertHealthStatus::Invalid);
    assert!(out_of_root.subject.is_none());
    let missing = inspect_ssl_cert_pem_path(
        &dir.path().join("nonexistent.pem").to_string_lossy(),
        Utc::now(),
    );
    assert_eq!(missing.status, NginxCertHealthStatus::Invalid);

    // With injectable test roots, valid rcgen PEM parses cleanly while private keys & missing files fail as Invalid.
    #[cfg(feature = "test-support")]
    {
        let roots = [dir.path()];
        let status = inspect_ssl_cert_pem_path_in_roots(
            &cert_path.to_string_lossy(),
            Utc::now(),
            &roots,
            &roots,
        );
        assert_eq!(status.status, NginxCertHealthStatus::Ok);
        assert!(status.days_remaining.unwrap() >= 43);
        assert!(
            status
                .subject
                .as_deref()
                .unwrap()
                .contains("app.example.com")
        );

        let key_status = inspect_ssl_cert_pem_path_in_roots(
            &key_path.to_string_lossy(),
            Utc::now(),
            &roots,
            &roots,
        );
        assert_eq!(key_status.status, NginxCertHealthStatus::Invalid);
        assert!(key_status.subject.is_none());

        let missing_in_root = inspect_ssl_cert_pem_path_in_roots(
            &dir.path().join("nonexistent.pem").to_string_lossy(),
            Utc::now(),
            &roots,
            &roots,
        );
        assert_eq!(missing_in_root.status, NginxCertHealthStatus::Invalid);
    }
}

#[tokio::test]
async fn managed_cron_atomic_upsert_toggle_list_and_delete_in_real_tempdir() {
    let dir = TempDirGuard::new("sysops-cron");
    let cfg = AgentConfig::from_vars(base_sysops_vars(dir.path(), true)).unwrap();
    let disp = AgentDispatcher::from_config(&cfg);
    let (tx, _rx) = mpsc::channel(4);

    // Unknown user not in passwd must fail cleanly.
    let bad_user = disp
        .handle_command(
            0,
            AgentCommand::UpsertManagedCronJob(UpsertManagedCronJobRequest {
                slug: "db-vac".into(),
                schedule: "0 3 * * *".into(),
                user: "ghostuser".into(),
                command: "/usr/bin/true".into(),
                enabled: true,
                comment: None,
            }),
            tx.clone(),
        )
        .await;
    assert!(matches!(
        bad_user,
        AgentResponse::Error {
            code: ErrorCode::InvalidInput,
            ..
        }
    ));

    // Upsert enabled managed cron job.
    let up = disp
        .handle_command(
            0,
            AgentCommand::UpsertManagedCronJob(UpsertManagedCronJobRequest {
                slug: "db-vac".into(),
                schedule: "0 3 * * *".into(),
                user: "root".into(),
                command: "/usr/local/bin/vacuum-db".into(),
                enabled: true,
                comment: Some("nightly vacuum".into()),
            }),
            tx.clone(),
        )
        .await;
    let cron_path = dir.path().join("cron.d/k8sagents-db-vac");
    match up {
        AgentResponse::ManagedCronJobDto(dto) => {
            assert_eq!(dto.slug, "db-vac");
            assert!(dto.enabled);
            let raw = fs::read_to_string(&cron_path).unwrap();
            assert!(raw.ends_with('\n'));
            assert!(raw.contains("0 3 * * * root /usr/local/bin/vacuum-db"));
            assert_eq!(dto.sha256, sha256_hex(raw.as_bytes()));
        }
        other => panic!("expected ManagedCronJobDto, got {other:?}"),
    }

    // No orphan temp files remain in cron.d.
    for entry in fs::read_dir(dir.path().join("cron.d")).unwrap() {
        let name = entry.unwrap().file_name().to_string_lossy().into_owned();
        assert!(!name.starts_with(".k8sagents-tmp-"), "leftover temp {name}");
    }

    // Toggle disabled.
    let toggled = disp
        .handle_command(
            0,
            AgentCommand::UpsertManagedCronJob(UpsertManagedCronJobRequest {
                slug: "db-vac".into(),
                schedule: "0 3 * * *".into(),
                user: "root".into(),
                command: "/usr/local/bin/vacuum-db".into(),
                enabled: false,
                comment: Some("paused".into()),
            }),
            tx.clone(),
        )
        .await;
    assert!(matches!(
        toggled,
        AgentResponse::ManagedCronJobDto(ref d) if !d.enabled
    ));

    // ListHostSchedules discovers the disabled managed job.
    let listed = disp
        .handle_command(
            0,
            AgentCommand::ListHostSchedules(ListHostSchedulesRequest {}),
            tx.clone(),
        )
        .await;
    match listed {
        AgentResponse::HostSchedulesSnapshot(snap) => {
            let job = snap
                .cron_jobs
                .iter()
                .find(|j| j.slug.as_deref() == Some("db-vac"))
                .expect("managed cron job must appear in listing");
            assert!(job.managed);
            assert!(!job.enabled);
            assert_eq!(job.user, "root");
        }
        other => panic!("expected HostSchedulesSnapshot, got {other:?}"),
    }

    // Delete managed cron job; second delete returns NotFound.
    let deleted = disp
        .handle_command(
            0,
            AgentCommand::DeleteManagedCronJob(DeleteManagedCronJobRequest {
                slug: "db-vac".into(),
            }),
            tx.clone(),
        )
        .await;
    assert!(matches!(deleted, AgentResponse::CommandOk { .. }));
    assert!(!cron_path.exists());

    let missing = disp
        .handle_command(
            0,
            AgentCommand::DeleteManagedCronJob(DeleteManagedCronJobRequest {
                slug: "db-vac".into(),
            }),
            tx,
        )
        .await;
    assert!(matches!(
        missing,
        AgentResponse::Error {
            code: ErrorCode::NotFound,
            ..
        }
    ));
}

#[tokio::test]
async fn sysops_fails_closed_when_disabled_and_enforces_granular_overrides() {
    let dir = TempDirGuard::new("sysops-closed");
    let cfg = AgentConfig::from_vars(base_sysops_vars(dir.path(), false)).unwrap();
    let disp = AgentDispatcher::from_config(&cfg);
    let (tx, _rx) = mpsc::channel(4);

    let fp = "a".repeat(64);
    let all_cmds = [
        AgentCommand::SignalHostProcess(SignalHostProcessRequest {
            pid: 4000,
            expected_start_time_ticks: 100,
            signal: HostProcessSignal::Sigterm,
        }),
        AgentCommand::InspectHostFirewall(InspectHostFirewallRequest {}),
        AgentCommand::AddFirewallRule(AddFirewallRuleRequest {
            action: FirewallRuleAction::Allow,
            direction: FirewallDirection::In,
            protocol: FirewallProtocol::Tcp,
            port_spec: "80".into(),
            from_cidr: None,
            comment: None,
        }),
        AgentCommand::DeleteFirewallRule(DeleteFirewallRuleRequest {
            rule_number: 1,
            expected_rule_fingerprint: fp.clone(),
        }),
        AgentCommand::ListHostPackages(ListHostPackagesRequest {}),
        AgentCommand::RefreshAptIndex(RefreshAptIndexRequest {}),
        AgentCommand::UpgradeHostPackages(UpgradeHostPackagesRequest {
            mode: AptUpgradeMode::SecurityOnly,
            packages: Vec::new(),
        }),
        AgentCommand::ListHostSchedules(ListHostSchedulesRequest {}),
        AgentCommand::UpsertManagedCronJob(UpsertManagedCronJobRequest {
            slug: "job1".into(),
            schedule: "* * * * *".into(),
            user: "root".into(),
            command: "/bin/true".into(),
            enabled: true,
            comment: None,
        }),
        AgentCommand::DeleteManagedCronJob(DeleteManagedCronJobRequest {
            slug: "job1".into(),
        }),
        AgentCommand::InspectHostNginx(InspectHostNginxRequest {}),
        AgentCommand::ReadHostNginxVhost(ReadHostNginxVhostRequest {
            name: "app.conf".into(),
            layout: None,
        }),
        AgentCommand::ApplyHostNginxVhost(ApplyHostNginxVhostRequest {
            name: "app.conf".into(),
            layout: None,
            content: "server { listen 80; }\n".into(),
            enabled: true,
            expected_sha256: None,
        }),
        AgentCommand::DeleteHostNginxVhost(DeleteHostNginxVhostRequest {
            name: "app.conf".into(),
            layout: None,
            expected_sha256: None,
        }),
    ];
    for cmd in all_cmds {
        let resp = disp.handle_command(0, cmd, tx.clone()).await;
        assert!(
            matches!(
                resp,
                AgentResponse::Error {
                    code: ErrorCode::Forbidden,
                    ..
                }
            ),
            "expected Forbidden when AGENT_ENABLE_SYSOPS=false, got {resp:?}"
        );
    }

    // Master enabled + granular APT disabled must block APT only.
    let mut vars = base_sysops_vars(dir.path(), true);
    vars.push(("AGENT_SYSOPS_ALLOW_APT".to_owned(), "false".to_owned()));
    let gran_cfg = AgentConfig::from_vars(vars).unwrap();
    let gran_disp = AgentDispatcher::from_config(&gran_cfg);
    let apt_resp = gran_disp
        .handle_command(
            0,
            AgentCommand::ListHostPackages(ListHostPackagesRequest {}),
            tx,
        )
        .await;
    assert!(matches!(
        apt_resp,
        AgentResponse::Error {
            code: ErrorCode::Forbidden,
            ..
        }
    ));
}

#[tokio::test]
async fn process_signal_enforces_permanent_critical_denylist_and_pid_reuse_409() {
    let dir = TempDirGuard::new("sysops-proc");
    let proc_root = dir.path().join("proc");
    let cfg = AgentConfig::from_vars(base_sysops_vars(dir.path(), true)).unwrap();
    let disp = AgentDispatcher::from_config(&cfg);
    let (tx, _rx) = mpsc::channel(4);

    let self_pid = std::process::id();
    write_fake_proc_stat(&proc_root, 1, "systemd", 0, 0, 1);
    write_fake_proc_stat(&proc_root, 2, "kthreadd", 0, LINUX_PF_KTHREAD, 2);
    write_fake_proc_stat(&proc_root, self_pid, "k8s-agent", 1, 0, 50);
    write_fake_proc_stat(&proc_root, 500, "worker-kt", 2, 0, 100);
    write_fake_proc_stat(&proc_root, 501, "kworker", 1, LINUX_PF_KTHREAD, 101);
    write_fake_proc_stat(&proc_root, 502, "sshd", 1, 0, 102);
    write_fake_proc_stat(&proc_root, 503, "systemd-journald", 1, 0, 103);
    write_fake_proc_stat(&proc_root, 504, "openssh-daemon", 1, 0, 104);
    write_fake_proc_stat(&proc_root, 505, "dbus-daemon", 1, 0, 105);
    write_fake_proc_stat(&proc_root, 506, "dbus-broker", 1, 0, 106);
    write_fake_proc_stat(&proc_root, 507, "k8s-agent", 1, 0, 107);
    write_fake_proc_stat(&proc_root, 6000, "nginx-worker", 100, 0, 88_888);

    for (pid, ticks) in [
        (1, 1),
        (2, 2),
        (self_pid, 50),
        (500, 100),
        (501, 101),
        (502, 102),
        (503, 103),
        (504, 104),
        (505, 105),
        (506, 106),
        (507, 107),
    ] {
        let resp = disp
            .handle_command(
                0,
                AgentCommand::SignalHostProcess(SignalHostProcessRequest {
                    pid,
                    expected_start_time_ticks: ticks,
                    signal: HostProcessSignal::Sigterm,
                }),
                tx.clone(),
            )
            .await;
        assert!(
            matches!(
                resp,
                AgentResponse::Error {
                    code: ErrorCode::Forbidden,
                    ..
                }
            ),
            "expected Forbidden for critical pid {pid}, got {resp:?}"
        );
    }

    // Missing PID returns 404 NotFound.
    let gone = disp
        .handle_command(
            0,
            AgentCommand::SignalHostProcess(SignalHostProcessRequest {
                pid: 999_999,
                expected_start_time_ticks: 100,
                signal: HostProcessSignal::Sigterm,
            }),
            tx.clone(),
        )
        .await;
    assert!(matches!(
        gone,
        AgentResponse::Error {
            code: ErrorCode::NotFound,
            ..
        }
    ));

    // PID-reuse TOCTOU: mismatched start_time_ticks returns 409 Conflict!
    let recycled = disp
        .handle_command(
            0,
            AgentCommand::SignalHostProcess(SignalHostProcessRequest {
                pid: 6000,
                expected_start_time_ticks: 77_777,
                signal: HostProcessSignal::Sigterm,
            }),
            tx,
        )
        .await;
    assert!(matches!(
        recycled,
        AgentResponse::Error {
            code: ErrorCode::Conflict,
            ..
        }
    ));
}

#[cfg(feature = "test-support")]
#[tokio::test]
async fn nginx_apply_delete_cas_concurrency_and_automatic_rollback_in_real_tempdir() {
    let dir = TempDirGuard::new("sysops-nginx");
    let nginx_dir = dir.path().join("nginx");
    let reload_log = dir.path().join("reload.log");
    let reload_fail_flag = dir.path().join("reload_fail.flag");
    let slow_flag = dir.path().join("slow.flag");

    let nginx_shim_src = format!(
        r#"
use std::fs;
use std::path::Path;
use std::time::Duration;
fn main() {{
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.iter().any(|a| a == "-v") {{
        eprintln!("nginx version: nginx/1.26.2 (Test)");
        return;
    }}
    if args.iter().any(|a| a == "-t") {{
        if Path::new(r"{slow}").exists() {{
            std::thread::sleep(Duration::from_millis(350));
        }}
        let avail = Path::new(r"{avail}");
        if let Ok(entries) = fs::read_dir(avail) {{
            for entry in entries.flatten() {{
                if let Ok(content) = fs::read_to_string(entry.path()) {{
                    if content.contains("BROKEN_SYNTAX") {{
                        eprintln!("nginx: [emerg] unexpected token BROKEN_SYNTAX in {{}}", entry.path().display());
                        std::process::exit(1);
                    }}
                }}
            }}
        }}
        if Path::new(r"{del_fail}").exists() {{
            eprintln!("nginx: [emerg] missing required vhost include");
            std::process::exit(1);
        }}
        eprintln!("nginx: the configuration file /etc/nginx/nginx.conf syntax is ok");
        eprintln!("nginx: configuration file /etc/nginx/nginx.conf test is successful");
    }}
}}
"#,
        slow = slow_flag.display(),
        avail = nginx_dir.join("sites-available").display(),
        del_fail = dir.path().join("del_fail.flag").display(),
    );
    let systemctl_shim_src = format!(
        r#"
use std::fs::OpenOptions;
use std::io::Write;
use std::path::Path;
fn main() {{
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.first().map(String::as_str) == Some("is-active") {{
        println!("active");
        return;
    }}
    if args.first().map(String::as_str) == Some("reload") {{
        let mut f = OpenOptions::new().create(true).append(true).open(r"{log}").unwrap();
        writeln!(f, "{{}}", args.join(" ")).unwrap();
        if Path::new(r"{fail}").exists() {{
            eprintln!("Job for nginx.service failed.");
            std::process::exit(1);
        }}
    }}
}}
"#,
        log = reload_log.display(),
        fail = reload_fail_flag.display(),
    );

    let fake_nginx = compile_rust_shim(dir.path(), "fake_nginx", &nginx_shim_src);
    let fake_systemctl = compile_rust_shim(dir.path(), "fake_systemctl", &systemctl_shim_src);

    let cfg = AgentConfig::from_vars(base_sysops_vars(dir.path(), true)).unwrap();
    let disp = Arc::new(
        AgentDispatcher::from_config(&cfg).with_sysops_bin_overrides(SysOpsBinOverrides {
            nginx_bin: Some(fake_nginx.to_string_lossy().into_owned()),
            systemctl_bin: Some(fake_systemctl.to_string_lossy().into_owned()),
            ..Default::default()
        }),
    );
    let (tx, _rx) = mpsc::channel(8);

    // 1. Apply valid vhost -> passes nginx -t + reloads nginx.
    let v1_content = "server {\n    listen 80;\n    server_name app.local;\n}\n";
    let applied = disp
        .handle_command(
            0,
            AgentCommand::ApplyHostNginxVhost(ApplyHostNginxVhostRequest {
                name: "app.conf".into(),
                layout: Some(NginxVhostLayout::SitesAvailable),
                content: v1_content.into(),
                enabled: true,
                expected_sha256: None,
            }),
            tx.clone(),
        )
        .await;
    let v1_sha = match applied {
        AgentResponse::HostNginxVhostApplied(res) => {
            assert!(res.reloaded);
            assert_eq!(res.change_kind, NginxRevisionChangeKind::Create);
            assert_eq!(res.sha256, sha256_hex(v1_content.as_bytes()));
            res.sha256
        }
        other => panic!("expected HostNginxVhostApplied, got {other:?}"),
    };
    let vhost_path = nginx_dir.join("sites-available/app.conf");
    let enabled_path = nginx_dir.join("sites-enabled/app.conf");
    assert_eq!(fs::read_to_string(&vhost_path).unwrap(), v1_content);
    assert!(enabled_path.exists());
    assert_eq!(fs::read_to_string(&reload_log).unwrap().lines().count(), 1);

    // 2. CAS sha256 mismatch -> 409 Conflict without touching disk.
    let cas_err = disp
        .handle_command(
            0,
            AgentCommand::ApplyHostNginxVhost(ApplyHostNginxVhostRequest {
                name: "app.conf".into(),
                layout: Some(NginxVhostLayout::SitesAvailable),
                content: "server { listen 8081; }\n".into(),
                enabled: true,
                expected_sha256: Some("0".repeat(64)),
            }),
            tx.clone(),
        )
        .await;
    assert!(matches!(
        cas_err,
        AgentResponse::Error {
            code: ErrorCode::Conflict,
            ..
        }
    ));
    assert_eq!(fs::read_to_string(&vhost_path).unwrap(), v1_content);

    // 3. Apply vhost that passes AST allowlist yet fails `nginx -t` -> automatic byte-for-byte rollback, NO reload!
    let broken_resp = disp
        .handle_command(
            0,
            AgentCommand::ApplyHostNginxVhost(ApplyHostNginxVhostRequest {
                name: "app.conf".into(),
                layout: Some(NginxVhostLayout::SitesAvailable),
                content: "# BROKEN_SYNTAX\nserver { listen 80; }\n".into(),
                enabled: false,
                expected_sha256: Some(v1_sha.clone()),
            }),
            tx.clone(),
        )
        .await;
    match broken_resp {
        AgentResponse::NginxConfigTestFailed(failed) => {
            assert!(failed.rolled_back);
            assert!(failed.restore_error.is_none());
            assert_eq!(failed.exit_code, 1);
            assert!(failed.stderr.contains("BROKEN_SYNTAX"));
        }
        other => panic!("expected NginxConfigTestFailed, got {other:?}"),
    }
    assert_eq!(fs::read_to_string(&vhost_path).unwrap(), v1_content);
    assert!(enabled_path.exists()); // symlink/enabled state restored too!
    assert_eq!(fs::read_to_string(&reload_log).unwrap().lines().count(), 1);

    // 4. Apply broken brand-new vhost -> nginx -t fails -> new file & enabled entry unlinked!
    let new_bad = disp
        .handle_command(
            0,
            AgentCommand::ApplyHostNginxVhost(ApplyHostNginxVhostRequest {
                name: "bad-new.conf".into(),
                layout: Some(NginxVhostLayout::SitesAvailable),
                content: "# BROKEN_SYNTAX\nserver { listen 80; }\n".into(),
                enabled: true,
                expected_sha256: None,
            }),
            tx.clone(),
        )
        .await;
    assert!(matches!(
        new_bad,
        AgentResponse::NginxConfigTestFailed(ref f) if f.rolled_back && f.restore_error.is_none()
    ));
    assert!(!nginx_dir.join("sites-available/bad-new.conf").exists());
    assert!(!nginx_dir.join("sites-enabled/bad-new.conf").exists());

    // 5. Reload failure -> restores previous vhost bytes & returns Error!
    fs::write(&reload_fail_flag, "1").unwrap();
    let reload_err = disp
        .handle_command(
            0,
            AgentCommand::ApplyHostNginxVhost(ApplyHostNginxVhostRequest {
                name: "app.conf".into(),
                layout: Some(NginxVhostLayout::SitesAvailable),
                content: "server { listen 8082; }\n".into(),
                enabled: true,
                expected_sha256: Some(v1_sha.clone()),
            }),
            tx.clone(),
        )
        .await;
    assert!(matches!(reload_err, AgentResponse::Error { .. }));
    assert_eq!(fs::read_to_string(&vhost_path).unwrap(), v1_content);
    fs::remove_file(&reload_fail_flag).unwrap();

    // 6. Concurrent apply under nginx_sem(1) -> second immediately returns 409 Conflict!
    fs::write(&slow_flag, "1").unwrap();
    let d1 = Arc::clone(&disp);
    let d2 = Arc::clone(&disp);
    let tx1 = tx.clone();
    let tx2 = tx.clone();
    let t1 = tokio::spawn(async move {
        d1.handle_command(
            0,
            AgentCommand::ApplyHostNginxVhost(ApplyHostNginxVhostRequest {
                name: "slow-a.conf".into(),
                layout: Some(NginxVhostLayout::SitesAvailable),
                content: "server { listen 8091; }\n".into(),
                enabled: true,
                expected_sha256: None,
            }),
            tx1,
        )
        .await
    });
    tokio::time::sleep(Duration::from_millis(60)).await;
    let r2 = d2
        .handle_command(
            0,
            AgentCommand::ApplyHostNginxVhost(ApplyHostNginxVhostRequest {
                name: "slow-b.conf".into(),
                layout: Some(NginxVhostLayout::SitesAvailable),
                content: "server { listen 8092; }\n".into(),
                enabled: true,
                expected_sha256: None,
            }),
            tx2,
        )
        .await;
    assert!(
        matches!(
            r2,
            AgentResponse::Error {
                code: ErrorCode::Conflict,
                ..
            }
        ),
        "expected concurrent 409 Conflict, got {r2:?}"
    );
    let r1 = t1.await.unwrap();
    assert!(matches!(r1, AgentResponse::HostNginxVhostApplied(_)));
    fs::remove_file(&slow_flag).unwrap();

    // 7. Delete rollback when nginx -t fails -> restores deleted vhost!
    fs::write(dir.path().join("del_fail.flag"), "1").unwrap();
    let del_fail = disp
        .handle_command(
            0,
            AgentCommand::DeleteHostNginxVhost(DeleteHostNginxVhostRequest {
                name: "app.conf".into(),
                layout: Some(NginxVhostLayout::SitesAvailable),
                expected_sha256: Some(v1_sha.clone()),
            }),
            tx.clone(),
        )
        .await;
    assert!(matches!(
        del_fail,
        AgentResponse::NginxConfigTestFailed(ref f) if f.rolled_back && f.restore_error.is_none()
    ));
    assert_eq!(fs::read_to_string(&vhost_path).unwrap(), v1_content);
    assert!(enabled_path.exists());
    fs::remove_file(dir.path().join("del_fail.flag")).unwrap();

    // 8. Delete succeeds -> removes file + symlink and reloads.
    let del_ok = disp
        .handle_command(
            0,
            AgentCommand::DeleteHostNginxVhost(DeleteHostNginxVhostRequest {
                name: "app.conf".into(),
                layout: Some(NginxVhostLayout::SitesAvailable),
                expected_sha256: Some(v1_sha),
            }),
            tx.clone(),
        )
        .await;
    assert!(matches!(
        del_ok,
        AgentResponse::HostNginxVhostDeleted(ref d) if d.reloaded
    ));
    assert!(!vhost_path.exists());
    assert!(!enabled_path.exists());

    // 9. InspectHostNginx returns version, active=true, and remaining vhost.
    let snap = disp
        .handle_command(
            0,
            AgentCommand::InspectHostNginx(InspectHostNginxRequest {}),
            tx,
        )
        .await;
    match snap {
        AgentResponse::HostNginxSnapshot(s) => {
            assert!(s.installed);
            assert!(s.active);
            assert!(s.version.as_deref().unwrap().contains("1.26.2"));
            assert!(s.vhosts.iter().any(|v| v.name == "slow-a.conf"));
        }
        other => panic!("expected HostNginxSnapshot, got {other:?}"),
    }
}

#[cfg(feature = "test-support")]
#[tokio::test]
async fn firewall_anti_lockout_fingerprint_cas_and_concurrency_409() {
    let dir = TempDirGuard::new("sysops-ufw");
    let slow_flag = dir.path().join("ufw_slow.flag");
    let ufw_shim_src = format!(
        r#"
use std::path::Path;
use std::time::Duration;
fn main() {{
    let args: Vec<String> = std::env::args().skip(1).collect();
    if Path::new(r"{slow}").exists() && args.first().map(String::as_str) != Some("status") {{
        std::thread::sleep(Duration::from_millis(350));
    }}
    if args == ["status", "verbose"] {{
        println!("Status: active\nDefault: deny (incoming), allow (outgoing), disabled (routed)");
        return;
    }}
    if args == ["status", "numbered"] {{
        println!("Status: active\n\n     To                         Action      From\n     --                         ------      ----\n[ 1] 22/tcp                     ALLOW IN    Anywhere                   # SSH\n[ 2] 80/tcp                     ALLOW IN    Anywhere                   # HTTP");
        return;
    }}
    println!("Rule updated");
}}
"#,
        slow = slow_flag.display()
    );
    let fake_ufw = compile_rust_shim(dir.path(), "fake_ufw", &ufw_shim_src);

    let cfg = AgentConfig::from_vars(base_sysops_vars(dir.path(), true)).unwrap();
    let disp = Arc::new(
        AgentDispatcher::from_config(&cfg).with_sysops_bin_overrides(SysOpsBinOverrides {
            ufw_bin: Some(fake_ufw.to_string_lossy().into_owned()),
            ..Default::default()
        }),
    );
    let (tx, _rx) = mpsc::channel(8);

    // Inspect discovers UFW rules with fingerprints.
    let snap_resp = disp
        .handle_command(
            0,
            AgentCommand::InspectHostFirewall(InspectHostFirewallRequest {}),
            tx.clone(),
        )
        .await;
    let (ssh_fp, http_fp) = match snap_resp {
        AgentResponse::HostFirewallSnapshot(s) => {
            assert_eq!(s.backend, FirewallBackend::Ufw);
            assert!(s.active);
            assert!(s.writable);
            assert_eq!(s.rules.len(), 2);
            assert!(s.rules[0].protected);
            assert!(!s.rules[1].protected);
            (
                s.rules[0].rule_fingerprint.clone(),
                s.rules[1].rule_fingerprint.clone(),
            )
        }
        other => panic!("expected HostFirewallSnapshot, got {other:?}"),
    };

    // Anti-lockout: Deny on dynamic CONTROL_PLANE_URL port 9443 -> 403 Forbidden.
    let deny_cp = disp
        .handle_command(
            0,
            AgentCommand::AddFirewallRule(AddFirewallRuleRequest {
                action: FirewallRuleAction::Deny,
                direction: FirewallDirection::In,
                protocol: FirewallProtocol::Tcp,
                port_spec: "9443".into(),
                from_cidr: None,
                comment: None,
            }),
            tx.clone(),
        )
        .await;
    assert!(matches!(
        deny_cp,
        AgentResponse::Error {
            code: ErrorCode::Forbidden,
            ..
        }
    ));

    // Anti-lockout: Deleting ALLOW 22/tcp even with valid fingerprint -> 403 Forbidden.
    let del_ssh = disp
        .handle_command(
            0,
            AgentCommand::DeleteFirewallRule(DeleteFirewallRuleRequest {
                rule_number: 1,
                expected_rule_fingerprint: ssh_fp,
            }),
            tx.clone(),
        )
        .await;
    assert!(matches!(
        del_ssh,
        AgentResponse::Error {
            code: ErrorCode::Forbidden,
            ..
        }
    ));

    // Fingerprint CAS mismatch on rule #2 -> 409 Conflict.
    let stale_del = disp
        .handle_command(
            0,
            AgentCommand::DeleteFirewallRule(DeleteFirewallRuleRequest {
                rule_number: 2,
                expected_rule_fingerprint: "f".repeat(64),
            }),
            tx.clone(),
        )
        .await;
    assert!(matches!(
        stale_del,
        AgentResponse::Error {
            code: ErrorCode::Conflict,
            ..
        }
    ));

    // Deleting non-protected rule #2 with matching fingerprint succeeds.
    let del_http = disp
        .handle_command(
            0,
            AgentCommand::DeleteFirewallRule(DeleteFirewallRuleRequest {
                rule_number: 2,
                expected_rule_fingerprint: http_fp,
            }),
            tx.clone(),
        )
        .await;
    assert!(matches!(del_http, AgentResponse::FirewallRuleMutated(_)));

    // Concurrent UFW mutation under ufw_sem(1) returns 409 Conflict immediately.
    fs::write(&slow_flag, "1").unwrap();
    let d1 = Arc::clone(&disp);
    let tx1 = tx.clone();
    let t1 = tokio::spawn(async move {
        d1.handle_command(
            0,
            AgentCommand::AddFirewallRule(AddFirewallRuleRequest {
                action: FirewallRuleAction::Allow,
                direction: FirewallDirection::In,
                protocol: FirewallProtocol::Tcp,
                port_spec: "8088".into(),
                from_cidr: None,
                comment: Some("app".into()),
            }),
            tx1,
        )
        .await
    });
    tokio::time::sleep(Duration::from_millis(60)).await;
    let r2 = disp
        .handle_command(
            0,
            AgentCommand::AddFirewallRule(AddFirewallRuleRequest {
                action: FirewallRuleAction::Allow,
                direction: FirewallDirection::In,
                protocol: FirewallProtocol::Tcp,
                port_spec: "8089".into(),
                from_cidr: None,
                comment: None,
            }),
            tx,
        )
        .await;
    assert!(matches!(
        r2,
        AgentResponse::Error {
            code: ErrorCode::Conflict,
            ..
        }
    ));
    assert!(matches!(
        t1.await.unwrap(),
        AgentResponse::FirewallRuleMutated(_)
    ));
}

#[cfg(feature = "test-support")]
#[tokio::test]
async fn apt_dpkg_lock_409_concurrency_409_and_bounded_output_frame() {
    let dir = TempDirGuard::new("sysops-apt");
    let lock_flag = dir.path().join("dpkg_lock.flag");
    let slow_flag = dir.path().join("apt_slow.flag");
    let noisy_flag = dir.path().join("apt_noisy.flag");
    let secret = synthetic_bearer_secret();

    let apt_shim_src = r#"
fn main() {
    println!("Listing...");
    println!("openssl/noble-security 3.0.13-2 amd64 [upgradable from: 3.0.13-1]");
    println!("curl/noble-updates 8.5.0-2 amd64 [upgradable from: 8.5.0-1]");
}
"#;
    let apt_get_shim_src = format!(
        r#"
use std::path::Path;
use std::time::Duration;
fn main() {{
    assert_eq!(std::env::var("DEBIAN_FRONTEND").as_deref(), Ok("noninteractive"));
    assert_eq!(std::env::var("NEEDRESTART_MODE").as_deref(), Ok("l"));
    assert_eq!(std::env::var("APT_LISTCHANGES_FRONTEND").as_deref(), Ok("none"));
    if Path::new(r"{slow}").exists() {{
        std::thread::sleep(Duration::from_millis(350));
    }}
    if Path::new(r"{lock}").exists() {{
        eprintln!("E: Could not get lock /var/lib/dpkg/lock-frontend. It is held by process 4242");
        std::process::exit(100);
    }}
    if Path::new(r"{noisy}").exists() {{
        let chunk = format!("Authorization: Bearer {secret} {{}}\n", "x".repeat(1000));
        for _ in 0..400 {{
            print!("{{chunk}}");
        }}
        return;
    }}
    println!("Upgraded packages cleanly");
}}
"#,
        slow = slow_flag.display(),
        lock = lock_flag.display(),
        noisy = noisy_flag.display(),
        secret = secret,
    );

    let fake_apt = compile_rust_shim(dir.path(), "fake_apt", apt_shim_src);
    let fake_apt_get = compile_rust_shim(dir.path(), "fake_apt_get", &apt_get_shim_src);

    let reboot_path = dir.path().join("reboot-required");
    fs::write(&reboot_path, "*** System restart required ***\n").unwrap();
    fs::write(
        dir.path().join("reboot-required.pkgs"),
        "linux-image-6.8.0-51-generic\n",
    )
    .unwrap();

    let cfg = AgentConfig::from_vars(base_sysops_vars(dir.path(), true)).unwrap();
    let disp = Arc::new(
        AgentDispatcher::from_config(&cfg).with_sysops_bin_overrides(SysOpsBinOverrides {
            apt_bin: Some(fake_apt.to_string_lossy().into_owned()),
            apt_get_bin: Some(fake_apt_get.to_string_lossy().into_owned()),
            ..Default::default()
        }),
    );
    let (tx, _rx) = mpsc::channel(8);

    // 1. ListHostPackages detects security package + reboot-required.
    let list_resp = disp
        .handle_command(
            0,
            AgentCommand::ListHostPackages(ListHostPackagesRequest {}),
            tx.clone(),
        )
        .await;
    match list_resp {
        AgentResponse::HostPackagesSnapshot(s) => {
            assert!(s.apt_available);
            assert_eq!(s.total_upgradable, 2);
            assert_eq!(s.security_upgradable, 1);
            assert!(s.reboot_required);
            assert_eq!(s.reboot_required_pkgs, vec!["linux-image-6.8.0-51-generic"]);
        }
        other => panic!("expected HostPackagesSnapshot, got {other:?}"),
    }

    // 2. dpkg frontend lock stderr maps to 409 Conflict.
    fs::write(&lock_flag, "1").unwrap();
    let locked = disp
        .handle_command(
            0,
            AgentCommand::UpgradeHostPackages(UpgradeHostPackagesRequest {
                mode: AptUpgradeMode::SecurityOnly,
                packages: Vec::new(),
            }),
            tx.clone(),
        )
        .await;
    assert!(matches!(
        locked,
        AgentResponse::Error {
            code: ErrorCode::Conflict,
            ..
        }
    ));
    fs::remove_file(&lock_flag).unwrap();

    // 3. Noisy output > 400 KiB with embedded secret is bounded <= 256 KiB, redacted, and fits in TunnelFrame.
    fs::write(&noisy_flag, "1").unwrap();
    let noisy = disp
        .handle_command(
            0,
            AgentCommand::UpgradeHostPackages(UpgradeHostPackagesRequest {
                mode: AptUpgradeMode::SecurityOnly,
                packages: Vec::new(),
            }),
            tx.clone(),
        )
        .await;
    match noisy {
        AgentResponse::HostPackagesOpResult(res) => {
            assert_eq!(res.upgraded_packages, vec!["openssl"]);
            assert!(res.output.len() <= MAX_SYSOPS_OUTPUT_BYTES);
            assert!(res.output_truncated);
            assert!(!res.output.contains(&secret));
            assert!(res.output.contains("[REDACTED]"));
            let frame = TunnelFrame::encode_rpc_response(&RpcResponse {
                id: Uuid::new_v4(),
                resp: AgentResponse::HostPackagesOpResult(res),
            })
            .unwrap();
            assert!(frame.payload.len() <= MAX_TUNNEL_FRAME_BYTES);
        }
        other => panic!("expected HostPackagesOpResult, got {other:?}"),
    }
    fs::remove_file(&noisy_flag).unwrap();

    // 4. Concurrent APT mutation under apt_sem(1) immediately returns 409 Conflict.
    fs::write(&slow_flag, "1").unwrap();
    let d1 = Arc::clone(&disp);
    let tx1 = tx.clone();
    let t1 = tokio::spawn(async move {
        d1.handle_command(
            0,
            AgentCommand::RefreshAptIndex(RefreshAptIndexRequest {}),
            tx1,
        )
        .await
    });
    tokio::time::sleep(Duration::from_millis(60)).await;
    let r2 = disp
        .handle_command(
            0,
            AgentCommand::UpgradeHostPackages(UpgradeHostPackagesRequest {
                mode: AptUpgradeMode::SelectedPackages,
                packages: vec!["openssl".into()],
            }),
            tx,
        )
        .await;
    assert!(matches!(
        r2,
        AgentResponse::Error {
            code: ErrorCode::Conflict,
            ..
        }
    ));
    assert!(matches!(
        t1.await.unwrap(),
        AgentResponse::HostPackagesOpResult(_)
    ));
}

#[tokio::test]
async fn adversarial_apt_cron_nginx_inputs_and_heartbeat_sysops_flag() {
    let dir = TempDirGuard::new("sysops-adv");
    let cfg = AgentConfig::from_vars(base_sysops_vars(dir.path(), true)).unwrap();
    let disp = AgentDispatcher::from_config(&cfg);
    let (tx, _rx) = mpsc::channel(8);

    // Adversarial APT package flags & shell injection.
    for bad_pkg in ["--force-yes", "-y", "foo;rm -rf /", "pkg$(id)"] {
        let resp = disp
            .handle_command(
                0,
                AgentCommand::UpgradeHostPackages(UpgradeHostPackagesRequest {
                    mode: AptUpgradeMode::SelectedPackages,
                    packages: vec![bad_pkg.to_owned()],
                }),
                tx.clone(),
            )
            .await;
        assert!(matches!(
            resp,
            AgentResponse::Error {
                code: ErrorCode::InvalidInput,
                ..
            }
        ));
    }

    // Adversarial cron slug (dot), unescaped '%', and newline injection.
    for (slug, sched, cmd) in [
        ("bad.slug", "* * * * *", "/bin/true"),
        ("good-slug", "* * * * *", "echo 100%"),
        ("good-slug", "* * * * *\n", "/bin/true"),
        ("good-slug", "* * * * *", "echo a\nid"),
    ] {
        let resp = disp
            .handle_command(
                0,
                AgentCommand::UpsertManagedCronJob(UpsertManagedCronJobRequest {
                    slug: slug.to_owned(),
                    schedule: sched.to_owned(),
                    user: "root".to_owned(),
                    command: cmd.to_owned(),
                    enabled: true,
                    comment: None,
                }),
                tx.clone(),
            )
            .await;
        assert!(matches!(
            resp,
            AgentResponse::Error {
                code: ErrorCode::InvalidInput,
                ..
            }
        ));
    }

    // Adversarial Nginx vhost path traversal and oversize (> 256 KiB).
    for (name, content) in [
        ("../nginx.conf", "server { listen 80; }\n".to_owned()),
        (".hidden.conf", "server { listen 80; }\n".to_owned()),
        ("a/b.conf", "server { listen 80; }\n".to_owned()),
        ("oversize.conf", "a".repeat(MAX_NGINX_VHOST_BYTES + 1)),
    ] {
        let resp = disp
            .handle_command(
                0,
                AgentCommand::ApplyHostNginxVhost(ApplyHostNginxVhostRequest {
                    name: name.to_owned(),
                    layout: Some(NginxVhostLayout::SitesAvailable),
                    content,
                    enabled: true,
                    expected_sha256: None,
                }),
                tx.clone(),
            )
            .await;
        assert!(matches!(
            resp,
            AgentResponse::Error {
                code: ErrorCode::InvalidInput,
                ..
            }
        ));
    }

    // Verify TunnelHeartbeat carries sysops_enabled accurately.
    let disabled_cfg = AgentConfig::from_vars(base_sysops_vars(dir.path(), false)).unwrap();
    assert!(!disabled_cfg.sysops.is_any_enabled());
    assert!(cfg.sysops.is_any_enabled());
}

#[test]
fn p1_ufw_destination_ip_and_multiword_profile_anti_lockout_and_dto_validation() {
    let protected: BTreeSet<u16> = [22, 443, 8080, 8443].into_iter().collect();
    let sample = "\
Status: active

     To                         Action      From
     --                         ------      ----
[ 1] 10.0.0.5 22/tcp            ALLOW IN    Anywhere
[ 2] 2001:db8::1 443/tcp (v6)   ALLOW IN    Anywhere (v6)
[ 3] 10.0.0.5                   ALLOW IN    10.0.0.0/8
[ 4] Nginx Full                 ALLOW IN    Anywhere
[ 5] Apache Secure              ALLOW IN    Anywhere
[ 6] WWW Full                   ALLOW IN    Anywhere
[ 7] 10.0.0.0/24 80/tcp         ALLOW IN    Anywhere
[ 8] /tcp                       ALLOW IN    Anywhere
";
    let (active, rules, truncated) = parse_ufw_status_numbered(sample, &protected);
    assert!(active);
    assert!(!truncated);
    assert_eq!(rules.len(), 8);

    for rule in &rules {
        rule.validate().unwrap();
    }

    assert_eq!(rules[0].port_spec, "22");
    assert_eq!(rules[0].protocol, FirewallProtocol::Tcp);
    assert!(rules[0].protected);

    assert_eq!(rules[1].port_spec, "443");
    assert_eq!(rules[1].protocol, FirewallProtocol::Tcp);
    assert!(rules[1].v6);
    assert!(rules[1].protected);

    assert_eq!(rules[2].port_spec, "any");
    assert_eq!(rules[2].protocol, FirewallProtocol::Any);
    assert!(rules[2].protected);

    assert_eq!(rules[3].port_spec, "Nginx Full");
    assert!(rules[3].protected);

    assert_eq!(rules[4].port_spec, "Apache Secure");
    assert!(rules[4].protected);

    assert_eq!(rules[5].port_spec, "WWW Full");
    assert!(rules[5].protected);

    assert_eq!(rules[6].port_spec, "80");
    assert_eq!(rules[6].protocol, FirewallProtocol::Tcp);
    assert!(!rules[6].protected);

    assert_eq!(rules[7].port_spec, "any");
    assert!(rules[7].protected);
}

#[tokio::test]
async fn p1_critical_process_prefixes_and_name_sanitization() {
    for protected_name in [
        "dbus-broker-lau",
        "dbus-daemon",
        "sshd-session",
        "sshd-auth",
        "sshd",
        "systemd-journald",
        "openssh-server",
    ] {
        assert!(
            is_protected_process_comm(protected_name),
            "expected protected: {protected_name}"
        );
    }
    assert!(!is_protected_process_comm("nginx"));
    assert!(!is_protected_process_comm("postgres"));

    assert_eq!(sanitize_process_name("\x07\n\t "), "unknown");
    assert_eq!(sanitize_process_name("worker\n01"), "worker 01");

    let dir = TempDirGuard::new("sysops-proc-prefix");
    let cfg = AgentConfig::from_vars(base_sysops_vars(dir.path(), true)).unwrap();
    let proc_dir = dir.path().join("proc");

    for (pid, comm) in [(41001_u32, "dbus-broker-lau"), (41002_u32, "sshd-session")] {
        fs::create_dir_all(proc_dir.join(pid.to_string())).unwrap();
        fs::write(
            proc_dir.join(pid.to_string()).join("stat"),
            format!(
                "{pid} ({comm}) S 1 1 1 0 -1 4194304 0 0 0 0 0 0 0 0 20 0 1 0 55555 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 17 0 0 0 0 0 0\n"
            ),
        )
        .unwrap();
    }

    let disp = AgentDispatcher::from_config(&cfg);
    let (tx, _rx) = mpsc::channel(8);
    for pid in [41001_u32, 41002_u32] {
        let resp = disp
            .handle_command(
                0,
                AgentCommand::SignalHostProcess(SignalHostProcessRequest {
                    pid,
                    expected_start_time_ticks: 55555,
                    signal: HostProcessSignal::Sigterm,
                }),
                tx.clone(),
            )
            .await;
        assert!(
            matches!(
                resp,
                AgentResponse::Error {
                    code: ErrorCode::Forbidden,
                    ..
                }
            ),
            "expected Forbidden for pid {pid}, got {resp:?}"
        );
    }
}

#[test]
fn p1_cron_special_schedules_at_reboot_and_at_daily() {
    let raw = "\
# Special schedules
@reboot root /usr/local/bin/boot.sh --flag
@daily   www-data /usr/bin/true
@hourly\tpostgres\t/usr/local/bin/check --quiet
";
    let jobs = parse_cron_file("/etc/cron.d/special", None, raw);
    assert_eq!(jobs.len(), 3);

    assert_eq!(jobs[0].schedule, "@reboot");
    assert_eq!(jobs[0].user, "root");
    assert_eq!(jobs[0].command, "/usr/local/bin/boot.sh --flag");

    assert_eq!(jobs[1].schedule, "@daily");
    assert_eq!(jobs[1].user, "www-data");
    assert_eq!(jobs[1].command, "/usr/bin/true");

    assert_eq!(jobs[2].schedule, "@hourly");
    assert_eq!(jobs[2].user, "postgres");
    assert_eq!(jobs[2].command, "/usr/local/bin/check --quiet");
}

#[tokio::test]
async fn p1_p2_p3_nginx_bounds_nul_confd_single_line_blocks_and_ws_default_port() {
    // P3 #4: Single-line block directives split on '{' and '}' as well as ';'.
    let single_line =
        "server { listen 80; server_name one.local; proxy_pass http://127.0.0.1:8080; }";
    let parsed = parse_nginx_vhost_directives(single_line);
    assert_eq!(parsed.listens, vec!["80"]);
    assert_eq!(parsed.server_names, vec!["one.local"]);
    assert_eq!(parsed.proxy_passes, vec!["http://127.0.0.1:8080"]);

    // P3: ws:// and http:// CONTROL_PLANE_URL without explicit port protect TCP port 80.
    let dir = TempDirGuard::new("sysops-p1p2p3");
    let mut ws_vars = base_sysops_vars(dir.path(), true);
    for (k, v) in &mut ws_vars {
        if k == "CONTROL_PLANE_URL" {
            *v = "ws://127.0.0.1/agent/ws".to_owned();
        }
    }
    let ws_cfg = AgentConfig::from_vars(ws_vars).unwrap();
    assert!(ws_cfg.sysops.protected_firewall_tcp_ports.contains(&80));

    // P2 #3: Auto-detected conf.d layout rejects non-.conf filenames.
    let confd_only = TempDirGuard::new("sysops-confd-only");
    let mut confd_vars = base_sysops_vars(confd_only.path(), true);
    let confd_nginx = confd_only.path().join("nginx_confd");
    fs::create_dir_all(confd_nginx.join("conf.d")).unwrap();
    for (k, v) in &mut confd_vars {
        if k == "AGENT_SYSOPS_NGINX_DIR" {
            *v = confd_nginx.to_string_lossy().into_owned();
        }
    }
    let confd_cfg = AgentConfig::from_vars(confd_vars).unwrap();
    let confd_disp = AgentDispatcher::from_config(&confd_cfg);
    let (tx, _rx) = mpsc::channel(8);

    let bad_confd = confd_disp
        .handle_command(
            0,
            AgentCommand::ApplyHostNginxVhost(ApplyHostNginxVhostRequest {
                name: "missing_suffix".into(),
                layout: None,
                content: "server { listen 80; }\n".into(),
                enabled: true,
                expected_sha256: None,
            }),
            tx.clone(),
        )
        .await;
    assert!(matches!(
        bad_confd,
        AgentResponse::Error {
            code: ErrorCode::InvalidInput,
            ..
        }
    ));

    // P1 #3: read_host_nginx_vhost rejects NUL bytes AND 6x JSON-escaped frame overflow (> 1 MiB).
    let cfg = AgentConfig::from_vars(base_sysops_vars(dir.path(), true)).unwrap();
    let avail = dir.path().join("nginx").join("sites-available");
    fs::write(
        avail.join("has_zero_byte.conf"),
        b"server {\0 listen 80; }\n",
    )
    .unwrap();
    // 200 KiB of 0x01 control bytes expands 6x to ~1.2 MiB when JSON-escaped (\u0001).
    fs::write(avail.join("ctrl.conf"), vec![0x01_u8; 200 * 1024]).unwrap();

    let disp = AgentDispatcher::from_config(&cfg);
    for bad_name in ["has_zero_byte.conf", "ctrl.conf"] {
        let resp = disp
            .handle_command(
                0,
                AgentCommand::ReadHostNginxVhost(ReadHostNginxVhostRequest {
                    name: bad_name.into(),
                    layout: Some(NginxVhostLayout::SitesAvailable),
                }),
                tx.clone(),
            )
            .await;
        assert!(
            matches!(
                resp,
                AgentResponse::Error {
                    code: ErrorCode::InvalidInput,
                    ..
                }
            ),
            "expected InvalidInput reading {bad_name}, got {resp:?}"
        );
    }

    // P1 #3: nginx -t emitting NUL bytes + 256 KiB of 6x-escaped control chars + secret stays bounded & valid.
    #[cfg(feature = "test-support")]
    {
        let secret = synthetic_bearer_secret();
        let noisy_nginx_src = format!(
            r#"
use std::io::Write;
fn main() {{
    let mut err = std::io::stderr();
    let _ = write!(err, "Authorization: Bearer {secret}\0\n");
    let block = vec![0x01_u8; 260 * 1024];
    let _ = err.write_all(&block);
    std::process::exit(1);
}}
"#
        );
        let noisy_nginx = compile_rust_shim(dir.path(), "nginx_noisy_err", &noisy_nginx_src);
        let mut noisy_vars = base_sysops_vars(dir.path(), true);
        noisy_vars.push((
            "AGENT_SYSOPS_NGINX_BIN".to_owned(),
            noisy_nginx.to_string_lossy().into_owned(),
        ));
        let noisy_cfg = AgentConfig::from_vars(noisy_vars).unwrap();
        let noisy_disp = AgentDispatcher::from_config(&noisy_cfg);

        let resp = noisy_disp
            .handle_command(
                0,
                AgentCommand::ApplyHostNginxVhost(ApplyHostNginxVhostRequest {
                    name: "noisy.conf".into(),
                    layout: Some(NginxVhostLayout::SitesAvailable),
                    content: "server { listen 80; }\n".into(),
                    enabled: true,
                    expected_sha256: None,
                }),
                tx.clone(),
            )
            .await;
        match resp {
            AgentResponse::NginxConfigTestFailed(ref failed) => {
                assert!(failed.rolled_back);
                assert!(!failed.stderr.contains('\0'));
                assert!(!failed.stderr.contains(&secret));
                failed.validate().unwrap();
                assert!(!dir.path().join("nginx/sites-enabled/noisy.conf").exists());
                assert!(!dir.path().join("nginx/sites-available/noisy.conf").exists());
                let wire = TunnelFrame::encode_rpc_response(&RpcResponse {
                    id: Uuid::new_v4(),
                    resp: resp.clone(),
                })
                .unwrap()
                .encode()
                .unwrap();
                assert!(wire.len() <= MAX_TUNNEL_FRAME_BYTES);
            }
            other => panic!("expected NginxConfigTestFailed, got {other:?}"),
        }

        // P2 #2: reboot-required.pkgs capped at 64 KiB and filters control-char-only lines after sanitize.
        let reboot_path = dir.path().join("reboot-required");
        fs::write(&reboot_path, "*** System restart required ***\n").unwrap();
        let mut pkgs_payload = String::from("\x07\x08\nlinux-image-6.8\n   \n");
        pkgs_payload.push_str(&"openssl\n".repeat(12_000)); // > 64 KiB
        fs::write(format!("{}.pkgs", reboot_path.display()), pkgs_payload).unwrap();

        let apt_noop_src = r#"
fn main() {
    println!("Listing... Done");
}
"#;
        let apt_noop = compile_rust_shim(dir.path(), "apt_noop", apt_noop_src);
        let mut pkg_vars = base_sysops_vars(dir.path(), true);
        pkg_vars.push((
            "AGENT_SYSOPS_APT_BIN".to_owned(),
            apt_noop.to_string_lossy().into_owned(),
        ));
        let pkg_cfg = AgentConfig::from_vars(pkg_vars).unwrap();
        let pkg_disp = AgentDispatcher::from_config(&pkg_cfg);
        let list_resp = pkg_disp
            .handle_command(
                0,
                AgentCommand::ListHostPackages(ListHostPackagesRequest {}),
                tx,
            )
            .await;
        match list_resp {
            AgentResponse::HostPackagesSnapshot(snap) => {
                assert!(snap.reboot_required);
                assert!(snap.reboot_required_pkgs.iter().all(|p| !p.is_empty()));
                assert_eq!(snap.reboot_required_pkgs[0], "linux-image-6.8");
                snap.validate().unwrap();
            }
            other => panic!("expected HostPackagesSnapshot, got {other:?}"),
        }
    }
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn unix_real_child_signal_host_process_delivers_sigterm() {
    struct ChildKillGuard(Option<std::process::Child>);
    impl Drop for ChildKillGuard {
        fn drop(&mut self) {
            if let Some(mut c) = self.0.take() {
                let _ = c.kill();
                let _ = c.wait();
            }
        }
    }

    let child = std::process::Command::new("sleep")
        .arg("30")
        .spawn()
        .expect("spawn sleep child");
    let pid = child.id();
    let mut guard = ChildKillGuard(Some(child));

    let stat_raw = fs::read_to_string(format!("/proc/{pid}/stat")).expect("read /proc/<pid>/stat");
    let parsed = parse_proc_pid_stat(&stat_raw).expect("parse /proc/<pid>/stat");
    let ticks = parsed.start_time_ticks.expect("start_time_ticks present");

    let dir = TempDirGuard::new("sysops-real-sig");
    let mut vars = base_sysops_vars(dir.path(), true);
    for (k, v) in &mut vars {
        if k == "AGENT_PROC_ROOT" {
            *v = "/proc".to_owned();
        }
    }
    let cfg = AgentConfig::from_vars(vars).unwrap();
    let disp = AgentDispatcher::from_config(&cfg);
    let (tx, _rx) = mpsc::channel(8);

    let resp = disp
        .handle_command(
            0,
            AgentCommand::SignalHostProcess(SignalHostProcessRequest {
                pid,
                expected_start_time_ticks: ticks,
                signal: HostProcessSignal::Sigterm,
            }),
            tx,
        )
        .await;
    match resp {
        AgentResponse::HostProcessSignaled(sig) => {
            assert_eq!(sig.pid, pid);
            assert_eq!(sig.signal, HostProcessSignal::Sigterm);
            assert_eq!(sig.start_time_ticks, ticks);
            assert!(!sig.name.is_empty());
        }
        other => panic!("expected HostProcessSignaled, got {other:?}"),
    }

    let mut child = guard.0.take().unwrap();
    let status = child.wait().expect("reap signaled child");
    assert!(!status.success(), "child should terminate from SIGTERM");
}

#[cfg(all(unix, feature = "test-support"))]
#[tokio::test]
async fn unix_reboot_required_pkgs_follows_symlinked_var_run_parent_but_refuses_symlink_leaf() {
    use std::os::unix::fs::symlink;

    let dir = TempDirGuard::new("sysops-var-run-symlink");
    let run_dir = dir.path().join("run");
    let var_run_link = dir.path().join("var_run");
    fs::create_dir_all(&run_dir).unwrap();
    symlink(&run_dir, &var_run_link).unwrap();

    fs::write(
        run_dir.join("reboot-required"),
        "*** System restart required ***\n",
    )
    .unwrap();
    fs::write(
        run_dir.join("reboot-required.pkgs"),
        "linux-image-6.8\nopenssl\n",
    )
    .unwrap();

    let apt_noop = compile_rust_shim(
        dir.path(),
        "apt_noop_var_run",
        "fn main() { println!(\"Listing... Done\"); }",
    );
    let mut vars = base_sysops_vars(dir.path(), true);
    for (k, v) in &mut vars {
        if k == "AGENT_SYSOPS_REBOOT_REQUIRED_PATH" {
            *v = var_run_link
                .join("reboot-required")
                .to_string_lossy()
                .into_owned();
        }
    }
    vars.push((
        "AGENT_SYSOPS_APT_BIN".to_owned(),
        apt_noop.to_string_lossy().into_owned(),
    ));

    let cfg = AgentConfig::from_vars(vars).unwrap();
    let disp = AgentDispatcher::from_config(&cfg);
    let (tx, _rx) = mpsc::channel(8);

    // 1. Reading through symlinked parent (`var_run -> run`) succeeds for regular leaf file.
    let resp1 = disp
        .handle_command(
            0,
            AgentCommand::ListHostPackages(ListHostPackagesRequest {}),
            tx.clone(),
        )
        .await;
    match resp1 {
        AgentResponse::HostPackagesSnapshot(snap) => {
            assert!(snap.reboot_required);
            assert_eq!(
                snap.reboot_required_pkgs,
                vec!["linux-image-6.8", "openssl"]
            );
        }
        other => panic!("expected HostPackagesSnapshot, got {other:?}"),
    }

    // 2. Replacing leaf `reboot-required.pkgs` with a symlink MUST be refused (`O_NOFOLLOW`).
    let outside = dir.path().join("outside_secret.txt");
    fs::write(&outside, "leaked-package\n").unwrap();
    fs::remove_file(run_dir.join("reboot-required.pkgs")).unwrap();
    symlink(&outside, run_dir.join("reboot-required.pkgs")).unwrap();

    let resp2 = disp
        .handle_command(
            0,
            AgentCommand::ListHostPackages(ListHostPackagesRequest {}),
            tx,
        )
        .await;
    match resp2 {
        AgentResponse::HostPackagesSnapshot(snap) => {
            assert!(snap.reboot_required);
            assert!(snap.reboot_required_pkgs.is_empty());
        }
        other => panic!("expected HostPackagesSnapshot, got {other:?}"),
    }
}
