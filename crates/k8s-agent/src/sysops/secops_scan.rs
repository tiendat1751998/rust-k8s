//! Stage 12 host CIS/runtime SecOps posture scanner and bounded SSH/PAM intrusion radar.
//!
//! Security & bounded-resource invariants:
//! - Zero shell invocation, zero regex engine overhead, zero secret/file-content disclosure.
//! - Reuses `ssh_posture`, `baseline` (FIM + wildcard listeners + sysctl allowlist), `hardening_policy`,
//!   `ip_banlist`, `packages`, and `DockerOps::client()` under strict per-subsystem timeouts (`3s`).
//! - Auth logs (`/var/log/auth.log`, `/var/log/secure`) are opened with `O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC`,
//!   verified as regular files (fail-closed `Forbidden` on symlinks/FIFOs), and tail-capped at `2 MiB`.

use std::collections::{BTreeMap, BTreeSet};
#[cfg(not(unix))]
use std::fs;
use std::fs::File;
#[cfg(not(unix))]
use std::io;
use std::io::{Read, Seek, SeekFrom};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
#[cfg(any(unix, test, feature = "test-support"))]
use std::sync::Arc;

use chrono::{DateTime, Datelike, NaiveDate, NaiveDateTime, NaiveTime, TimeZone, Utc};
use common::{
    AgentResponse, AuthIntrusionOffenderDto, AuthIntrusionRadarSnapshot, ErrorCode,
    HostSecOpsPostureSnapshot, InStreamRedactor, InspectAuthIntrusionRadarRequest,
    MAX_AUTH_LOG_SCAN_BYTES, SecOpsCategory, SecOpsCheckFindingDto, SecOpsSeverity,
    normalize_ip_addr, secops_grade_for_score,
};
#[cfg(any(unix, test, feature = "test-support"))]
use futures_util::future::join_all;
#[cfg(any(unix, test, feature = "test-support"))]
use tokio::sync::Semaphore;

use crate::baseline::{
    BASELINE_SYSCTL_ALLOWLIST, collect_fim_digests, collect_wildcard_tcp_listeners,
};
use crate::config::SysOpsAgentConfig;
#[cfg(any(unix, test, feature = "test-support"))]
use crate::config::zero_ssh::DOCKER_BASELINE_TIMEOUT;
use crate::config::zero_ssh::{SECOPS_APT_SCAN_TIMEOUT, SECOPS_JOURNAL_FALLBACK_TIMEOUT};
use crate::diagnostics::ssh_posture::build_ssh_posture_report;
use crate::docker_ops::DockerOps;

use super::hardening_policy::has_valid_persisted_hardening_policy;
use super::ip_banlist::{count_active_ip_bans, load_active_ip_banlist};
use super::packages::collect_packages_snapshot;
use super::{run_sysops_command, sanitize_single_line};

const MAX_SYSCTL_VALUE_BYTES: u64 = 128;
#[cfg(any(unix, test, feature = "test-support"))]
const MAX_DOCKER_CIS_CONTAINERS: usize = 64;
#[cfg(any(unix, test, feature = "test-support"))]
const DOCKER_CIS_INSPECT_CONCURRENCY: usize = 4;
const MAX_TARGETED_USERS_PER_OFFENDER: usize = 8;
const MAX_JOURNAL_FALLBACK_LINES: &str = "1000";

/// Parameterizable host paths used by [`scan_host_secops_posture`] and [`inspect_auth_intrusion_radar`].
#[derive(Debug, Clone)]
pub struct SecOpsScanPaths {
    pub proc_root: PathBuf,
    pub root_mount: PathBuf,
    pub etc_root: PathBuf,
    pub state_dir: PathBuf,
    pub journalctl_bin: Option<String>,
    pub run_apt_scan: bool,
}

impl SecOpsScanPaths {
    /// Constructs production Linux host paths from agent roots.
    pub fn from_agent_roots(
        proc_root: PathBuf,
        root_mount: PathBuf,
        etc_root: PathBuf,
        state_dir: PathBuf,
    ) -> Self {
        Self {
            proc_root,
            root_mount,
            etc_root,
            state_dir,
            journalctl_bin: None,
            run_apt_scan: true,
        }
    }
}

/// Deterministic `0..=100` CIS posture score and `A..=F` grade calculator.
/// Starts at `100`, subtracting `15` per `Critical` finding and `5` per `Warning` finding.
pub fn compute_secops_score_and_grade(findings: &[SecOpsCheckFindingDto]) -> (u8, String) {
    let mut score: i32 = 100;
    for finding in findings {
        match finding.severity {
            SecOpsSeverity::Critical => score -= 15,
            SecOpsSeverity::Warning => score -= 5,
            SecOpsSeverity::Info | SecOpsSeverity::Pass => {}
        }
    }
    let clamped = score.clamp(0, 100) as u8;
    (clamped, secops_grade_for_score(clamped).to_owned())
}

struct BlockingPosturePart {
    findings: Vec<SecOpsCheckFindingDto>,
    fim_files_checked: u32,
    wildcard_listeners_count: u32,
    reboot_required: bool,
    hardening_persisted: bool,
    active_ip_bans: u32,
}

/// Executes a bounded read-only CIS & runtime SecOps posture scan across SSH, sysctl, FIM,
/// wildcard listeners, firewall persistence, OS patching, and Docker container security.
pub async fn scan_host_secops_posture(
    cfg: &SysOpsAgentConfig,
    docker: &DockerOps,
    paths: &SecOpsScanPaths,
) -> AgentResponse {
    let paths_owned = paths.clone();
    let blocking =
        match tokio::task::spawn_blocking(move || collect_blocking_posture(&paths_owned)).await {
            Ok(part) => part,
            Err(join_err) => {
                return AgentResponse::Error {
                    code: ErrorCode::InternalError,
                    message: format!("SecOps host posture task failed: {join_err}"),
                };
            }
        };

    let mut findings = blocking.findings;
    let mut reboot_required = blocking.reboot_required;

    let security_upgradable = if paths.run_apt_scan {
        match tokio::time::timeout(SECOPS_APT_SCAN_TIMEOUT, collect_packages_snapshot(cfg)).await {
            Ok(Ok(snap)) => {
                reboot_required |= snap.reboot_required;
                snap.security_upgradable
            }
            Ok(Err(_)) | Err(_) => 0,
        }
    } else {
        0
    };

    findings.push(build_apt_patching_finding(security_upgradable));
    findings.push(build_reboot_required_finding(reboot_required));

    let docker_cis = inspect_docker_runtime_cis(docker).await;
    let privileged_containers = docker_cis.privileged.clone();
    if docker_cis.scanned {
        findings.extend(build_docker_cis_findings(&docker_cis));
    }

    let (score, grade) = compute_secops_score_and_grade(&findings);
    let snapshot = HostSecOpsPostureSnapshot {
        score,
        grade,
        cis_checks: findings,
        fim_files_checked: blocking.fim_files_checked,
        wildcard_listeners_count: blocking.wildcard_listeners_count,
        privileged_containers,
        security_upgradable,
        reboot_required,
        hardening_persisted: blocking.hardening_persisted,
        active_ip_bans: blocking.active_ip_bans,
        scanned_at: Utc::now(),
    };

    if let Err(err) = snapshot.validate() {
        return AgentResponse::Error {
            code: ErrorCode::InternalError,
            message: format!("SecOps posture snapshot failed validation: {err}"),
        };
    }

    AgentResponse::HostSecOpsPosture(Box::new(snapshot))
}

fn collect_blocking_posture(paths: &SecOpsScanPaths) -> BlockingPosturePart {
    let mut findings: Vec<SecOpsCheckFindingDto> = Vec::with_capacity(18);

    // 1. SSH & POSIX privilege posture
    let ssh_report = build_ssh_posture_report(&paths.etc_root, false);
    findings.extend(build_ssh_cis_findings(&ssh_report));

    // 2. Kernel sysctl hardening checks (from existing BASELINE_SYSCTL_ALLOWLIST)
    findings.extend(build_sysctl_cis_findings(&paths.proc_root));

    // 3. Zero-content HIDS/FIM watchlist + wildcard TCP listener exposure
    let fim_digests = collect_fim_digests(&paths.root_mount);
    let fim_files_checked =
        u32::try_from(fim_digests.values().filter(|digest| digest.present).count())
            .unwrap_or(u32::MAX);
    findings.push(build_fim_finding(&fim_digests));

    let wildcard_listeners = collect_wildcard_tcp_listeners(&paths.proc_root);
    let wildcard_listeners_count = u32::try_from(wildcard_listeners.len()).unwrap_or(u32::MAX);
    findings.push(build_wildcard_listener_finding(&wildcard_listeners));

    // 4. Reboot-persistent firewall hardening & active IP quarantine count
    let hardening_persisted = has_valid_persisted_hardening_policy(&paths.state_dir);
    let active_ip_bans = count_active_ip_bans(&paths.state_dir);
    findings.push(if hardening_persisted {
        SecOpsCheckFindingDto {
            check_id: "CIS-3.5.1".to_owned(),
            category: SecOpsCategory::FirewallPersistence,
            severity: SecOpsSeverity::Pass,
            title: "Reboot-persistent firewall hardening policy active".to_owned(),
            detail: format!(
                "Persisted 0600 hardening policy present; {active_ip_bans} active IP quarantine rule(s)."
            ),
            remediation_hint: "No action required.".to_owned(),
        }
    } else {
        SecOpsCheckFindingDto {
            check_id: "CIS-3.5.1".to_owned(),
            category: SecOpsCategory::FirewallPersistence,
            severity: SecOpsSeverity::Warning,
            title: "Reboot-persistent firewall hardening policy not applied".to_owned(),
            detail: "No persisted hardening_policy.json found under agent state directory."
                .to_owned(),
            remediation_hint:
                "Apply Host Security Hardening from the Hosts cockpit to persist netfilter chains across reboots."
                    .to_owned(),
        }
    });

    // 5. O_NOFOLLOW regular-file reboot-required marker
    let reboot_required = check_reboot_required_nofollow(&paths.root_mount);

    BlockingPosturePart {
        findings,
        fim_files_checked,
        wildcard_listeners_count,
        reboot_required,
        hardening_persisted,
        active_ip_bans,
    }
}

fn build_ssh_cis_findings(report: &common::HostSshPostureReport) -> Vec<SecOpsCheckFindingDto> {
    let mut out = Vec::with_capacity(4);

    if report.sshd_installed {
        let root_login = report
            .permit_root_login
            .as_deref()
            .map(str::to_ascii_lowercase);
        let root_finding = match root_login.as_deref() {
            Some("yes") => SecOpsCheckFindingDto {
                check_id: "CIS-5.2.8".to_owned(),
                category: SecOpsCategory::LinuxSsh,
                severity: SecOpsSeverity::Critical,
                title: "SSH root login is enabled".to_owned(),
                detail: "sshd_config sets PermitRootLogin yes.".to_owned(),
                remediation_hint:
                    "Set 'PermitRootLogin no' in /etc/ssh/sshd_config and reload sshd.".to_owned(),
            },
            Some("no") | Some("prohibit-password") | Some("without-password") => {
                SecOpsCheckFindingDto {
                    check_id: "CIS-5.2.8".to_owned(),
                    category: SecOpsCategory::LinuxSsh,
                    severity: SecOpsSeverity::Pass,
                    title: "SSH root password login restricted".to_owned(),
                    detail: format!(
                        "PermitRootLogin is set to '{}'.",
                        report.permit_root_login.as_deref().unwrap_or("no")
                    ),
                    remediation_hint: "No action required.".to_owned(),
                }
            }
            _ => SecOpsCheckFindingDto {
                check_id: "CIS-5.2.8".to_owned(),
                category: SecOpsCategory::LinuxSsh,
                severity: SecOpsSeverity::Warning,
                title: "SSH PermitRootLogin not explicitly hardened".to_owned(),
                detail: format!(
                    "Effective PermitRootLogin is {}.",
                    report.permit_root_login.as_deref().unwrap_or("unspecified")
                ),
                remediation_hint: "Explicitly configure 'PermitRootLogin no' in sshd_config."
                    .to_owned(),
            },
        };
        out.push(root_finding);

        let pwd_finding = match report.password_authentication {
            Some(false) => SecOpsCheckFindingDto {
                check_id: "CIS-5.2.11".to_owned(),
                category: SecOpsCategory::LinuxSsh,
                severity: SecOpsSeverity::Pass,
                title: "SSH password authentication disabled".to_owned(),
                detail: "PasswordAuthentication is explicitly disabled (no).".to_owned(),
                remediation_hint: "No action required.".to_owned(),
            },
            Some(true) => SecOpsCheckFindingDto {
                check_id: "CIS-5.2.11".to_owned(),
                category: SecOpsCategory::LinuxSsh,
                severity: SecOpsSeverity::Warning,
                title: "SSH password authentication is enabled".to_owned(),
                detail: "sshd_config permits password-based SSH logins, increasing brute-force risk."
                    .to_owned(),
                remediation_hint:
                    "Set 'PasswordAuthentication no' in /etc/ssh/sshd_config and enforce key-only or Zero-SSH access."
                        .to_owned(),
            },
            None => SecOpsCheckFindingDto {
                check_id: "CIS-5.2.11".to_owned(),
                category: SecOpsCategory::LinuxSsh,
                severity: SecOpsSeverity::Warning,
                title: "SSH PasswordAuthentication defaults to enabled".to_owned(),
                detail: "PasswordAuthentication is not explicitly set in sshd_config.".to_owned(),
                remediation_hint: "Set 'PasswordAuthentication no' explicitly in sshd_config."
                    .to_owned(),
            },
        };
        out.push(pwd_finding);
    }

    let extra_uid0: Vec<&str> = report
        .login_users
        .iter()
        .filter(|u| u.uid == 0 && u.username != "root")
        .map(|u| u.username.as_str())
        .collect();
    out.push(if extra_uid0.is_empty() {
        SecOpsCheckFindingDto {
            check_id: "CIS-6.2.5".to_owned(),
            category: SecOpsCategory::LinuxSsh,
            severity: SecOpsSeverity::Pass,
            title: "Root is the only UID 0 account".to_owned(),
            detail: "No unauthorized non-root UID 0 accounts detected in /etc/passwd.".to_owned(),
            remediation_hint: "No action required.".to_owned(),
        }
    } else {
        SecOpsCheckFindingDto {
            check_id: "CIS-6.2.5".to_owned(),
            category: SecOpsCategory::LinuxSsh,
            severity: SecOpsSeverity::Critical,
            title: "Non-root UID 0 accounts detected".to_owned(),
            detail: format!(
                "Additional UID 0 accounts found: {}.",
                sanitize_single_line(&extra_uid0.join(", "), 200)
            ),
            remediation_hint:
                "Audit and remove or re-assign UIDs for non-root accounts sharing UID 0."
                    .to_owned(),
        }
    });

    let wildcard_nopasswd = report
        .sudo_nopasswd
        .iter()
        .filter(|rule| rule.rule_summary.contains("ALL"))
        .count();
    out.push(if wildcard_nopasswd > 0 {
        SecOpsCheckFindingDto {
            check_id: "CIS-5.3.4".to_owned(),
            category: SecOpsCategory::LinuxSsh,
            severity: SecOpsSeverity::Warning,
            title: "Unrestricted NOPASSWD sudo rules present".to_owned(),
            detail: format!(
                "{wildcard_nopasswd} sudoers rule(s) grant broad NOPASSWD ALL privileges."
            ),
            remediation_hint: "Scope sudoers rules to specific binaries or require authentication."
                .to_owned(),
        }
    } else if !report.sudo_nopasswd.is_empty() {
        SecOpsCheckFindingDto {
            check_id: "CIS-5.3.4".to_owned(),
            category: SecOpsCategory::LinuxSsh,
            severity: SecOpsSeverity::Info,
            title: "Scoped NOPASSWD sudo rules present".to_owned(),
            detail: format!(
                "{} scoped NOPASSWD sudoers rule(s) detected.",
                report.sudo_nopasswd.len()
            ),
            remediation_hint: "Review scoped NOPASSWD rules periodically for least privilege."
                .to_owned(),
        }
    } else {
        SecOpsCheckFindingDto {
            check_id: "CIS-5.3.4".to_owned(),
            category: SecOpsCategory::LinuxSsh,
            severity: SecOpsSeverity::Pass,
            title: "No NOPASSWD sudo rules detected".to_owned(),
            detail: "Sudoers files contain zero passwordless privilege escalation rules."
                .to_owned(),
            remediation_hint: "No action required.".to_owned(),
        }
    });

    out
}

fn build_sysctl_cis_findings(proc_root: &Path) -> Vec<SecOpsCheckFindingDto> {
    if !proc_root.join("sys").is_dir() {
        return Vec::new();
    }
    let mut vals: BTreeMap<&str, String> = BTreeMap::new();
    for &(key, rel_path) in BASELINE_SYSCTL_ALLOWLIST {
        if let Some(val) = read_bounded_proc_sysctl(&proc_root.join(rel_path)) {
            vals.insert(key, val);
        }
    }

    let mut out = Vec::with_capacity(6);

    if let Some(aslr) = vals.get("kernel.randomize_va_space") {
        let sev = match aslr.as_str() {
            "2" => SecOpsSeverity::Pass,
            "1" => SecOpsSeverity::Warning,
            _ => SecOpsSeverity::Critical,
        };
        out.push(SecOpsCheckFindingDto {
            check_id: "CIS-1.5.1".to_owned(),
            category: SecOpsCategory::LinuxSysctl,
            severity: sev,
            title: "Address space layout randomization (ASLR)".to_owned(),
            detail: format!("kernel.randomize_va_space = {aslr} (recommended: 2)."),
            remediation_hint: "Set kernel.randomize_va_space = 2 via Sysctl drop-in.".to_owned(),
        });
    }

    if let Some(syncookies) = vals.get("net.ipv4.tcp_syncookies") {
        let sev = if syncookies == "1" {
            SecOpsSeverity::Pass
        } else {
            SecOpsSeverity::Warning
        };
        out.push(SecOpsCheckFindingDto {
            check_id: "CIS-3.2.8".to_owned(),
            category: SecOpsCategory::LinuxSysctl,
            severity: sev,
            title: "TCP SYN cookies protection".to_owned(),
            detail: format!("net.ipv4.tcp_syncookies = {syncookies} (recommended: 1)."),
            remediation_hint: "Set net.ipv4.tcp_syncookies = 1 via Sysctl drop-in.".to_owned(),
        });
    }

    if let Some(kptr) = vals.get("kernel.kptr_restrict") {
        let sev = if matches!(kptr.as_str(), "1" | "2") {
            SecOpsSeverity::Pass
        } else {
            SecOpsSeverity::Warning
        };
        out.push(SecOpsCheckFindingDto {
            check_id: "CIS-1.5.2".to_owned(),
            category: SecOpsCategory::LinuxSysctl,
            severity: sev,
            title: "Kernel pointer exposure restriction".to_owned(),
            detail: format!("kernel.kptr_restrict = {kptr} (recommended: >= 1)."),
            remediation_hint: "Set kernel.kptr_restrict = 2 via Sysctl drop-in.".to_owned(),
        });
    }

    if let Some(dmesg) = vals.get("kernel.dmesg_restrict") {
        let sev = if dmesg == "1" {
            SecOpsSeverity::Pass
        } else {
            SecOpsSeverity::Info
        };
        out.push(SecOpsCheckFindingDto {
            check_id: "CIS-1.5.3".to_owned(),
            category: SecOpsCategory::LinuxSysctl,
            severity: sev,
            title: "Kernel dmesg buffer access restriction".to_owned(),
            detail: format!("kernel.dmesg_restrict = {dmesg} (recommended: 1)."),
            remediation_hint: "Set kernel.dmesg_restrict = 1 via Sysctl drop-in.".to_owned(),
        });
    }

    if let Some(suid) = vals.get("fs.suid_dumpable") {
        let sev = if suid == "0" {
            SecOpsSeverity::Pass
        } else {
            SecOpsSeverity::Warning
        };
        out.push(SecOpsCheckFindingDto {
            check_id: "CIS-1.5.4".to_owned(),
            category: SecOpsCategory::LinuxSysctl,
            severity: sev,
            title: "Core dumps restricted for setuid binaries".to_owned(),
            detail: format!("fs.suid_dumpable = {suid} (recommended: 0)."),
            remediation_hint: "Set fs.suid_dumpable = 0 via Sysctl drop-in.".to_owned(),
        });
    }

    if let Some(rp) = vals.get("net.ipv4.conf.all.rp_filter") {
        let sev = if matches!(rp.as_str(), "1" | "2") {
            SecOpsSeverity::Pass
        } else {
            SecOpsSeverity::Warning
        };
        out.push(SecOpsCheckFindingDto {
            check_id: "CIS-3.2.7".to_owned(),
            category: SecOpsCategory::LinuxSysctl,
            severity: sev,
            title: "Reverse path filtering (rp_filter)".to_owned(),
            detail: format!("net.ipv4.conf.all.rp_filter = {rp} (recommended: 1 or 2)."),
            remediation_hint: "Set net.ipv4.conf.all.rp_filter = 1 via Sysctl drop-in.".to_owned(),
        });
    }

    out
}

fn build_fim_finding(
    fim_digests: &BTreeMap<String, common::FimFileDigest>,
) -> SecOpsCheckFindingDto {
    let mut present_count = 0usize;
    let mut world_writable: Vec<&str> = Vec::new();
    let mut sensitive_loose: Vec<&str> = Vec::new();

    for (path, digest) in fim_digests {
        if !digest.present {
            continue;
        }
        present_count += 1;
        if let Some(mode_str) = digest.mode_octal.as_deref()
            && let Ok(mode_bits) = u32::from_str_radix(mode_str, 8)
        {
            if (mode_bits & 0o002) != 0 {
                world_writable.push(path.as_str());
            } else if (path == "/etc/sudoers" && (mode_bits & 0o007) != 0)
                || (path == "/root/.ssh/authorized_keys" && (mode_bits & 0o077) != 0)
            {
                sensitive_loose.push(path.as_str());
            }
        }
    }

    if !world_writable.is_empty() {
        SecOpsCheckFindingDto {
            check_id: "HIDS-FIM-01".to_owned(),
            category: SecOpsCategory::FileIntegrity,
            severity: SecOpsSeverity::Critical,
            title: "Critical identity or SSH files are world-writable".to_owned(),
            detail: format!("World-writable FIM files: {}.", world_writable.join(", ")),
            remediation_hint: "Tighten file permissions immediately (e.g., chmod 0644/0440/0600)."
                .to_owned(),
        }
    } else if !sensitive_loose.is_empty() {
        SecOpsCheckFindingDto {
            check_id: "HIDS-FIM-01".to_owned(),
            category: SecOpsCategory::FileIntegrity,
            severity: SecOpsSeverity::Warning,
            title: "Sensitive identity or SSH files have overly broad permissions".to_owned(),
            detail: format!(
                "Overly broad FIM permissions: {}.",
                sensitive_loose.join(", ")
            ),
            remediation_hint:
                "Restrict /etc/sudoers to 0440 and /root/.ssh/authorized_keys to 0600.".to_owned(),
        }
    } else if present_count == 0 {
        SecOpsCheckFindingDto {
            check_id: "HIDS-FIM-01".to_owned(),
            category: SecOpsCategory::FileIntegrity,
            severity: SecOpsSeverity::Info,
            title: "No watched FIM identity files present under root mount".to_owned(),
            detail: "0 of 5 watchlist files were present during this scan.".to_owned(),
            remediation_hint: "Verify AGENT_ROOT_MOUNT points to the host filesystem root."
                .to_owned(),
        }
    } else {
        SecOpsCheckFindingDto {
            check_id: "HIDS-FIM-01".to_owned(),
            category: SecOpsCategory::FileIntegrity,
            severity: SecOpsSeverity::Pass,
            title: "Watched identity and SSH files hashed with safe permissions".to_owned(),
            detail: format!(
                "{present_count} watched POSIX/SSH file(s) hashed zero-content with compliant permissions."
            ),
            remediation_hint: "No action required.".to_owned(),
        }
    }
}

fn build_wildcard_listener_finding(wildcards: &[String]) -> SecOpsCheckFindingDto {
    let mut critical_ports: Vec<&str> = Vec::new();
    let mut warning_ports: Vec<&str> = Vec::new();

    for entry in wildcards {
        let port = entry
            .rsplit_once(':')
            .and_then(|(_, p)| p.parse::<u16>().ok());
        match port {
            Some(2375 | 8765) => critical_ports.push(entry.as_str()),
            Some(2379 | 5432 | 6379) => warning_ports.push(entry.as_str()),
            _ => {}
        }
    }

    if !critical_ports.is_empty() {
        SecOpsCheckFindingDto {
            check_id: "HIDS-NET-01".to_owned(),
            category: SecOpsCategory::FirewallPersistence,
            severity: SecOpsSeverity::Critical,
            title: "Unauthenticated high-risk TCP port bound on wildcard interface".to_owned(),
            detail: format!(
                "Wildcard listeners detected on critical ports: {}.",
                critical_ports.join(", ")
            ),
            remediation_hint:
                "Apply Host Security Hardening to close TCP :2375 and lock :8765 to loopback."
                    .to_owned(),
        }
    } else if !warning_ports.is_empty() {
        SecOpsCheckFindingDto {
            check_id: "HIDS-NET-01".to_owned(),
            category: SecOpsCategory::FirewallPersistence,
            severity: SecOpsSeverity::Warning,
            title: "Internal data-plane service bound on wildcard interface".to_owned(),
            detail: format!(
                "Wildcard listeners detected on data ports: {}.",
                warning_ports.join(", ")
            ),
            remediation_hint:
                "Ensure dedicated K8SAGENTS_* netfilter chains restrict internal services to loopback/LAN."
                    .to_owned(),
        }
    } else {
        SecOpsCheckFindingDto {
            check_id: "HIDS-NET-01".to_owned(),
            category: SecOpsCategory::FirewallPersistence,
            severity: SecOpsSeverity::Pass,
            title: "No exposed high-risk wildcard TCP listeners detected".to_owned(),
            detail: format!(
                "{} total wildcard TCP listener(s) observed.",
                wildcards.len()
            ),
            remediation_hint: "No action required.".to_owned(),
        }
    }
}

fn build_apt_patching_finding(security_upgradable: u32) -> SecOpsCheckFindingDto {
    if security_upgradable >= 10 {
        SecOpsCheckFindingDto {
            check_id: "CIS-1.9.1".to_owned(),
            category: SecOpsCategory::OsPatching,
            severity: SecOpsSeverity::Critical,
            title: "High backlog of pending OS security patches".to_owned(),
            detail: format!("{security_upgradable} security-pocket package update(s) pending."),
            remediation_hint:
                "Run Security-Only APT Upgrade from the Hosts cockpit during a maintenance window."
                    .to_owned(),
        }
    } else if security_upgradable > 0 {
        SecOpsCheckFindingDto {
            check_id: "CIS-1.9.1".to_owned(),
            category: SecOpsCategory::OsPatching,
            severity: SecOpsSeverity::Warning,
            title: "Pending OS security package updates".to_owned(),
            detail: format!("{security_upgradable} security-pocket package update(s) available."),
            remediation_hint:
                "Review and apply pending security updates using Zero-SSH APT patching.".to_owned(),
        }
    } else {
        SecOpsCheckFindingDto {
            check_id: "CIS-1.9.1".to_owned(),
            category: SecOpsCategory::OsPatching,
            severity: SecOpsSeverity::Pass,
            title: "OS security packages are up to date".to_owned(),
            detail: "0 security-pocket package upgrades pending.".to_owned(),
            remediation_hint: "No action required.".to_owned(),
        }
    }
}

fn build_reboot_required_finding(reboot_required: bool) -> SecOpsCheckFindingDto {
    if reboot_required {
        SecOpsCheckFindingDto {
            check_id: "CIS-1.9.2".to_owned(),
            category: SecOpsCategory::OsPatching,
            severity: SecOpsSeverity::Warning,
            title: "Host reboot required to activate kernel/library patches".to_owned(),
            detail: "/var/run/reboot-required marker is present on this host.".to_owned(),
            remediation_hint: "Drain workloads and schedule a controlled host reboot.".to_owned(),
        }
    } else {
        SecOpsCheckFindingDto {
            check_id: "CIS-1.9.2".to_owned(),
            category: SecOpsCategory::OsPatching,
            severity: SecOpsSeverity::Pass,
            title: "No pending kernel reboot marker".to_owned(),
            detail: "/var/run/reboot-required is not present.".to_owned(),
            remediation_hint: "No action required.".to_owned(),
        }
    }
}

#[derive(Default)]
struct DockerCisFindings {
    scanned: bool,
    privileged: Vec<String>,
    docker_sock_mounts: Vec<String>,
    host_namespaces: Vec<String>,
    root_users: Vec<String>,
    latest_tags: Vec<String>,
}

#[cfg(any(unix, test, feature = "test-support"))]
async fn inspect_docker_runtime_cis(docker: &DockerOps) -> DockerCisFindings {
    use bollard::container::ListContainersOptions;

    let Some(client) = docker.client() else {
        return DockerCisFindings::default();
    };

    let fut = async {
        let opts = ListContainersOptions::<String> {
            all: false,
            limit: Some(MAX_DOCKER_CIS_CONTAINERS as isize),
            ..Default::default()
        };
        let Ok(containers) = client.list_containers(Some(opts)).await else {
            return DockerCisFindings::default();
        };

        let mut out = DockerCisFindings {
            scanned: true,
            ..Default::default()
        };
        let sem = Arc::new(Semaphore::new(DOCKER_CIS_INSPECT_CONCURRENCY));
        let tasks = containers
            .into_iter()
            .take(MAX_DOCKER_CIS_CONTAINERS)
            .map(|c| {
                let client = client.clone();
                let sem = Arc::clone(&sem);
                async move {
                    let cid = c.id.unwrap_or_default();
                    if cid.is_empty() {
                        return None;
                    }
                    let display_name = c
                        .names
                        .as_ref()
                        .and_then(|v| v.first())
                        .map(|n| n.trim_start_matches('/').to_owned())
                        .filter(|n| !n.is_empty())
                        .unwrap_or_else(|| cid.chars().take(12).collect());
                    let clean_name = sanitize_single_line(&display_name, 128);
                    let list_image = c.image.unwrap_or_default();
                    let _permit = sem.acquire_owned().await.ok()?;
                    let inspected = client.inspect_container(&cid, None).await.ok()?;
                    Some((clean_name, list_image, inspected))
                }
            });

        let results = join_all(tasks).await;
        for (name, list_image, info) in results.into_iter().flatten() {
            let host_cfg = info.host_config.as_ref();
            let cfg = info.config.as_ref();

            if host_cfg.and_then(|h| h.privileged).unwrap_or(false) {
                out.privileged.push(name.clone());
            }

            let has_sock_mount = info.mounts.as_ref().is_some_and(|mounts| {
                mounts.iter().any(|m| {
                    m.source
                        .as_deref()
                        .is_some_and(|s| s.contains("docker.sock"))
                        || m.destination
                            .as_deref()
                            .is_some_and(|d| d.contains("docker.sock"))
                })
            }) || host_cfg
                .and_then(|h| h.binds.as_ref())
                .is_some_and(|binds| binds.iter().any(|b| b.contains("docker.sock")));
            if has_sock_mount {
                out.docker_sock_mounts.push(name.clone());
            }

            let uses_host_net = host_cfg
                .and_then(|h| h.network_mode.as_deref())
                .is_some_and(|net_ns| net_ns.eq_ignore_ascii_case("host"));
            let uses_host_pid = host_cfg
                .and_then(|h| h.pid_mode.as_deref())
                .is_some_and(|pid_ns| pid_ns.eq_ignore_ascii_case("host"));
            if uses_host_net || uses_host_pid {
                out.host_namespaces.push(name.clone());
            }

            let user_spec = cfg
                .and_then(|c| c.user.as_deref())
                .map(str::trim)
                .unwrap_or("");
            if is_root_container_user(user_spec) {
                out.root_users.push(name.clone());
            }

            let image_ref = cfg
                .and_then(|c| c.image.as_deref())
                .filter(|s| !s.is_empty())
                .unwrap_or(&list_image);
            if is_mutable_latest_image(image_ref) {
                out.latest_tags.push(name);
            }
        }

        out.privileged.sort();
        out.docker_sock_mounts.sort();
        out.host_namespaces.sort();
        out.root_users.sort();
        out.latest_tags.sort();
        out
    };

    tokio::time::timeout(DOCKER_BASELINE_TIMEOUT, fut)
        .await
        .unwrap_or_default()
}

#[cfg(not(any(unix, test, feature = "test-support")))]
async fn inspect_docker_runtime_cis(_docker: &DockerOps) -> DockerCisFindings {
    DockerCisFindings::default()
}

fn build_docker_cis_findings(cis: &DockerCisFindings) -> Vec<SecOpsCheckFindingDto> {
    let mut out = Vec::with_capacity(5);
    out.push(if cis.privileged.is_empty() {
        SecOpsCheckFindingDto {
            check_id: "CIS-D-5.4".to_owned(),
            category: SecOpsCategory::DockerRuntime,
            severity: SecOpsSeverity::Pass,
            title: "No privileged running containers".to_owned(),
            detail: "0 running Docker containers use HostConfig.Privileged=true.".to_owned(),
            remediation_hint: "No action required.".to_owned(),
        }
    } else {
        SecOpsCheckFindingDto {
            check_id: "CIS-D-5.4".to_owned(),
            category: SecOpsCategory::DockerRuntime,
            severity: SecOpsSeverity::Critical,
            title: "Privileged containers running".to_owned(),
            detail: format!(
                "{} container(s) run with --privileged: {}.",
                cis.privileged.len(),
                summarize_container_list(&cis.privileged)
            ),
            remediation_hint:
                "Drop --privileged and grant only the minimal Linux capabilities required."
                    .to_owned(),
        }
    });

    out.push(if cis.docker_sock_mounts.is_empty() {
        SecOpsCheckFindingDto {
            check_id: "CIS-D-5.31".to_owned(),
            category: SecOpsCategory::DockerRuntime,
            severity: SecOpsSeverity::Pass,
            title: "Docker daemon socket not mounted inside containers".to_owned(),
            detail: "0 running containers bind-mount docker.sock.".to_owned(),
            remediation_hint: "No action required.".to_owned(),
        }
    } else {
        SecOpsCheckFindingDto {
            check_id: "CIS-D-5.31".to_owned(),
            category: SecOpsCategory::DockerRuntime,
            severity: SecOpsSeverity::Critical,
            title: "Docker socket mounted inside running container(s)".to_owned(),
            detail: format!(
                "{} container(s) mount docker.sock: {}.",
                cis.docker_sock_mounts.len(),
                summarize_container_list(&cis.docker_sock_mounts)
            ),
            remediation_hint:
                "Remove /var/run/docker.sock bind mounts to prevent trivial container-to-root host escape."
                    .to_owned(),
        }
    });

    out.push(if cis.host_namespaces.is_empty() {
        SecOpsCheckFindingDto {
            check_id: "CIS-D-5.9".to_owned(),
            category: SecOpsCategory::DockerRuntime,
            severity: SecOpsSeverity::Pass,
            title: "Containers isolated from host network and PID namespaces".to_owned(),
            detail: "0 running containers share host network or PID namespaces.".to_owned(),
            remediation_hint: "No action required.".to_owned(),
        }
    } else {
        SecOpsCheckFindingDto {
            check_id: "CIS-D-5.9".to_owned(),
            category: SecOpsCategory::DockerRuntime,
            severity: SecOpsSeverity::Warning,
            title: "Containers sharing host network or PID namespace".to_owned(),
            detail: format!(
                "{} container(s) use host network/PID namespace: {}.",
                cis.host_namespaces.len(),
                summarize_container_list(&cis.host_namespaces)
            ),
            remediation_hint:
                "Use isolated bridge/overlay networks and dedicated PID namespaces where possible."
                    .to_owned(),
        }
    });

    out.push(if cis.root_users.is_empty() {
        SecOpsCheckFindingDto {
            check_id: "CIS-D-4.1".to_owned(),
            category: SecOpsCategory::DockerRuntime,
            severity: SecOpsSeverity::Pass,
            title: "Running containers specify non-root users".to_owned(),
            detail: "All inspected running containers specify a non-root UID/user.".to_owned(),
            remediation_hint: "No action required.".to_owned(),
        }
    } else {
        SecOpsCheckFindingDto {
            check_id: "CIS-D-4.1".to_owned(),
            category: SecOpsCategory::DockerRuntime,
            severity: SecOpsSeverity::Warning,
            title: "Containers running as root (UID 0 or default user)".to_owned(),
            detail: format!(
                "{} container(s) run as root/default user: {}.",
                cis.root_users.len(),
                summarize_container_list(&cis.root_users)
            ),
            remediation_hint: "Configure a non-root USER in Dockerfiles or Compose manifests."
                .to_owned(),
        }
    });

    out.push(if cis.latest_tags.is_empty() {
        SecOpsCheckFindingDto {
            check_id: "CIS-D-4.7".to_owned(),
            category: SecOpsCategory::DockerRuntime,
            severity: SecOpsSeverity::Pass,
            title: "Container images pinned to explicit version tags or digests".to_owned(),
            detail: "0 running containers deploy mutable :latest or untagged images.".to_owned(),
            remediation_hint: "No action required.".to_owned(),
        }
    } else {
        SecOpsCheckFindingDto {
            check_id: "CIS-D-4.7".to_owned(),
            category: SecOpsCategory::DockerRuntime,
            severity: SecOpsSeverity::Info,
            title: "Containers using mutable :latest or untagged images".to_owned(),
            detail: format!(
                "{} container(s) use :latest/untagged images: {}.",
                cis.latest_tags.len(),
                summarize_container_list(&cis.latest_tags)
            ),
            remediation_hint: "Pin container images to immutable semver tags or SHA-256 digests."
                .to_owned(),
        }
    });

    out
}

#[cfg(any(unix, test, feature = "test-support"))]
fn is_root_container_user(user_spec: &str) -> bool {
    if user_spec.is_empty() {
        return true;
    }
    let user_part = user_spec.split(':').next().unwrap_or("").trim();
    user_part.is_empty() || user_part == "0" || user_part.eq_ignore_ascii_case("root")
}

#[cfg(any(unix, test, feature = "test-support"))]
fn is_mutable_latest_image(image_ref: &str) -> bool {
    let trimmed = image_ref.trim();
    if trimmed.is_empty() || trimmed.contains("@sha256:") {
        return false;
    }
    let last_segment = trimmed.rsplit('/').next().unwrap_or(trimmed);
    match last_segment.rsplit_once(':') {
        None => true,
        Some((_, tag)) => tag.is_empty() || tag.eq_ignore_ascii_case("latest"),
    }
}

fn summarize_container_list(names: &[String]) -> String {
    const MAX_SHOWN: usize = 6;
    if names.len() <= MAX_SHOWN {
        sanitize_single_line(&names.join(", "), 240)
    } else {
        let head = names[..MAX_SHOWN].join(", ");
        sanitize_single_line(&format!("{head} (+{} more)", names.len() - MAX_SHOWN), 240)
    }
}

/// Inspects SSH/PAM failed & accepted authentication events from `/var/log/auth.log`,
/// `/var/log/secure`, or bounded `journalctl` fallback (`<= 2 MiB` tail, zero regex).
pub async fn inspect_auth_intrusion_radar(
    cfg: &SysOpsAgentConfig,
    req: InspectAuthIntrusionRadarRequest,
    paths: &SecOpsScanPaths,
) -> AgentResponse {
    if let Err(err) = req.validate() {
        return AgentResponse::Error {
            code: err.error_code(),
            message: err.to_string(),
        };
    }

    let now = Utc::now();
    let cutoff = now - chrono::Duration::seconds(i64::from(req.window_secs));
    let paths_owned = paths.clone();

    let file_scan = match tokio::task::spawn_blocking(move || {
        scan_auth_log_files(&paths_owned.root_mount, cutoff, now)
    })
    .await
    {
        Ok(Ok(res)) => res,
        Ok(Err(msg)) => {
            return AgentResponse::Error {
                code: ErrorCode::Forbidden,
                message: msg,
            };
        }
        Err(join_err) => {
            return AgentResponse::Error {
                code: ErrorCode::InternalError,
                message: format!("auth intrusion log scan task failed: {join_err}"),
            };
        }
    };

    let mut agg = file_scan.agg;
    let mut sources_scanned = file_scan.sources_scanned;
    let truncated = file_scan.truncated;

    if sources_scanned.is_empty() {
        let journal_bin = paths.journalctl_bin.as_deref().unwrap_or("journalctl");
        let args = vec![
            "-u".to_owned(),
            "ssh.service".to_owned(),
            "-u".to_owned(),
            "sshd.service".to_owned(),
            "--no-pager".to_owned(),
            "-n".to_owned(),
            MAX_JOURNAL_FALLBACK_LINES.to_owned(),
            "-o".to_owned(),
            "short-iso".to_owned(),
        ];
        if let Ok(out) = run_sysops_command(
            cfg,
            journal_bin,
            &args,
            &[],
            SECOPS_JOURNAL_FALLBACK_TIMEOUT,
        )
        .await
            && out.success
            && !out.stdout.trim().is_empty()
        {
            for line in out.stdout.lines() {
                ingest_auth_log_line(line, cutoff, now, &mut agg);
            }
            sources_scanned.push("journalctl:sshd".to_owned());
        }
    }

    let state_dir = paths.state_dir.clone();
    let active_bans = tokio::task::spawn_blocking(move || load_active_ip_banlist(&state_dir, now))
        .await
        .ok()
        .and_then(Result::ok)
        .unwrap_or_default();

    let banned_ips: BTreeSet<IpAddr> = active_bans
        .iter()
        .map(|entry| normalize_ip_addr(entry.ip))
        .collect();

    let mut offenders: Vec<AuthIntrusionOffenderDto> = agg
        .offenders
        .into_iter()
        .map(|(ip, stats)| AuthIntrusionOffenderDto {
            source_ip: ip,
            failed_count: stats.failed_count,
            targeted_users_redacted: stats
                .targeted_users
                .into_iter()
                .take(MAX_TARGETED_USERS_PER_OFFENDER)
                .collect(),
            last_seen: stats.last_seen,
            currently_banned: banned_ips.contains(&ip),
        })
        .collect();

    offenders.sort_by(|a, b| {
        b.failed_count
            .cmp(&a.failed_count)
            .then_with(|| b.last_seen.cmp(&a.last_seen))
            .then_with(|| a.source_ip.cmp(&b.source_ip))
    });
    offenders.truncate(usize::from(req.max_offenders));

    let snapshot = AuthIntrusionRadarSnapshot {
        failed_attempts_total: agg.failed_attempts_total,
        accepted_logins_total: agg.accepted_logins_total,
        offenders,
        active_bans,
        sources_scanned,
        truncated,
    };

    if let Err(err) = snapshot.validate() {
        return AgentResponse::Error {
            code: ErrorCode::InternalError,
            message: format!("auth intrusion snapshot failed validation: {err}"),
        };
    }

    AgentResponse::AuthIntrusionRadar(snapshot)
}

#[derive(Default)]
struct OffenderAccum {
    failed_count: u32,
    targeted_users: BTreeSet<String>,
    last_seen: Option<DateTime<Utc>>,
}

#[derive(Default)]
struct AuthLogAgg {
    failed_attempts_total: u32,
    accepted_logins_total: u32,
    offenders: BTreeMap<IpAddr, OffenderAccum>,
}

struct FileScanOutput {
    agg: AuthLogAgg,
    sources_scanned: Vec<String>,
    truncated: bool,
}

fn scan_auth_log_files(
    root_mount: &Path,
    cutoff: DateTime<Utc>,
    now: DateTime<Utc>,
) -> Result<FileScanOutput, String> {
    let mut agg = AuthLogAgg::default();
    let mut sources_scanned = Vec::new();
    let mut truncated = false;

    for rel in ["var/log/auth.log", "var/log/secure"] {
        let full = root_mount.join(rel);
        let Some((mut file, file_len)) = open_auth_log_regular_nofollow_opt(&full)? else {
            continue;
        };

        let mut offset = 0u64;
        if file_len > MAX_AUTH_LOG_SCAN_BYTES as u64 {
            offset = file_len - MAX_AUTH_LOG_SCAN_BYTES as u64;
            truncated = true;
            if let Err(err) = file.seek(SeekFrom::Start(offset)) {
                return Err(format!("failed seeking {}: {err}", full.display()));
            }
        }

        let mut raw = Vec::new();
        if let Err(err) = file
            .take(MAX_AUTH_LOG_SCAN_BYTES as u64)
            .read_to_end(&mut raw)
        {
            return Err(format!("failed reading {}: {err}", full.display()));
        }

        let text = String::from_utf8_lossy(&raw);
        let body = if offset > 0 {
            match text.find('\n') {
                Some(idx) => &text[idx + 1..],
                None => "",
            }
        } else {
            &text
        };

        for line in body.lines() {
            ingest_auth_log_line(line, cutoff, now, &mut agg);
        }
        sources_scanned.push(format!("/{rel}"));
    }

    Ok(FileScanOutput {
        agg,
        sources_scanned,
        truncated,
    })
}

fn ingest_auth_log_line(
    line: &str,
    cutoff: DateTime<Utc>,
    now: DateTime<Utc>,
    agg: &mut AuthLogAgg,
) {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return;
    }
    let ts = parse_syslog_or_iso_timestamp(trimmed, now);
    if let Some(parsed_ts) = ts
        && parsed_ts < cutoff
    {
        return;
    }

    if is_accepted_ssh_line(trimmed) {
        agg.accepted_logins_total = agg.accepted_logins_total.saturating_add(1);
        return;
    }

    if let Some((ip, maybe_user)) = parse_failed_auth_event(trimmed) {
        let norm_ip = normalize_ip_addr(ip);
        agg.failed_attempts_total = agg.failed_attempts_total.saturating_add(1);
        let entry = agg.offenders.entry(norm_ip).or_default();
        entry.failed_count = entry.failed_count.saturating_add(1);
        if let Some(parsed_ts) = ts
            && entry.last_seen.is_none_or(|prev| parsed_ts > prev)
        {
            entry.last_seen = Some(parsed_ts);
        }
        if let Some(raw_user) = maybe_user {
            let redacted = redact_targeted_username(&raw_user);
            if !redacted.is_empty() && entry.targeted_users.len() < MAX_TARGETED_USERS_PER_OFFENDER
            {
                entry.targeted_users.insert(redacted);
            }
        }
    }
}

fn is_accepted_ssh_line(line: &str) -> bool {
    line.contains("Accepted publickey for ")
        || line.contains("Accepted password for ")
        || line.contains("Accepted keyboard-interactive/pam for ")
        || line.contains("Accepted hostbased for ")
}

/// Zero-regex parser extracting `(source_ip, optional_username)` from SSHD / PAM failure lines.
pub fn parse_failed_auth_event(line: &str) -> Option<(IpAddr, Option<String>)> {
    if let Some(rest) = after_substring(line, "Failed password for invalid user ") {
        return parse_user_and_from_ip(rest);
    }
    if let Some(rest) = after_substring(line, "Failed password for ") {
        return parse_user_and_from_ip(rest);
    }
    if let Some(rest) = after_substring(line, "Failed publickey for invalid user ") {
        return parse_user_and_from_ip(rest);
    }
    if let Some(rest) = after_substring(line, "Failed publickey for ") {
        return parse_user_and_from_ip(rest);
    }
    if let Some(rest) = after_substring(line, "Failed keyboard-interactive/pam for invalid user ") {
        return parse_user_and_from_ip(rest);
    }
    if let Some(rest) = after_substring(line, "Failed keyboard-interactive/pam for ") {
        return parse_user_and_from_ip(rest);
    }
    if let Some(rest) = after_substring(line, "Invalid user ") {
        return parse_user_and_from_ip(rest);
    }
    if let Some(rest) = after_substring(line, "Connection closed by authenticating user ") {
        return parse_user_then_ip_token(rest);
    }
    if let Some(rest) = after_substring(line, "Connection closed by invalid user ") {
        return parse_user_then_ip_token(rest);
    }
    if let Some(rest) = after_substring(line, "Disconnected from authenticating user ") {
        return parse_user_then_ip_token(rest);
    }
    if let Some(rest) = after_substring(line, "Disconnected from invalid user ") {
        return parse_user_then_ip_token(rest);
    }
    if let Some(rest) = after_substring(line, "Did not receive identification string from ") {
        let ip = rest.split_whitespace().next().and_then(parse_ip_token)?;
        return Some((ip, None));
    }
    if let Some(rest) = after_substring(line, "Unable to negotiate with ") {
        let ip = rest.split_whitespace().next().and_then(parse_ip_token)?;
        return Some((ip, None));
    }
    if line.contains("authentication failure;")
        && let Some(rhost_rest) = after_substring(line, "rhost=")
    {
        let ip_tok = rhost_rest.split_whitespace().next().unwrap_or("");
        let ip = parse_ip_token(ip_tok)?;
        let user = after_substring(line, "user=")
            .and_then(|u| u.split_whitespace().next())
            .filter(|u| !u.is_empty())
            .map(str::to_owned);
        return Some((ip, user));
    }
    None
}

fn after_substring<'a>(haystack: &'a str, needle: &str) -> Option<&'a str> {
    haystack
        .find(needle)
        .map(|idx| &haystack[idx + needle.len()..])
}

fn parse_user_and_from_ip(rest: &str) -> Option<(IpAddr, Option<String>)> {
    let (user_part, after_from) = rest.split_once(" from ")?;
    let ip_tok = after_from.split_whitespace().next()?;
    let ip = parse_ip_token(ip_tok)?;
    let user = user_part.trim();
    let opt_user = (!user.is_empty()).then(|| user.to_owned());
    Some((ip, opt_user))
}

fn parse_user_then_ip_token(rest: &str) -> Option<(IpAddr, Option<String>)> {
    let mut parts = rest.split_whitespace();
    let user = parts.next()?.trim();
    let ip_tok = parts.next()?;
    let ip = parse_ip_token(ip_tok)?;
    let opt_user = (!user.is_empty()).then(|| user.to_owned());
    Some((ip, opt_user))
}

fn parse_ip_token(raw: &str) -> Option<IpAddr> {
    let clean = raw.trim_matches(|c: char| matches!(c, '[' | ']' | ',' | ';' | ':' | '"' | '\''));
    clean.parse::<IpAddr>().ok()
}

fn redact_targeted_username(raw: &str) -> String {
    let first = InStreamRedactor::redact_str(raw);
    let clean = sanitize_single_line(&first, 64);
    if clean.is_empty() {
        return String::new();
    }
    if clean.contains("[REDACTED]") {
        return "[REDACTED]".to_owned();
    }
    if clean.len() > 32
        && clean
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'=' | b'+' | b'/'))
    {
        return "[REDACTED_TOKEN]".to_owned();
    }
    clean
}

fn parse_syslog_or_iso_timestamp(line: &str, now: DateTime<Utc>) -> Option<DateTime<Utc>> {
    let first_tok = line.split_whitespace().next()?;
    if let Ok(dt) = DateTime::parse_from_rfc3339(first_tok) {
        return Some(dt.with_timezone(&Utc));
    }
    // `journalctl -o short-iso` emits `2026-12-18T09:10:00+0000` (without colon in tz offset)
    if first_tok.len() >= 19
        && first_tok.as_bytes().get(4) == Some(&b'-')
        && first_tok.as_bytes().get(10) == Some(&b'T')
        && let Ok(dt) = DateTime::parse_from_str(first_tok, "%Y-%m-%dT%H:%M:%S%z")
    {
        return Some(dt.with_timezone(&Utc));
    }
    // Traditional BSD syslog: `Dec 18 09:10:00 ...`
    let mut toks = line.split_whitespace();
    let month_str = toks.next()?;
    let day_str = toks.next()?;
    let time_str = toks.next()?;
    let month = match month_str {
        "Jan" => 1,
        "Feb" => 2,
        "Mar" => 3,
        "Apr" => 4,
        "May" => 5,
        "Jun" => 6,
        "Jul" => 7,
        "Aug" => 8,
        "Sep" => 9,
        "Oct" => 10,
        "Nov" => 11,
        "Dec" => 12,
        _ => return None,
    };
    let day: u32 = day_str.parse().ok()?;
    let time = NaiveTime::parse_from_str(time_str, "%H:%M:%S").ok()?;
    let year = now.year();
    let date = NaiveDate::from_ymd_opt(year, month, day)?;
    let mut candidate = Utc.from_utc_datetime(&NaiveDateTime::new(date, time));
    if candidate > now + chrono::Duration::hours(24)
        && let Some(prev_date) = NaiveDate::from_ymd_opt(year - 1, month, day)
    {
        candidate = Utc.from_utc_datetime(&NaiveDateTime::new(prev_date, time));
    }
    Some(candidate)
}

#[cfg(unix)]
fn open_auth_log_regular_nofollow_opt(path: &Path) -> Result<Option<(File, u64)>, String> {
    use rustix::fs::{CWD, FileType, Mode, OFlags, fstat, openat};

    let Some(parent) = path.parent() else {
        return Ok(None);
    };
    let Some(file_name) = path.file_name() else {
        return Ok(None);
    };
    let dir_fd = match openat(
        CWD,
        parent,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(fd) => fd,
        Err(err) if err == rustix::io::Errno::NOENT => return Ok(None),
        Err(err) => {
            return Err(format!(
                "refusing to open auth log parent directory {}: {err}",
                parent.display()
            ));
        }
    };
    let fd = match openat(
        &dir_fd,
        file_name,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(fd) => fd,
        Err(err) if err == rustix::io::Errno::NOENT => return Ok(None),
        Err(err) if err == rustix::io::Errno::LOOP => {
            return Err(format!(
                "refusing to open symlinked auth log {}",
                path.display()
            ));
        }
        Err(err) => {
            return Err(format!("failed opening auth log {}: {err}", path.display()));
        }
    };
    let st = fstat(&fd).map_err(|err| format!("fstat failed for {}: {err}", path.display()))?;
    if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
        return Err(format!(
            "refusing to read non-regular auth log {}",
            path.display()
        ));
    }
    let len = u64::try_from(st.st_size).unwrap_or(0);
    Ok(Some((File::from(fd), len)))
}

#[cfg(not(unix))]
fn open_auth_log_regular_nofollow_opt(path: &Path) -> Result<Option<(File, u64)>, String> {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(err) => {
            return Err(format!(
                "failed inspecting auth log {}: {err}",
                path.display()
            ));
        }
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(format!(
            "refusing to open symlinked or non-regular auth log {}",
            path.display()
        ));
    }
    let file = File::open(path)
        .map_err(|err| format!("failed opening auth log {}: {err}", path.display()))?;
    Ok(Some((file, meta.len())))
}

#[cfg(unix)]
fn check_reboot_required_nofollow(root_mount: &Path) -> bool {
    use rustix::fs::{CWD, FileType, Mode, OFlags, fstat, openat};

    let target = root_mount.join("var/run/reboot-required");
    let Some(parent) = target.parent() else {
        return false;
    };
    let Some(name) = target.file_name() else {
        return false;
    };
    // Allow symlinked `/var/run -> /run` parent dir while enforcing `O_NOFOLLOW` on leaf file.
    let Ok(dir_fd) = openat(
        CWD,
        parent,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    ) else {
        return false;
    };
    let Ok(fd) = openat(
        &dir_fd,
        name,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    ) else {
        return false;
    };
    fstat(&fd)
        .map(|st| FileType::from_raw_mode(st.st_mode) == FileType::RegularFile)
        .unwrap_or(false)
}

#[cfg(not(unix))]
fn check_reboot_required_nofollow(root_mount: &Path) -> bool {
    let target = root_mount.join("var/run/reboot-required");
    fs::symlink_metadata(&target)
        .map(|m| !m.file_type().is_symlink() && m.is_file())
        .unwrap_or(false)
}

#[cfg(unix)]
fn read_bounded_proc_sysctl(path: &Path) -> Option<String> {
    use rustix::fs::{CWD, FileType, Mode, OFlags, fstat, openat};

    let fd = openat(
        CWD,
        path,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .ok()?;
    let st = fstat(&fd).ok()?;
    if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
        return None;
    }
    let mut raw = Vec::new();
    File::from(fd)
        .take(MAX_SYSCTL_VALUE_BYTES)
        .read_to_end(&mut raw)
        .ok()?;
    let trimmed = String::from_utf8_lossy(&raw).trim().to_owned();
    (!trimmed.is_empty()).then_some(trimmed)
}

#[cfg(not(unix))]
fn read_bounded_proc_sysctl(path: &Path) -> Option<String> {
    let meta = fs::symlink_metadata(path).ok()?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return None;
    }
    let mut raw = Vec::new();
    File::open(path)
        .ok()?
        .take(MAX_SYSCTL_VALUE_BYTES)
        .read_to_end(&mut raw)
        .ok()?;
    let trimmed = String::from_utf8_lossy(&raw).trim().to_owned();
    (!trimmed.is_empty()).then_some(trimmed)
}
