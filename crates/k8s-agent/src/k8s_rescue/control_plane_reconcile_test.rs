#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use super::*;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
#[cfg(all(target_os = "windows", target_env = "gnu"))]
use std::sync::atomic::AtomicUsize;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(prefix: &str) -> Self {
        let p = std::env::temp_dir().join(format!("{prefix}-{}", Uuid::new_v4()));
        fs::create_dir_all(&p).unwrap();
        Self(p)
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

fn write_test_script(dir: &Path, name: &str, unix_body: &str, win_body: &str) -> PathBuf {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = win_body;
        let path = dir.join(format!("{name}.sh"));
        fs::write(&path, format!("#!/bin/sh\n{unix_body}\n")).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
        path
    }
    #[cfg(windows)]
    {
        let _ = unix_body;
        let path = dir.join(format!("{name}.cmd"));
        fs::write(&path, format!("@echo off\r\n{win_body}\r\n")).unwrap();
        path
    }
}

#[cfg(all(target_os = "windows", target_env = "gnu"))]
fn write_bearer_kubeconfig(path: &Path, port: u16, token: &str) {
    let yaml = format!(
        "apiVersion: v1\nkind: Config\nclusters:\n- name: kubernetes\n  cluster:\n    server: https://127.0.0.1:{port}\ncontexts:\n- name: ctx\n  context:\n    cluster: kubernetes\n    user: u\ncurrent-context: ctx\nusers:\n- name: u\n  user:\n    token: {token}\n"
    );
    fs::write(path, yaml).unwrap();
}

#[test]
fn pure_parsers_manifest_flags_cilium_semver_and_raii_tmp_file_cleanup() {
    let dir = TempDirGuard::new("w106_parsers");
    let cm = dir.path().join("kube-controller-manager.yaml");
    fs::write(
        &cm,
        "spec:\n  containers:\n  - command:\n    - kube-controller-manager\n    - --cluster-cidr=10.244.0.0/16\n",
    )
    .unwrap();
    assert_eq!(
        extract_manifest_flag_value(&cm, "--cluster-cidr=").as_deref(),
        Some("10.244.0.0/16")
    );

    let bad_cm = dir.path().join("bad.yaml");
    fs::write(&bad_cm, "  - --cluster-cidr=10.244.0.0/16;rm -rf /\n").unwrap();
    assert!(extract_manifest_flag_value(&bad_cm, "--cluster-cidr=").is_none());

    assert_eq!(
        extract_cached_cilium_version(
            "registry.k8s.io/etcd:3.5.15-0\nquay.io/cilium/cilium:v1.16.5@sha256:abcdef\n"
        )
        .as_deref(),
        Some("1.16.5")
    );
    assert!(extract_cached_cilium_version("quay.io/cilium/cilium:latest\n").is_none());
    assert!(extract_cached_cilium_version("quay.io/cilium/cilium:v1.16;evil\n").is_none());

    let created_path = {
        let guard = EphemeralKubeadmConfigFile::create_0600("kind: ClusterConfiguration\n")
            .expect("create ephemeral yaml");
        assert!(guard.path().is_file());
        guard.path().to_path_buf()
    };
    assert!(
        !created_path.exists(),
        "EphemeralKubeadmConfigFile Drop must unlink temp file"
    );

    let sibling = resolve_sibling_super_admin_path(&dir.path().join("admin.conf")).unwrap();
    assert_eq!(sibling, dir.path().join(SUPER_ADMIN_KUBECONFIG_FILENAME));
    assert!(!is_regular_non_symlink(dir.path()));
    assert!(!is_regular_non_symlink(&sibling));
}

#[cfg(all(target_os = "windows", target_env = "gnu"))]
#[tokio::test]
async fn break_glass_super_admin_restores_crb_reconciles_kubeadm_cni_and_cleans_tmp_yaml() {
    let dir = TempDirGuard::new("w106_reconcile_e2e");
    let manifests = dir.path().join("manifests");
    let pki_dir = dir.path().join("pki");
    let cni_dir = dir.path().join("cni");
    let pod_logs = dir.path().join("pods");
    let quarantine = dir.path().join("quarantine");
    let etcd_data = dir.path().join("etcd");
    for d in [
        &manifests,
        &pki_dir,
        &cni_dir,
        &pod_logs,
        &quarantine,
        &etcd_data,
    ] {
        fs::create_dir_all(d).unwrap();
    }

    fs::write(
        manifests.join("kube-controller-manager.yaml"),
        "spec:\n  containers:\n  - command:\n    - kube-controller-manager\n    - --cluster-cidr=10.244.0.0/16\n",
    )
    .unwrap();
    fs::write(
        manifests.join("kube-apiserver.yaml"),
        "spec:\n  containers:\n  - command:\n    - kube-apiserver\n    - --service-cluster-ip-range=10.96.0.0/12\n",
    )
    .unwrap();
    fs::write(cni_dir.join("05-cilium.conflist"), "{}").unwrap();

    let crb_created = Arc::new(AtomicBool::new(false));
    let post_crb_hits = Arc::new(AtomicUsize::new(0));
    let admin_nodes_200_hits = Arc::new(AtomicUsize::new(0));
    let crb_flag = Arc::clone(&crb_created);
    let post_hits = Arc::clone(&post_crb_hits);
    let nodes_200 = Arc::clone(&admin_nodes_200_hits);

    let listener = TcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
        .await
        .unwrap();
    let api_addr = listener.local_addr().unwrap();
    let admin_tok = format!("{}_{}", "tok-admin", Uuid::new_v4().simple());
    let super_tok = format!("{}_{}", "tok-super", Uuid::new_v4().simple());
    let admin_tok_srv = admin_tok.clone();
    let super_tok_srv = super_tok.clone();

    let srv = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let crb_flag = Arc::clone(&crb_flag);
            let post_hits = Arc::clone(&post_hits);
            let nodes_200 = Arc::clone(&nodes_200);
            let a_tok = admin_tok_srv.clone();
            let s_tok = super_tok_srv.clone();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 8192];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let first_line = req.lines().next().unwrap_or("");
                let mut parts = first_line.split_whitespace();
                let method = parts.next().unwrap_or("");
                let path = parts.next().unwrap_or("");
                let is_super = req.contains(&format!("Bearer {s_tok}"));
                let is_admin = req.contains(&format!("Bearer {a_tok}"));

                let (status, body) = match (method, path) {
                    ("POST", "/apis/rbac.authorization.k8s.io/v1/clusterrolebindings")
                        if is_super && req.contains("kubeadm:cluster-admins") =>
                    {
                        post_hits.fetch_add(1, Ordering::SeqCst);
                        crb_flag.store(true, Ordering::SeqCst);
                        ("201 Created", r#"{"kind":"ClusterRoleBinding"}"#)
                    }
                    ("GET", p) if p.starts_with("/api/v1/nodes") && is_admin => {
                        if crb_flag.load(Ordering::SeqCst) {
                            nodes_200.fetch_add(1, Ordering::SeqCst);
                            (
                                "200 OK",
                                r#"{"items":[{"metadata":{"name":"k8s-master-60"},"status":{"conditions":[{"type":"Ready","status":"True"}]}}]}"#,
                            )
                        } else {
                            (
                                "403 Forbidden",
                                r#"{"kind":"Status","status":"Failure","code":403,"message":"nodes is forbidden"}"#,
                            )
                        }
                    }
                    ("GET", "/version") if is_admin => ("200 OK", r#"{"gitVersion":"v1.35.8"}"#),
                    ("GET", "/api/v1/namespaces/kube-system/configmaps/kubeadm-config")
                        if is_admin =>
                    {
                        ("404 Not Found", r#"{"kind":"Status","code":404}"#)
                    }
                    ("GET", "/apis/apps/v1/namespaces/kube-system/daemonsets") if is_admin => {
                        ("200 OK", r#"{"items":[]}"#)
                    }
                    _ => ("404 Not Found", r#"{"kind":"Status","code":404}"#),
                };
                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.shutdown().await;
            });
        }
    });

    let admin_kc = dir.path().join("admin.conf");
    let super_kc = dir.path().join("super-admin.conf");
    write_bearer_kubeconfig(&admin_kc, api_addr.port(), &admin_tok);
    write_bearer_kubeconfig(&super_kc, api_addr.port(), &super_tok);

    let kubeadm_log = dir.path().join("kubeadm.log");
    let kubeadm_cfg_capture = dir.path().join("captured_kubeadm.yaml");
    let cilium_log = dir.path().join("cilium.log");
    let systemctl_log = dir.path().join("systemctl.log");

    let fake_kubeadm = write_test_script(
        dir.path(),
        "fake-kubeadm",
        &format!(
            "echo \"HOME=$HOME|KC=$KUBECONFIG|ARGS=$*\" >> '{}'\n\
             if [ \"$4\" = \"kubeadm\" ] && [ \"$5\" = \"--config\" ] && [ -f \"$6\" ]; then cp \"$6\" '{}'; fi\nexit 0",
            kubeadm_log.display(),
            kubeadm_cfg_capture.display()
        ),
        &format!(
            "echo HOME=%HOME%^|KC=%KUBECONFIG%^|ARGS=%* >> \"{}\"\r\n\
             if \"%4\"==\"kubeadm\" if \"%5\"==\"--config\" copy /Y \"%6\" \"{}\" >nul\r\nexit /b 0",
            kubeadm_log.display(),
            kubeadm_cfg_capture.display()
        ),
    );
    let fake_ctr = write_test_script(
        dir.path(),
        "fake-ctr",
        "echo 'quay.io/cilium/cilium:v1.17.2'\nexit 0",
        "echo quay.io/cilium/cilium:v1.17.2\r\nexit /b 0",
    );
    let fake_cilium = write_test_script(
        dir.path(),
        "fake-cilium",
        &format!(
            "echo \"HOME=$HOME|KC=$KUBECONFIG|ARGS=$*\" >> '{}'\nexit 0",
            cilium_log.display()
        ),
        &format!(
            "echo HOME=%HOME%^|KC=%KUBECONFIG%^|ARGS=%* >> \"{}\"\r\nexit /b 0",
            cilium_log.display()
        ),
    );
    let fake_systemctl = write_test_script(
        dir.path(),
        "fake-systemctl",
        &format!("echo \"$*\" >> '{}'\nexit 0", systemctl_log.display()),
        &format!("echo %* >> \"{}\"\r\nexit /b 0", systemctl_log.display()),
    );

    let paths = EtcdRepairPaths {
        manifests_dir: manifests,
        etcd_data_dir: etcd_data,
        quarantine_dir: quarantine,
        pod_logs_dir: pod_logs,
        pki_dir,
        cni_dir,
        admin_kubeconfig_path: admin_kc.clone(),
        etcd_probe_addr: api_addr,
        apiserver_probe_addr: api_addr,
        pause_wait: Duration::ZERO,
        tier2_pause_wait: Duration::ZERO,
        tier1_probe_budget: Duration::from_millis(200),
        tier2_probe_budget: Duration::from_secs(2),
        probe_interval: Duration::from_millis(20),
        ctr_bin: fake_ctr.to_string_lossy().into_owned(),
        kubeadm_bin: fake_kubeadm.to_string_lossy().into_owned(),
        systemctl_bin: fake_systemctl.to_string_lossy().into_owned(),
        cilium_bin: fake_cilium.to_string_lossy().into_owned(),
        helm_bin: dir.path().join("no-helm").to_string_lossy().into_owned(),
    };

    let mut logs = Vec::new();
    reconcile_control_plane_after_etcd_recovery(&paths, true, &mut logs).await;
    let joined = logs.join("\n");

    assert!(
        crb_created.load(Ordering::SeqCst),
        "expected super-admin.conf to restore kubeadm:cluster-admins CRB; logs:\n{joined}"
    );
    assert_eq!(post_crb_hits.load(Ordering::SeqCst), 1);
    assert!(
        admin_nodes_200_hits.load(Ordering::SeqCst) >= 2,
        "expected post-RBAC admin.conf /api/v1/nodes 200 OK; logs:\n{joined}"
    );
    assert!(!joined.contains(&admin_tok), "admin token leaked in logs");
    assert!(
        !joined.contains(&super_tok),
        "super-admin token leaked in logs"
    );

    let ka_log = fs::read_to_string(&kubeadm_log).unwrap();
    assert!(
        ka_log.contains("HOME=/tmp"),
        "kubeadm missing HOME=/tmp: {ka_log}"
    );
    assert!(
        ka_log.contains(&format!("KC={}", admin_kc.display())),
        "kubeadm missing KUBECONFIG: {ka_log}"
    );
    assert!(ka_log.contains("init phase upload-config kubeadm --config"));
    assert!(ka_log.contains("init phase upload-config kubelet"));
    assert!(ka_log.contains("init phase bootstrap-token"));
    assert!(ka_log.contains("init phase addon all"));

    let captured = fs::read_to_string(&kubeadm_cfg_capture).unwrap();
    assert!(captured.contains("10.244.0.0/16"));
    assert!(captured.contains("10.96.0.0/12"));
    assert!(captured.contains("v1.35.8"));
    let leftover_tmp: Vec<_> = fs::read_dir(ephemeral_config_base_dir())
        .unwrap()
        .flatten()
        .filter(|e| {
            e.file_name()
                .to_string_lossy()
                .starts_with("k8sagents-kubeadm-reconcile-")
        })
        .collect();
    assert!(
        leftover_tmp.is_empty(),
        "ephemeral kubeadm config YAML must be unlinked by RAII Drop: {leftover_tmp:?}"
    );

    let cil_log = fs::read_to_string(&cilium_log).unwrap();
    assert!(
        cil_log.contains("HOME=/tmp"),
        "cilium log missing HOME=/tmp: {cil_log}"
    );
    assert!(
        cil_log
            .replace('"', "")
            .contains("install --version 1.17.2 --wait=false"),
        "expected cilium install args, got: {cil_log}"
    );
    assert!(joined.contains("k8s-master-60"));

    // Verify unit-test guard: missing kubeconfigs + is_tier2=false skips cleanly without touching CLIs.
    let no_kc_dir = TempDirGuard::new("w106_no_kc");
    let mut no_kc_paths = paths;
    no_kc_paths.admin_kubeconfig_path = no_kc_dir.path().join("admin.conf");
    let mut skip_logs = Vec::new();
    reconcile_control_plane_after_etcd_recovery(&no_kc_paths, false, &mut skip_logs).await;
    assert!(
        skip_logs
            .iter()
            .any(|l| l.contains("no host kubeconfig present; skipped")),
        "expected clean skip log when no kubeconfig present: {skip_logs:?}"
    );

    srv.abort();
}

#[cfg(all(target_os = "windows", target_env = "gnu"))]
#[tokio::test]
async fn conflict_409_uses_idempotent_put_helm_fallback_and_rejects_out_of_root_super_admin() {
    let dir = TempDirGuard::new("w106_reconcile_409_helm");
    let manifests = dir.path().join("manifests");
    let pki_dir = dir.path().join("pki");
    let outside_dir = dir.path().join("outside");
    let cni_dir = dir.path().join("cni");
    let pod_logs = dir.path().join("pods");
    let quarantine = dir.path().join("quarantine");
    let etcd_data = dir.path().join("etcd");
    for d in [
        &manifests,
        &pki_dir,
        &outside_dir,
        &cni_dir,
        &pod_logs,
        &quarantine,
        &etcd_data,
    ] {
        fs::create_dir_all(d).unwrap();
    }

    let put_crb_hits = Arc::new(AtomicUsize::new(0));
    let put_hits = Arc::clone(&put_crb_hits);
    let listener = TcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
        .await
        .unwrap();
    let api_addr = listener.local_addr().unwrap();
    let admin_tok = format!("{}_{}", "tok-admin-409", Uuid::new_v4().simple());
    let super_tok = format!("{}_{}", "tok-super-409", Uuid::new_v4().simple());
    let a_srv = admin_tok.clone();
    let s_srv = super_tok.clone();

    let srv = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let put_hits = Arc::clone(&put_hits);
            let a_tok = a_srv.clone();
            let s_tok = s_srv.clone();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 8192];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let first_line = req.lines().next().unwrap_or("");
                let mut parts = first_line.split_whitespace();
                let method = parts.next().unwrap_or("");
                let path = parts.next().unwrap_or("");
                let is_super = req.contains(&format!("Bearer {s_tok}"));
                let is_admin = req.contains(&format!("Bearer {a_tok}"));

                let (status, body) = match (method, path) {
                    ("POST", "/apis/rbac.authorization.k8s.io/v1/clusterrolebindings")
                        if is_super =>
                    {
                        ("409 Conflict", r#"{"kind":"Status","code":409}"#)
                    }
                    (
                        "PUT",
                        "/apis/rbac.authorization.k8s.io/v1/clusterrolebindings/kubeadm:cluster-admins",
                    ) if is_super => {
                        put_hits.fetch_add(1, Ordering::SeqCst);
                        ("200 OK", r#"{"kind":"ClusterRoleBinding"}"#)
                    }
                    ("GET", p) if p.starts_with("/api/v1/nodes") && is_admin => {
                        if put_hits.load(Ordering::SeqCst) > 0 {
                            ("200 OK", r#"{"items":[]}"#)
                        } else {
                            ("403 Forbidden", r#"{"kind":"Status","code":403}"#)
                        }
                    }
                    ("GET", "/apis/apps/v1/namespaces/kube-system/daemonsets") if is_admin => {
                        ("200 OK", r#"{"items":[]}"#)
                    }
                    _ => ("200 OK", r#"{}"#),
                };
                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.shutdown().await;
            });
        }
    });

    let admin_kc = dir.path().join("admin.conf");
    let super_kc = dir.path().join("super-admin.conf");
    write_bearer_kubeconfig(&admin_kc, api_addr.port(), &admin_tok);

    // Adversarial Case A: super-admin.conf pointing outside pki_dir MUST be rejected!
    let outside_key = outside_dir.join("stolen.key");
    let ca = common::generate_ca_cert("w106-escape-ca", 7).unwrap();
    fs::write(&outside_key, ca.key_pem.as_str()).unwrap();
    fs::write(pki_dir.join("sa.crt"), &ca.cert_pem).unwrap();
    let bad_super_yaml = format!(
        "apiVersion: v1\nkind: Config\nclusters:\n- name: k\n  cluster:\n    server: https://127.0.0.1:{}\nusers:\n- name: s\n  user:\n    client-certificate: {}\n    client-key: {}\n",
        api_addr.port(),
        pki_dir.join("sa.crt").display(),
        outside_key.display()
    );
    fs::write(&super_kc, bad_super_yaml).unwrap();

    let helm_log = dir.path().join("helm.log");
    let fake_helm = write_test_script(
        dir.path(),
        "fake-helm",
        &format!(
            "echo \"HOME=$HOME|ARGS=$*\" >> '{}'\nexit 0",
            helm_log.display()
        ),
        &format!(
            "echo HOME=%HOME%^|ARGS=%* >> \"{}\"\r\nexit /b 0",
            helm_log.display()
        ),
    );
    let fake_ctr = write_test_script(
        dir.path(),
        "fake-ctr",
        "echo 'quay.io/cilium/cilium:v1.16.4'\nexit 0",
        "echo quay.io/cilium/cilium:v1.16.4\r\nexit /b 0",
    );
    let missing = dir
        .path()
        .join("missing-bin")
        .to_string_lossy()
        .into_owned();

    let paths = EtcdRepairPaths {
        manifests_dir: manifests,
        etcd_data_dir: etcd_data,
        quarantine_dir: quarantine,
        pod_logs_dir: pod_logs,
        pki_dir,
        cni_dir,
        admin_kubeconfig_path: admin_kc,
        etcd_probe_addr: api_addr,
        apiserver_probe_addr: api_addr,
        pause_wait: Duration::ZERO,
        tier2_pause_wait: Duration::ZERO,
        tier1_probe_budget: Duration::from_millis(100),
        tier2_probe_budget: Duration::from_secs(1),
        probe_interval: Duration::from_millis(20),
        ctr_bin: fake_ctr.to_string_lossy().into_owned(),
        kubeadm_bin: missing.clone(),
        systemctl_bin: missing.clone(),
        cilium_bin: missing,
        helm_bin: fake_helm.to_string_lossy().into_owned(),
    };

    let mut bad_logs = Vec::new();
    reconcile_control_plane_after_etcd_recovery(&paths, false, &mut bad_logs).await;
    assert_eq!(
        put_crb_hits.load(Ordering::SeqCst),
        0,
        "out-of-PKI-root super-admin.conf must be rejected"
    );
    assert!(
        bad_logs
            .iter()
            .any(|l| l.contains("outside confined PKI root")),
        "expected PKI confinement rejection log, got: {bad_logs:?}"
    );

    // Case B: valid super-admin.conf gets 409 on POST -> idempotently PUTs CRB -> helm fallback runs!
    write_bearer_kubeconfig(&super_kc, api_addr.port(), &super_tok);
    let mut ok_logs = Vec::new();
    reconcile_control_plane_after_etcd_recovery(&paths, false, &mut ok_logs).await;
    assert_eq!(put_crb_hits.load(Ordering::SeqCst), 1);
    let h_log = fs::read_to_string(&helm_log).unwrap();
    assert!(h_log.contains("HOME=/tmp"));
    assert!(h_log.contains("upgrade --install cilium cilium --repo https://helm.cilium.io/"));
    assert!(h_log.contains("--version 1.16.4"));

    srv.abort();
}

#[cfg(not(all(target_os = "windows", target_env = "gnu")))]
#[tokio::test]
async fn break_glass_super_admin_mtls_loopback_restores_crb_over_real_rustls() {
    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD as B64;
    use common::P256SigningKey;
    use rcgen::{
        BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose,
        IsCa, Issuer, KeyUsagePurpose, SanType,
    };
    use rustls::RootCertStore;
    use rustls::server::WebPkiClientVerifier;
    use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
    use tokio_rustls::TlsAcceptor;

    fn first_cert(pem_str: &str) -> CertificateDer<'static> {
        let parsed = x509_parser::pem::Pem::iter_from_buffer(pem_str.as_bytes())
            .next()
            .unwrap()
            .unwrap();
        CertificateDer::from(parsed.contents)
    }
    fn first_key(pem_str: &str) -> PrivateKeyDer<'static> {
        let parsed = x509_parser::pem::Pem::iter_from_buffer(pem_str.as_bytes())
            .next()
            .unwrap()
            .unwrap();
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(parsed.contents))
    }

    let dir = TempDirGuard::new("w106_reconcile_mtls");
    let pki_dir = dir.path().join("pki");
    let manifests = dir.path().join("manifests");
    let cni_dir = dir.path().join("cni");
    let pod_logs = dir.path().join("pods");
    let quarantine = dir.path().join("quarantine");
    let etcd_data = dir.path().join("etcd");
    for d in [
        &pki_dir,
        &manifests,
        &cni_dir,
        &pod_logs,
        &quarantine,
        &etcd_data,
    ] {
        fs::create_dir_all(d).unwrap();
    }

    let ca_kp = P256SigningKey::generate().unwrap();
    let mut ca_params = CertificateParams::default();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let mut ca_dn = DistinguishedName::new();
    ca_dn.push(DnType::CommonName, "w106-k8s-ca");
    ca_params.distinguished_name = ca_dn;
    let ca_cert = ca_params.self_signed(&ca_kp).unwrap();
    let issuer = Issuer::new(ca_params, ca_kp);
    let ca_pem = ca_cert.pem();

    let srv_kp = P256SigningKey::generate().unwrap();
    let mut srv_params = CertificateParams::default();
    srv_params.subject_alt_names = vec![SanType::IpAddress(IpAddr::V4(Ipv4Addr::LOCALHOST))];
    srv_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let srv_cert = srv_params.signed_by(&srv_kp, &issuer).unwrap();
    let srv_key_pem = (*srv_kp.to_pkcs8_pem().unwrap()).clone();

    let mk_client = |cn: &str| {
        let kp = P256SigningKey::generate().unwrap();
        let mut p = CertificateParams::default();
        p.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, cn);
        p.distinguished_name = dn;
        let cert = p.signed_by(&kp, &issuer).unwrap();
        let key = (*kp.to_pkcs8_pem().unwrap()).clone();
        (cert.pem(), key)
    };
    let (admin_cert_pem, admin_key_pem) = mk_client("kubernetes-admin");
    let (super_cert_pem, super_key_pem) = mk_client("kubernetes-super-admin");

    let mut roots = RootCertStore::empty();
    roots.add(first_cert(&ca_pem)).unwrap();
    let verifier = WebPkiClientVerifier::builder(Arc::new(roots))
        .build()
        .unwrap();
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let tls_cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_client_cert_verifier(verifier)
        .with_single_cert(vec![first_cert(&srv_cert.pem())], first_key(&srv_key_pem))
        .unwrap();
    let acceptor = TlsAcceptor::from(Arc::new(tls_cfg));
    let listener = TcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
        .await
        .unwrap();
    let api_addr = listener.local_addr().unwrap();

    let crb_created = Arc::new(AtomicBool::new(false));
    let crb_flag = Arc::clone(&crb_created);
    let srv = tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                break;
            };
            let acceptor = acceptor.clone();
            let crb_flag = Arc::clone(&crb_flag);
            tokio::spawn(async move {
                let Ok(mut tls) = acceptor.accept(tcp).await else {
                    return;
                };
                let peer_is_super = tls
                    .get_ref()
                    .1
                    .peer_certificates()
                    .and_then(|c| c.first())
                    .and_then(|der| x509_parser::parse_x509_certificate(der.as_ref()).ok())
                    .is_some_and(|(_, cert)| {
                        cert.subject()
                            .to_string()
                            .contains("kubernetes-super-admin")
                    });
                let mut buf = vec![0u8; 8192];
                let n = tls.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let first = req.lines().next().unwrap_or("");
                let mut parts = first.split_whitespace();
                let method = parts.next().unwrap_or("");
                let path = parts.next().unwrap_or("");
                let (status, body) = match (method, path) {
                    ("POST", "/apis/rbac.authorization.k8s.io/v1/clusterrolebindings")
                        if peer_is_super && req.contains("kubeadm:cluster-admins") =>
                    {
                        crb_flag.store(true, Ordering::SeqCst);
                        ("201 Created", r#"{"kind":"ClusterRoleBinding"}"#)
                    }
                    ("GET", p) if p.starts_with("/api/v1/nodes") => {
                        if crb_flag.load(Ordering::SeqCst) {
                            ("200 OK", r#"{"items":[]}"#)
                        } else {
                            ("403 Forbidden", r#"{"kind":"Status","code":403}"#)
                        }
                    }
                    ("GET", "/apis/apps/v1/namespaces/kube-system/daemonsets") => {
                        ("200 OK", r#"{"items":[{"metadata":{"name":"cilium"}}]}"#)
                    }
                    _ => ("200 OK", r#"{}"#),
                };
                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = tls.write_all(resp.as_bytes()).await;
                let _ = tls.shutdown().await;
            });
        }
    });

    let write_mtls_kc = |path: &Path, cert_pem: &str, key_pem: &str| {
        let yaml = format!(
            "apiVersion: v1\nkind: Config\nclusters:\n- name: k\n  cluster:\n    certificate-authority-data: {}\n    server: https://127.0.0.1:{}\nusers:\n- name: u\n  user:\n    client-certificate-data: {}\n    client-key-data: {}\n",
            B64.encode(ca_pem.as_bytes()),
            api_addr.port(),
            B64.encode(cert_pem.as_bytes()),
            B64.encode(key_pem.as_bytes()),
        );
        fs::write(path, yaml).unwrap();
    };
    let admin_kc = dir.path().join("admin.conf");
    let super_kc = dir.path().join("super-admin.conf");
    write_mtls_kc(&admin_kc, &admin_cert_pem, &admin_key_pem);
    write_mtls_kc(&super_kc, &super_cert_pem, &super_key_pem);

    let kubeadm_log = dir.path().join("kubeadm.log");
    let fake_kubeadm = write_test_script(
        dir.path(),
        "fake-kubeadm",
        &format!(
            "echo \"HOME=$HOME|KC=$KUBECONFIG|ARGS=$*\" >> '{}'\nexit 0",
            kubeadm_log.display()
        ),
        &format!(
            "echo HOME=%HOME%^|KC=%KUBECONFIG%^|ARGS=%* >> \"{}\"\r\nexit /b 0",
            kubeadm_log.display()
        ),
    );
    let missing = dir
        .path()
        .join("missing-bin")
        .to_string_lossy()
        .into_owned();
    let paths = EtcdRepairPaths {
        manifests_dir: manifests,
        etcd_data_dir: etcd_data,
        quarantine_dir: quarantine,
        pod_logs_dir: pod_logs,
        pki_dir,
        cni_dir,
        admin_kubeconfig_path: admin_kc.clone(),
        etcd_probe_addr: api_addr,
        apiserver_probe_addr: api_addr,
        pause_wait: Duration::ZERO,
        tier2_pause_wait: Duration::ZERO,
        tier1_probe_budget: Duration::from_millis(100),
        tier2_probe_budget: Duration::from_secs(2),
        probe_interval: Duration::from_millis(20),
        ctr_bin: missing.clone(),
        kubeadm_bin: fake_kubeadm.to_string_lossy().into_owned(),
        systemctl_bin: missing.clone(),
        cilium_bin: missing.clone(),
        helm_bin: missing,
    };

    let mut logs = Vec::new();
    reconcile_control_plane_after_etcd_recovery(&paths, false, &mut logs).await;
    assert!(crb_created.load(Ordering::SeqCst));
    assert!(logs.iter().any(|l| l.contains("-> HTTP 200")));
    let ka_log = fs::read_to_string(&kubeadm_log).unwrap();
    assert!(ka_log.contains("HOME=/tmp"));
    assert!(ka_log.contains(&format!("KC={}", admin_kc.display())));

    fs::remove_file(&super_kc).unwrap();
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(&admin_kc, &super_kc).unwrap();
        assert!(!is_regular_non_symlink(&super_kc));
    }
    srv.abort();
}
