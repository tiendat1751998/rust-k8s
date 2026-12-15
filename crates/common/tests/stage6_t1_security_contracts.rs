//! Stage 6 Track 1 Wave 1A shared contract & validator regression tests (`crates/common`).
//!
//! Covers SEC-P0-1 (fail-closed Nginx AST validator), SEC-P1-1 / SEC-P2-2 (canonical origin),
//! SEC-P0-3 (proxy env denylist & privileged port opt-in), SEC-P1-2 (Compose named volume metadata
//! & wire `allow_existing_volumes` flags), and SEC-P1-5 (expanded permanent systemd denylist).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::BTreeMap;

use common::{
    AgentCommand, ApplyHostNginxVhostRequest, CanonicalOrigin, ComposeActionKind,
    ComposeNamedVolumeRef, ComposeStackActionRequest, CreateContainerRequest, DeployBuildKind,
    DeployRuntimeEnvSecret, DockerPullPolicy, DockerRestartPolicy, DockerStackSpec,
    GitDeployBuildRequest, HealthcheckKind, NginxVhostLayout, PROXY_ENV_DENYLIST,
    RecreateContainerRequest, RpcRequest, TunnelFrame, ValidatedUnitName, is_blocked_proxy_env_key,
    is_permanently_denied_systemd_unit, origins_match, parse_canonical_origin,
    validate_compose_yaml_security, validate_nginx_vhost_content,
};
use secrecy::SecretString;
use uuid::Uuid;

fn make_vhost(content: &str) -> ApplyHostNginxVhostRequest {
    ApplyHostNginxVhostRequest {
        name: "app.conf".to_owned(),
        layout: Some(NginxVhostLayout::SitesAvailable),
        content: content.to_owned(),
        enabled: true,
        expected_sha256: None,
    }
}

#[test]
fn sec_p0_1_nginx_ast_allows_valid_reverse_proxy_tls_and_upstream() {
    let valid_vhost = r#"
# Managed reverse proxy vhost
upstream app_backend {
    server 127.0.0.1:3000 max_fails=3 fail_timeout=30s;
    server 10.0.0.5:8080 backup;
    keepalive 32;
}

server {
    listen 80;
    listen [::]:80;
    server_name app.example.com www.example.com;
    return 301 https://$host$request_uri;
}

server {
    listen 443 ssl http2;
    server_name app.example.com;

    ssl_certificate /etc/letsencrypt/live/app.example.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/app.example.com/privkey.pem;
    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_ciphers 'ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256';
    ssl_prefer_server_ciphers on;
    ssl_session_timeout 1d;
    ssl_session_cache shared:SSL:10m;
    ssl_session_tickets off;

    access_log /var/log/nginx/app.access.log combined;
    error_log /var/log/nginx/app.error.log warn;

    gzip on;
    gzip_vary on;
    gzip_min_length 1024;
    gzip_comp_level 5;
    gzip_types text/plain application/json;
    keepalive_timeout 65;
    client_max_body_size 16m;

    add_header Strict-Transport-Security "max-age=63072000; includeSubDomains" always;

    location / {
        proxy_pass http://app_backend;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_read_timeout 60s;
        proxy_connect_timeout 5s;
        proxy_send_timeout 60s;
        proxy_buffering off;
        proxy_redirect off;
        proxy_ssl_server_name on;
        proxy_ssl_verify off;
        proxy_next_upstream error timeout;
        limit_req zone=api burst=20 nodelay;
        limit_req_status 429;
    }

    location = /healthz {
        access_log off;
        proxy_pass http://127.0.0.1:3000/healthz;
    }
}
"#;
    make_vhost(valid_vhost)
        .validate()
        .expect("valid reverse-proxy vhost must pass AST validation");
}

#[test]
fn sec_p0_1_nginx_ast_rejects_dangerous_directives_blocks_syntax_and_ssrf() {
    let malicious_cases: &[(&str, &str)] = &[
        // Forbidden directives
        ("include", "server { listen 80; include /etc/shadow; }"),
        (
            "load_module",
            "load_module modules/ngx_evil.so; server { listen 80; }",
        ),
        ("root", "server { listen 80; root /etc; }"),
        (
            "alias",
            "server { listen 80; location /x { alias /etc/; } }",
        ),
        (
            "autoindex",
            "server { listen 80; location / { autoindex on; } }",
        ),
        (
            "dav_methods",
            "server { listen 80; location / { dav_methods PUT DELETE; } }",
        ),
        ("pid", "pid /tmp/p; server { listen 80; }"),
        ("user", "user root; server { listen 80; }"),
        (
            "worker_processes",
            "worker_processes 1; server { listen 80; }",
        ),
        (
            "content_by_lua_block",
            "server { listen 80; location / { content_by_lua_block { os.execute('id') } } }",
        ),
        (
            "access_by_lua_file",
            "server { listen 80; location / { access_by_lua_file /tmp/a.lua; } }",
        ),
        (
            "js_content",
            "server { listen 80; location / { js_content main.exec; } }",
        ),
        (
            "perl_set",
            "server { listen 80; perl_set $x 'sub { system(id) }'; }",
        ),
        (
            "set_by_lua",
            "server { listen 80; set_by_lua $a 'return 1'; }",
        ),
        (
            "rewrite_by_lua",
            "server { listen 80; rewrite_by_lua 'ngx.exit(200)'; }",
        ),
        ("exec", "server { listen 80; location / { exec /bin/sh; } }"),
        ("ssi", "server { listen 80; location / { ssi on; } }"),
        (
            "fastcgi_pass",
            "server { listen 80; location / { fastcgi_pass 127.0.0.1:9000; } }",
        ),
        (
            "uwsgi_pass",
            "server { listen 80; location / { uwsgi_pass 127.0.0.1:9000; } }",
        ),
        (
            "scgi_pass",
            "server { listen 80; location / { scgi_pass 127.0.0.1:9000; } }",
        ),
        // Forbidden blocks
        ("http_block", "http { server { listen 80; } }"),
        ("events_block", "events { } server { listen 80; }"),
        ("stream_block", "stream { server { listen 80; } }"),
        ("mail_block", "mail { server { listen 80; } }"),
        (
            "if_block",
            "server { listen 80; if ($arg_x) { return 200; } }",
        ),
        ("geo_block", "geo $g { default 1; } server { listen 80; }"),
        (
            "map_block",
            "map $host $x { default 1; } server { listen 80; }",
        ),
        // Syntax / quote / brace / depth attacks
        (
            "unterminated_quote",
            "server { listen 80; add_header X \"unclosed; }",
        ),
        ("unmatched_open_brace", "server { listen 80;"),
        ("unmatched_close_brace", "server { listen 80; } }"),
        (
            "quoted_directive_name",
            "server { \"include\" /etc/shadow; }",
        ),
        (
            "mid_word_quote_smuggling",
            "server { listen 80; add_header X a\"b\"; }",
        ),
        // Path escapes / variable interpolation in restricted paths
        (
            "access_log_outside_root",
            "server { listen 80; access_log /etc/cron.d/pwn.log; }",
        ),
        (
            "access_log_traversal",
            "server { listen 80; access_log /var/log/nginx/../shadow; }",
        ),
        (
            "access_log_syslog",
            "server { listen 80; access_log syslog:server=127.0.0.1:514; }",
        ),
        (
            "access_log_var",
            "server { listen 80; access_log /var/log/nginx/$host.log; }",
        ),
        (
            "error_log_outside",
            "server { listen 80; error_log /tmp/err.log warn; }",
        ),
        (
            "error_log_off_invalid",
            "server { listen 80; error_log off; }",
        ),
        (
            "ssl_cert_outside_root",
            "server { listen 443 ssl; ssl_certificate /etc/shadow; }",
        ),
        (
            "ssl_cert_traversal",
            "server { listen 443 ssl; ssl_certificate /etc/letsencrypt/live/../../etc/shadow; }",
        ),
        (
            "ssl_cert_var",
            "server { listen 443 ssl; ssl_certificate /etc/ssl/certs/$ssl_server_name.pem; }",
        ),
        (
            "ssl_key_in_public_certs_root",
            "server { listen 443 ssl; ssl_certificate_key /etc/ssl/certs/ca.pem; }",
        ),
        // unix: socket and SSRF / sensitive local port attacks
        ("listen_unix", "server { listen unix:/var/run/evil.sock; }"),
        (
            "proxy_pass_unix",
            "server { listen 80; location / { proxy_pass http://unix:/var/run/docker.sock:; } }",
        ),
        (
            "upstream_unix",
            "upstream bad { server unix:/var/run/docker.sock; } server { listen 80; }",
        ),
        (
            "proxy_pass_var_only",
            "server { listen 80; location / { proxy_pass $arg_url; } }",
        ),
        (
            "proxy_pass_imds_v4",
            "server { listen 80; location / { proxy_pass http://169.254.169.254/latest/meta-data/; } }",
        ),
        (
            "proxy_pass_imds_hex",
            "server { listen 80; location / { proxy_pass http://0xa9fea9fe/; } }",
        ),
        (
            "proxy_pass_imds_v6",
            "server { listen 80; location / { proxy_pass http://[fd00:ec2::254]/; } }",
        ),
        (
            "proxy_pass_link_local_v6",
            "server { listen 80; location / { proxy_pass http://[fe80::1]/; } }",
        ),
        (
            "proxy_pass_gcp_imds",
            "server { listen 80; location / { proxy_pass http://metadata.google.internal/; } }",
        ),
        (
            "proxy_pass_loopback_8080",
            "server { listen 80; location / { proxy_pass http://127.0.0.1:8080; } }",
        ),
        (
            "proxy_pass_loopback_8081",
            "server { listen 80; location / { proxy_pass http://localhost:8081; } }",
        ),
        (
            "proxy_pass_loopback_8443",
            "server { listen 80; location / { proxy_pass https://[::1]:8443; } }",
        ),
        (
            "proxy_pass_loopback_9100",
            "server { listen 80; location / { proxy_pass http://127.0.0.1:9100; } }",
        ),
        (
            "proxy_pass_v4_mapped_v6_8080",
            "server { listen 80; location / { proxy_pass http://[::ffff:127.0.0.1]:8080; } }",
        ),
        (
            "upstream_bare_port_8080",
            "upstream bad { server :8080; } server { listen 80; }",
        ),
        (
            "upstream_loopback_9100",
            "upstream bad { server 127.0.0.1:9100; } server { listen 80; }",
        ),
        (
            "upstream_imds",
            "upstream bad { server 169.254.169.254:80; } server { listen 80; }",
        ),
    ];

    for (label, cfg) in malicious_cases {
        let res = make_vhost(cfg).validate();
        assert!(
            res.is_err(),
            "SEC-P0-1 case '{label}' MUST be rejected fail-closed, config: {cfg}"
        );
    }

    // Nesting depth > 8 MUST be rejected (depth 0 top -> 1 server -> 2..9 locations = depth 9).
    let mut deep = String::from("server { listen 80;\n");
    for i in 0..8 {
        deep.push_str(&format!("location /l{i} {{\n"));
    }
    deep.push_str("return 200 ok;\n");
    for _ in 0..8 {
        deep.push_str("}\n");
    }
    deep.push_str("}\n");
    assert!(
        validate_nginx_vhost_content(&deep).is_err(),
        "nesting depth 9 (> 8) must be rejected"
    );

    // Depth == 8 (server + 7 nested locations) succeeds.
    let mut ok_deep = String::from("server { listen 80;\n");
    for i in 0..7 {
        ok_deep.push_str(&format!("location /l{i} {{\n"));
    }
    ok_deep.push_str("return 200 ok;\n");
    for _ in 0..7 {
        ok_deep.push_str("}\n");
    }
    ok_deep.push_str("}\n");
    assert!(
        validate_nginx_vhost_content(&ok_deep).is_ok(),
        "nesting depth 8 must be accepted"
    );
}

#[test]
fn sec_p1_1_canonical_origin_normalizes_and_fails_closed() {
    let o1 = parse_canonical_origin("HTTPS://Example.COM:443/api/v1/login?x=1").unwrap();
    assert_eq!(
        o1,
        CanonicalOrigin {
            scheme: "https".to_owned(),
            host: "example.com".to_owned(),
            port: 443,
        }
    );
    assert!(origins_match(
        "https://EXAMPLE.com",
        "https://example.com:443/hosts"
    ));
    assert!(origins_match(
        "http://[::1]:80/path",
        "http://[0:0:0:0:0:0:0:1]/"
    ));
    assert!(!origins_match("https://example.com", "http://example.com"));
    assert!(!origins_match(
        "https://example.com",
        "https://example.com.evil.com"
    ));
    assert!(!origins_match(
        "https://example.com:8443",
        "https://example.com"
    ));

    let synthetic_userinfo = concat!("https://", "u", ":", "p", "@example.com");
    for bad in [
        "",
        "null",
        "javascript:alert(1)",
        "file:///etc/passwd",
        "ws://example.com",
        synthetic_userinfo,
        "https://@example.com",
        "https://:@example.com",
        "https://example.com@evil.com",
        "https://example.com:0",
        "https://example.com\r\nX-Injected: 1",
    ] {
        assert!(
            parse_canonical_origin(bad).is_err(),
            "expected parse_canonical_origin error for {bad:?}"
        );
        assert!(
            !origins_match(bad, "https://example.com"),
            "origins_match must fail closed on invalid origin {bad:?}"
        );
        assert!(
            !origins_match(bad, bad),
            "origins_match must return false even when both sides are invalid ({bad:?})"
        );
    }
}

#[test]
fn sec_p0_3_proxy_env_denylist_and_privileged_port_guard() {
    assert_eq!(
        PROXY_ENV_DENYLIST,
        &[
            "HTTP_PROXY",
            "HTTPS_PROXY",
            "ALL_PROXY",
            "NO_PROXY",
            "FTP_PROXY"
        ]
    );
    for key in [
        "HTTP_PROXY",
        "http_proxy",
        "Https_Proxy",
        "ALL_PROXY",
        "no_proxy",
        "ftp_proxy",
    ] {
        assert!(is_blocked_proxy_env_key(key), "must block {key}");
    }
    assert!(!is_blocked_proxy_env_key("APP_PROXY_TARGET"));

    let base = || GitDeployBuildRequest {
        release_id: Uuid::new_v4(),
        slug: "web-app".to_owned(),
        repo_url: "https://github.com/org/repo.git".to_owned(),
        branch: "main".to_owned(),
        pinned_commit_sha: None,
        build_kind: DeployBuildKind::Dockerfile,
        dockerfile_path: Some("Dockerfile".to_owned()),
        build_context_dir: Some(".".to_owned()),
        compose_path: None,
        build_args: BTreeMap::new(),
        env_vars: Vec::new(),
        target_port: Some(3000),
        host_port: Some(8088),
        allow_bind_mounts: false,
        allow_privileged_ports: false,
        deploy_username: None,
        deploy_token: None,
        registries: Vec::new(),
        timeout_secs: None,
        healthcheck_kind: HealthcheckKind::Http,
        healthcheck_path: "/healthz".to_owned(),
        healthcheck_timeout_secs: 15,
        nginx_auto_proxy: false,
        public_domain: None,
        active_slot: None,
        active_upstream_port: None,
        memory_mb: None,
        cpu_millicores: None,
        docker_network: None,
        volume_bindings: Vec::new(),
        allow_existing_volumes: false,
    };

    assert!(base().validate().is_ok());

    // Blocked proxy key in build_args (case-insensitive)
    let mut bad_arg = base();
    bad_arg
        .build_args
        .insert("http_proxy".to_owned(), "http://127.0.0.1:9999".to_owned());
    assert!(bad_arg.validate().is_err());

    // Blocked proxy key in runtime env_vars
    let mut bad_env = base();
    bad_env.env_vars.push(DeployRuntimeEnvSecret {
        key: "HTTPS_PROXY".to_owned(),
        value: SecretString::from("http://10.0.0.1:3128".to_owned()),
    });
    assert!(bad_env.validate().is_err());

    // Privileged host_port (< 1024) blocked by default, allowed with opt-in & survives TunnelFrame wire round-trip
    let mut priv_denied = base();
    priv_denied.host_port = Some(80);
    assert!(priv_denied.validate().is_err());

    let mut priv_allowed = base();
    priv_allowed.host_port = Some(443);
    priv_allowed.allow_privileged_ports = true;
    assert!(priv_allowed.validate().is_ok());

    let frame = TunnelFrame::encode_rpc_request(&RpcRequest {
        id: Uuid::new_v4(),
        cmd: AgentCommand::GitDeployBuild(Box::new(priv_allowed)),
        auth: None,
    })
    .unwrap();
    match frame.decode_rpc_request().unwrap().cmd {
        AgentCommand::GitDeployBuild(got) => {
            assert!(got.allow_privileged_ports);
            assert_eq!(got.host_port, Some(443));
        }
        other => panic!("expected GitDeployBuild, got {other:?}"),
    }
}

#[test]
fn sec_p1_2_compose_named_volume_metadata_and_wire_flags_roundtrip() {
    let yaml_internal = r#"
services:
  app:
    image: nginx:1.27
    volumes:
      - data_vol:/data
volumes:
  data_vol:
"#;
    let rep_internal = validate_compose_yaml_security(yaml_internal).unwrap();
    assert!(!rep_internal.has_external_or_explicit_volumes());
    assert_eq!(
        rep_internal.named_volumes,
        vec![ComposeNamedVolumeRef {
            key: "data_vol".to_owned(),
            explicit_name: None,
            is_external: false,
        }]
    );

    let yaml_external = r#"
services:
  app:
    image: nginx:1.27
    volumes:
      - type: volume
        source: stolen
        target: /mnt
      - named_vol:/var/data
volumes:
  stolen:
    external: true
  named_vol:
    name: shared_pg_data
"#;
    let rep_ext = validate_compose_yaml_security(yaml_external).unwrap();
    assert!(rep_ext.has_external_or_explicit_volumes());
    assert_eq!(
        rep_ext.named_volumes,
        vec![
            ComposeNamedVolumeRef {
                key: "named_vol".to_owned(),
                explicit_name: Some("shared_pg_data".to_owned()),
                is_external: false,
            },
            ComposeNamedVolumeRef {
                key: "stolen".to_owned(),
                explicit_name: None,
                is_external: true,
            },
        ]
    );

    // Interpolation in volume explicit name or external flag is rejected fail-closed.
    let yaml_bad_dollar = r#"
services:
  app:
    image: nginx:1.27
volumes:
  v1:
    name: ${TARGET_VOL}
"#;
    assert!(validate_compose_yaml_security(yaml_bad_dollar).is_err());

    // Wire round-trip preserves allow_existing_volumes=true across all 4 command types.
    let create_cmd = AgentCommand::CreateContainer(Box::new(CreateContainerRequest {
        name: "c1".to_owned(),
        image: "nginx:1.27".to_owned(),
        pull_policy: DockerPullPolicy::Missing,
        restart_policy: DockerRestartPolicy::No,
        restart_max_retries: None,
        env: Vec::new(),
        ports: Vec::new(),
        mounts: Vec::new(),
        allow_bind_mounts: false,
        allow_existing_volumes: true,
        allow_privileged_ports: false,
        network: None,
        extra_networks: Vec::new(),
        cmd: Vec::new(),
        entrypoint: Vec::new(),
        working_dir: None,
        hostname: None,
        labels: BTreeMap::new(),
        memory_limit_bytes: None,
        nano_cpus: None,
        start: true,
        registry: None,
    }));
    let f1 = TunnelFrame::encode_rpc_request(&RpcRequest {
        id: Uuid::new_v4(),
        cmd: create_cmd,
        auth: None,
    })
    .unwrap();
    assert!(matches!(
        f1.decode_rpc_request().unwrap().cmd,
        AgentCommand::CreateContainer(req) if req.allow_existing_volumes
    ));

    let recreate_cmd = AgentCommand::RecreateContainer(RecreateContainerRequest {
        container_id: "abc123456789".to_owned(),
        new_image: None,
        pull_image: false,
        stop_timeout_secs: 10,
        allow_bind_mounts: false,
        allow_existing_volumes: true,
        env_overrides: Vec::new(),
        port_bindings: None,
        allow_privileged_ports: false,
        restart_policy: None,
        memory_mb: None,
        cpu_millicores: None,
        registry: None,
    });
    let f2 = TunnelFrame::encode_rpc_request(&RpcRequest {
        id: Uuid::new_v4(),
        cmd: recreate_cmd,
        auth: None,
    })
    .unwrap();
    assert!(matches!(
        f2.decode_rpc_request().unwrap().cmd,
        AgentCommand::RecreateContainer(req) if req.allow_existing_volumes
    ));

    let compose_cmd = AgentCommand::ComposeStackAction(Box::new(ComposeStackActionRequest {
        stack_name: "demo".to_owned(),
        action: ComposeActionKind::Up,
        compose_yaml: Some(yaml_external.to_owned()),
        env_dotenv: None,
        clear_env: false,
        remove_volumes: false,
        remove_files: false,
        allow_existing_volumes: true,
        service: None,
        tail_lines: None,
        registries: Vec::new(),
    }));
    let f3 = TunnelFrame::encode_rpc_request(&RpcRequest {
        id: Uuid::new_v4(),
        cmd: compose_cmd,
        auth: None,
    })
    .unwrap();
    assert!(matches!(
        f3.decode_rpc_request().unwrap().cmd,
        AgentCommand::ComposeStackAction(req) if req.allow_existing_volumes
    ));

    let mut spec = DockerStackSpec::default();
    spec.services.insert(
        "web".to_owned(),
        common::DockerStackServiceSpec {
            image: "nginx:1.27".to_owned(),
            replicas: 1,
            command: Vec::new(),
            environment: BTreeMap::new(),
            ports: Vec::new(),
            volumes: Vec::new(),
            networks: Vec::new(),
            restart_policy: None,
            labels: BTreeMap::new(),
            memory_limit_bytes: None,
            nano_cpus: None,
        },
    );
    let deploy_cmd = AgentCommand::DeployDockerStack {
        stack_name: "demo".to_owned(),
        spec_sha256: "b".repeat(64),
        spec,
        registries: Vec::new(),
        allow_existing_volumes: true,
        allow_privileged_ports: true,
    };
    let f4 = TunnelFrame::encode_rpc_request(&RpcRequest {
        id: Uuid::new_v4(),
        cmd: deploy_cmd,
        auth: None,
    })
    .unwrap();
    assert!(matches!(
        f4.decode_rpc_request().unwrap().cmd,
        AgentCommand::DeployDockerStack {
            allow_existing_volumes: true,
            allow_privileged_ports: true,
            ..
        }
    ));
}

#[test]
fn sec_p1_5_permanent_systemd_denylist_covers_security_daemons_and_preserves_runtime_units() {
    for denied in [
        "k8s-agent.service",
        "k8s-agent-worker@0.service",
        "k8s-control-plane.service",
        "k8s-control-plane-mesh.service",
        "sshd.service",
        "sshd-keygen.service",
        "ssh.service",
        "openssh-server.service",
        "systemd-journald.service",
        "dbus.service",
        "dbus-broker.service",
        "ufw.service",
        "firewalld.service",
        "nftables.service",
        "fail2ban.service",
        "auditd.service",
        "apparmor.service",
        "reboot.target",
        "poweroff.target",
        "shutdown.target",
        "halt.target",
    ] {
        let u = ValidatedUnitName::parse(denied).unwrap();
        assert!(
            is_permanently_denied_systemd_unit(&u),
            "expected {denied} to be permanently denied"
        );
    }

    // Two-tier policy (Option 1A): runtime/DB units remain readable for journal/status and
    // explicit opt-in K8s rescue RestartContainerd (mutations blocked fail-closed by empty allowlist).
    for non_permanent in [
        "docker.service",
        "containerd.service",
        "postgresql.service",
        "kubelet.service",
        "etcd.service",
        "nginx.service",
    ] {
        let u = ValidatedUnitName::parse(non_permanent).unwrap();
        assert!(
            !is_permanently_denied_systemd_unit(&u),
            "expected {non_permanent} NOT to be in permanent read/write denylist"
        );
    }
}

#[test]
fn sec_p0_1_nginx_mid_word_hash_crlf_and_extended_ssrf_bypasses_are_rejected() {
    // P0: mid-word `#` tokenizer differential (real Nginx treats `#` as literal mid-word, NOT comment)
    for mid_word_hash in [
        "server { listen 80; add_header X-A x# ; proxy_pass http://unix:/var/run/docker.sock:/;\n}",
        "server { listen 80; add_header X-A \"foo\"#bar; }",
        "server { listen 80; add_header X-A foo\\#bar; }",
        "server { listen 80; location /a#b { return 200 ok; } }",
    ] {
        assert!(
            validate_nginx_vhost_content(mid_word_hash).is_err(),
            "expected mid-word '#' bypass to be rejected: {mid_word_hash}"
        );
    }

    // Valid whitespace-separated comments still work cleanly.
    let valid_comments = r#"
# leading comment
server { # block comment
    listen 80; # inline comment after semicolon
    add_header X-Hash "literal # inside quotes"; # trailing comment
    return 200 "ok";
}
"#;
    assert!(
        validate_nginx_vhost_content(valid_comments).is_ok(),
        "valid whitespace-separated comments and quoted '#' must still pass"
    );

    // P1: raw and escaped CRLF / control characters inside quoted strings and directive args.
    for crlf in [
        "server { listen 80; add_header X-A \"foo\\r\\nX-Injected: 1\"; }",
        "server { listen 80; add_header X-A \"foo\\nX-Injected: 1\"; }",
        "server { listen 80; add_header X-A \"foo\\tbar\"; }",
        "server { listen 80; add_header X-A \"foo\r\nX-Injected: 1\"; }",
        "server { listen 80; add_header X-A \"foo\nX-Injected: 1\"; }",
        "server { listen 80; proxy_set_header X-A \"val\\r\\nInjected: yes\"; }",
        "server { listen 80; return 302 \"https://example.com\\r\\nSet-Cookie: pwn=1\"; }",
        "server { listen 80; proxy_redirect \"http://a\" \"http://b\\r\\nX-Bad: 1\"; }",
        "server { listen 80; add_header X-A foo\\\nbar; }",
    ] {
        assert!(
            validate_nginx_vhost_content(crlf).is_err(),
            "expected CRLF/control-char injection to be rejected: {crlf:?}"
        );
    }

    // P1: extended SSRF targets (Alibaba IMDS / CGNAT, NAT64, IPv4-compatible, SIIT, /etc/hosts loopback aliases, empty userinfo).
    for ssrf_target in [
        "http://100.100.100.200/latest/meta-data/",
        "http://100.64.0.1:80/",
        "http://[64:ff9b::169.254.169.254]/",
        "http://[64:ff9b:1::169.254.169.254]/",
        "http://[::169.254.169.254]/",
        "http://[::ffff:0:169.254.169.254]/",
        "http://[::127.0.0.1]:8080/",
        "http://[::ffff:0:127.0.0.1]:9100/",
        "http://0.0.0.1:8080/",
        "http://localhost.localdomain:8080/",
        "http://localhost6:8081/",
        "http://localhost6.localdomain6:8443/",
        "http://ip6-localhost:9100/",
        "http://ip6-loopback:8080/",
        "http://@127.0.0.1:3000/",
    ] {
        let cfg = format!("server {{ listen 80; location / {{ proxy_pass {ssrf_target}; }} }}");
        assert!(
            validate_nginx_vhost_content(&cfg).is_err(),
            "expected extended SSRF proxy_pass target to be rejected: {ssrf_target}"
        );
    }

    // Normal loopback reverse proxy to non-sensitive port remains allowed.
    for safe_target in [
        "http://127.0.0.1:3000",
        "http://[::1]:3000",
        "http://localhost.localdomain:3000",
    ] {
        let cfg = format!("server {{ listen 80; location / {{ proxy_pass {safe_target}; }} }}");
        assert!(
            validate_nginx_vhost_content(&cfg).is_ok(),
            "expected normal app proxy_pass target to pass: {safe_target}"
        );
    }
}

#[test]
fn sec_p1_2_compose_guard_rejects_forged_ownership_labels_on_services_and_volumes() {
    let forged_cases = [
        // Top-level volume mapping forgery
        r#"
services:
  app:
    image: nginx:1.27-alpine
    volumes:
      - data:/data
volumes:
  data:
    labels:
      com.k8sagents.stack: victim-stack
"#,
        // Top-level volume list forgery
        r#"
services:
  app:
    image: nginx:1.27-alpine
    volumes:
      - data:/data
volumes:
  data:
    labels:
      - "com.docker.compose.project=victim-stack"
"#,
        // Service mapping forgery (case-insensitive)
        r#"
services:
  app:
    image: nginx:1.27-alpine
    labels:
      Com.K8sAgents.Managed: "true"
"#,
        // Service list forgery
        r#"
services:
  app:
    image: nginx:1.27-alpine
    labels:
      - "com.docker.compose.service=db"
"#,
        // Dollar interpolation in label key
        r#"
services:
  app:
    image: nginx:1.27-alpine
    labels:
      - "${LABEL_KEY}=victim"
"#,
    ];

    for yaml in forged_cases {
        assert!(
            validate_compose_yaml_security(yaml).is_err(),
            "expected forged compose label YAML to be rejected:\n{yaml}"
        );
    }

    // Ordinary user labels remain allowed on both services and top-level volumes.
    let valid_labels = r#"
services:
  app:
    image: nginx:1.27-alpine
    labels:
      app.tier: frontend
      traefik.enable: "true"
    volumes:
      - data:/data
volumes:
  data:
    labels:
      - "backup.policy=daily"
"#;
    assert!(
        validate_compose_yaml_security(valid_labels).is_ok(),
        "ordinary non-reserved compose labels must remain allowed"
    );
}

#[test]
fn stage7_compose_guard_blocks_network_name_external_driver_opts_and_ns_escape() {
    let escape_cases = [
        // Top-level network explicit name aliasing host/none/bridge/container
        r#"
services:
  app:
    image: nginx:1.27-alpine
    networks:
      - escape
networks:
  escape:
    name: host
    external: true
"#,
        r#"
services:
  app:
    image: nginx:1.27-alpine
networks:
  escape:
    name: none
"#,
        r#"
services:
  app:
    image: nginx:1.27-alpine
networks:
  escape:
    name: ${HOST_NET}
"#,
        r#"
services:
  app:
    image: nginx:1.27-alpine
networks:
  escape:
    name: 12345
"#,
        r#"
services:
  app:
    image: nginx:1.27-alpine
networks:
  escape:
    external:
      name: host
"#,
        r#"
services:
  app:
    image: nginx:1.27-alpine
networks:
  escape:
    external:
      name: container:target
"#,
        r#"
services:
  app:
    image: nginx:1.27-alpine
networks:
  escape:
    external: "${EXT_NET}"
"#,
        r#"
services:
  app:
    image: nginx:1.27-alpine
networks:
  escape:
    driver: bridge
    driver_opts:
      com.docker.network.bridge.name: docker0
"#,
        // Linux ns: namespace escape
        r#"
services:
  app:
    image: nginx:1.27-alpine
    network_mode: "ns:1"
"#,
        r#"
services:
  app:
    image: nginx:1.27-alpine
    pid: "ns:/proc/1/ns/pid"
"#,
    ];

    for yaml in escape_cases {
        assert!(
            validate_compose_yaml_security(yaml).is_err(),
            "expected compose network/namespace escape to be rejected:\n{yaml}"
        );
    }

    // Valid custom external/named network and empty driver_opts remain permitted.
    let valid_net = r#"
services:
  app:
    image: nginx:1.27-alpine
    networks:
      - app_net
networks:
  app_net:
    name: prod_frontend_net
    external: true
    driver: bridge
    driver_opts: {}
"#;
    assert!(
        validate_compose_yaml_security(valid_net).is_ok(),
        "ordinary named external network with empty driver_opts must be allowed"
    );
}

#[test]
fn stage7_compose_guard_flags_privileged_ports_and_rejects_port_interpolation() {
    let priv_yaml = r#"
services:
  web:
    image: nginx:1.27-alpine
    ports:
      - "80:8080"
      - "0.0.0.0:443:8443/tcp"
      - "[::1]:81:8081"
      - target: 53
        published: 53
        protocol: udp
      - target: 8080
        published: "8080"
"#;
    let rep = validate_compose_yaml_security(priv_yaml).unwrap();
    assert!(rep.has_privileged_ports());
    assert_eq!(rep.privileged_ports, vec![53, 80, 81, 443]);

    let unpriv_yaml = r#"
services:
  web:
    image: nginx:1.27-alpine
    ports:
      - "8080:80"
      - "127.0.0.1:8443:443"
      - "[::1]:9000:80"
      - "80"
      - 443
      - target: 80
        published: 8081
"#;
    let unpriv = validate_compose_yaml_security(unpriv_yaml).unwrap();
    assert!(!unpriv.has_privileged_ports());
    assert!(unpriv.privileged_ports.is_empty());

    let bad_ports = [
        "services:\n  web:\n    image: nginx:1.27\n    ports:\n      - \"${HOST_PORT}:80\"\n",
        "services:\n  web:\n    image: nginx:1.27\n    ports:\n      - \"$PORT:8080\"\n",
        "services:\n  web:\n    image: nginx:1.27\n    ports:\n      - target: 80\n        published: \"${PORT}\"\n",
    ];
    for yaml in bad_ports {
        assert!(
            validate_compose_yaml_security(yaml).is_err(),
            "expected interpolated compose port to be rejected:\n{yaml}"
        );
    }
}

#[test]
fn stage7_create_container_request_gates_privileged_host_ports_and_roundtrips() {
    let mut req = CreateContainerRequest {
        name: "priv-port-web".to_owned(),
        image: "nginx:1.27-alpine".to_owned(),
        pull_policy: DockerPullPolicy::Missing,
        restart_policy: DockerRestartPolicy::No,
        restart_max_retries: None,
        env: Vec::new(),
        ports: vec![common::ContainerPortBinding {
            host_ip: Some("0.0.0.0".to_owned()),
            host_port: Some(80),
            container_port: 8080,
            protocol: common::DockerPortProtocol::Tcp,
        }],
        mounts: Vec::new(),
        allow_bind_mounts: false,
        allow_existing_volumes: false,
        allow_privileged_ports: false,
        network: None,
        extra_networks: Vec::new(),
        cmd: Vec::new(),
        entrypoint: Vec::new(),
        working_dir: None,
        hostname: None,
        labels: BTreeMap::new(),
        memory_limit_bytes: None,
        nano_cpus: None,
        start: true,
        registry: None,
    };
    let err = req.validate().unwrap_err();
    assert_eq!(err.error_code(), common::ErrorCode::Forbidden);

    req.allow_privileged_ports = true;
    assert!(req.validate().is_ok());

    let frame = TunnelFrame::encode_rpc_request(&RpcRequest {
        id: Uuid::new_v4(),
        cmd: AgentCommand::CreateContainer(Box::new(req)),
        auth: None,
    })
    .unwrap();
    assert!(matches!(
        frame.decode_rpc_request().unwrap().cmd,
        AgentCommand::CreateContainer(decoded) if decoded.allow_privileged_ports
    ));
}

#[test]
fn stage7_p0_compose_line_break_bom_top_level_and_service_networks_smuggling() {
    // 1. Bare CR (\r not followed by \n) comment smuggling MUST fail closed
    let bare_cr =
        "services:\n  web:\n    image: nginx:1.27\n    # comment\r    network_mode: host\n";
    assert!(validate_compose_yaml_security(bare_cr).is_err());

    // 2. Unicode line breaks (NEL U+0085, LS U+2028, PS U+2029) MUST fail closed
    for (label, brk) in [("NEL", '\u{0085}'), ("LS", '\u{2028}'), ("PS", '\u{2029}')] {
        let smuggled = format!(
            "services:\n  web:\n    image: nginx:1.27\n    # c{brk}    network_mode: host\n"
        );
        assert!(
            validate_compose_yaml_security(&smuggled).is_err(),
            "compose unicode line break {label} MUST fail closed"
        );
    }

    // 3. UTF-8 BOM (U+FEFF) at start or inside document MUST fail closed
    let bom_smuggle =
        "\u{FEFF}networks:\n  esc:\n    name: host\nservices:\n  web:\n    image: nginx:1.27\n";
    assert!(validate_compose_yaml_security(bom_smuggle).is_err());

    // 4. Unknown top-level keys rejected; standard keys & x-* extension keys allowed
    let unknown_top = "mystery:\n  k: v\nservices:\n  web:\n    image: nginx:1.27\n";
    assert!(validate_compose_yaml_security(unknown_top).is_err());
    let valid_ext = "x-meta:\n  owner: sre\nservices:\n  web:\n    image: nginx:1.27\n";
    assert!(validate_compose_yaml_security(valid_ext).is_ok());

    // 5. Non-null/non-object top-level networks entry MUST fail closed
    let bad_net_scalar = "services:\n  web:\n    image: nginx:1.27\nnetworks:\n  esc: host\n";
    assert!(validate_compose_yaml_security(bad_net_scalar).is_err());

    // 6. Service-level networks sequence & mapping reject reserved/interpolated network names
    for bad_svc_nets in [
        "services:\n  web:\n    image: nginx:1.27\n    networks:\n      - host\n",
        "services:\n  web:\n    image: nginx:1.27\n    networks:\n      - none\n",
        "services:\n  web:\n    image: nginx:1.27\n    networks:\n      - container:other\n",
        "services:\n  web:\n    image: nginx:1.27\n    networks:\n      - ns:1\n",
        "services:\n  web:\n    image: nginx:1.27\n    networks:\n      - host:net\n",
        "services:\n  web:\n    image: nginx:1.27\n    networks:\n      - ${NET_NAME}\n",
        "services:\n  web:\n    image: nginx:1.27\n    networks:\n      host:\n",
        "services:\n  web:\n    image: nginx:1.27\n    networks:\n      ns:1:\n",
    ] {
        assert!(
            validate_compose_yaml_security(bad_svc_nets).is_err(),
            "service networks bypass MUST fail closed: {bad_svc_nets}"
        );
    }

    // Valid custom service network & CRLF remain accepted
    let valid_crlf = "services:\r\n  web:\r\n    image: nginx:1.27\r\n    networks:\r\n      - app_net\r\nnetworks:\r\n  app_net:\r\n";
    assert!(validate_compose_yaml_security(valid_crlf).is_ok());
}

#[test]
fn stage7_p1_docker_stack_spec_privileged_ports_detection() {
    let mk = |host_port: Option<u16>| {
        let mut spec = DockerStackSpec::default();
        spec.services.insert(
            "web".to_owned(),
            common::DockerStackServiceSpec {
                image: "nginx:1.27".to_owned(),
                replicas: 1,
                command: Vec::new(),
                environment: BTreeMap::new(),
                ports: vec![common::DockerPortPublishSpec {
                    host_ip: None,
                    host_port,
                    container_port: 8080,
                    protocol: "tcp".to_owned(),
                }],
                volumes: Vec::new(),
                networks: Vec::new(),
                restart_policy: None,
                labels: BTreeMap::new(),
                memory_limit_bytes: None,
                nano_cpus: None,
            },
        );
        spec
    };
    assert!(mk(Some(80)).has_privileged_ports());
    assert!(mk(Some(443)).has_privileged_ports());
    assert!(mk(Some(1023)).has_privileged_ports());
    assert!(!mk(Some(1024)).has_privileged_ports());
    assert!(!mk(Some(8080)).has_privileged_ports());
    assert!(!mk(None).has_privileged_ports());
}
