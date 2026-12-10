//! Pod Security Standards (PSS) Restricted enforcement for Kubernetes `Deployment` and `Pod` manifests.

use common::ErrorCode;
use serde_json::Value;

use crate::error::AppError;

const ALLOWED_RESTRICTED_VOLUMES: &[&str] = &[
    "configMap",
    "csi",
    "downwardAPI",
    "emptyDir",
    "ephemeral",
    "persistentVolumeClaim",
    "projected",
    "secret",
];

const ALLOWED_SAFE_SYSCTLS: &[&str] = &[
    "kernel.shm_rmid_forced",
    "net.ipv4.ip_local_port_range",
    "net.ipv4.ip_unprivileged_port_start",
    "net.ipv4.tcp_syncookies",
    "net.ipv4.ping_group_range",
    "net.ipv4.ip_local_reserved_ports",
    "net.unix.max_dgram_qlen",
];

const ALLOWED_SELINUX_TYPES: &[&str] = &[
    "",
    "container_t",
    "container_init_t",
    "container_kvm_t",
    "container_engine_t",
];

const HELM_RELEASE_SECRET_PREFIX: &str = "sh.helm.release.v1.";

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct PodSpecPrivilegeReport {
    pub requires_privileged_scope: bool,
}

fn reject_helm_release_secret_name(name: Option<&str>, location: &str) -> Result<(), AppError> {
    if let Some(raw) = name
        && raw
            .trim()
            .to_ascii_lowercase()
            .starts_with(HELM_RELEASE_SECRET_PREFIX)
    {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            format!(
                "referencing Helm release secret '{HELM_RELEASE_SECRET_PREFIX}*' in {location} is forbidden"
            ),
        ));
    }
    Ok(())
}

/// Inspects a Kubernetes PodSpec for Helm release secret access (hard `400` reject for all roles)
/// and Operator privilege-escalation vectors (non-default SA, SA token automount/projection, Secret mounts/envRefs).
pub(crate) fn inspect_pod_spec_privilege(
    pod_spec: &Value,
) -> Result<PodSpecPrivilegeReport, AppError> {
    let mut requires_privileged_scope = false;

    for sa_field in ["serviceAccountName", "serviceAccount"] {
        if let Some(val) = pod_spec.get(sa_field).filter(|v| !v.is_null()) {
            let sa = val.as_str().ok_or_else(|| {
                AppError::new(
                    ErrorCode::InvalidInput,
                    format!("Pod spec '{sa_field}' must be a string"),
                )
            })?;
            let trimmed = sa.trim();
            if !trimmed.is_empty() && trimmed != "default" {
                requires_privileged_scope = true;
            }
        }
    }

    if let Some(val) = pod_spec
        .get("automountServiceAccountToken")
        .filter(|v| !v.is_null())
    {
        let flag = val.as_bool().ok_or_else(|| {
            AppError::new(
                ErrorCode::InvalidInput,
                "Pod spec 'automountServiceAccountToken' must be a boolean",
            )
        })?;
        if flag {
            requires_privileged_scope = true;
        }
    }

    if let Some(pull_secrets) = pod_spec.get("imagePullSecrets").and_then(Value::as_array) {
        for entry in pull_secrets {
            reject_helm_release_secret_name(
                entry.get("name").and_then(Value::as_str),
                "imagePullSecrets",
            )?;
        }
    }

    if let Some(vols) = pod_spec.get("volumes").and_then(Value::as_array) {
        for vol in vols {
            if let Some(sec) = vol.get("secret").filter(|v| !v.is_null()) {
                reject_helm_release_secret_name(
                    sec.get("secretName")
                        .or_else(|| sec.get("name"))
                        .and_then(Value::as_str),
                    "volumes[].secret",
                )?;
                requires_privileged_scope = true;
            }
            if let Some(csi) = vol.get("csi").filter(|v| !v.is_null()) {
                reject_helm_release_secret_name(
                    csi.pointer("/nodePublishSecretRef/name")
                        .and_then(Value::as_str),
                    "volumes[].csi.nodePublishSecretRef",
                )?;
                requires_privileged_scope = true;
            }
            if let Some(sources) = vol.pointer("/projected/sources").and_then(Value::as_array) {
                for src in sources {
                    if src.get("serviceAccountToken").is_some_and(|v| !v.is_null()) {
                        requires_privileged_scope = true;
                    }
                    if let Some(sec) = src.get("secret").filter(|v| !v.is_null()) {
                        reject_helm_release_secret_name(
                            sec.get("name")
                                .or_else(|| sec.get("secretName"))
                                .and_then(Value::as_str),
                            "volumes[].projected.sources[].secret",
                        )?;
                        requires_privileged_scope = true;
                    }
                }
            }
        }
    }

    for list_key in ["containers", "initContainers", "ephemeralContainers"] {
        let Some(containers) = pod_spec.get(list_key).and_then(Value::as_array) else {
            continue;
        };
        for c in containers {
            if let Some(envs) = c.get("env").and_then(Value::as_array) {
                for env in envs {
                    if let Some(sk) = env
                        .pointer("/valueFrom/secretKeyRef")
                        .filter(|v| !v.is_null())
                    {
                        reject_helm_release_secret_name(
                            sk.get("name").and_then(Value::as_str),
                            "env[].valueFrom.secretKeyRef",
                        )?;
                        requires_privileged_scope = true;
                    }
                }
            }
            if let Some(env_from) = c.get("envFrom").and_then(Value::as_array) {
                for ef in env_from {
                    if let Some(sr) = ef.get("secretRef").filter(|v| !v.is_null()) {
                        reject_helm_release_secret_name(
                            sr.get("name").and_then(Value::as_str),
                            "envFrom[].secretRef",
                        )?;
                        requires_privileged_scope = true;
                    }
                }
            }
        }
    }

    Ok(PodSpecPrivilegeReport {
        requires_privileged_scope,
    })
}

/// Inspects a live cluster PodSpec to detect whether an existing workload already carries
/// privileged PodSpec attributes (non-default SA, SA token automount/projection, Secret/CSI mounts,
/// host namespaces, `hostPath` volumes, or privileged containers) so partial SSA patches cannot hijack it.
pub(crate) fn live_pod_spec_has_privileged_settings(pod_spec: &Value) -> Result<bool, AppError> {
    if inspect_pod_spec_privilege(pod_spec)?.requires_privileged_scope {
        return Ok(true);
    }
    for flag in ["hostNetwork", "hostPID", "hostIPC"] {
        if pod_spec.get(flag).and_then(Value::as_bool) == Some(true) {
            return Ok(true);
        }
    }
    if let Some(vols) = pod_spec.get("volumes").and_then(Value::as_array)
        && vols
            .iter()
            .any(|v| v.get("hostPath").is_some_and(|hp| !hp.is_null()))
    {
        return Ok(true);
    }
    for list_key in ["containers", "initContainers", "ephemeralContainers"] {
        let Some(containers) = pod_spec.get(list_key).and_then(Value::as_array) else {
            continue;
        };
        if containers.iter().any(|c| {
            c.pointer("/securityContext/privileged")
                .and_then(Value::as_bool)
                == Some(true)
        }) {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Auto-hardens a PodSpec for non-privileged callers by injecting `automountServiceAccountToken: false`
/// when the field is omitted or null.
pub(crate) fn harden_pod_spec_automount_false(pod_spec: &mut Value) {
    if let Some(obj) = pod_spec.as_object_mut()
        && obj
            .get("automountServiceAccountToken")
            .is_none_or(Value::is_null)
    {
        obj.insert(
            "automountServiceAccountToken".to_owned(),
            Value::Bool(false),
        );
    }
}

/// Enforces Kubernetes Pod Security Standards (Restricted profile) on a pod spec template.
pub(crate) fn reject_privileged_pod_spec(pod_spec: &Value) -> Result<(), AppError> {
    for flag in ["hostNetwork", "hostPID", "hostIPC"] {
        if pod_spec.get(flag).and_then(Value::as_bool) == Some(true) {
            return Err(AppError::new(
                ErrorCode::InvalidInput,
                format!("Pod spec forbids '{flag}: true'"),
            ));
        }
    }
    if let Some(vols) = pod_spec.get("volumes").and_then(Value::as_array) {
        for v in vols {
            check_volume_pss_restricted(v)?;
        }
    }

    let pod_sc = pod_spec.get("securityContext");
    check_selinux_options(pod_sc.and_then(|s| s.get("seLinuxOptions")), "pod")?;
    if let Some(sysctls) = pod_sc
        .and_then(|s| s.get("sysctls"))
        .and_then(Value::as_array)
    {
        for entry in sysctls {
            let name = entry
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim();
            if !ALLOWED_SAFE_SYSCTLS.contains(&name) {
                return Err(AppError::new(
                    ErrorCode::InvalidInput,
                    format!("PSS Restricted forbids sysctl '{name}'"),
                ));
            }
        }
    }
    let pod_non_root = pod_sc
        .and_then(|s| s.get("runAsNonRoot"))
        .and_then(Value::as_bool);
    if pod_sc
        .and_then(|s| s.get("runAsUser"))
        .and_then(Value::as_u64)
        == Some(0)
    {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "PSS Restricted forbids pod securityContext.runAsUser: 0",
        ));
    }
    let pod_seccomp = pod_sc
        .and_then(|s| s.pointer("/seccompProfile/type"))
        .and_then(Value::as_str);
    if let Some(t) = pod_seccomp
        && !matches!(t, "RuntimeDefault" | "Localhost")
    {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "PSS Restricted requires pod seccompProfile.type RuntimeDefault or Localhost",
        ));
    }

    for list_key in ["containers", "initContainers", "ephemeralContainers"] {
        let Some(containers) = pod_spec.get(list_key).and_then(Value::as_array) else {
            continue;
        };
        for c in containers {
            check_container_pss_restricted(c, pod_non_root, pod_seccomp)?;
        }
    }
    Ok(())
}

fn check_volume_pss_restricted(v: &Value) -> Result<(), AppError> {
    let obj = v.as_object().ok_or_else(|| {
        AppError::new(
            ErrorCode::InvalidInput,
            "PSS Restricted requires volume entries to be JSON objects",
        )
    })?;
    if obj.contains_key("hostPath") {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "Pod spec forbids hostPath volumes",
        ));
    }
    let mut plugin_count = 0usize;
    for key in obj.keys() {
        if key == "name" {
            continue;
        }
        plugin_count += 1;
        if !ALLOWED_RESTRICTED_VOLUMES.contains(&key.as_str()) {
            return Err(AppError::new(
                ErrorCode::InvalidInput,
                format!("PSS Restricted forbids volume plugin '{key}'"),
            ));
        }
    }
    if plugin_count == 0 {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "PSS Restricted volume must declare an allowed volume source",
        ));
    }
    Ok(())
}

fn check_selinux_options(selinux: Option<&Value>, scope: &str) -> Result<(), AppError> {
    let Some(opts) = selinux else {
        return Ok(());
    };
    for field in ["user", "role"] {
        if opts
            .get(field)
            .and_then(Value::as_str)
            .is_some_and(|val| !val.trim().is_empty())
        {
            return Err(AppError::new(
                ErrorCode::InvalidInput,
                format!("PSS Restricted forbids {scope} seLinuxOptions.{field}"),
            ));
        }
    }
    if let Some(selinux_type) = opts.get("type").and_then(Value::as_str)
        && !ALLOWED_SELINUX_TYPES.contains(&selinux_type.trim())
    {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            format!("PSS Restricted forbids {scope} seLinuxOptions.type '{selinux_type}'"),
        ));
    }
    Ok(())
}

fn check_container_pss_restricted(
    c: &Value,
    pod_non_root: Option<bool>,
    pod_seccomp: Option<&str>,
) -> Result<(), AppError> {
    if let Some(ports) = c.get("ports").and_then(Value::as_array) {
        for p in ports {
            if let Some(hp) = p.get("hostPort").filter(|v| !v.is_null())
                && hp.as_u64() != Some(0)
            {
                return Err(AppError::new(
                    ErrorCode::InvalidInput,
                    "PSS Restricted forbids container ports[].hostPort != 0",
                ));
            }
        }
    }
    let sc = c.get("securityContext").ok_or_else(|| {
        AppError::new(
            ErrorCode::InvalidInput,
            "PSS Restricted requires container securityContext",
        )
    })?;
    check_selinux_options(sc.get("seLinuxOptions"), "container")?;
    if let Some(pm) = sc.get("procMount").filter(|v| !v.is_null())
        && pm.as_str() != Some("Default")
    {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "PSS Restricted forbids container securityContext.procMount != Default",
        ));
    }
    if sc.get("privileged").and_then(Value::as_bool) == Some(true) {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "PSS Restricted forbids 'securityContext.privileged: true'",
        ));
    }
    if sc.get("allowPrivilegeEscalation").and_then(Value::as_bool) != Some(false) {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "PSS Restricted requires 'allowPrivilegeEscalation: false'",
        ));
    }
    if sc.get("runAsUser").and_then(Value::as_u64) == Some(0) {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "PSS Restricted forbids container securityContext.runAsUser: 0",
        ));
    }
    let effective_non_root = match sc.get("runAsNonRoot").and_then(Value::as_bool) {
        Some(b) => b,
        None => pod_non_root == Some(true),
    };
    if !effective_non_root {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "PSS Restricted requires 'runAsNonRoot: true'",
        ));
    }
    let effective_seccomp = sc
        .pointer("/seccompProfile/type")
        .and_then(Value::as_str)
        .or(pod_seccomp);
    if !matches!(effective_seccomp, Some("RuntimeDefault" | "Localhost")) {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "PSS Restricted requires seccompProfile.type RuntimeDefault or Localhost",
        ));
    }
    let drops_all = sc
        .pointer("/capabilities/drop")
        .and_then(Value::as_array)
        .is_some_and(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .any(|cap| cap.trim().eq_ignore_ascii_case("ALL"))
        });
    if !drops_all {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "PSS Restricted requires capabilities.drop containing 'ALL'",
        ));
    }
    if let Some(adds) = sc.pointer("/capabilities/add").and_then(Value::as_array) {
        for cap in adds.iter().filter_map(Value::as_str) {
            let upper = cap.trim().to_ascii_uppercase();
            let stripped = upper.strip_prefix("CAP_").unwrap_or(&upper);
            if stripped != "NET_BIND_SERVICE" {
                return Err(AppError::new(
                    ErrorCode::InvalidInput,
                    format!("PSS Restricted forbids capability '{cap}'"),
                ));
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::{
        harden_pod_spec_automount_false, inspect_pod_spec_privilege,
        live_pod_spec_has_privileged_settings, reject_privileged_pod_spec,
    };

    #[test]
    fn rejects_non_pss_restricted_and_accepts_compliant_specs() {
        let missing_ape = json!({
            "containers": [{
                "name": "app",
                "securityContext": {
                    "runAsNonRoot": true,
                    "seccompProfile": { "type": "RuntimeDefault" },
                    "capabilities": { "drop": ["ALL"] }
                }
            }]
        });
        assert!(reject_privileged_pod_spec(&missing_ape).is_err());

        let missing_drop_all = json!({
            "securityContext": { "runAsNonRoot": true, "seccompProfile": { "type": "RuntimeDefault" } },
            "containers": [{
                "name": "app",
                "securityContext": { "allowPrivilegeEscalation": false }
            }]
        });
        assert!(reject_privileged_pod_spec(&missing_drop_all).is_err());

        let bad_cap = json!({
            "securityContext": { "runAsNonRoot": true, "seccompProfile": { "type": "RuntimeDefault" } },
            "containers": [{
                "name": "app",
                "securityContext": {
                    "allowPrivilegeEscalation": false,
                    "capabilities": { "drop": ["ALL"], "add": ["NET_ADMIN"] }
                }
            }]
        });
        assert!(reject_privileged_pod_spec(&bad_cap).is_err());

        let valid = json!({
            "securityContext": { "runAsNonRoot": true, "seccompProfile": { "type": "RuntimeDefault" } },
            "containers": [{
                "name": "app",
                "securityContext": {
                    "allowPrivilegeEscalation": false,
                    "capabilities": { "drop": ["ALL"], "add": ["NET_BIND_SERVICE"] }
                }
            }]
        });
        assert!(reject_privileged_pod_spec(&valid).is_ok());
    }

    #[test]
    fn pod_spec_privilege_inspection_and_auto_hardening_enforced()
    -> Result<(), crate::error::AppError> {
        let mut plain = json!({
            "containers": [{ "name": "app", "image": "nginx:1.27" }]
        });
        assert!(!inspect_pod_spec_privilege(&plain)?.requires_privileged_scope);
        harden_pod_spec_automount_false(&mut plain);
        assert_eq!(plain["automountServiceAccountToken"], json!(false));

        // Explicit default SA does not elevate.
        let default_sa = json!({
            "serviceAccountName": "default",
            "automountServiceAccountToken": false,
            "containers": [{ "name": "app" }]
        });
        assert!(!inspect_pod_spec_privilege(&default_sa)?.requires_privileged_scope);

        // Non-default SA, deprecated serviceAccount, automount true, projected SA token, and Secret refs all elevate.
        for elevated in [
            json!({ "serviceAccountName": "cluster-admin-sa", "containers": [] }),
            json!({ "serviceAccount": "legacy-sa", "containers": [] }),
            json!({ "automountServiceAccountToken": true, "containers": [] }),
            json!({ "volumes": [{ "name": "t", "projected": { "sources": [{ "serviceAccountToken": { "path": "tok" } }] } }] }),
            json!({ "volumes": [{ "name": "s", "secret": { "secretName": "app-db" } }] }),
            json!({ "volumes": [{ "name": "c", "csi": { "driver": "secrets-store.csi.k8s.io", "readOnly": true } }] }),
            json!({ "volumes": [{ "name": "s", "projected": { "sources": [{ "secret": { "name": "app-db" } }] } }] }),
            json!({ "containers": [{ "name": "c", "env": [{ "name": "PW", "valueFrom": { "secretKeyRef": { "name": "db", "key": "pw" } } }] }] }),
            json!({ "initContainers": [{ "name": "i", "envFrom": [{ "secretRef": { "name": "db" } }] }] }),
            json!({ "ephemeralContainers": [{ "name": "e", "envFrom": [{ "secretRef": { "name": "db" } }] }] }),
        ] {
            assert!(
                inspect_pod_spec_privilege(&elevated)?.requires_privileged_scope,
                "expected privileged scope for {elevated}"
            );
        }

        // Helm release secrets are hard-rejected for ALL roles across all 5 ref surfaces.
        for helm_secret_ref in [
            json!({ "volumes": [{ "name": "h", "secret": { "secretName": "sh.helm.release.v1.prod.v1" } }] }),
            json!({ "volumes": [{ "name": "h", "csi": { "driver": "secrets-store.csi.k8s.io", "nodePublishSecretRef": { "name": "sh.helm.release.v1.prod.v3" } } }] }),
            json!({ "volumes": [{ "name": "h", "projected": { "sources": [{ "secret": { "name": "SH.HELM.RELEASE.V1.prod.v2" } }] } }] }),
            json!({ "containers": [{ "name": "c", "env": [{ "name": "H", "valueFrom": { "secretKeyRef": { "name": "sh.helm.release.v1.prod.v1", "key": "release" } } }] }] }),
            json!({ "initContainers": [{ "name": "i", "envFrom": [{ "secretRef": { "name": "sh.helm.release.v1.prod.v1" } }] }] }),
            json!({ "imagePullSecrets": [{ "name": "sh.helm.release.v1.prod.v1" }] }),
        ] {
            assert!(
                inspect_pod_spec_privilege(&helm_secret_ref).is_err(),
                "expected hard 400 reject for Helm release secret {helm_secret_ref}"
            );
        }
        assert!(live_pod_spec_has_privileged_settings(&json!({
            "serviceAccountName": "cluster-admin-sa",
            "containers": [{ "name": "app", "image": "nginx:1.27" }]
        }))?);
        assert!(live_pod_spec_has_privileged_settings(&json!({
            "hostNetwork": true,
            "containers": [{ "name": "app", "image": "nginx:1.27" }]
        }))?);
        assert!(!live_pod_spec_has_privileged_settings(&json!({
            "containers": [{ "name": "app", "image": "nginx:1.27" }]
        }))?);
        Ok(())
    }
}
