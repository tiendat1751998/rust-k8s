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

    use super::reject_privileged_pod_spec;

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
}
