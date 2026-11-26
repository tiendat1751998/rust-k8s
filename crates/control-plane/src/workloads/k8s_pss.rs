//! Pod Security Standards (PSS) Restricted enforcement for Kubernetes `Deployment` and `Pod` manifests.

use common::ErrorCode;
use serde_json::Value;

use crate::error::AppError;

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
    if let Some(vols) = pod_spec.get("volumes").and_then(Value::as_array)
        && vols.iter().any(|v| v.get("hostPath").is_some())
    {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "Pod spec forbids hostPath volumes",
        ));
    }

    let pod_sc = pod_spec.get("securityContext");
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

fn check_container_pss_restricted(
    c: &Value,
    pod_non_root: Option<bool>,
    pod_seccomp: Option<&str>,
) -> Result<(), AppError> {
    let sc = c.get("securityContext").ok_or_else(|| {
        AppError::new(
            ErrorCode::InvalidInput,
            "PSS Restricted requires container securityContext",
        )
    })?;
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
