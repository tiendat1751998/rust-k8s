//! Kubernetes Secret/ConfigMap/env redaction and Docker/Swarm env variable scrubbing.

use common::InStreamRedactor;
use serde_json::Value;

pub fn is_sensitive_k8s_key(name: &str) -> bool {
    let upper = name.to_ascii_uppercase();
    [
        "SECRET",
        "TOKEN",
        "PASSWORD",
        "PASSWD",
        "KEY",
        "CREDENTIAL",
        "DSN",
        "JWT",
    ]
    .iter()
    .any(|needle| upper.contains(needle))
}

/// Masks Kubernetes `Secret` `.data`/`.stringData` and `*SECRET*|*TOKEN*|*PASSWORD*|*KEY*` env values as `"***"`.
pub fn mask_k8s_resource_secrets(val: &mut Value) {
    if let Some(anns) = val
        .pointer_mut("/metadata/annotations")
        .and_then(Value::as_object_mut)
    {
        anns.remove("kubectl.kubernetes.io/last-applied-configuration");
    }
    let kind = val
        .get("kind")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_ascii_lowercase();

    if kind == "secret" {
        for field in ["data", "stringData"] {
            if let Some(map) = val.get_mut(field).and_then(Value::as_object_mut) {
                for v in map.values_mut() {
                    *v = Value::String("***".to_owned());
                }
            }
        }
    } else if kind == "configmap" {
        for field in ["data", "binaryData"] {
            if let Some(map) = val.get_mut(field).and_then(Value::as_object_mut) {
                for (k, v) in map.iter_mut() {
                    if is_sensitive_k8s_key(k) {
                        *v = Value::String("***".to_owned());
                    }
                }
            }
        }
    }

    for ptr in ["/spec", "/spec/template/spec"] {
        if let Some(pod_spec) = val.pointer_mut(ptr) {
            mask_pod_spec_env(pod_spec);
        }
    }
}

fn mask_pod_spec_env(pod_spec: &mut Value) {
    for list_key in ["containers", "initContainers", "ephemeralContainers"] {
        if let Some(containers) = pod_spec.get_mut(list_key).and_then(Value::as_array_mut) {
            for container in containers {
                if let Some(envs) = container.get_mut("env").and_then(Value::as_array_mut) {
                    for env in envs {
                        let name = env
                            .get("name")
                            .and_then(Value::as_str)
                            .unwrap_or_default()
                            .to_owned();
                        if let Some(v) = env.get_mut("value")
                            && let Some(raw) = v.as_str()
                        {
                            *v = if is_sensitive_k8s_key(&name) {
                                Value::String("***".to_owned())
                            } else {
                                Value::String(InStreamRedactor::redact_str(raw))
                            };
                        }
                    }
                }
            }
        }
    }
}

pub fn collect_masked_env(val: &Value) -> Vec<String> {
    let mut out = Vec::new();
    for ptr in ["/spec", "/spec/template/spec"] {
        let Some(pod_spec) = val.pointer(ptr) else {
            continue;
        };
        for list_key in ["containers", "initContainers", "ephemeralContainers"] {
            let Some(containers) = pod_spec.get(list_key).and_then(Value::as_array) else {
                continue;
            };
            for c in containers {
                let Some(envs) = c.get("env").and_then(Value::as_array) else {
                    continue;
                };
                for e in envs {
                    if let Some(name) = e.get("name").and_then(Value::as_str) {
                        let val_str = e
                            .get("value")
                            .and_then(Value::as_str)
                            .unwrap_or("<valueFrom>");
                        out.push(format!("{name}={val_str}"));
                    }
                }
            }
        }
    }
    out
}

/// Masks Docker/Swarm `KEY=VALUE` env entries using the same sensitive key policy.
pub fn mask_env_pairs(envs: &[String]) -> Vec<String> {
    envs.iter()
        .map(|entry| {
            if let Some((k, v)) = entry.split_once('=') {
                if is_sensitive_k8s_key(k) {
                    format!("{k}=***")
                } else {
                    format!("{k}={}", InStreamRedactor::redact_str(v))
                }
            } else {
                InStreamRedactor::redact_str(entry)
            }
        })
        .collect()
}
