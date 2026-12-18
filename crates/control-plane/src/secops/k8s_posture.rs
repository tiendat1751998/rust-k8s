//! Kubernetes Pod Security Standards (PSS) & RBAC posture inspection for the Stage 12 DevSecOps Center.
//!
//! Reuses `K8sClientPool` (via `resolve_workspace_k8s_client_pg`), `workloads::k8s_pss::live_pod_spec_has_privileged_settings`,
//! and `workloads::k8s_rbac::K8sRbacBindingSummaryDto` with partial-failure degradation into `warnings[]`.

#![forbid(unsafe_code)]

use std::time::Duration;

use common::{
    Capability, ClusterId, InStreamRedactor, SecOpsCategory, SecOpsCheckFindingDto, SecOpsSeverity,
    WorkspaceId,
};
use http::Method;
use serde::Serialize;
use serde_json::Value;

use crate::AppState;
use crate::auth::{PolicyEngine, PolicyResource, WorkspaceRole};
use crate::inventory::clusters::ClusterStatus;
use crate::workloads::k8s::resolve_workspace_k8s_client_pg;
use crate::workloads::k8s_pss::live_pod_spec_has_privileged_settings;
use crate::workloads::k8s_rbac::K8sRbacBindingSummaryDto;

const MAX_FINDING_SAMPLES: usize = 5;
const K8S_PODS_LIST_PATH: &str = "/api/v1/pods?limit=500";
const K8S_CRB_LIST_PATH: &str = "/apis/rbac.authorization.k8s.io/v1/clusterrolebindings?limit=200";
const CLUSTER_ADMIN_ROLE_NAME: &str = "cluster-admin";
const CLUSTER_ROLE_REF_KIND: &str = "ClusterRole";
const DANGEROUS_SUBJECT_ANONYMOUS: &str = "system:anonymous";
const DANGEROUS_SUBJECT_UNAUTHENTICATED: &str = "system:unauthenticated";

/// Aggregated Kubernetes PSS & RBAC SecOps findings for a single workspace cluster.
#[derive(Debug, Clone, Serialize)]
pub struct SecOpsK8sClusterFindingDto {
    pub cluster_id: ClusterId,
    pub cluster_name: String,
    pub status: ClusterStatus,
    pub privileged_pods_count: u32,
    pub pods_missing_limits_count: u32,
    pub dangerous_rbac_bindings_count: u32,
    pub findings: Vec<SecOpsCheckFindingDto>,
}

/// Target cluster descriptor passed from PG16 inventory into bounded K8s SecOps fan-out.
#[derive(Debug, Clone)]
pub(crate) struct K8sClusterScanTarget {
    pub cluster_id: ClusterId,
    pub cluster_name: String,
    pub status: ClusterStatus,
}

/// Outcome of scanning a single Kubernetes cluster (always partial-failure isolated).
#[derive(Debug, Clone)]
pub(crate) struct K8sClusterScanOutcome {
    pub finding: Option<SecOpsK8sClusterFindingDto>,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PodPrivilegeLevel {
    Safe,
    Elevated,
    HardPrivileged,
}

/// Inspects a single Kubernetes cluster's pods (PSS) and `ClusterRoleBinding`s (RBAC) under `PolicyEngine`.
/// Never fails the parent SecOps overview: unreachable API servers degrade cleanly into `warnings`.
pub(crate) async fn inspect_k8s_cluster_secops(
    state: &AppState,
    workspace_id: WorkspaceId,
    policy: &PolicyEngine,
    target: K8sClusterScanTarget,
    rpc_timeout: Duration,
) -> K8sClusterScanOutcome {
    if target.status == ClusterStatus::Unreachable {
        return K8sClusterScanOutcome {
            finding: None,
            warnings: vec![format!(
                "cluster '{}' is unreachable; K8s SecOps scan skipped",
                target.cluster_name
            )],
        };
    }

    let client = match tokio::time::timeout(
        rpc_timeout,
        resolve_workspace_k8s_client_pg(state, workspace_id, Some(target.cluster_id)),
    )
    .await
    {
        Ok(Ok(Some(c))) => c,
        Ok(Ok(None)) => {
            return K8sClusterScanOutcome {
                finding: None,
                warnings: vec![format!(
                    "cluster '{}' has no active Kubernetes credentials; K8s SecOps scan skipped",
                    target.cluster_name
                )],
            };
        }
        Ok(Err(err)) => {
            return K8sClusterScanOutcome {
                finding: None,
                warnings: vec![format!(
                    "cluster '{}' client initialization failed: {}",
                    target.cluster_name,
                    InStreamRedactor::redact_str(err.message())
                )],
            };
        }
        Err(_) => {
            return K8sClusterScanOutcome {
                finding: None,
                warnings: vec![format!(
                    "cluster '{}' client initialization timed out",
                    target.cluster_name
                )],
            };
        }
    };

    let mut warnings = Vec::new();
    let mut findings = Vec::new();
    let mut privileged_pods_count: u32 = 0;
    let mut pods_missing_limits_count: u32 = 0;
    let mut dangerous_rbac_bindings_count: u32 = 0;
    let mut hard_privileged_samples = Vec::new();
    let mut elevated_privileged_samples = Vec::new();
    let mut missing_limits_samples = Vec::new();

    match fetch_k8s_items_bounded(&client, K8S_PODS_LIST_PATH, rpc_timeout).await {
        Ok(pods) => {
            for pod in &pods {
                let ns = pod
                    .pointer("/metadata/namespace")
                    .and_then(Value::as_str)
                    .unwrap_or("default");
                if !policy.allows(
                    Capability::K8sRead,
                    PolicyResource::Cluster {
                        cluster_id: Some(target.cluster_id),
                        namespace: Some(ns),
                    },
                    WorkspaceRole::Viewer,
                ) {
                    continue;
                }
                let pod_name = pod
                    .pointer("/metadata/name")
                    .and_then(Value::as_str)
                    .unwrap_or("unknown");
                let Some(spec) = pod.get("spec") else {
                    continue;
                };
                match classify_pod_privilege(spec) {
                    PodPrivilegeLevel::HardPrivileged => {
                        privileged_pods_count = privileged_pods_count.saturating_add(1);
                        if hard_privileged_samples.len() < MAX_FINDING_SAMPLES {
                            hard_privileged_samples.push(format!("{ns}/{pod_name}"));
                        }
                    }
                    PodPrivilegeLevel::Elevated => {
                        privileged_pods_count = privileged_pods_count.saturating_add(1);
                        if elevated_privileged_samples.len() < MAX_FINDING_SAMPLES {
                            elevated_privileged_samples.push(format!("{ns}/{pod_name}"));
                        }
                    }
                    PodPrivilegeLevel::Safe => {}
                }
                if pod_spec_missing_resource_limits(spec) {
                    pods_missing_limits_count = pods_missing_limits_count.saturating_add(1);
                    if missing_limits_samples.len() < MAX_FINDING_SAMPLES {
                        missing_limits_samples.push(format!("{ns}/{pod_name}"));
                    }
                }
            }
        }
        Err(reason) => {
            warnings.push(format!(
                "cluster '{}' pod posture scan failed: {reason}",
                target.cluster_name
            ));
        }
    }

    if !hard_privileged_samples.is_empty() {
        findings.push(SecOpsCheckFindingDto {
            check_id: "k8s.pss.privileged_pods".to_owned(),
            category: SecOpsCategory::KubernetesPss,
            severity: SecOpsSeverity::Critical,
            title: "Privileged or host-namespace Kubernetes pods detected".to_owned(),
            detail: format!(
                "{privileged_pods_count} pod(s) use privileged containers, hostNetwork/hostPID/hostIPC, or hostPath (samples: {})",
                hard_privileged_samples.join(", ")
            ),
            remediation_hint: "Enforce Pod Security Standards Restricted profile and drop privileged/host namespace flags".to_owned(),
        });
    } else if !elevated_privileged_samples.is_empty() {
        findings.push(SecOpsCheckFindingDto {
            check_id: "k8s.pss.elevated_pod_specs".to_owned(),
            category: SecOpsCategory::KubernetesPss,
            severity: SecOpsSeverity::Warning,
            title: "Kubernetes pods with elevated ServiceAccount or secret mounts".to_owned(),
            detail: format!(
                "{privileged_pods_count} pod(s) mount non-default ServiceAccounts, automounted tokens, or secrets (samples: {})",
                elevated_privileged_samples.join(", ")
            ),
            remediation_hint: "Set automountServiceAccountToken: false and scope dedicated least-privilege ServiceAccounts".to_owned(),
        });
    }

    if pods_missing_limits_count > 0 {
        findings.push(SecOpsCheckFindingDto {
            check_id: "k8s.pss.missing_resource_limits".to_owned(),
            category: SecOpsCategory::KubernetesPss,
            severity: SecOpsSeverity::Warning,
            title: "Kubernetes pods missing CPU or memory resource limits".to_owned(),
            detail: format!(
                "{pods_missing_limits_count} pod(s) have containers without both CPU and memory limits (samples: {})",
                missing_limits_samples.join(", ")
            ),
            remediation_hint: "Configure resources.limits.cpu and resources.limits.memory or enforce LimitRange policies".to_owned(),
        });
    }

    let allow_cluster_scoped = policy.allows(
        Capability::K8sRead,
        PolicyResource::K8sClusterScoped {
            cluster_id: Some(target.cluster_id),
        },
        WorkspaceRole::Viewer,
    );
    if allow_cluster_scoped {
        match fetch_k8s_items_bounded(&client, K8S_CRB_LIST_PATH, rpc_timeout).await {
            Ok(crb_items) => {
                let bindings: Vec<K8sRbacBindingSummaryDto> = crb_items
                    .iter()
                    .map(parse_cluster_role_binding_summary)
                    .collect();
                let dangerous = find_dangerous_cluster_admin_bindings(&bindings);
                dangerous_rbac_bindings_count = u32::try_from(dangerous.len()).unwrap_or(u32::MAX);
                if !dangerous.is_empty() {
                    let sample_list: Vec<String> = dangerous
                        .iter()
                        .take(MAX_FINDING_SAMPLES)
                        .cloned()
                        .collect();
                    findings.push(SecOpsCheckFindingDto {
                        check_id: "k8s.rbac.dangerous_cluster_admin".to_owned(),
                        category: SecOpsCategory::KubernetesRbac,
                        severity: SecOpsSeverity::Critical,
                        title: "Dangerous cluster-admin ClusterRoleBinding detected".to_owned(),
                        detail: format!(
                            "{dangerous_rbac_bindings_count} ClusterRoleBinding(s) grant cluster-admin to anonymous, unauthenticated, or wildcard subjects ({})",
                            sample_list.join(", ")
                        ),
                        remediation_hint: "Remove anonymous, unauthenticated, and wildcard subjects from cluster-admin ClusterRoleBindings immediately".to_owned(),
                    });
                }
            }
            Err(reason) => {
                warnings.push(format!(
                    "cluster '{}' RBAC scan failed: {reason}",
                    target.cluster_name
                ));
            }
        }
    }

    if findings.is_empty() && !warnings.is_empty() {
        return K8sClusterScanOutcome {
            finding: None,
            warnings,
        };
    }

    for item in &mut findings {
        item.redact_in_place();
    }

    K8sClusterScanOutcome {
        finding: Some(SecOpsK8sClusterFindingDto {
            cluster_id: target.cluster_id,
            cluster_name: target.cluster_name,
            status: target.status,
            privileged_pods_count,
            pods_missing_limits_count,
            dangerous_rbac_bindings_count,
            findings,
        }),
        warnings,
    }
}

async fn fetch_k8s_items_bounded(
    client: &crate::workloads::k8s_client::K8sClient,
    path: &str,
    rpc_timeout: Duration,
) -> Result<Vec<Value>, String> {
    let result = tokio::time::timeout(
        rpc_timeout,
        client.request_json(Method::GET, path, None, None),
    )
    .await
    .map_err(|_| "request timed out".to_owned())?;
    let (status, val) = result.map_err(|err| InStreamRedactor::redact_str(err.message()))?;
    if !status.is_success() {
        return Err(format!("HTTP {}", status.as_u16()));
    }
    Ok(val
        .get("items")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default())
}

fn pod_spec_has_hard_privileged_flags(pod_spec: &Value) -> bool {
    for flag in ["hostNetwork", "hostPID", "hostIPC"] {
        if pod_spec.get(flag).and_then(Value::as_bool) == Some(true) {
            return true;
        }
    }
    if let Some(vols) = pod_spec.get("volumes").and_then(Value::as_array)
        && vols
            .iter()
            .any(|v| v.get("hostPath").is_some_and(|hp| !hp.is_null()))
    {
        return true;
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
            return true;
        }
    }
    false
}

fn classify_pod_privilege(pod_spec: &Value) -> PodPrivilegeLevel {
    if pod_spec_has_hard_privileged_flags(pod_spec) {
        return PodPrivilegeLevel::HardPrivileged;
    }
    match live_pod_spec_has_privileged_settings(pod_spec) {
        Ok(true) => PodPrivilegeLevel::Elevated,
        Ok(false) | Err(_) => PodPrivilegeLevel::Safe,
    }
}

fn pod_spec_missing_resource_limits(pod_spec: &Value) -> bool {
    let Some(containers) = pod_spec.get("containers").and_then(Value::as_array) else {
        return false;
    };
    containers.iter().any(|c| {
        let has_cpu = c
            .pointer("/resources/limits/cpu")
            .and_then(Value::as_str)
            .is_some_and(|s| !s.trim().is_empty());
        let has_mem = c
            .pointer("/resources/limits/memory")
            .and_then(Value::as_str)
            .is_some_and(|s| !s.trim().is_empty());
        !has_cpu || !has_mem
    })
}

fn parse_cluster_role_binding_summary(item: &Value) -> K8sRbacBindingSummaryDto {
    K8sRbacBindingSummaryDto {
        kind: "ClusterRoleBinding".to_owned(),
        name: item
            .pointer("/metadata/name")
            .and_then(Value::as_str)
            .unwrap_or("unknown")
            .to_owned(),
        namespace: None,
        role_ref: item.get("roleRef").cloned().unwrap_or(Value::Null),
        subjects: item
            .get("subjects")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default(),
    }
}

fn is_dangerous_rbac_subject(subject: &Value) -> Option<String> {
    let raw_name = subject.get("name").and_then(Value::as_str)?.trim();
    let lower = raw_name.to_ascii_lowercase();
    let is_dangerous = lower == DANGEROUS_SUBJECT_ANONYMOUS
        || lower == DANGEROUS_SUBJECT_UNAUTHENTICATED
        || raw_name.contains('*');
    if !is_dangerous {
        return None;
    }
    let subj_kind = subject
        .get("kind")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("Subject");
    Some(format!("{subj_kind}:{raw_name}"))
}

fn find_dangerous_cluster_admin_bindings(bindings: &[K8sRbacBindingSummaryDto]) -> Vec<String> {
    let mut hits = Vec::new();
    for binding in bindings {
        let ref_kind = binding
            .role_ref
            .get("kind")
            .and_then(Value::as_str)
            .unwrap_or("");
        let ref_name = binding
            .role_ref
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or("");
        if !ref_kind.eq_ignore_ascii_case(CLUSTER_ROLE_REF_KIND)
            || !ref_name.eq_ignore_ascii_case(CLUSTER_ADMIN_ROLE_NAME)
        {
            continue;
        }
        let bad_subjects: Vec<String> = binding
            .subjects
            .iter()
            .filter_map(is_dangerous_rbac_subject)
            .collect();
        if !bad_subjects.is_empty() {
            hits.push(format!("{} [{}]", binding.name, bad_subjects.join(", ")));
        }
    }
    hits
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn k8s_pod_pss_and_limits_classifiers_detect_risky_vs_safe_specs() {
        let hard_priv = json!({
            "hostNetwork": true,
            "containers": [{ "name": "app", "securityContext": { "privileged": true } }]
        });
        assert_eq!(
            classify_pod_privilege(&hard_priv),
            PodPrivilegeLevel::HardPrivileged
        );
        assert!(pod_spec_missing_resource_limits(&hard_priv));

        let elevated = json!({
            "serviceAccountName": "deployer-sa",
            "containers": [{
                "name": "app",
                "resources": { "limits": { "cpu": "250m", "memory": "128Mi" } }
            }]
        });
        assert_eq!(
            classify_pod_privilege(&elevated),
            PodPrivilegeLevel::Elevated
        );
        assert!(!pod_spec_missing_resource_limits(&elevated));

        let safe = json!({
            "containers": [{
                "name": "api",
                "resources": { "limits": { "cpu": "500m", "memory": "256Mi" } }
            }]
        });
        assert_eq!(classify_pod_privilege(&safe), PodPrivilegeLevel::Safe);
        assert!(!pod_spec_missing_resource_limits(&safe));
    }

    #[test]
    fn k8s_rbac_evaluator_flags_anonymous_unauthenticated_and_wildcard_cluster_admin() {
        let items = [
            json!({
                "metadata": { "name": "anon-admin" },
                "roleRef": { "kind": "ClusterRole", "name": "cluster-admin" },
                "subjects": [{ "kind": "User", "name": "system:anonymous" }]
            }),
            json!({
                "metadata": { "name": "wildcard-admin" },
                "roleRef": { "kind": "ClusterRole", "name": "cluster-admin" },
                "subjects": [{ "kind": "Group", "name": "*" }]
            }),
            json!({
                "metadata": { "name": "normal-admin" },
                "roleRef": { "kind": "ClusterRole", "name": "cluster-admin" },
                "subjects": [{ "kind": "Group", "name": "system:masters" }]
            }),
            json!({
                "metadata": { "name": "anon-view" },
                "roleRef": { "kind": "ClusterRole", "name": "view" },
                "subjects": [{ "kind": "User", "name": "system:unauthenticated" }]
            }),
        ];
        let bindings: Vec<_> = items
            .iter()
            .map(parse_cluster_role_binding_summary)
            .collect();
        let hits = find_dangerous_cluster_admin_bindings(&bindings);
        assert_eq!(hits.len(), 2);
        assert!(hits[0].contains("anon-admin"));
        assert!(hits[1].contains("wildcard-admin"));
    }
}
