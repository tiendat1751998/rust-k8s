//! Read-only Kubernetes Service Topology DAG builder (`Ingress -> Service -> Deployment -> Pod`).

use std::collections::{BTreeMap, BTreeSet};

use axum::extract::{Query, State};
use axum::response::IntoResponse;
use common::{Capability, ClusterId};
use http::Method;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::AppState;
use crate::auth::policy::{PolicyEngine, PolicyResource};
use crate::auth::{AuthUser, WorkspaceContext, WorkspaceRole};
use crate::error::AppError;
use crate::http::middleware::RequestId;
use crate::http::ok_json;
use crate::workloads::k8s::{resolve_workspace_k8s_client_pg, validate_k8s_ident};
use crate::workloads::k8s_ops::map_k8s_http_status;
use crate::workloads::rbac_scope::resolve_effective_k8s_cluster_id;

#[derive(Debug, Deserialize)]
pub struct K8sTopologyQuery {
    #[serde(default)]
    pub cluster_id: Option<ClusterId>,
    #[serde(default)]
    pub namespace: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct K8sTopologyNodeDto {
    pub id: String,
    pub kind: String,
    pub name: String,
    pub namespace: String,
    pub status: String,
    pub labels: BTreeMap<String, String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct K8sTopologyEdgeDto {
    pub source: String,
    pub target: String,
    pub kind: String,
    pub label: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct K8sTopologyDagDto {
    pub nodes: Vec<K8sTopologyNodeDto>,
    pub edges: Vec<K8sTopologyEdgeDto>,
}

fn node_id(kind: &str, ns: &str, name: &str) -> String {
    format!("{kind}/{ns}/{name}")
}

fn extract_str_map(val: Option<&Value>) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    if let Some(obj) = val.and_then(Value::as_object) {
        for (k, v) in obj {
            if let Some(s) = v.as_str() {
                out.insert(k.clone(), s.to_owned());
            }
        }
    }
    out
}

fn selector_matches(
    selector: &BTreeMap<String, String>,
    labels: &BTreeMap<String, String>,
) -> bool {
    !selector.is_empty() && selector.iter().all(|(k, v)| labels.get(k) == Some(v))
}

/// Correlates Kubernetes `Ingress`, `Service`, `Endpoints`, `Deployment`, and `Pod` objects into a DAG.
pub fn build_k8s_topology_dag(
    ingresses: &[Value],
    services: &[Value],
    endpoints: &[Value],
    deployments: &[Value],
    pods: &[Value],
) -> K8sTopologyDagDto {
    fn push_node(
        known_ids: &mut BTreeSet<String>,
        nodes: &mut Vec<K8sTopologyNodeDto>,
        n: K8sTopologyNodeDto,
    ) {
        if known_ids.insert(n.id.clone()) {
            nodes.push(n);
        }
    }

    fn push_edge(
        known_ids: &BTreeSet<String>,
        seen_edges: &mut BTreeSet<(String, String, String)>,
        edges: &mut Vec<K8sTopologyEdgeDto>,
        source: String,
        target: String,
        kind: &str,
        label: Option<String>,
    ) {
        if known_ids.contains(&source)
            && known_ids.contains(&target)
            && seen_edges.insert((source.clone(), target.clone(), kind.to_owned()))
        {
            edges.push(K8sTopologyEdgeDto {
                source,
                target,
                kind: kind.to_owned(),
                label,
            });
        }
    }

    struct TopologyDepRecord {
        id: String,
        ns: String,
        match_labels: BTreeMap<String, String>,
        tpl_labels: BTreeMap<String, String>,
    }

    let mut nodes: Vec<K8sTopologyNodeDto> = Vec::new();
    let mut known_ids: BTreeSet<String> = BTreeSet::new();
    let mut edges: Vec<K8sTopologyEdgeDto> = Vec::new();
    let mut seen_edges: BTreeSet<(String, String, String)> = BTreeSet::new();

    let mut dep_records: Vec<TopologyDepRecord> = Vec::with_capacity(deployments.len());
    for dep in deployments {
        let name = dep
            .pointer("/metadata/name")
            .and_then(Value::as_str)
            .unwrap_or("unknown")
            .to_owned();
        let ns = dep
            .pointer("/metadata/namespace")
            .and_then(Value::as_str)
            .unwrap_or("default")
            .to_owned();
        let desired = dep
            .pointer("/spec/replicas")
            .and_then(Value::as_i64)
            .unwrap_or(1);
        let ready = dep
            .pointer("/status/readyReplicas")
            .and_then(Value::as_i64)
            .unwrap_or(0);
        let status = if ready >= desired && desired > 0 {
            "healthy"
        } else if desired == 0 {
            "scaled_zero"
        } else {
            "degraded"
        };
        let tpl_labels = extract_str_map(dep.pointer("/spec/template/metadata/labels"));
        let match_labels = extract_str_map(dep.pointer("/spec/selector/matchLabels"));
        let id = node_id("Deployment", &ns, &name);
        push_node(
            &mut known_ids,
            &mut nodes,
            K8sTopologyNodeDto {
                id: id.clone(),
                kind: "Deployment".to_owned(),
                name,
                namespace: ns.clone(),
                status: status.to_owned(),
                labels: extract_str_map(dep.pointer("/metadata/labels")),
            },
        );
        dep_records.push(TopologyDepRecord {
            id,
            ns,
            match_labels,
            tpl_labels,
        });
    }

    let mut pod_records: Vec<(String, String, BTreeMap<String, String>)> =
        Vec::with_capacity(pods.len());
    for pod in pods {
        let name = pod
            .pointer("/metadata/name")
            .and_then(Value::as_str)
            .unwrap_or("unknown")
            .to_owned();
        let ns = pod
            .pointer("/metadata/namespace")
            .and_then(Value::as_str)
            .unwrap_or("default")
            .to_owned();
        let phase = pod
            .pointer("/status/phase")
            .and_then(Value::as_str)
            .unwrap_or("Unknown")
            .to_owned();
        let labels = extract_str_map(pod.pointer("/metadata/labels"));
        let id = node_id("Pod", &ns, &name);
        push_node(
            &mut known_ids,
            &mut nodes,
            K8sTopologyNodeDto {
                id: id.clone(),
                kind: "Pod".to_owned(),
                name,
                namespace: ns.clone(),
                status: phase,
                labels: labels.clone(),
            },
        );
        pod_records.push((id, ns, labels));
    }

    let mut svc_records: Vec<(String, String, BTreeMap<String, String>)> =
        Vec::with_capacity(services.len());
    for svc in services {
        let name = svc
            .pointer("/metadata/name")
            .and_then(Value::as_str)
            .unwrap_or("unknown")
            .to_owned();
        let ns = svc
            .pointer("/metadata/namespace")
            .and_then(Value::as_str)
            .unwrap_or("default")
            .to_owned();
        let selector = extract_str_map(svc.pointer("/spec/selector"));
        let svc_type = svc
            .pointer("/spec/type")
            .and_then(Value::as_str)
            .unwrap_or("ClusterIP")
            .to_owned();
        let id = node_id("Service", &ns, &name);
        push_node(
            &mut known_ids,
            &mut nodes,
            K8sTopologyNodeDto {
                id: id.clone(),
                kind: "Service".to_owned(),
                name,
                namespace: ns.clone(),
                status: svc_type,
                labels: extract_str_map(svc.pointer("/metadata/labels")),
            },
        );
        svc_records.push((id, ns, selector));
    }

    for ing in ingresses {
        let name = ing
            .pointer("/metadata/name")
            .and_then(Value::as_str)
            .unwrap_or("unknown")
            .to_owned();
        let ns = ing
            .pointer("/metadata/namespace")
            .and_then(Value::as_str)
            .unwrap_or("default")
            .to_owned();
        let id = node_id("Ingress", &ns, &name);
        push_node(
            &mut known_ids,
            &mut nodes,
            K8sTopologyNodeDto {
                id: id.clone(),
                kind: "Ingress".to_owned(),
                name,
                namespace: ns.clone(),
                status: "active".to_owned(),
                labels: extract_str_map(ing.pointer("/metadata/labels")),
            },
        );
        if let Some(svc_name) = ing
            .pointer("/spec/defaultBackend/service/name")
            .and_then(Value::as_str)
        {
            push_edge(
                &known_ids,
                &mut seen_edges,
                &mut edges,
                id.clone(),
                node_id("Service", &ns, svc_name),
                "routes_to",
                Some("default".to_owned()),
            );
        }
        if let Some(rules) = ing.pointer("/spec/rules").and_then(Value::as_array) {
            for rule in rules {
                let host = rule.get("host").and_then(Value::as_str).unwrap_or("*");
                if let Some(paths) = rule.pointer("/http/paths").and_then(Value::as_array) {
                    for p in paths {
                        if let Some(svc_name) =
                            p.pointer("/backend/service/name").and_then(Value::as_str)
                        {
                            let path_str = p.get("path").and_then(Value::as_str).unwrap_or("/");
                            push_edge(
                                &known_ids,
                                &mut seen_edges,
                                &mut edges,
                                id.clone(),
                                node_id("Service", &ns, svc_name),
                                "routes_to",
                                Some(format!("{host}{path_str}")),
                            );
                        }
                    }
                }
            }
        }
    }

    for dep in &dep_records {
        for (pod_id, pod_ns, pod_labels) in &pod_records {
            if &dep.ns == pod_ns && selector_matches(&dep.match_labels, pod_labels) {
                push_edge(
                    &known_ids,
                    &mut seen_edges,
                    &mut edges,
                    dep.id.clone(),
                    pod_id.clone(),
                    "owns",
                    None,
                );
            }
        }
    }

    for (svc_id, svc_ns, svc_sel) in &svc_records {
        let mut matched_dep = false;
        for dep in &dep_records {
            if svc_ns == &dep.ns && selector_matches(svc_sel, &dep.tpl_labels) {
                push_edge(
                    &known_ids,
                    &mut seen_edges,
                    &mut edges,
                    svc_id.clone(),
                    dep.id.clone(),
                    "selects",
                    None,
                );
                matched_dep = true;
            }
        }
        if !matched_dep {
            for (pod_id, pod_ns, pod_labels) in &pod_records {
                if svc_ns == pod_ns && selector_matches(svc_sel, pod_labels) {
                    push_edge(
                        &known_ids,
                        &mut seen_edges,
                        &mut edges,
                        svc_id.clone(),
                        pod_id.clone(),
                        "selects",
                        None,
                    );
                }
            }
        }
    }

    for ep in endpoints {
        let ep_name = ep
            .pointer("/metadata/name")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let ep_ns = ep
            .pointer("/metadata/namespace")
            .and_then(Value::as_str)
            .unwrap_or("default");
        let svc_id = node_id("Service", ep_ns, ep_name);
        if let Some(subsets) = ep.get("subsets").and_then(Value::as_array) {
            for sub in subsets {
                if let Some(addrs) = sub.get("addresses").and_then(Value::as_array) {
                    for addr in addrs {
                        if addr.pointer("/targetRef/kind").and_then(Value::as_str) == Some("Pod")
                            && let Some(pod_name) =
                                addr.pointer("/targetRef/name").and_then(Value::as_str)
                        {
                            let pod_ns = addr
                                .pointer("/targetRef/namespace")
                                .and_then(Value::as_str)
                                .unwrap_or(ep_ns);
                            push_edge(
                                &known_ids,
                                &mut seen_edges,
                                &mut edges,
                                svc_id.clone(),
                                node_id("Pod", pod_ns, pod_name),
                                "endpoints_to",
                                None,
                            );
                        }
                    }
                }
            }
        }
    }

    K8sTopologyDagDto { nodes, edges }
}

async fn fetch_k8s_list_items(
    client: &crate::workloads::k8s_client::K8sClient,
    path: &str,
    op: &str,
) -> Result<Vec<Value>, AppError> {
    let (st, val) = client.request_json(Method::GET, path, None, None).await?;
    if st == http::StatusCode::NOT_FOUND {
        return Ok(Vec::new());
    }
    if !st.is_success() {
        return Err(map_k8s_http_status(st, &val, op));
    }
    Ok(val
        .get("items")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default())
}

/// `GET /api/v1/workloads/k8s/topology?cluster_id=...&namespace=...` (`viewer+` + `MemberRbacScope`).
#[tracing::instrument(skip(state), fields(user_id = %auth.user_id, workspace_id = %ws.workspace_id))]
pub async fn get_k8s_topology(
    State(state): State<AppState>,
    req_id: RequestId,
    auth: AuthUser,
    ws: WorkspaceContext,
    policy: PolicyEngine,
    Query(query): Query<K8sTopologyQuery>,
) -> Result<impl IntoResponse, AppError> {
    policy.require_any_scope(Capability::K8sRead, WorkspaceRole::Viewer)?;
    let safe_ns = match query
        .namespace
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(ns) => Some(validate_k8s_ident(ns, "namespace")?),
        None => None,
    };
    let resolved_cid =
        resolve_effective_k8s_cluster_id(&state, ws.workspace_id, query.cluster_id).await?;
    policy.require_cluster(
        Capability::K8sRead,
        resolved_cid,
        safe_ns.as_deref(),
        WorkspaceRole::Viewer,
    )?;
    let Some(client) =
        resolve_workspace_k8s_client_pg(&state, ws.workspace_id, resolved_cid).await?
    else {
        return Ok(ok_json(
            &req_id,
            K8sTopologyDagDto {
                nodes: Vec::new(),
                edges: Vec::new(),
            },
        ));
    };

    let ns_seg = safe_ns
        .as_deref()
        .map(|ns| format!("/namespaces/{ns}"))
        .unwrap_or_default();
    let ing_path = format!("/apis/networking.k8s.io/v1{ns_seg}/ingresses?limit=200");
    let svc_path = format!("/api/v1{ns_seg}/services?limit=200");
    let ep_path = format!("/api/v1{ns_seg}/endpoints?limit=200");
    let dep_path = format!("/apis/apps/v1{ns_seg}/deployments?limit=200");
    let pod_path = format!("/api/v1{ns_seg}/pods?limit=200");

    let (ings, svcs, eps, deps, pods) = tokio::try_join!(
        fetch_k8s_list_items(&client, &ing_path, "list ingresses"),
        fetch_k8s_list_items(&client, &svc_path, "list services"),
        fetch_k8s_list_items(&client, &ep_path, "list endpoints"),
        fetch_k8s_list_items(&client, &dep_path, "list deployments"),
        fetch_k8s_list_items(&client, &pod_path, "list pods"),
    )?;

    let filter_ns = |items: Vec<Value>| -> Vec<Value> {
        items
            .into_iter()
            .filter(|v| {
                v.pointer("/metadata/namespace")
                    .and_then(Value::as_str)
                    .is_some_and(|ns| {
                        policy.allows(
                            Capability::K8sRead,
                            PolicyResource::Cluster {
                                cluster_id: resolved_cid,
                                namespace: Some(ns),
                            },
                            WorkspaceRole::Viewer,
                        )
                    })
            })
            .collect()
    };

    let dag = build_k8s_topology_dag(
        &filter_ns(ings),
        &filter_ns(svcs),
        &filter_ns(eps),
        &filter_ns(deps),
        &filter_ns(pods),
    );
    Ok(ok_json(&req_id, dag))
}
