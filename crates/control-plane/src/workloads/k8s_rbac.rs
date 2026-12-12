//! Read-only Kubernetes RBAC inspector and live `SubjectAccessReview` (`POST /api/v1/workloads/k8s/rbac/check`).

use axum::Json;
use axum::extract::rejection::JsonRejection;
use axum::extract::{Query, State};
use axum::response::IntoResponse;
use common::{Capability, ClusterId, ErrorCode};
use http::Method;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::AppState;
use crate::alerts::rules::map_json_rejection;
use crate::auth::policy::{PolicyEngine, PolicyResource};
use crate::auth::{AuthUser, WorkspaceContext, WorkspaceRole};
use crate::error::AppError;
use crate::http::middleware::RequestId;
use crate::http::ok_json;
use crate::workloads::k8s::{resolve_workspace_k8s_client_pg, validate_k8s_ident};
use crate::workloads::k8s_ops::map_k8s_http_status;
use crate::workloads::rbac_scope::resolve_effective_k8s_cluster_id;

#[derive(Debug, Deserialize)]
pub struct K8sRbacQuery {
    #[serde(default)]
    pub cluster_id: Option<ClusterId>,
    #[serde(default)]
    pub namespace: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct K8sRbacRoleSummaryDto {
    pub kind: String,
    pub name: String,
    pub namespace: Option<String>,
    pub rules_count: usize,
    pub rules: Vec<Value>,
}

#[derive(Debug, Clone, Serialize)]
pub struct K8sRbacBindingSummaryDto {
    pub kind: String,
    pub name: String,
    pub namespace: Option<String>,
    pub role_ref: Value,
    pub subjects: Vec<Value>,
}

#[derive(Debug, Clone, Serialize)]
pub struct K8sServiceAccountSummaryDto {
    pub name: String,
    pub namespace: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct K8sRbacInspectDto {
    pub service_accounts: Vec<K8sServiceAccountSummaryDto>,
    pub roles: Vec<K8sRbacRoleSummaryDto>,
    pub role_bindings: Vec<K8sRbacBindingSummaryDto>,
    pub cluster_roles: Vec<K8sRbacRoleSummaryDto>,
    pub cluster_role_bindings: Vec<K8sRbacBindingSummaryDto>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct K8sRbacCheckRequest {
    #[serde(default)]
    pub cluster_id: Option<ClusterId>,
    #[serde(default)]
    pub namespace: Option<String>,
    pub verb: String,
    pub resource: String,
    #[serde(default)]
    pub group: Option<String>,
    #[serde(default)]
    pub subresource: Option<String>,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub service_account: Option<String>,
    #[serde(default)]
    pub user: Option<String>,
    #[serde(default)]
    pub groups: Option<Vec<String>>,
}

#[derive(Debug, Clone, Serialize)]
pub struct K8sRbacCheckResponseDto {
    pub allowed: bool,
    pub denied: bool,
    pub reason: Option<String>,
    pub evaluation_error: Option<String>,
    pub subject: String,
}

async fn fetch_rbac_items(
    client: &crate::workloads::k8s_client::K8sClient,
    path: &str,
    op: &str,
) -> Result<Vec<Value>, AppError> {
    let (st, val) = client.request_json(Method::GET, path, None, None).await?;
    if st == http::StatusCode::NOT_FOUND || st == http::StatusCode::FORBIDDEN {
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

fn summarize_role(kind: &str, item: &Value) -> K8sRbacRoleSummaryDto {
    let rules = item
        .get("rules")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    K8sRbacRoleSummaryDto {
        kind: kind.to_owned(),
        name: item
            .pointer("/metadata/name")
            .and_then(Value::as_str)
            .unwrap_or("unknown")
            .to_owned(),
        namespace: item
            .pointer("/metadata/namespace")
            .and_then(Value::as_str)
            .map(str::to_owned),
        rules_count: rules.len(),
        rules,
    }
}

fn summarize_binding(kind: &str, item: &Value) -> K8sRbacBindingSummaryDto {
    let subjects = item
        .get("subjects")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    K8sRbacBindingSummaryDto {
        kind: kind.to_owned(),
        name: item
            .pointer("/metadata/name")
            .and_then(Value::as_str)
            .unwrap_or("unknown")
            .to_owned(),
        namespace: item
            .pointer("/metadata/namespace")
            .and_then(Value::as_str)
            .map(str::to_owned),
        role_ref: item.get("roleRef").cloned().unwrap_or(Value::Null),
        subjects,
    }
}

/// `GET /api/v1/workloads/k8s/rbac?cluster_id=...&namespace=...` (`viewer+` + `MemberRbacScope`).
#[tracing::instrument(skip(state), fields(user_id = %auth.user_id, workspace_id = %ws.workspace_id))]
pub async fn get_k8s_rbac(
    State(state): State<AppState>,
    req_id: RequestId,
    auth: AuthUser,
    ws: WorkspaceContext,
    policy: PolicyEngine,
    Query(query): Query<K8sRbacQuery>,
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
            K8sRbacInspectDto {
                service_accounts: Vec::new(),
                roles: Vec::new(),
                role_bindings: Vec::new(),
                cluster_roles: Vec::new(),
                cluster_role_bindings: Vec::new(),
            },
        ));
    };

    let ns_seg = safe_ns
        .as_deref()
        .map(|ns| format!("/namespaces/{ns}"))
        .unwrap_or_default();
    let roles_p = format!("/apis/rbac.authorization.k8s.io/v1{ns_seg}/roles?limit=200");
    let rbs_p = format!("/apis/rbac.authorization.k8s.io/v1{ns_seg}/rolebindings?limit=200");
    let sas_p = format!("/api/v1{ns_seg}/serviceaccounts?limit=200");

    let allow_cluster_scoped = policy.allows(
        Capability::K8sRead,
        PolicyResource::K8sClusterScoped {
            cluster_id: resolved_cid,
        },
        WorkspaceRole::Viewer,
    );
    let (roles_raw, rbs_raw, sas_raw, crs_raw, crbs_raw) = if !allow_cluster_scoped {
        let (roles_raw, rbs_raw, sas_raw) = tokio::try_join!(
            fetch_rbac_items(&client, &roles_p, "list roles"),
            fetch_rbac_items(&client, &rbs_p, "list rolebindings"),
            fetch_rbac_items(&client, &sas_p, "list serviceaccounts"),
        )?;
        (roles_raw, rbs_raw, sas_raw, Vec::new(), Vec::new())
    } else {
        tokio::try_join!(
            fetch_rbac_items(&client, &roles_p, "list roles"),
            fetch_rbac_items(&client, &rbs_p, "list rolebindings"),
            fetch_rbac_items(&client, &sas_p, "list serviceaccounts"),
            fetch_rbac_items(
                &client,
                "/apis/rbac.authorization.k8s.io/v1/clusterroles?limit=200",
                "list clusterroles"
            ),
            fetch_rbac_items(
                &client,
                "/apis/rbac.authorization.k8s.io/v1/clusterrolebindings?limit=200",
                "list clusterrolebindings"
            ),
        )?
    };

    let in_scope_ns = |v: &Value| -> bool {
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
    };

    let service_accounts = sas_raw
        .iter()
        .filter(|v| in_scope_ns(v))
        .map(|v| K8sServiceAccountSummaryDto {
            name: v
                .pointer("/metadata/name")
                .and_then(Value::as_str)
                .unwrap_or("unknown")
                .to_owned(),
            namespace: v
                .pointer("/metadata/namespace")
                .and_then(Value::as_str)
                .unwrap_or("default")
                .to_owned(),
        })
        .collect();
    let roles = roles_raw
        .iter()
        .filter(|v| in_scope_ns(v))
        .map(|v| summarize_role("Role", v))
        .collect();
    let role_bindings = rbs_raw
        .iter()
        .filter(|v| in_scope_ns(v))
        .map(|v| summarize_binding("RoleBinding", v))
        .collect();
    let (cluster_roles, cluster_role_bindings) = if !allow_cluster_scoped {
        (Vec::new(), Vec::new())
    } else {
        (
            crs_raw
                .iter()
                .map(|v| summarize_role("ClusterRole", v))
                .collect(),
            crbs_raw
                .iter()
                .map(|v| summarize_binding("ClusterRoleBinding", v))
                .collect(),
        )
    };

    Ok(ok_json(
        &req_id,
        K8sRbacInspectDto {
            service_accounts,
            roles,
            role_bindings,
            cluster_roles,
            cluster_role_bindings,
        },
    ))
}

fn validate_sar_token(raw: &str, field: &str, allow_empty: bool) -> Result<String, AppError> {
    let trimmed = raw.trim();
    if !allow_empty && trimmed.is_empty() {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            format!("{field} must not be empty"),
        ));
    }
    if trimmed.len() > 128 || trimmed.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            format!("{field} must be <= 128 characters with no whitespace or control characters"),
        ));
    }
    Ok(trimmed.to_owned())
}

/// `POST /api/v1/workloads/k8s/rbac/check` (`viewer+` + `MemberRbacScope`) — Executes K8s `SubjectAccessReview`.
#[tracing::instrument(skip(state, payload), fields(user_id = %auth.user_id, workspace_id = %ws.workspace_id))]
pub async fn check_k8s_rbac_sar(
    State(state): State<AppState>,
    req_id: RequestId,
    auth: AuthUser,
    ws: WorkspaceContext,
    policy: PolicyEngine,
    payload: Result<Json<K8sRbacCheckRequest>, JsonRejection>,
) -> Result<impl IntoResponse, AppError> {
    policy.require_any_scope(Capability::K8sRead, WorkspaceRole::Viewer)?;
    let req = map_json_rejection(payload)?;

    let verb = req.verb.trim().to_ascii_lowercase();
    if !matches!(
        verb.as_str(),
        "get"
            | "list"
            | "watch"
            | "create"
            | "update"
            | "patch"
            | "delete"
            | "deletecollection"
            | "*"
    ) {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "verb must be a standard Kubernetes RBAC verb (get, list, watch, create, update, patch, delete, *)",
        ));
    }
    let resource = req.resource.trim().to_ascii_lowercase();
    if resource != "*" {
        validate_k8s_ident(&resource, "resource")?;
    }

    let safe_ns = match req
        .namespace
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(ns) => Some(validate_k8s_ident(ns, "namespace")?),
        None => None,
    };
    let resolved_cid =
        resolve_effective_k8s_cluster_id(&state, ws.workspace_id, req.cluster_id).await?;
    let allow_cluster_scoped = policy.allows(
        Capability::K8sRead,
        PolicyResource::K8sClusterScoped {
            cluster_id: resolved_cid,
        },
        WorkspaceRole::Viewer,
    );
    match safe_ns.as_deref() {
        Some(ns) => policy.require_cluster(
            Capability::K8sRead,
            resolved_cid,
            Some(ns),
            WorkspaceRole::Viewer,
        )?,
        None => policy.require_k8s_cluster_scoped(
            Capability::K8sRead,
            resolved_cid,
            WorkspaceRole::Viewer,
        )?,
    }
    let client = resolve_workspace_k8s_client_pg(&state, ws.workspace_id, resolved_cid)
        .await?
        .ok_or_else(|| {
            AppError::new(
                ErrorCode::NotFound,
                "no Kubernetes cluster configured in workspace",
            )
        })?;

    let subject = match (
        req.service_account
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty()),
        req.user.as_deref().map(str::trim).filter(|s| !s.is_empty()),
    ) {
        (Some(sa), None) => {
            let safe_sa = validate_k8s_ident(sa, "service_account")?;
            let ns_for_sa = safe_ns.as_deref().unwrap_or("default");
            format!("system:serviceaccount:{ns_for_sa}:{safe_sa}")
        }
        (None, Some(u)) => {
            if u.len() > 256 || u.chars().any(char::is_control) {
                return Err(AppError::new(
                    ErrorCode::InvalidInput,
                    "user subject must be printable and <= 256 characters",
                ));
            }
            if !allow_cluster_scoped {
                let Some((sa_ns, sa_name)) = u
                    .strip_prefix("system:serviceaccount:")
                    .and_then(|rest| rest.split_once(':'))
                else {
                    return Err(AppError::new(
                        ErrorCode::Forbidden,
                        "namespace-scoped members may only evaluate ServiceAccounts within allowed namespaces",
                    ));
                };
                let valid_ns = validate_k8s_ident(sa_ns, "serviceaccount namespace")?;
                policy.require_cluster(
                    Capability::K8sRead,
                    resolved_cid,
                    Some(&valid_ns),
                    WorkspaceRole::Viewer,
                )?;
                let _ = validate_k8s_ident(sa_name, "serviceaccount name")?;
            }
            u.to_owned()
        }
        (Some(_), Some(_)) => {
            return Err(AppError::new(
                ErrorCode::InvalidInput,
                "supply either service_account or user, not both",
            ));
        }
        (None, None) => {
            return Err(AppError::new(
                ErrorCode::InvalidInput,
                "service_account or user is required",
            ));
        }
    };

    let mut res_attrs = serde_json::Map::new();
    res_attrs.insert("verb".to_owned(), json!(verb));
    res_attrs.insert("resource".to_owned(), json!(resource));
    if let Some(ref ns) = safe_ns {
        res_attrs.insert("namespace".to_owned(), json!(ns));
    }
    if let Some(ref grp) = req.group {
        let clean_grp = validate_sar_token(grp, "group", true)?;
        res_attrs.insert("group".to_owned(), json!(clean_grp));
    }
    if let Some(ref sub) = req.subresource
        && !sub.trim().is_empty()
    {
        let clean_sub = validate_sar_token(sub, "subresource", false)?;
        res_attrs.insert("subresource".to_owned(), json!(clean_sub));
    }
    if let Some(ref name) = req.name
        && !name.trim().is_empty()
    {
        res_attrs.insert(
            "name".to_owned(),
            json!(validate_k8s_ident(name, "resource name")?),
        );
    }

    let mut sar_spec = serde_json::Map::new();
    sar_spec.insert("user".to_owned(), json!(subject));
    sar_spec.insert("resourceAttributes".to_owned(), Value::Object(res_attrs));
    if let Some(groups) = req.groups
        && !groups.is_empty()
    {
        if groups.len() > 16 {
            return Err(AppError::new(
                ErrorCode::InvalidInput,
                "groups cannot exceed 16 entries",
            ));
        }
        let mut clean_groups = Vec::with_capacity(groups.len());
        for raw_g in groups {
            let g = validate_sar_token(&raw_g, "group entry", false)?;
            if !allow_cluster_scoped {
                let allowed_group = g == "system:serviceaccounts"
                    || g.strip_prefix("system:serviceaccounts:")
                        .and_then(|ns| validate_k8s_ident(ns, "group namespace").ok())
                        .is_some_and(|ns| {
                            policy.allows(
                                Capability::K8sRead,
                                PolicyResource::Cluster {
                                    cluster_id: resolved_cid,
                                    namespace: Some(&ns),
                                },
                                WorkspaceRole::Viewer,
                            )
                        });
                if !allowed_group {
                    return Err(AppError::new(
                        ErrorCode::Forbidden,
                        "namespace-scoped members cannot probe privileged or cross-namespace groups",
                    ));
                }
            }
            clean_groups.push(g);
        }
        sar_spec.insert("groups".to_owned(), json!(clean_groups));
    }

    let sar_body = serde_json::to_vec(&json!({
        "apiVersion": "authorization.k8s.io/v1",
        "kind": "SubjectAccessReview",
        "spec": Value::Object(sar_spec),
    }))
    .map_err(|_| AppError::new(ErrorCode::InternalError, "failed to serialize SAR"))?;

    let (st, val) = client
        .request_json(
            Method::POST,
            "/apis/authorization.k8s.io/v1/subjectaccessreviews",
            Some("application/json"),
            Some(sar_body),
        )
        .await?;
    if !st.is_success() {
        return Err(map_k8s_http_status(st, &val, "subjectaccessreview"));
    }

    let allowed = val
        .pointer("/status/allowed")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let denied = val
        .pointer("/status/denied")
        .and_then(Value::as_bool)
        .unwrap_or(!allowed);
    let reason = val
        .pointer("/status/reason")
        .and_then(Value::as_str)
        .map(str::to_owned);
    let evaluation_error = val
        .pointer("/status/evaluationError")
        .and_then(Value::as_str)
        .map(str::to_owned);

    Ok(ok_json(
        &req_id,
        K8sRbacCheckResponseDto {
            allowed,
            denied,
            reason,
            evaluation_error,
            subject,
        },
    ))
}
