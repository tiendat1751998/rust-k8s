//! Pure-Rust Docker Compose v2 YAML subset AST parser & fail-closed security guard.
//!
//! Shared identically between `control-plane` and `k8s-agent` (`0` external YAML crates).

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

use serde_json::{Map, Value};

pub use crate::compose_yaml_parser::parse_compose_yaml_subset;
use crate::docker_stacks::{
    FORBIDDEN_BIND_PREFIXES, FORBIDDEN_SOCKET_SUFFIXES, is_reserved_network_name,
    is_valid_docker_name, validate_container_target_path, validate_network_driver,
    validate_safe_bind_source, validate_volume_driver,
};
use crate::error::DomainError;

const MAX_COMPOSE_GUARD_SERVICES: usize = 64;
const MAX_COMPOSE_GUARD_VOLUMES: usize = 64;
const MAX_COMPOSE_GUARD_NETWORKS: usize = 32;
const MAX_COMPOSE_GUARD_PORTS: usize = 128;
const PRIVILEGED_PORT_CEILING: u16 = 1024;

/// Named Docker volume declared in top-level `volumes:` or referenced by a Compose service.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ComposeNamedVolumeRef {
    /// Logical volume key in Compose YAML.
    pub key: String,
    /// Optional explicit Docker volume `name:` (or legacy `external.name:`).
    pub explicit_name: Option<String>,
    /// Whether the volume is declared `external: true` (or `external: { ... }`).
    pub is_external: bool,
}

/// Validated metadata extracted from a Docker Compose v2 YAML document.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedComposeReport {
    /// Sorted unique service names declared under `services:`.
    pub service_names: Vec<String>,
    /// Sorted unique service `image` references declared under `services:`.
    pub images: Vec<String>,
    /// Sorted unique absolute host bind-mount source paths requiring `AGENT_ALLOWED_VOLUME_ROOTS` confinement.
    pub bind_sources: Vec<String>,
    /// Sorted unique named volume declarations/references extracted from top-level `volumes:` and services.
    pub named_volumes: Vec<ComposeNamedVolumeRef>,
    /// Sorted unique privileged host ports (`< 1024`) published across services.
    pub privileged_ports: Vec<u16>,
}

impl ValidatedComposeReport {
    /// Returns `true` if any declared/referenced named volume uses `external: true` or an explicit `name:`.
    pub fn has_external_or_explicit_volumes(&self) -> bool {
        self.named_volumes
            .iter()
            .any(|v| v.is_external || v.explicit_name.is_some())
    }

    /// Returns `true` if any service publishes a privileged host port (`< 1024`).
    pub fn has_privileged_ports(&self) -> bool {
        !self.privileged_ports.is_empty()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LongMountType {
    Bind,
    Volume,
    Tmpfs,
}

impl LongMountType {
    fn parse(raw: &str) -> Result<Self, DomainError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "bind" => Ok(Self::Bind),
            "volume" => Ok(Self::Volume),
            "tmpfs" => Ok(Self::Tmpfs),
            other => Err(bad_compose(format!(
                "unsupported compose volume mount type '{other}'; only bind, volume, and tmpfs are allowed"
            ))),
        }
    }
}

fn bad_compose(msg: impl Into<String>) -> DomainError {
    DomainError::InvalidInput(msg.into())
}

/// Returns `true` when `raw` contains Docker Compose variable interpolation (`${...}` or `$VAR`),
/// ignoring Compose escaped literal dollars (`$$`).
pub fn contains_compose_interpolation(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'$' {
            if i + 1 < bytes.len() {
                let next = bytes[i + 1];
                if next == b'$' {
                    i += 2;
                    continue;
                }
                if next == b'{' || next.is_ascii_alphabetic() || next == b'_' {
                    return true;
                }
            } else {
                return true;
            }
        }
        i += 1;
    }
    false
}

fn contains_forbidden_dollar(raw: &str) -> bool {
    raw.contains('$')
}

/// Parses and validates a Docker Compose v2 YAML/JSON document fail-closed against host escape vectors.
pub fn validate_compose_yaml_security(yaml: &str) -> Result<ValidatedComposeReport, DomainError> {
    let root = parse_compose_yaml_subset(yaml)?;
    let Some(root_map) = root.as_object() else {
        return Err(bad_compose(
            "compose document root must be a YAML mapping/object",
        ));
    };

    if root_map.contains_key("include") {
        return Err(bad_compose(
            "compose top-level 'include' directive is permanently forbidden",
        ));
    }
    for key in root_map.keys() {
        let allowed = matches!(
            key.as_str(),
            "version" | "name" | "services" | "volumes" | "networks" | "configs" | "secrets"
        ) || key.starts_with("x-");
        if !allowed {
            return Err(bad_compose(format!(
                "compose top-level key '{key}' is forbidden"
            )));
        }
    }

    if let Some(configs_val) = root_map.get("configs") {
        validate_top_level_file_backed_map("configs", configs_val)?;
    }
    if let Some(secrets_val) = root_map.get("secrets") {
        validate_top_level_file_backed_map("secrets", secrets_val)?;
    }
    let mut named_volumes_map: BTreeMap<String, ComposeNamedVolumeRef> = BTreeMap::new();
    if let Some(volumes_val) = root_map.get("volumes") {
        validate_top_level_volumes(volumes_val, &mut named_volumes_map)?;
    }
    if let Some(networks_val) = root_map.get("networks") {
        validate_top_level_networks(networks_val)?;
    }

    let Some(services_val) = root_map.get("services") else {
        return Err(bad_compose("compose document must define 'services'"));
    };
    let Some(services_map) = services_val.as_object() else {
        return Err(bad_compose("compose 'services' must be a YAML mapping"));
    };
    if services_map.is_empty() || services_map.len() > MAX_COMPOSE_GUARD_SERVICES {
        return Err(bad_compose(format!(
            "compose 'services' must declare 1..={MAX_COMPOSE_GUARD_SERVICES} services"
        )));
    }

    let mut service_names = BTreeSet::new();
    let mut images = BTreeSet::new();
    let mut bind_sources = BTreeSet::new();
    let mut privileged_ports = BTreeSet::new();

    for (svc_name, svc_val) in services_map {
        if !is_valid_docker_name(svc_name) {
            return Err(bad_compose(format!(
                "compose service name '{svc_name}' is invalid"
            )));
        }
        let Some(svc_obj) = svc_val.as_object() else {
            return Err(bad_compose(format!(
                "compose service '{svc_name}' must be a YAML mapping"
            )));
        };
        validate_service_security(
            svc_name,
            svc_obj,
            &mut images,
            &mut bind_sources,
            &mut named_volumes_map,
            &mut privileged_ports,
        )?;
        service_names.insert(svc_name.clone());
    }

    Ok(ValidatedComposeReport {
        service_names: service_names.into_iter().collect(),
        images: images.into_iter().collect(),
        bind_sources: bind_sources.into_iter().collect(),
        named_volumes: named_volumes_map.into_values().collect(),
        privileged_ports: privileged_ports.into_iter().collect(),
    })
}

fn validate_top_level_file_backed_map(section: &str, val: &Value) -> Result<(), DomainError> {
    if val.is_null() {
        return Ok(());
    }
    let Some(map) = val.as_object() else {
        return Err(bad_compose(format!(
            "compose top-level '{section}' must be a YAML mapping"
        )));
    };
    for (entry_name, entry_val) in map {
        if !is_valid_docker_name(entry_name) {
            return Err(bad_compose(format!(
                "compose '{section}.{entry_name}' has invalid name"
            )));
        }
        if let Some(obj) = entry_val.as_object() {
            if obj.contains_key("file") {
                return Err(bad_compose(format!(
                    "compose '{section}.{entry_name}' with host 'file:' is permanently forbidden"
                )));
            }
            if let Some(content) = obj.get("content").and_then(Value::as_str)
                && content.contains('\0')
            {
                return Err(bad_compose(format!(
                    "compose '{section}.{entry_name}.content' contains NUL byte"
                )));
            }
        }
    }
    Ok(())
}

fn validate_top_level_volumes(
    val: &Value,
    named_volumes: &mut BTreeMap<String, ComposeNamedVolumeRef>,
) -> Result<(), DomainError> {
    if val.is_null() {
        return Ok(());
    }
    let Some(map) = val.as_object() else {
        return Err(bad_compose("compose top-level 'volumes' must be a mapping"));
    };
    if map.len() > MAX_COMPOSE_GUARD_VOLUMES {
        return Err(bad_compose(format!(
            "compose top-level 'volumes' exceeds max {MAX_COMPOSE_GUARD_VOLUMES}"
        )));
    }
    for (vol_name, vol_val) in map {
        if !is_valid_docker_name(vol_name) {
            return Err(bad_compose(format!(
                "compose volume name '{vol_name}' is invalid"
            )));
        }
        let mut explicit_name: Option<String> = None;
        let mut is_external = false;
        if let Some(obj) = vol_val.as_object() {
            if let Some(drv_val) = obj.get("driver")
                && !drv_val.is_null()
            {
                let Some(drv_str) = drv_val.as_str() else {
                    return Err(bad_compose(format!(
                        "compose volume '{vol_name}' driver must be a string"
                    )));
                };
                if contains_forbidden_dollar(drv_str) {
                    return Err(bad_compose(format!(
                        "compose volume '{vol_name}' forbids '$' or variable interpolation in driver"
                    )));
                }
                validate_volume_driver(Some(drv_str)).map_err(bad_compose)?;
            }
            if let Some(opts_val) = obj.get("driver_opts")
                && !opts_val.is_null()
            {
                let is_empty = opts_val.as_object().is_some_and(Map::is_empty);
                if !is_empty {
                    return Err(bad_compose(format!(
                        "compose volume '{vol_name}' forbids driver_opts to prevent bind-mount smuggling"
                    )));
                }
            }
            if let Some(name_val) = obj.get("name")
                && !name_val.is_null()
            {
                let Some(name_str) = name_val.as_str() else {
                    return Err(bad_compose(format!(
                        "compose volume '{vol_name}' name must be a string"
                    )));
                };
                if contains_forbidden_dollar(name_str) || !is_valid_docker_name(name_str) {
                    return Err(bad_compose(format!(
                        "compose volume '{vol_name}' explicit name '{name_str}' is invalid"
                    )));
                }
                explicit_name = Some(name_str.to_owned());
            }
            if let Some(labels_val) = obj.get("labels")
                && !labels_val.is_null()
            {
                validate_compose_labels(&format!("compose volume '{vol_name}'"), labels_val)?;
            }
            if let Some(ext_val) = obj.get("external")
                && !ext_val.is_null()
            {
                match ext_val {
                    Value::Bool(b) => is_external = *b,
                    Value::String(s) if !contains_forbidden_dollar(s) => {
                        let norm = s.trim().to_ascii_lowercase();
                        match norm.as_str() {
                            "true" => is_external = true,
                            "false" => is_external = false,
                            _ => {
                                return Err(bad_compose(format!(
                                    "compose volume '{vol_name}' external must be boolean or mapping"
                                )));
                            }
                        }
                    }
                    Value::Object(ext_obj) => {
                        is_external = true;
                        if let Some(ext_name_val) = ext_obj.get("name")
                            && !ext_name_val.is_null()
                        {
                            let Some(ext_name_str) = ext_name_val.as_str() else {
                                return Err(bad_compose(format!(
                                    "compose volume '{vol_name}' external.name must be a string"
                                )));
                            };
                            if contains_forbidden_dollar(ext_name_str)
                                || !is_valid_docker_name(ext_name_str)
                            {
                                return Err(bad_compose(format!(
                                    "compose volume '{vol_name}' external.name '{ext_name_str}' is invalid"
                                )));
                            }
                            if explicit_name.is_none() {
                                explicit_name = Some(ext_name_str.to_owned());
                            }
                        }
                    }
                    _ => {
                        return Err(bad_compose(format!(
                            "compose volume '{vol_name}' external must be boolean or mapping without '$'"
                        )));
                    }
                }
            }
        }
        named_volumes.insert(
            vol_name.clone(),
            ComposeNamedVolumeRef {
                key: vol_name.clone(),
                explicit_name,
                is_external,
            },
        );
    }
    Ok(())
}

fn is_invalid_or_reserved_compose_network_name(raw: &str) -> bool {
    let lower = raw.trim().to_ascii_lowercase();
    contains_forbidden_dollar(raw)
        || !is_valid_docker_name(raw)
        || is_reserved_network_name(raw)
        || lower.starts_with("container:")
        || lower.starts_with("ns:")
        || lower.starts_with("host:")
}

fn validate_explicit_network_name(
    net_key: &str,
    field: &str,
    val: &Value,
) -> Result<(), DomainError> {
    let Some(name_str) = val.as_str() else {
        return Err(bad_compose(format!(
            "compose network '{net_key}' {field} must be a string"
        )));
    };
    if is_invalid_or_reserved_compose_network_name(name_str) {
        return Err(bad_compose(format!(
            "compose network '{net_key}' {field} '{name_str}' is invalid or reserved"
        )));
    }
    Ok(())
}

fn validate_top_level_networks(val: &Value) -> Result<(), DomainError> {
    if val.is_null() {
        return Ok(());
    }
    let Some(map) = val.as_object() else {
        return Err(bad_compose(
            "compose top-level 'networks' must be a mapping",
        ));
    };
    if map.len() > MAX_COMPOSE_GUARD_NETWORKS {
        return Err(bad_compose(format!(
            "compose top-level 'networks' exceeds max {MAX_COMPOSE_GUARD_NETWORKS}"
        )));
    }
    for (net_name, net_val) in map {
        if is_invalid_or_reserved_compose_network_name(net_name) {
            return Err(bad_compose(format!(
                "compose network name '{net_name}' is invalid or reserved"
            )));
        }
        if net_val.is_null() {
            continue;
        }
        let Some(obj) = net_val.as_object() else {
            return Err(bad_compose(format!(
                "compose network '{net_name}' must be null or a YAML mapping"
            )));
        };
        if let Some(drv_val) = obj.get("driver")
            && !drv_val.is_null()
        {
            let Some(drv_str) = drv_val.as_str() else {
                return Err(bad_compose(format!(
                    "compose network '{net_name}' driver must be a string"
                )));
            };
            if contains_forbidden_dollar(drv_str) {
                return Err(bad_compose(format!(
                    "compose network '{net_name}' forbids '$' or variable interpolation in driver"
                )));
            }
            validate_network_driver(Some(drv_str)).map_err(bad_compose)?;
        }
        if let Some(opts_val) = obj.get("driver_opts")
            && !opts_val.is_null()
        {
            let is_empty = opts_val.as_object().is_some_and(Map::is_empty);
            if !is_empty {
                return Err(bad_compose(format!(
                    "compose network '{net_name}' forbids non-empty driver_opts"
                )));
            }
        }
        if let Some(name_val) = obj.get("name")
            && !name_val.is_null()
        {
            validate_explicit_network_name(net_name, "name", name_val)?;
        }
        if let Some(ext_val) = obj.get("external")
            && !ext_val.is_null()
        {
            match ext_val {
                Value::Bool(_) => {}
                Value::String(s) if !contains_forbidden_dollar(s) => {
                    let norm = s.trim().to_ascii_lowercase();
                    if !matches!(norm.as_str(), "true" | "false") {
                        return Err(bad_compose(format!(
                            "compose network '{net_name}' external must be boolean or mapping"
                        )));
                    }
                }
                Value::Object(ext_obj) => {
                    if let Some(ext_name_val) = ext_obj.get("name")
                        && !ext_name_val.is_null()
                    {
                        validate_explicit_network_name(net_name, "external.name", ext_name_val)?;
                    }
                }
                _ => {
                    return Err(bad_compose(format!(
                        "compose network '{net_name}' external must be boolean or mapping without '$'"
                    )));
                }
            }
        }
    }
    Ok(())
}

fn validate_service_networks(svc_name: &str, val: &Value) -> Result<(), DomainError> {
    match val {
        Value::Null => Ok(()),
        Value::Array(items) => {
            if items.len() > MAX_COMPOSE_GUARD_NETWORKS {
                return Err(bad_compose(format!(
                    "compose service '{svc_name}' exceeds max {MAX_COMPOSE_GUARD_NETWORKS} networks"
                )));
            }
            for item in items {
                let Some(net_name) = item.as_str() else {
                    return Err(bad_compose(format!(
                        "compose service '{svc_name}' networks sequence entries must be strings"
                    )));
                };
                if is_invalid_or_reserved_compose_network_name(net_name) {
                    return Err(bad_compose(format!(
                        "compose service '{svc_name}' references invalid or reserved network '{net_name}'"
                    )));
                }
            }
            Ok(())
        }
        Value::Object(map) => {
            if map.len() > MAX_COMPOSE_GUARD_NETWORKS {
                return Err(bad_compose(format!(
                    "compose service '{svc_name}' exceeds max {MAX_COMPOSE_GUARD_NETWORKS} networks"
                )));
            }
            for (net_name, cfg) in map {
                if is_invalid_or_reserved_compose_network_name(net_name) {
                    return Err(bad_compose(format!(
                        "compose service '{svc_name}' references invalid or reserved network '{net_name}'"
                    )));
                }
                if !cfg.is_null() && !cfg.is_object() {
                    return Err(bad_compose(format!(
                        "compose service '{svc_name}' network '{net_name}' config must be null or mapping"
                    )));
                }
            }
            Ok(())
        }
        _ => Err(bad_compose(format!(
            "compose service '{svc_name}' networks must be a YAML sequence or mapping"
        ))),
    }
}

fn validate_service_security(
    svc_name: &str,
    svc: &Map<String, Value>,
    images: &mut BTreeSet<String>,
    bind_sources: &mut BTreeSet<String>,
    named_volumes: &mut BTreeMap<String, ComposeNamedVolumeRef>,
    privileged_ports: &mut BTreeSet<u16>,
) -> Result<(), DomainError> {
    for forbidden_key in [
        "build",
        "extends",
        "env_file",
        "label_file",
        "volumes_from",
        "device_cgroup_rules",
        "gpus",
        "credential_spec",
        "group_add",
        "runtime",
    ] {
        if svc.contains_key(forbidden_key) {
            return Err(bad_compose(format!(
                "compose service '{svc_name}' forbids '{forbidden_key}'"
            )));
        }
    }

    // Block GPU / PCI device reservations nested under deploy.resources.reservations.devices.
    if let Some(deploy_val) = svc.get("deploy")
        && !deploy_val.is_null()
    {
        validate_deploy_device_reservations(svc_name, deploy_val)?;
    }

    let Some(image) = svc.get("image").and_then(Value::as_str) else {
        return Err(bad_compose(format!(
            "compose service '{svc_name}' must declare a non-empty string 'image'"
        )));
    };
    let img_trimmed = validate_compose_service_image(svc_name, image)?;
    images.insert(img_trimmed.to_owned());

    // privileged: fail-closed — only absent, null, or explicit false allowed (no '$').
    if let Some(priv_val) = svc.get("privileged") {
        match priv_val {
            Value::Null | Value::Bool(false) => {}
            Value::String(s)
                if !contains_forbidden_dollar(s) && s.trim().eq_ignore_ascii_case("false") => {}
            _ => {
                return Err(bad_compose(format!(
                    "compose service '{svc_name}' forbids privileged mode or '$' in 'privileged'"
                )));
            }
        }
    }

    // Namespace isolation fields: network_mode, pid, ipc, uts, userns_mode, cgroup.
    for ns_field in ["network_mode", "pid", "ipc", "uts", "userns_mode", "cgroup"] {
        if let Some(ns_val) = svc.get(ns_field)
            && !ns_val.is_null()
        {
            let Some(ns_str) = ns_val.as_str() else {
                return Err(bad_compose(format!(
                    "compose service '{svc_name}' field '{ns_field}' must be a string"
                )));
            };
            if contains_forbidden_dollar(ns_str) {
                return Err(bad_compose(format!(
                    "compose service '{svc_name}' forbids '$' or variable interpolation in '{ns_field}'"
                )));
            }
            let norm = ns_str.trim().to_ascii_lowercase();
            if matches!(norm.as_str(), "host")
                || norm.starts_with("host:")
                || norm.starts_with("container:")
                || norm.starts_with("ns:")
            {
                return Err(bad_compose(format!(
                    "compose service '{svc_name}' forbids {ns_field} '{ns_str}'"
                )));
            }
        }
    }

    // cap_add & devices: must be absent, null, or empty array (no interpolation, no non-empty items).
    for list_field in ["cap_add", "devices"] {
        if let Some(val) = svc.get(list_field)
            && !val.is_null()
        {
            let is_empty_arr = val.as_array().is_some_and(Vec::is_empty);
            if !is_empty_arr {
                return Err(bad_compose(format!(
                    "compose service '{svc_name}' forbids non-empty or interpolated '{list_field}'"
                )));
            }
        }
    }

    // security_opt: block unconfined / label:disable / spc_t / custom seccomp or apparmor / '$'.
    if let Some(sec_val) = svc.get("security_opt")
        && !sec_val.is_null()
    {
        let Some(opts) = sec_val.as_array() else {
            return Err(bad_compose(format!(
                "compose service '{svc_name}' security_opt must be an array"
            )));
        };
        for item in opts {
            let Some(s) = item.as_str() else {
                return Err(bad_compose(format!(
                    "compose service '{svc_name}' security_opt entries must be strings"
                )));
            };
            if contains_forbidden_dollar(s) {
                return Err(bad_compose(format!(
                    "compose service '{svc_name}' forbids '$' or variable interpolation in security_opt"
                )));
            }
            if is_unsafe_security_opt(s) {
                return Err(bad_compose(format!(
                    "compose service '{svc_name}' forbids unsafe security_opt '{s}'"
                )));
            }
        }
    }

    // Service-level configs / secrets must never reference host `file:`.
    for attach_field in ["configs", "secrets"] {
        if let Some(val) = svc.get(attach_field)
            && !val.is_null()
        {
            let Some(arr) = val.as_array() else {
                return Err(bad_compose(format!(
                    "compose service '{svc_name}' field '{attach_field}' must be an array"
                )));
            };
            for item in arr {
                if let Some(obj) = item.as_object()
                    && obj.contains_key("file")
                {
                    return Err(bad_compose(format!(
                        "compose service '{svc_name}' forbids host 'file:' inside '{attach_field}'"
                    )));
                }
            }
        }
    }

    // Service labels: block user-forged ownership labels (`com.k8sagents.*`, `com.docker.compose.*`).
    if let Some(labels_val) = svc.get("labels")
        && !labels_val.is_null()
    {
        validate_compose_labels(&format!("compose service '{svc_name}'"), labels_val)?;
    }

    // Volumes: short syntax and long syntax, blocking relative binds, forbidden prefixes/sockets, and interpolation.
    if let Some(vols_val) = svc.get("volumes")
        && !vols_val.is_null()
    {
        let Some(vols) = vols_val.as_array() else {
            return Err(bad_compose(format!(
                "compose service '{svc_name}' volumes must be an array"
            )));
        };
        if vols.len() > MAX_COMPOSE_GUARD_VOLUMES {
            return Err(bad_compose(format!(
                "compose service '{svc_name}' exceeds max {MAX_COMPOSE_GUARD_VOLUMES} volume entries"
            )));
        }
        for entry in vols {
            validate_service_volume_entry(svc_name, entry, bind_sources, named_volumes)?;
        }
    }

    // Service networks: validate sequence items or mapping keys against interpolation and reserved names.
    if let Some(nets_val) = svc.get("networks")
        && !nets_val.is_null()
    {
        validate_service_networks(svc_name, nets_val)?;
    }

    // Ports: short string, integer, or long mapping; reject '$' interpolation and track `< 1024` privileged host ports.
    if let Some(ports_val) = svc.get("ports")
        && !ports_val.is_null()
    {
        validate_service_ports(svc_name, ports_val, privileged_ports)?;
    }

    Ok(())
}

fn is_reserved_compose_or_agent_label(key: &str) -> bool {
    let lower = key.trim().to_ascii_lowercase();
    lower.starts_with("com.k8sagents.")
        || lower.starts_with("com.docker.compose.")
        || lower == "com.docker.volume.anonymous"
}

fn validate_compose_labels(context: &str, labels_val: &Value) -> Result<(), DomainError> {
    match labels_val {
        Value::Null => Ok(()),
        Value::Object(map) => {
            for key in map.keys() {
                if contains_forbidden_dollar(key) || is_reserved_compose_or_agent_label(key) {
                    return Err(bad_compose(format!(
                        "{context} forbids reserved or interpolated label key '{key}'"
                    )));
                }
            }
            Ok(())
        }
        Value::Array(items) => {
            for item in items {
                let Some(entry) = item.as_str() else {
                    return Err(bad_compose(format!(
                        "{context} labels list entries must be strings"
                    )));
                };
                let key = entry.split_once('=').map_or(entry, |(k, _)| k);
                if contains_forbidden_dollar(key) || is_reserved_compose_or_agent_label(key) {
                    return Err(bad_compose(format!(
                        "{context} forbids reserved or interpolated label key '{key}'"
                    )));
                }
            }
            Ok(())
        }
        _ => Err(bad_compose(format!(
            "{context} labels must be a YAML mapping or sequence of strings"
        ))),
    }
}

fn validate_deploy_device_reservations(
    svc_name: &str,
    deploy_val: &Value,
) -> Result<(), DomainError> {
    let Some(deploy_obj) = deploy_val.as_object() else {
        return Err(bad_compose(format!(
            "compose service '{svc_name}' deploy must be a YAML mapping"
        )));
    };
    let Some(res_val) = deploy_obj.get("resources") else {
        return Ok(());
    };
    if res_val.is_null() {
        return Ok(());
    }
    let Some(res_obj) = res_val.as_object() else {
        return Err(bad_compose(format!(
            "compose service '{svc_name}' deploy.resources must be a YAML mapping"
        )));
    };
    let Some(rsv_val) = res_obj.get("reservations") else {
        return Ok(());
    };
    if rsv_val.is_null() {
        return Ok(());
    }
    let Some(rsv_obj) = rsv_val.as_object() else {
        return Err(bad_compose(format!(
            "compose service '{svc_name}' deploy.resources.reservations must be a YAML mapping"
        )));
    };
    if let Some(dev_val) = rsv_obj.get("devices")
        && !dev_val.is_null()
    {
        let is_empty_arr = dev_val.as_array().is_some_and(Vec::is_empty);
        if !is_empty_arr {
            return Err(bad_compose(format!(
                "compose service '{svc_name}' forbids non-empty deploy.resources.reservations.devices"
            )));
        }
    }
    Ok(())
}

fn validate_compose_service_image<'a>(
    svc_name: &str,
    image: &'a str,
) -> Result<&'a str, DomainError> {
    let trimmed = image.trim();
    if trimmed.is_empty()
        || trimmed.len() > 512
        || trimmed.chars().any(|c| c.is_control() || c.is_whitespace())
        || trimmed.contains("://")
        || trimmed.contains('?')
        || trimmed.contains('#')
        || trimmed.starts_with('/')
        || trimmed.ends_with('/')
    {
        return Err(bad_compose(format!(
            "compose service '{svc_name}' has invalid image reference"
        )));
    }
    let name_part = trimmed.split_once('@').map_or(trimmed, |(name, _)| name);
    let host_or_repo = match name_part.split_once('/') {
        Some((first_seg, _)) => first_seg,
        None => name_part
            .split_once(':')
            .map_or(name_part, |(repo, _)| repo),
    };
    if host_or_repo.is_empty() || contains_forbidden_dollar(host_or_repo) {
        return Err(bad_compose(format!(
            "compose service '{svc_name}' forbids '$' or variable interpolation in image registry/repository prefix"
        )));
    }
    Ok(trimmed)
}

/// Returns `true` for unconfined, disabled, SELinux super-privileged (`spc_t`/`unconfined_t`),
/// custom `seccomp` (anything except `default`), or custom `apparmor` (anything except `docker-default`)
/// security options, stripping all Unicode and ASCII whitespace before matching.
pub fn is_unsafe_security_opt(raw: &str) -> bool {
    let norm: String = raw
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect::<String>()
        .to_ascii_lowercase();
    if norm.is_empty()
        || norm.contains("unconfined")
        || norm.contains("label:disable")
        || norm.contains("label=disable")
        || norm.contains("spc_t")
        || norm.contains("unconfined_t")
    {
        return true;
    }
    if let Some(profile) = norm
        .strip_prefix("seccomp:")
        .or_else(|| norm.strip_prefix("seccomp="))
        && profile != "default"
    {
        return true;
    }
    if let Some(profile) = norm
        .strip_prefix("apparmor:")
        .or_else(|| norm.strip_prefix("apparmor="))
        && profile != "docker-default"
    {
        return true;
    }
    false
}

fn validate_service_volume_entry(
    svc_name: &str,
    entry: &Value,
    bind_sources: &mut BTreeSet<String>,
    named_volumes: &mut BTreeMap<String, ComposeNamedVolumeRef>,
) -> Result<(), DomainError> {
    match entry {
        Value::String(spec) => {
            validate_short_volume_spec(svc_name, spec, bind_sources, named_volumes)
        }
        Value::Object(obj) => validate_long_volume_spec(svc_name, obj, bind_sources, named_volumes),
        _ => Err(bad_compose(format!(
            "compose service '{svc_name}' volume entry must be a string or mapping"
        ))),
    }
}

fn validate_short_volume_spec(
    svc_name: &str,
    spec: &str,
    bind_sources: &mut BTreeSet<String>,
    named_volumes: &mut BTreeMap<String, ComposeNamedVolumeRef>,
) -> Result<(), DomainError> {
    let trimmed = spec.trim();
    if trimmed.is_empty() || trimmed.len() > 2048 || trimmed.chars().any(char::is_control) {
        return Err(bad_compose(format!(
            "compose service '{svc_name}' has invalid volume mount '{spec}'"
        )));
    }
    if contains_forbidden_dollar(trimmed) {
        return Err(bad_compose(format!(
            "compose service '{svc_name}' forbids '$' or variable interpolation in volume mount '{spec}'"
        )));
    }
    let Some((src, rest)) = trimmed.split_once(':') else {
        // Anonymous container volume (e.g. `/var/lib/data`).
        validate_container_target_path(trimmed)
            .map_err(|msg| bad_compose(format!("compose service '{svc_name}': {msg}")))?;
        return Ok(());
    };
    if src.is_empty() || rest.is_empty() {
        return Err(bad_compose(format!(
            "compose service '{svc_name}' volume mount '{spec}' missing source or target"
        )));
    }
    // Reject Windows drive-letter bind mounts (e.g. `C:\...:/data`).
    if src.len() == 1 && (rest.starts_with('\\') || rest.starts_with('/')) {
        return Err(bad_compose(format!(
            "compose service '{svc_name}' forbids host drive path mount '{spec}'"
        )));
    }
    let target = rest.split(':').next().unwrap_or("");
    validate_container_target_path(target)
        .map_err(|msg| bad_compose(format!("compose service '{svc_name}': {msg}")))?;

    if is_named_volume_source(src) {
        named_volumes
            .entry(src.to_owned())
            .or_insert_with(|| ComposeNamedVolumeRef {
                key: src.to_owned(),
                explicit_name: None,
                is_external: false,
            });
        return Ok(());
    }
    validate_compose_bind_source(svc_name, src)?;
    bind_sources.insert(src.to_owned());
    Ok(())
}

fn validate_long_volume_spec(
    svc_name: &str,
    obj: &Map<String, Value>,
    bind_sources: &mut BTreeSet<String>,
    named_volumes: &mut BTreeMap<String, ComposeNamedVolumeRef>,
) -> Result<(), DomainError> {
    let raw_type = obj.get("type").and_then(Value::as_str).ok_or_else(|| {
        bad_compose(format!(
            "compose service '{svc_name}' volume missing 'type'"
        ))
    })?;
    if contains_forbidden_dollar(raw_type) {
        return Err(bad_compose(format!(
            "compose service '{svc_name}' forbids '$' or variable interpolation in volume 'type'"
        )));
    }
    let mount_type = LongMountType::parse(raw_type)?;

    let target = obj.get("target").and_then(Value::as_str).ok_or_else(|| {
        bad_compose(format!(
            "compose service '{svc_name}' volume missing 'target'"
        ))
    })?;
    if contains_forbidden_dollar(target) {
        return Err(bad_compose(format!(
            "compose service '{svc_name}' forbids '$' or variable interpolation in volume 'target'"
        )));
    }
    validate_container_target_path(target)
        .map_err(|msg| bad_compose(format!("compose service '{svc_name}': {msg}")))?;

    let source_opt = match obj.get("source") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => {
            if contains_forbidden_dollar(s) {
                return Err(bad_compose(format!(
                    "compose service '{svc_name}' forbids '$' or variable interpolation in volume 'source'"
                )));
            }
            Some(s.as_str())
        }
        Some(_) => {
            return Err(bad_compose(format!(
                "compose service '{svc_name}' volume 'source' must be a string"
            )));
        }
    };

    match mount_type {
        LongMountType::Bind => {
            let src = source_opt.ok_or_else(|| {
                bad_compose(format!(
                    "compose service '{svc_name}' bind volume requires absolute 'source'"
                ))
            })?;
            validate_compose_bind_source(svc_name, src)?;
            bind_sources.insert(src.to_owned());
        }
        LongMountType::Volume => {
            if let Some(src) = source_opt
                && !src.is_empty()
            {
                if !is_named_volume_source(src) {
                    return Err(bad_compose(format!(
                        "compose service '{svc_name}' named volume '{src}' is invalid"
                    )));
                }
                named_volumes
                    .entry(src.to_owned())
                    .or_insert_with(|| ComposeNamedVolumeRef {
                        key: src.to_owned(),
                        explicit_name: None,
                        is_external: false,
                    });
            }
        }
        LongMountType::Tmpfs => {}
    }
    Ok(())
}

fn is_named_volume_source(src: &str) -> bool {
    !src.starts_with('.')
        && !src.starts_with('~')
        && !src.starts_with('/')
        && !src.contains('/')
        && !src.contains('\\')
        && is_valid_docker_name(src)
}

fn validate_compose_bind_source(svc_name: &str, src: &str) -> Result<(), DomainError> {
    if contains_forbidden_dollar(src) {
        return Err(bad_compose(format!(
            "compose service '{svc_name}' forbids '$' in bind mount source '{src}'"
        )));
    }
    if src == "."
        || src == ".."
        || src.starts_with("./")
        || src.starts_with("../")
        || src.starts_with('~')
        || src.contains('\\')
        || !src.starts_with('/')
    {
        return Err(bad_compose(format!(
            "compose service '{svc_name}' forbids relative or non-POSIX bind mount '{src}'"
        )));
    }
    let lower = src.to_ascii_lowercase();
    if FORBIDDEN_SOCKET_SUFFIXES
        .iter()
        .any(|sfx| lower == *sfx || lower.ends_with(sfx))
    {
        return Err(bad_compose(format!(
            "compose service '{svc_name}' forbids runtime socket bind mount '{src}'"
        )));
    }
    for prefix in FORBIDDEN_BIND_PREFIXES {
        if lower == *prefix || lower.starts_with(&format!("{prefix}/")) {
            return Err(bad_compose(format!(
                "compose service '{svc_name}' forbids protected host prefix '{prefix}' ('{src}')"
            )));
        }
    }
    validate_safe_bind_source(src)
        .map_err(|msg| bad_compose(format!("compose service '{svc_name}': {msg}")))
}

fn validate_service_ports(
    svc_name: &str,
    ports_val: &Value,
    privileged_ports: &mut BTreeSet<u16>,
) -> Result<(), DomainError> {
    let Some(items) = ports_val.as_array() else {
        return Err(bad_compose(format!(
            "compose service '{svc_name}' ports must be an array"
        )));
    };
    if items.len() > MAX_COMPOSE_GUARD_PORTS {
        return Err(bad_compose(format!(
            "compose service '{svc_name}' exceeds max {MAX_COMPOSE_GUARD_PORTS} port entries"
        )));
    }
    for item in items {
        match item {
            Value::Number(n) => {
                parse_compose_port_u64(svc_name, n.as_u64(), "port")?;
            }
            Value::String(spec) => {
                validate_short_port_spec(svc_name, spec, privileged_ports)?;
            }
            Value::Object(obj) => {
                validate_long_port_spec(svc_name, obj, privileged_ports)?;
            }
            _ => {
                return Err(bad_compose(format!(
                    "compose service '{svc_name}' port entry must be a string, integer, or mapping"
                )));
            }
        }
    }
    Ok(())
}

fn parse_compose_port_u64(
    svc_name: &str,
    raw: Option<u64>,
    field: &str,
) -> Result<u16, DomainError> {
    let port = raw
        .and_then(|v| u16::try_from(v).ok())
        .filter(|&p| p >= 1)
        .ok_or_else(|| {
            bad_compose(format!(
                "compose service '{svc_name}' {field} must be an integer within 1..=65535"
            ))
        })?;
    Ok(port)
}

fn parse_compose_port_or_range(svc_name: &str, raw: &str) -> Result<(u16, u16), DomainError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(bad_compose(format!(
            "compose service '{svc_name}' has empty port specification"
        )));
    }
    if let Some((start_s, end_s)) = trimmed.split_once('-') {
        let start = start_s
            .trim()
            .parse::<u16>()
            .ok()
            .filter(|&p| p >= 1)
            .ok_or_else(|| {
                bad_compose(format!(
                    "compose service '{svc_name}' has invalid port range '{raw}'"
                ))
            })?;
        let end = end_s
            .trim()
            .parse::<u16>()
            .ok()
            .filter(|&p| p >= start)
            .ok_or_else(|| {
                bad_compose(format!(
                    "compose service '{svc_name}' has invalid port range '{raw}'"
                ))
            })?;
        Ok((start, end))
    } else {
        let p = trimmed
            .parse::<u16>()
            .ok()
            .filter(|&v| v >= 1)
            .ok_or_else(|| {
                bad_compose(format!(
                    "compose service '{svc_name}' has invalid port '{raw}'"
                ))
            })?;
        Ok((p, p))
    }
}

fn record_privileged_port_range(start: u16, end: u16, privileged_ports: &mut BTreeSet<u16>) {
    if start < PRIVILEGED_PORT_CEILING {
        let hi = end.min(PRIVILEGED_PORT_CEILING - 1);
        for port in start..=hi {
            privileged_ports.insert(port);
        }
    }
}

fn validate_port_protocol(svc_name: &str, proto: &str) -> Result<(), DomainError> {
    let lower = proto.trim().to_ascii_lowercase();
    if !matches!(lower.as_str(), "tcp" | "udp" | "sctp") {
        return Err(bad_compose(format!(
            "compose service '{svc_name}' has unsupported port protocol '{proto}'"
        )));
    }
    Ok(())
}

fn validate_short_port_spec(
    svc_name: &str,
    spec: &str,
    privileged_ports: &mut BTreeSet<u16>,
) -> Result<(), DomainError> {
    let trimmed = spec.trim();
    if trimmed.is_empty() || trimmed.len() > 256 || trimmed.chars().any(char::is_control) {
        return Err(bad_compose(format!(
            "compose service '{svc_name}' has invalid port entry '{spec}'"
        )));
    }
    if contains_forbidden_dollar(trimmed) {
        return Err(bad_compose(format!(
            "compose service '{svc_name}' forbids '$' or variable interpolation in port '{spec}'"
        )));
    }
    let body = match trimmed.rsplit_once('/') {
        Some((before, proto)) => {
            validate_port_protocol(svc_name, proto)?;
            before
        }
        None => trimmed,
    };

    if let Some(after_open) = body.strip_prefix('[') {
        let Some((ip_part, after_close)) = after_open.split_once(']') else {
            return Err(bad_compose(format!(
                "compose service '{svc_name}' has unterminated IPv6 host in port '{spec}'"
            )));
        };
        if ip_part.parse::<IpAddr>().is_err() {
            return Err(bad_compose(format!(
                "compose service '{svc_name}' has invalid IPv6 host_ip '{ip_part}' in port '{spec}'"
            )));
        }
        let Some(rest) = after_close.strip_prefix(':') else {
            return Err(bad_compose(format!(
                "compose service '{svc_name}' has invalid IPv6 port mapping '{spec}'"
            )));
        };
        let Some((hp, cp)) = rest.split_once(':') else {
            return Err(bad_compose(format!(
                "compose service '{svc_name}' IPv6 port mapping '{spec}' must include host and container port"
            )));
        };
        if cp.contains(':') {
            return Err(bad_compose(format!(
                "compose service '{svc_name}' has malformed port mapping '{spec}'"
            )));
        }
        parse_compose_port_or_range(svc_name, cp)?;
        if !hp.trim().is_empty() {
            let (start, end) = parse_compose_port_or_range(svc_name, hp)?;
            record_privileged_port_range(start, end, privileged_ports);
        }
        return Ok(());
    }

    let parts: Vec<&str> = body.split(':').collect();
    match parts.as_slice() {
        [cp] => {
            parse_compose_port_or_range(svc_name, cp)?;
        }
        [hp, cp] => {
            parse_compose_port_or_range(svc_name, cp)?;
            if !hp.trim().is_empty() {
                let (start, end) = parse_compose_port_or_range(svc_name, hp)?;
                record_privileged_port_range(start, end, privileged_ports);
            }
        }
        [ip, hp, cp] => {
            let clean_ip = ip.trim();
            if !clean_ip.is_empty() && clean_ip.parse::<IpAddr>().is_err() {
                return Err(bad_compose(format!(
                    "compose service '{svc_name}' has invalid host_ip '{ip}' in port '{spec}'"
                )));
            }
            parse_compose_port_or_range(svc_name, cp)?;
            if !hp.trim().is_empty() {
                let (start, end) = parse_compose_port_or_range(svc_name, hp)?;
                record_privileged_port_range(start, end, privileged_ports);
            }
        }
        _ => {
            return Err(bad_compose(format!(
                "compose service '{svc_name}' has invalid port mapping '{spec}'"
            )));
        }
    }
    Ok(())
}

fn validate_long_port_spec(
    svc_name: &str,
    obj: &Map<String, Value>,
    privileged_ports: &mut BTreeSet<u16>,
) -> Result<(), DomainError> {
    let target_val = obj.get("target").ok_or_else(|| {
        bad_compose(format!(
            "compose service '{svc_name}' long port entry missing 'target'"
        ))
    })?;
    match target_val {
        Value::Number(n) => {
            parse_compose_port_u64(svc_name, n.as_u64(), "port.target")?;
        }
        Value::String(s) => {
            if contains_forbidden_dollar(s) {
                return Err(bad_compose(format!(
                    "compose service '{svc_name}' forbids '$' or variable interpolation in port.target"
                )));
            }
            parse_compose_port_or_range(svc_name, s)?;
        }
        _ => {
            return Err(bad_compose(format!(
                "compose service '{svc_name}' port.target must be an integer or string"
            )));
        }
    }

    if let Some(pub_val) = obj.get("published")
        && !pub_val.is_null()
    {
        match pub_val {
            Value::Number(n) => {
                let p = parse_compose_port_u64(svc_name, n.as_u64(), "port.published")?;
                record_privileged_port_range(p, p, privileged_ports);
            }
            Value::String(s) => {
                if contains_forbidden_dollar(s) {
                    return Err(bad_compose(format!(
                        "compose service '{svc_name}' forbids '$' or variable interpolation in port.published"
                    )));
                }
                let trimmed = s.trim();
                if !trimmed.is_empty() {
                    let (start, end) = parse_compose_port_or_range(svc_name, trimmed)?;
                    record_privileged_port_range(start, end, privileged_ports);
                }
            }
            _ => {
                return Err(bad_compose(format!(
                    "compose service '{svc_name}' port.published must be an integer or string"
                )));
            }
        }
    }

    if let Some(ip_val) = obj.get("host_ip")
        && !ip_val.is_null()
    {
        let Some(ip_str) = ip_val.as_str() else {
            return Err(bad_compose(format!(
                "compose service '{svc_name}' port.host_ip must be a string"
            )));
        };
        if contains_forbidden_dollar(ip_str) {
            return Err(bad_compose(format!(
                "compose service '{svc_name}' forbids '$' or variable interpolation in port.host_ip"
            )));
        }
        let clean = ip_str.trim();
        if !clean.is_empty() && clean.parse::<IpAddr>().is_err() {
            return Err(bad_compose(format!(
                "compose service '{svc_name}' has invalid port.host_ip '{ip_str}'"
            )));
        }
    }

    if let Some(proto_val) = obj.get("protocol")
        && !proto_val.is_null()
    {
        let Some(proto_str) = proto_val.as_str() else {
            return Err(bad_compose(format!(
                "compose service '{svc_name}' port.protocol must be a string"
            )));
        };
        if contains_forbidden_dollar(proto_str) {
            return Err(bad_compose(format!(
                "compose service '{svc_name}' forbids '$' or variable interpolation in port.protocol"
            )));
        }
        validate_port_protocol(svc_name, proto_str)?;
    }

    if let Some(mode_val) = obj.get("mode")
        && !mode_val.is_null()
    {
        let Some(mode_str) = mode_val.as_str() else {
            return Err(bad_compose(format!(
                "compose service '{svc_name}' port.mode must be a string"
            )));
        };
        if contains_forbidden_dollar(mode_str)
            || !matches!(
                mode_str.trim().to_ascii_lowercase().as_str(),
                "host" | "ingress"
            )
        {
            return Err(bad_compose(format!(
                "compose service '{svc_name}' has unsupported port.mode '{mode_str}'"
            )));
        }
    }

    Ok(())
}
