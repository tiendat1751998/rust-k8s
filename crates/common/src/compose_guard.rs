//! Pure-Rust Docker Compose v2 YAML subset AST parser & fail-closed security guard.
//!
//! Shared identically between `control-plane` and `k8s-agent` (`0` external YAML crates).

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use serde::de::{DeserializeSeed, Deserializer, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Number, Value};

use crate::docker_stacks::{
    FORBIDDEN_BIND_PREFIXES, FORBIDDEN_SOCKET_SUFFIXES, MAX_COMPOSE_YAML_BYTES,
    is_reserved_network_name, is_valid_docker_name, validate_container_target_path,
    validate_network_driver, validate_safe_bind_source, validate_volume_driver,
};
use crate::error::DomainError;

const MAX_YAML_DEPTH: usize = 32;
const MAX_COMPOSE_GUARD_SERVICES: usize = 64;
const MAX_COMPOSE_GUARD_VOLUMES: usize = 64;
const MAX_COMPOSE_GUARD_NETWORKS: usize = 32;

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
}

impl ValidatedComposeReport {
    /// Returns `true` if any declared/referenced named volume uses `external: true` or an explicit `name:`.
    pub fn has_external_or_explicit_volumes(&self) -> bool {
        self.named_volumes
            .iter()
            .any(|v| v.is_external || v.explicit_name.is_some())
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
        )?;
        service_names.insert(svc_name.clone());
    }

    Ok(ValidatedComposeReport {
        service_names: service_names.into_iter().collect(),
        images: images.into_iter().collect(),
        bind_sources: bind_sources.into_iter().collect(),
        named_volumes: named_volumes_map.into_values().collect(),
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
        if !is_valid_docker_name(net_name) || is_reserved_network_name(net_name) {
            return Err(bad_compose(format!(
                "compose network name '{net_name}' is invalid or reserved"
            )));
        }
        if let Some(obj) = net_val.as_object()
            && let Some(drv_val) = obj.get("driver")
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
    }
    Ok(())
}

fn validate_service_security(
    svc_name: &str,
    svc: &Map<String, Value>,
    images: &mut BTreeSet<String>,
    bind_sources: &mut BTreeSet<String>,
    named_volumes: &mut BTreeMap<String, ComposeNamedVolumeRef>,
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

// ---------------------------------------------------------------------------
// Strict Pure-Rust YAML 1.2 Subset & Duplicate-Key-Rejecting JSON Parser
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct Line<'a> {
    indent: usize,
    text: &'a str,
}

/// Parses a single-document Compose YAML subset or JSON document (`<= MAX_COMPOSE_YAML_BYTES`),
/// rejecting NUL bytes, tabs, multi-doc streams, anchors/aliases/merge keys/tags, and duplicate mapping keys.
pub fn parse_compose_yaml_subset(raw: &str) -> Result<Value, DomainError> {
    if raw.len() > MAX_COMPOSE_YAML_BYTES {
        return Err(bad_compose(format!(
            "compose YAML exceeds maximum {MAX_COMPOSE_YAML_BYTES} byte limit"
        )));
    }
    if raw.contains('\0') {
        return Err(bad_compose("compose YAML must not contain NUL bytes"));
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(bad_compose("compose YAML must not be empty"));
    }
    if trimmed.starts_with('{') || trimmed.starts_with('[') {
        return parse_json_no_duplicate_keys(trimmed);
    }

    let lines = preprocess_lines(raw)?;
    if lines.is_empty() {
        return Err(bad_compose("compose YAML document contains no entries"));
    }
    let (val, next_idx) = parse_block(&lines, 0, lines[0].indent, 0)?;
    if next_idx < lines.len() {
        return Err(bad_compose(format!(
            "unexpected trailing YAML content near '{}'",
            lines[next_idx].text
        )));
    }
    Ok(val)
}

fn parse_json_no_duplicate_keys(raw: &str) -> Result<Value, DomainError> {
    let mut de = serde_json::Deserializer::from_str(raw);
    let value = UniqueJsonValueSeed
        .deserialize(&mut de)
        .map_err(|err| bad_compose(format!("invalid JSON compose document: {err}")))?;
    de.end()
        .map_err(|err| bad_compose(format!("trailing JSON compose content: {err}")))?;
    Ok(value)
}

struct UniqueJsonValueSeed;

impl<'de> DeserializeSeed<'de> for UniqueJsonValueSeed {
    type Value = Value;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Value, D::Error> {
        deserializer.deserialize_any(UniqueJsonVisitor)
    }
}

struct UniqueJsonVisitor;

impl<'de> Visitor<'de> for UniqueJsonVisitor {
    type Value = Value;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("valid JSON value without duplicate object keys")
    }

    fn visit_bool<E>(self, v: bool) -> Result<Value, E> {
        Ok(Value::Bool(v))
    }

    fn visit_i64<E>(self, v: i64) -> Result<Value, E> {
        Ok(Value::Number(Number::from(v)))
    }

    fn visit_u64<E>(self, v: u64) -> Result<Value, E> {
        Ok(Value::Number(Number::from(v)))
    }

    fn visit_f64<E: serde::de::Error>(self, v: f64) -> Result<Value, E> {
        Number::from_f64(v)
            .map(Value::Number)
            .ok_or_else(|| E::custom("non-finite JSON number"))
    }

    fn visit_str<E>(self, v: &str) -> Result<Value, E> {
        Ok(Value::String(v.to_owned()))
    }

    fn visit_string<E>(self, v: String) -> Result<Value, E> {
        Ok(Value::String(v))
    }

    fn visit_unit<E>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_none<E>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Value, A::Error> {
        let mut out = Vec::new();
        while let Some(elem) = seq.next_element_seed(UniqueJsonValueSeed)? {
            out.push(elem);
        }
        Ok(Value::Array(out))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut access: A) -> Result<Value, A::Error> {
        let mut map = Map::new();
        while let Some(key) = access.next_key::<String>()? {
            if key == "<<" {
                return Err(serde::de::Error::custom(
                    "YAML/JSON merge key '<<' is forbidden",
                ));
            }
            if map.contains_key(&key) {
                return Err(serde::de::Error::custom(format!(
                    "duplicate compose key '{key}' is forbidden"
                )));
            }
            let val = access.next_value_seed(UniqueJsonValueSeed)?;
            map.insert(key, val);
        }
        Ok(Value::Object(map))
    }
}

fn preprocess_lines(raw: &str) -> Result<Vec<Line<'_>>, DomainError> {
    let mut out = Vec::new();
    let mut started_doc = false;
    let mut saw_doc_end = false;

    for raw_line in raw.lines() {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        let leading = line
            .bytes()
            .take_while(|b| *b == b' ' || *b == b'\t')
            .count();
        if line[..leading].contains('\t') {
            return Err(bad_compose(
                "YAML indentation cannot contain tab characters",
            ));
        }
        let cleaned = strip_yaml_comment(line).trim_end();
        let trimmed = cleaned.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.starts_with('%') {
            return Err(bad_compose("YAML directives (%YAML/%TAG) are not allowed"));
        }
        if trimmed == "---" || trimmed.starts_with("--- ") {
            if started_doc || !out.is_empty() {
                return Err(bad_compose(
                    "multi-document YAML streams are not supported; supply one compose document",
                ));
            }
            started_doc = true;
            let rest = trimmed.strip_prefix("---").unwrap_or("").trim();
            if !rest.is_empty() {
                out.push(Line {
                    indent: leading,
                    text: rest,
                });
            }
            continue;
        }
        if trimmed == "..." {
            saw_doc_end = true;
            continue;
        }
        if saw_doc_end {
            return Err(bad_compose(
                "multi-document YAML streams are not supported; trailing document found",
            ));
        }
        started_doc = true;
        out.push(Line {
            indent: leading,
            text: &cleaned[leading..],
        });
    }
    Ok(out)
}

fn strip_yaml_comment(line: &str) -> &str {
    let bytes = line.as_bytes();
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    for (idx, &b) in bytes.iter().enumerate() {
        if in_double {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_double = false;
            }
            continue;
        }
        if in_single {
            if b == b'\'' {
                in_single = false;
            }
            continue;
        }
        match b {
            b'"' => in_double = true,
            b'\'' => in_single = true,
            b'#' if idx == 0 || bytes[idx - 1].is_ascii_whitespace() => return &line[..idx],
            _ => {}
        }
    }
    line
}

fn reject_yaml_anchor_or_tag(raw: &str) -> Result<(), DomainError> {
    let t = raw.trim();
    if t.starts_with('&') || t.starts_with('*') || t.starts_with('!') {
        return Err(bad_compose(
            "YAML anchors (&), aliases (*), and custom tags (!) are forbidden in compose files",
        ));
    }
    Ok(())
}

fn parse_block(
    lines: &[Line<'_>],
    idx: usize,
    expected_indent: usize,
    depth: usize,
) -> Result<(Value, usize), DomainError> {
    if depth >= MAX_YAML_DEPTH {
        return Err(bad_compose("YAML nesting depth exceeds limit"));
    }
    if idx >= lines.len() {
        return Ok((Value::Null, idx));
    }
    let cur = &lines[idx];
    if is_seq_item(cur.text) {
        parse_sequence(lines, idx, expected_indent, depth + 1)
    } else if !cur.text.starts_with('{')
        && !cur.text.starts_with('[')
        && split_map_entry(cur.text).is_some()
    {
        parse_mapping(lines, idx, expected_indent, depth + 1)
    } else {
        let val = parse_inline_value(cur.text, depth + 1)?;
        Ok((val, idx + 1))
    }
}

fn is_seq_item(text: &str) -> bool {
    text == "-" || text.starts_with("- ")
}

fn insert_unique_key(
    obj: &mut Map<String, Value>,
    key: String,
    val: Value,
) -> Result<(), DomainError> {
    if key == "<<" {
        return Err(bad_compose(
            "YAML merge key '<<' is permanently forbidden in compose files",
        ));
    }
    if obj.contains_key(&key) {
        return Err(bad_compose(format!(
            "duplicate YAML mapping key '{key}' is forbidden"
        )));
    }
    obj.insert(key, val);
    Ok(())
}

fn parse_sequence(
    lines: &[Line<'_>],
    mut idx: usize,
    seq_indent: usize,
    depth: usize,
) -> Result<(Value, usize), DomainError> {
    if depth >= MAX_YAML_DEPTH {
        return Err(bad_compose("YAML nesting depth exceeds limit"));
    }
    let mut items = Vec::new();
    while idx < lines.len() {
        let line = &lines[idx];
        if line.indent < seq_indent || !is_seq_item(line.text) {
            break;
        }
        if line.indent > seq_indent {
            return Err(bad_compose("unexpected YAML sequence indentation"));
        }
        let rest = line.text.strip_prefix('-').unwrap_or("").trim_start();
        if rest.is_empty() {
            idx += 1;
            if idx < lines.len() && lines[idx].indent > seq_indent {
                let child_indent = lines[idx].indent;
                let (val, next) = parse_block(lines, idx, child_indent, depth + 1)?;
                items.push(val);
                idx = next;
            } else {
                items.push(Value::Null);
            }
        } else if rest.starts_with('{') || rest.starts_with('[') {
            items.push(parse_inline_value(rest, depth + 1)?);
            idx += 1;
        } else if let Some((k, v)) = split_map_entry(rest) {
            reject_yaml_anchor_or_tag(&k)?;
            let item_indent = seq_indent + (line.text.len() - rest.len());
            let (first_val, next) = parse_map_value(lines, idx, item_indent, v, depth + 1)?;
            let mut obj = Map::new();
            insert_unique_key(&mut obj, k, first_val)?;
            idx = next;
            if idx < lines.len()
                && lines[idx].indent >= item_indent
                && !is_seq_item(lines[idx].text)
            {
                let (rest_val, after) = parse_mapping(lines, idx, lines[idx].indent, depth + 1)?;
                if let Value::Object(extra) = rest_val {
                    for (ek, ev) in extra {
                        insert_unique_key(&mut obj, ek, ev)?;
                    }
                }
                idx = after;
            }
            items.push(Value::Object(obj));
        } else {
            items.push(parse_inline_value(rest, depth + 1)?);
            idx += 1;
        }
    }
    Ok((Value::Array(items), idx))
}

fn parse_mapping(
    lines: &[Line<'_>],
    mut idx: usize,
    map_indent: usize,
    depth: usize,
) -> Result<(Value, usize), DomainError> {
    if depth >= MAX_YAML_DEPTH {
        return Err(bad_compose("YAML nesting depth exceeds limit"));
    }
    let mut obj = Map::new();
    while idx < lines.len() {
        let line = &lines[idx];
        if line.indent < map_indent || is_seq_item(line.text) {
            break;
        }
        if line.indent > map_indent {
            return Err(bad_compose(format!(
                "unexpected indentation at YAML line '{}'",
                line.text
            )));
        }
        let Some((key, rest)) = split_map_entry(line.text) else {
            return Err(bad_compose(format!(
                "expected YAML key: value pair near '{}'",
                line.text
            )));
        };
        reject_yaml_anchor_or_tag(&key)?;
        let (val, next) = parse_map_value(lines, idx, map_indent, rest, depth + 1)?;
        insert_unique_key(&mut obj, key, val)?;
        idx = next;
    }
    Ok((Value::Object(obj), idx))
}

fn parse_map_value(
    lines: &[Line<'_>],
    idx: usize,
    key_indent: usize,
    rest: &str,
    depth: usize,
) -> Result<(Value, usize), DomainError> {
    let trimmed = rest.trim();
    if matches!(trimmed, "|" | "|-" | "|+" | ">" | ">-" | ">+") {
        return parse_block_scalar(lines, idx + 1, key_indent, trimmed.starts_with('>'));
    }
    if trimmed.is_empty() {
        let next_idx = idx + 1;
        if next_idx >= lines.len() {
            return Ok((Value::Null, next_idx));
        }
        let next = &lines[next_idx];
        if is_seq_item(next.text) && next.indent >= key_indent {
            return parse_sequence(lines, next_idx, next.indent, depth + 1);
        }
        if next.indent > key_indent {
            return parse_block(lines, next_idx, next.indent, depth + 1);
        }
        return Ok((Value::Null, next_idx));
    }
    Ok((parse_inline_value(trimmed, depth + 1)?, idx + 1))
}

fn parse_block_scalar(
    lines: &[Line<'_>],
    mut idx: usize,
    parent_indent: usize,
    folded: bool,
) -> Result<(Value, usize), DomainError> {
    let mut parts = Vec::new();
    let mut block_indent: Option<usize> = None;
    while idx < lines.len() {
        let line = &lines[idx];
        if line.indent <= parent_indent {
            break;
        }
        let base = *block_indent.get_or_insert(line.indent);
        let pad = " ".repeat(line.indent.saturating_sub(base));
        parts.push(format!("{pad}{}", line.text));
        idx += 1;
    }
    let sep = if folded { " " } else { "\n" };
    Ok((Value::String(parts.join(sep)), idx))
}

fn split_map_entry(text: &str) -> Option<(String, &str)> {
    let bytes = text.as_bytes();
    let (mut in_single, mut in_double, mut escaped) = (false, false, false);
    let (mut brace_d, mut brack_d) = (0usize, 0usize);
    for (idx, &b) in bytes.iter().enumerate() {
        if in_double {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_double = false;
            }
            continue;
        }
        if in_single {
            if b == b'\'' {
                in_single = false;
            }
            continue;
        }
        match b {
            b'"' => in_double = true,
            b'\'' => in_single = true,
            b'{' => brace_d += 1,
            b'}' => brace_d = brace_d.saturating_sub(1),
            b'[' => brack_d += 1,
            b']' => brack_d = brack_d.saturating_sub(1),
            b':' if brace_d == 0
                && brack_d == 0
                && (idx + 1 == bytes.len() || bytes[idx + 1].is_ascii_whitespace()) =>
            {
                let raw_key = text[..idx].trim();
                let key = unquote_scalar(raw_key)?;
                let rest = text[idx + 1..].trim_start();
                return Some((key, rest));
            }
            _ => {}
        }
    }
    None
}

fn unquote_scalar(raw: &str) -> Option<String> {
    if raw.is_empty() {
        return None;
    }
    if raw.len() >= 2 && raw.starts_with('"') && raw.ends_with('"') {
        return serde_json::from_str::<String>(raw).ok();
    }
    if raw.len() >= 2 && raw.starts_with('\'') && raw.ends_with('\'') {
        return Some(raw[1..raw.len() - 1].replace("''", "'"));
    }
    Some(raw.to_owned())
}

fn parse_inline_value(raw: &str, depth: usize) -> Result<Value, DomainError> {
    if depth >= MAX_YAML_DEPTH {
        return Err(bad_compose("YAML inline nesting depth exceeds limit"));
    }
    let t = raw.trim();
    if t.starts_with('{') && t.ends_with('}') {
        return parse_flow_map(&t[1..t.len() - 1], depth + 1);
    }
    if t.starts_with('[') && t.ends_with(']') {
        return parse_flow_array(&t[1..t.len() - 1], depth + 1);
    }
    if (t.starts_with('"') && t.ends_with('"') && t.len() >= 2)
        || (t.starts_with('\'') && t.ends_with('\'') && t.len() >= 2)
    {
        let s = unquote_scalar(t).ok_or_else(|| bad_compose("invalid quoted YAML string"))?;
        return Ok(Value::String(s));
    }
    reject_yaml_anchor_or_tag(t)?;
    match t {
        "null" | "~" => Ok(Value::Null),
        "true" | "True" | "TRUE" => Ok(Value::Bool(true)),
        "false" | "False" | "FALSE" => Ok(Value::Bool(false)),
        _ => {
            if let Ok(i) = t.parse::<i64>() {
                return Ok(Value::Number(Number::from(i)));
            }
            if let Ok(f) = t.parse::<f64>()
                && f.is_finite()
                && let Some(num) = Number::from_f64(f)
            {
                return Ok(Value::Number(num));
            }
            Ok(Value::String(t.to_owned()))
        }
    }
}

fn split_flow_items(inner: &str) -> Result<Vec<&str>, DomainError> {
    let mut parts = Vec::new();
    let (mut start, mut brace_d, mut brack_d) = (0usize, 0usize, 0usize);
    let (mut in_s, mut in_d, mut esc) = (false, false, false);
    for (idx, b) in inner.bytes().enumerate() {
        if in_d {
            if esc {
                esc = false;
            } else if b == b'\\' {
                esc = true;
            } else if b == b'"' {
                in_d = false;
            }
            continue;
        }
        if in_s {
            if b == b'\'' {
                in_s = false;
            }
            continue;
        }
        match b {
            b'"' => in_d = true,
            b'\'' => in_s = true,
            b'{' => brace_d += 1,
            b'}' => brace_d = brace_d.saturating_sub(1),
            b'[' => brack_d += 1,
            b']' => brack_d = brack_d.saturating_sub(1),
            b',' if brace_d == 0 && brack_d == 0 => {
                parts.push(inner[start..idx].trim());
                start = idx + 1;
            }
            _ => {}
        }
    }
    if in_s || in_d || brace_d != 0 || brack_d != 0 {
        return Err(bad_compose("unterminated YAML flow collection"));
    }
    let tail = inner[start..].trim();
    if !tail.is_empty() {
        parts.push(tail);
    }
    Ok(parts)
}

fn parse_flow_array(inner: &str, depth: usize) -> Result<Value, DomainError> {
    if inner.trim().is_empty() {
        return Ok(Value::Array(Vec::new()));
    }
    let mut items = Vec::new();
    for part in split_flow_items(inner)? {
        items.push(parse_inline_value(part, depth + 1)?);
    }
    Ok(Value::Array(items))
}

fn parse_flow_map(inner: &str, depth: usize) -> Result<Value, DomainError> {
    if inner.trim().is_empty() {
        return Ok(Value::Object(Map::new()));
    }
    let mut map = Map::new();
    for part in split_flow_items(inner)? {
        let Some((k, v)) = split_map_entry(part) else {
            return Err(bad_compose("invalid entry inside YAML flow map"));
        };
        reject_yaml_anchor_or_tag(&k)?;
        let val = parse_inline_value(v, depth + 1)?;
        insert_unique_key(&mut map, k, val)?;
    }
    Ok(Value::Object(map))
}
