//! Pure-Rust Docker Compose v3 / Compose Spec parser, normalizer, and fail-closed security policy.

use std::collections::BTreeMap;

use common::{
    DockerMountKind, DockerMountSpec, DockerPortPublishSpec, DockerStackNetworkSpec,
    DockerStackServiceSpec, DockerStackSpec, DockerStackVolumeSpec, ErrorCode,
    MAX_COMPOSE_YAML_BYTES, MAX_STACK_NETWORKS, MAX_STACK_REPLICAS, MAX_STACK_SERVICES,
    MAX_STACK_VOLUMES, is_reserved_network_name, is_valid_docker_name, validate_network_driver,
    validate_safe_bind_source, validate_volume_driver,
};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

use super::yaml_subset::parse_yaml_or_json;
use crate::error::AppError;

const DANGEROUS_CAPS: &[&str] = &[
    "ALL",
    "SYS_ADMIN",
    "NET_ADMIN",
    "SYS_PTRACE",
    "SYS_MODULE",
    "SYS_RAWIO",
    "DAC_READ_SEARCH",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedComposeStack {
    pub spec: DockerStackSpec,
    pub normalized_json: Value,
    pub spec_sha256: String,
}

fn invalid_in(msg: impl Into<String>) -> AppError {
    AppError::new(ErrorCode::InvalidInput, msg)
}

/// Validates a stack/service/volume/network identifier against `^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,62}$`.
pub fn validate_compose_identifier(kind: &str, raw: &str) -> Result<String, AppError> {
    let trimmed = raw.trim();
    if !is_valid_docker_name(trimmed) {
        return Err(invalid_in(format!(
            "{kind} '{raw}' must match ^[a-zA-Z0-9][a-zA-Z0-9_.-]{{0,62}}$"
        )));
    }
    Ok(trimmed.to_owned())
}

/// Parses, normalizes, security-checks, and SHA-256-digests a Docker Compose YAML/JSON document (`<= 256 KiB`).
pub fn parse_and_validate_compose(
    stack_name: &str,
    compose_raw: &str,
) -> Result<ParsedComposeStack, AppError> {
    let _ = validate_compose_identifier("stack name", stack_name)?;
    if compose_raw.trim().is_empty() {
        return Err(invalid_in("compose specification must not be empty"));
    }
    if compose_raw.len() > MAX_COMPOSE_YAML_BYTES {
        return Err(invalid_in(format!(
            "compose specification exceeds maximum {MAX_COMPOSE_YAML_BYTES} bytes"
        )));
    }

    let root = parse_yaml_or_json(compose_raw)?;
    let root_obj = root
        .as_object()
        .ok_or_else(|| invalid_in("compose specification root must be a YAML/JSON object"))?;

    for top_key in root_obj.keys() {
        if !matches!(
            top_key.as_str(),
            "version" | "name" | "services" | "volumes" | "networks"
        ) {
            return Err(invalid_in(format!(
                "unsupported top-level compose key '{top_key}'"
            )));
        }
    }

    let services_val = root_obj
        .get("services")
        .ok_or_else(|| invalid_in("compose specification requires 'services' section"))?;
    let services_obj = services_val
        .as_object()
        .ok_or_else(|| invalid_in("'services' must be a mapping"))?;
    if services_obj.is_empty() {
        return Err(invalid_in(
            "compose specification must define at least 1 service",
        ));
    }
    if services_obj.len() > MAX_STACK_SERVICES {
        return Err(invalid_in(format!(
            "compose specification defines {} services, maximum is {MAX_STACK_SERVICES}",
            services_obj.len()
        )));
    }

    let mut services = BTreeMap::new();
    for (svc_name, svc_val) in services_obj {
        let valid_name = validate_compose_identifier("service name", svc_name)?;
        let svc_obj = svc_val
            .as_object()
            .ok_or_else(|| invalid_in(format!("service '{valid_name}' must be an object")))?;
        let svc_spec = parse_service_spec(&valid_name, svc_obj)?;
        services.insert(valid_name, svc_spec);
    }

    let volumes = parse_top_level_volumes(root_obj.get("volumes"))?;
    let networks = parse_top_level_networks(root_obj.get("networks"))?;

    let spec = DockerStackSpec {
        services,
        volumes,
        networks,
    };
    spec.validate_bounds().map_err(invalid_in)?;

    let normalized_json = serde_json::to_value(&spec).map_err(|err| {
        AppError::new(
            ErrorCode::InternalError,
            format!("failed to serialize normalized stack spec: {err}"),
        )
    })?;
    let canonical_bytes = serde_json::to_vec(&spec).map_err(|err| {
        AppError::new(
            ErrorCode::InternalError,
            format!("failed to canonicalize stack spec: {err}"),
        )
    })?;
    let spec_sha256 = hex::encode(Sha256::digest(&canonical_bytes));

    Ok(ParsedComposeStack {
        spec,
        normalized_json,
        spec_sha256,
    })
}

fn parse_top_level_volumes(
    val: Option<&Value>,
) -> Result<BTreeMap<String, DockerStackVolumeSpec>, AppError> {
    let mut out = BTreeMap::new();
    let Some(v) = val.filter(|x| !x.is_null()) else {
        return Ok(out);
    };
    let obj = v
        .as_object()
        .ok_or_else(|| invalid_in("'volumes' must be a mapping"))?;
    if obj.len() > MAX_STACK_VOLUMES {
        return Err(invalid_in(format!(
            "compose defines {} volumes, maximum is {MAX_STACK_VOLUMES}",
            obj.len()
        )));
    }
    for (name, entry) in obj {
        let valid_name = validate_compose_identifier("volume name", name)?;
        let spec = if entry.is_null() {
            DockerStackVolumeSpec::default()
        } else {
            let map = entry
                .as_object()
                .ok_or_else(|| invalid_in(format!("volume '{valid_name}' must be an object")))?;
            let driver = map
                .get("driver")
                .filter(|x| !x.is_null())
                .map(|x| scalar_to_string(x, "volume.driver"))
                .transpose()?
                .map(|d| d.trim().to_owned());
            validate_volume_driver(driver.as_deref()).map_err(invalid_in)?;
            let driver_opts = parse_kv_opt(map.get("driver_opts"), "volume.driver_opts")?;
            if !driver_opts.is_empty() {
                return Err(invalid_in(format!(
                    "volume '{valid_name}' forbids driver_opts to prevent bind-mount smuggling"
                )));
            }
            let labels = parse_kv_opt(map.get("labels"), "volume.labels")?;
            let external = parse_external_flag(map.get("external"))?;
            DockerStackVolumeSpec {
                driver,
                driver_opts,
                labels,
                external,
            }
        };
        out.insert(valid_name, spec);
    }
    Ok(out)
}

fn parse_top_level_networks(
    val: Option<&Value>,
) -> Result<BTreeMap<String, DockerStackNetworkSpec>, AppError> {
    let mut out = BTreeMap::new();
    let Some(v) = val.filter(|x| !x.is_null()) else {
        return Ok(out);
    };
    let obj = v
        .as_object()
        .ok_or_else(|| invalid_in("'networks' must be a mapping"))?;
    if obj.len() > MAX_STACK_NETWORKS {
        return Err(invalid_in(format!(
            "compose defines {} networks, maximum is {MAX_STACK_NETWORKS}",
            obj.len()
        )));
    }
    for (name, entry) in obj {
        let valid_name = validate_compose_identifier("network name", name)?;
        if is_reserved_network_name(&valid_name) {
            return Err(invalid_in(format!(
                "reserved network name '{valid_name}' is forbidden"
            )));
        }
        let spec = if entry.is_null() {
            DockerStackNetworkSpec::default()
        } else {
            let map = entry
                .as_object()
                .ok_or_else(|| invalid_in(format!("network '{valid_name}' must be an object")))?;
            let driver = map
                .get("driver")
                .filter(|x| !x.is_null())
                .map(|x| scalar_to_string(x, "network.driver"))
                .transpose()?
                .map(|d| d.trim().to_owned());
            validate_network_driver(driver.as_deref()).map_err(invalid_in)?;
            let internal =
                parse_bool_opt(map.get("internal"), "network.internal")?.unwrap_or(false);
            let attachable =
                parse_bool_opt(map.get("attachable"), "network.attachable")?.unwrap_or(false);
            let labels = parse_kv_opt(map.get("labels"), "network.labels")?;
            let external = parse_external_flag(map.get("external"))?;
            DockerStackNetworkSpec {
                driver,
                internal,
                attachable,
                labels,
                external,
            }
        };
        out.insert(valid_name, spec);
    }
    Ok(out)
}

fn parse_external_flag(val: Option<&Value>) -> Result<bool, AppError> {
    match val {
        None | Some(Value::Null) => Ok(false),
        Some(Value::Bool(b)) => Ok(*b),
        Some(Value::Object(_)) => Ok(true),
        Some(_) => Err(invalid_in("'external' must be a boolean or object")),
    }
}

fn parse_service_spec(
    svc_name: &str,
    obj: &Map<String, Value>,
) -> Result<DockerStackServiceSpec, AppError> {
    check_service_security_policy(svc_name, obj)?;

    let image = obj
        .get("image")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| invalid_in(format!("service '{svc_name}' requires non-empty 'image'")))?
        .to_owned();

    let command = parse_command(svc_name, obj.get("command"))?;
    let environment = parse_kv_opt(obj.get("environment"), "service.environment")?;
    let labels = parse_kv_opt(obj.get("labels"), "service.labels")?;
    let ports = parse_ports(svc_name, obj.get("ports"))?;
    let volumes = parse_service_volumes(svc_name, obj.get("volumes"))?;
    let networks = parse_service_networks(obj.get("networks"))?;

    let restart_policy = match obj.get("restart").or_else(|| obj.get("restart_policy")) {
        None | Some(Value::Null) => None,
        Some(v) => Some(scalar_to_string(v, "service.restart")?),
    };

    let mut replicas: u16 = 1;
    let mut memory_limit_bytes = obj
        .get("mem_limit")
        .filter(|v| !v.is_null())
        .map(parse_memory_bytes)
        .transpose()?;
    let mut nano_cpus = obj
        .get("cpus")
        .filter(|v| !v.is_null())
        .map(parse_nano_cpus)
        .transpose()?;

    if let Some(deploy) = obj.get("deploy").filter(|v| !v.is_null()) {
        let deploy_obj = deploy
            .as_object()
            .ok_or_else(|| invalid_in(format!("service '{svc_name}' deploy must be an object")))?;
        if let Some(rep_val) = deploy_obj.get("replicas").filter(|v| !v.is_null()) {
            let r = rep_val.as_u64().ok_or_else(|| {
                invalid_in(format!(
                    "service '{svc_name}' deploy.replicas must be an integer"
                ))
            })?;
            replicas = u16::try_from(r)
                .ok()
                .filter(|v| (1..=MAX_STACK_REPLICAS).contains(v))
                .ok_or_else(|| {
                    invalid_in(format!(
                        "service '{svc_name}' deploy.replicas must be 1..={MAX_STACK_REPLICAS}"
                    ))
                })?;
        }
        if let Some(limits) = deploy_obj
            .get("resources")
            .and_then(Value::as_object)
            .and_then(|r| r.get("limits"))
            .filter(|v| !v.is_null())
        {
            let limits_obj = limits.as_object().ok_or_else(|| {
                invalid_in(format!(
                    "service '{svc_name}' deploy.resources.limits must be an object"
                ))
            })?;
            if let Some(mem) = limits_obj.get("memory").filter(|v| !v.is_null()) {
                memory_limit_bytes = Some(parse_memory_bytes(mem)?);
            }
            if let Some(c) = limits_obj.get("cpus").filter(|v| !v.is_null()) {
                nano_cpus = Some(parse_nano_cpus(c)?);
            }
        }
    }

    Ok(DockerStackServiceSpec {
        image,
        command,
        environment,
        ports,
        volumes,
        networks,
        restart_policy,
        replicas,
        labels,
        memory_limit_bytes,
        nano_cpus,
    })
}

fn check_service_security_policy(svc_name: &str, obj: &Map<String, Value>) -> Result<(), AppError> {
    if let Some(priv_val) = obj.get("privileged").filter(|v| !v.is_null()) {
        match priv_val.as_bool() {
            Some(false) => {}
            Some(true) => {
                return Err(invalid_in(format!(
                    "service '{svc_name}' forbids 'privileged: true'"
                )));
            }
            None => {
                return Err(invalid_in(format!(
                    "service '{svc_name}' 'privileged' must be a boolean"
                )));
            }
        }
    }

    for ns_field in ["network_mode", "pid", "ipc", "uts", "userns_mode"] {
        if let Some(val) = obj.get(ns_field).filter(|v| !v.is_null()) {
            let mode = scalar_to_string(val, ns_field)?;
            let normalized = mode.trim().to_ascii_lowercase();
            if normalized == "host" || normalized.starts_with("host:") {
                return Err(invalid_in(format!(
                    "service '{svc_name}' forbids '{ns_field}: {mode}'"
                )));
            }
        }
    }

    if let Some(caps_val) = obj.get("cap_add").filter(|v| !v.is_null()) {
        let caps = caps_val.as_array().ok_or_else(|| {
            invalid_in(format!("service '{svc_name}' 'cap_add' must be an array"))
        })?;
        for cap_entry in caps {
            let cap_raw = scalar_to_string(cap_entry, "cap_add")?;
            let upper = cap_raw.trim().to_ascii_uppercase();
            let stripped = upper.strip_prefix("CAP_").unwrap_or(&upper);
            if DANGEROUS_CAPS.contains(&stripped) {
                return Err(invalid_in(format!(
                    "service '{svc_name}' forbids dangerous capability '{cap_raw}'"
                )));
            }
        }
    }

    Ok(())
}

fn parse_command(svc_name: &str, val: Option<&Value>) -> Result<Vec<String>, AppError> {
    let Some(v) = val.filter(|x| !x.is_null()) else {
        return Ok(Vec::new());
    };
    match v {
        Value::String(raw) => split_shell_words(raw),
        Value::Array(items) => items
            .iter()
            .map(|item| scalar_to_string(item, "service.command"))
            .collect(),
        _ => Err(invalid_in(format!(
            "service '{svc_name}' 'command' must be a string or list of strings"
        ))),
    }
}

fn split_shell_words(raw: &str) -> Result<Vec<String>, AppError> {
    let mut out = Vec::new();
    let mut current = String::new();
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    let mut token_started = false;

    for ch in raw.chars() {
        if escaped {
            current.push(ch);
            escaped = false;
            token_started = true;
            continue;
        }
        if in_single {
            if ch == '\'' {
                in_single = false;
            } else {
                current.push(ch);
            }
            token_started = true;
            continue;
        }
        if in_double {
            if ch == '"' {
                in_double = false;
            } else if ch == '\\' {
                escaped = true;
            } else {
                current.push(ch);
            }
            token_started = true;
            continue;
        }
        match ch {
            '\\' => {
                escaped = true;
                token_started = true;
            }
            '\'' => {
                in_single = true;
                token_started = true;
            }
            '"' => {
                in_double = true;
                token_started = true;
            }
            c if c.is_whitespace() => {
                if token_started {
                    out.push(std::mem::take(&mut current));
                    token_started = false;
                }
            }
            c => {
                current.push(c);
                token_started = true;
            }
        }
    }
    if escaped || in_single || in_double {
        return Err(invalid_in(
            "unterminated quote or escape in compose command",
        ));
    }
    if token_started {
        out.push(current);
    }
    Ok(out)
}

fn parse_kv_opt(val: Option<&Value>, ctx: &str) -> Result<BTreeMap<String, String>, AppError> {
    let mut out = BTreeMap::new();
    let Some(v) = val.filter(|x| !x.is_null()) else {
        return Ok(out);
    };
    match v {
        Value::Object(map) => {
            for (k, entry) in map {
                let key = k.trim();
                if key.is_empty() {
                    return Err(invalid_in(format!("{ctx} keys must not be empty")));
                }
                let s = if entry.is_null() {
                    String::new()
                } else {
                    scalar_to_string(entry, ctx)?
                };
                out.insert(key.to_owned(), s);
            }
        }
        Value::Array(items) => {
            for item in items {
                let raw = scalar_to_string(item, ctx)?;
                let (k, v_str) = raw.split_once('=').ok_or_else(|| {
                    invalid_in(format!(
                        "{ctx} list entry '{raw}' must be formatted KEY=VALUE"
                    ))
                })?;
                let key = k.trim();
                if key.is_empty() {
                    return Err(invalid_in(format!("{ctx} key must not be empty")));
                }
                out.insert(key.to_owned(), v_str.to_owned());
            }
        }
        _ => {
            return Err(invalid_in(format!(
                "{ctx} must be a mapping or KEY=VALUE list"
            )));
        }
    }
    Ok(out)
}

fn parse_ports(
    svc_name: &str,
    val: Option<&Value>,
) -> Result<Vec<DockerPortPublishSpec>, AppError> {
    let Some(v) = val.filter(|x| !x.is_null()) else {
        return Ok(Vec::new());
    };
    let arr = v
        .as_array()
        .ok_or_else(|| invalid_in(format!("service '{svc_name}' 'ports' must be an array")))?;
    let mut out = Vec::with_capacity(arr.len());
    for entry in arr {
        match entry {
            Value::Number(num) => {
                let raw_port = num.as_u64().ok_or_else(|| {
                    invalid_in(format!("service '{svc_name}' invalid numeric port '{num}'"))
                })?;
                let container_port = validate_port_u64(raw_port)?;
                out.push(DockerPortPublishSpec {
                    host_ip: None,
                    host_port: None,
                    container_port,
                    protocol: "tcp".to_owned(),
                });
            }
            Value::String(raw) => out.push(parse_port_short_syntax(svc_name, raw)?),
            Value::Object(obj) => {
                let target = parse_port_value(
                    obj.get("target")
                        .ok_or_else(|| invalid_in("long port entry requires 'target'"))?,
                )?;
                let published = obj
                    .get("published")
                    .filter(|x| !x.is_null())
                    .map(parse_port_value)
                    .transpose()?;
                let host_ip = obj
                    .get("host_ip")
                    .filter(|x| !x.is_null())
                    .map(|x| scalar_to_string(x, "ports.host_ip"))
                    .transpose()?;
                let proto_raw = obj
                    .get("protocol")
                    .filter(|x| !x.is_null())
                    .map(|x| scalar_to_string(x, "ports.protocol"))
                    .transpose()?
                    .unwrap_or_else(|| "tcp".to_owned());
                let protocol = normalize_protocol(&proto_raw)?;
                out.push(DockerPortPublishSpec {
                    host_ip,
                    host_port: published,
                    container_port: target,
                    protocol,
                });
            }
            _ => {
                return Err(invalid_in(format!(
                    "service '{svc_name}' unsupported port definition"
                )));
            }
        }
    }
    Ok(out)
}

fn parse_port_short_syntax(svc_name: &str, raw: &str) -> Result<DockerPortPublishSpec, AppError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(invalid_in(format!("service '{svc_name}' empty port spec")));
    }
    let (addr_part, proto_part) = match trimmed.split_once('/') {
        Some((a, p)) => (a, Some(p)),
        None => (trimmed, None),
    };
    let protocol = match proto_part {
        Some(p) => normalize_protocol(p)?,
        None => "tcp".to_owned(),
    };
    let parts: Vec<&str> = addr_part.split(':').collect();
    match parts.as_slice() {
        [container] => Ok(DockerPortPublishSpec {
            host_ip: None,
            host_port: None,
            container_port: parse_port_str(container)?,
            protocol,
        }),
        [host, container] => Ok(DockerPortPublishSpec {
            host_ip: None,
            host_port: Some(parse_port_str(host)?),
            container_port: parse_port_str(container)?,
            protocol,
        }),
        [ip, host, container] => {
            let host_ip = ip.trim();
            if host_ip.is_empty() {
                return Err(invalid_in("port host_ip must not be empty"));
            }
            Ok(DockerPortPublishSpec {
                host_ip: Some(host_ip.to_owned()),
                host_port: Some(parse_port_str(host)?),
                container_port: parse_port_str(container)?,
                protocol,
            })
        }
        _ => Err(invalid_in(format!(
            "service '{svc_name}' invalid port mapping '{raw}'"
        ))),
    }
}

fn parse_port_str(raw: &str) -> Result<u16, AppError> {
    let s = raw.trim();
    let num: u64 = s
        .parse()
        .map_err(|_| invalid_in(format!("port '{raw}' must be an integer within 1..=65535")))?;
    validate_port_u64(num)
}

fn parse_port_value(v: &Value) -> Result<u16, AppError> {
    match v {
        Value::Number(n) => {
            let u = n
                .as_u64()
                .ok_or_else(|| invalid_in("port must be within 1..=65535"))?;
            validate_port_u64(u)
        }
        Value::String(s) => parse_port_str(s),
        _ => Err(invalid_in("port must be an integer within 1..=65535")),
    }
}

fn validate_port_u64(n: u64) -> Result<u16, AppError> {
    u16::try_from(n)
        .ok()
        .filter(|&p| p >= 1)
        .ok_or_else(|| invalid_in(format!("port '{n}' must be within 1..=65535")))
}

fn normalize_protocol(raw: &str) -> Result<String, AppError> {
    let lower = raw.trim().to_ascii_lowercase();
    if matches!(lower.as_str(), "tcp" | "udp") {
        Ok(lower)
    } else {
        Err(invalid_in(format!(
            "unsupported port protocol '{raw}'; expected 'tcp' or 'udp'"
        )))
    }
}

fn parse_service_volumes(
    svc_name: &str,
    val: Option<&Value>,
) -> Result<Vec<DockerMountSpec>, AppError> {
    let Some(v) = val.filter(|x| !x.is_null()) else {
        return Ok(Vec::new());
    };
    let arr = v
        .as_array()
        .ok_or_else(|| invalid_in(format!("service '{svc_name}' 'volumes' must be an array")))?;
    let mut out = Vec::with_capacity(arr.len());
    for entry in arr {
        match entry {
            Value::String(raw) => out.push(parse_volume_short_syntax(svc_name, raw)?),
            Value::Object(obj) => {
                let kind_raw = obj
                    .get("type")
                    .filter(|x| !x.is_null())
                    .map(|x| scalar_to_string(x, "volumes.type"))
                    .transpose()?
                    .unwrap_or_else(|| "volume".to_owned());
                let kind = match kind_raw.trim().to_ascii_lowercase().as_str() {
                    "volume" => DockerMountKind::Volume,
                    "bind" => DockerMountKind::Bind,
                    other => {
                        return Err(invalid_in(format!(
                            "service '{svc_name}' unsupported mount type '{other}'"
                        )));
                    }
                };
                let source = obj
                    .get("source")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| invalid_in("long volume mount requires 'source'"))?
                    .to_owned();
                let target = obj
                    .get("target")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| invalid_in("long volume mount requires 'target'"))?
                    .to_owned();
                let read_only =
                    parse_bool_opt(obj.get("read_only"), "volumes.read_only")?.unwrap_or(false);
                if kind == DockerMountKind::Bind {
                    validate_safe_bind_source(&source).map_err(invalid_in)?;
                } else {
                    let _ = validate_compose_identifier("volume name", &source)?;
                }
                out.push(DockerMountSpec {
                    kind,
                    source,
                    target,
                    read_only,
                });
            }
            _ => {
                return Err(invalid_in(format!(
                    "service '{svc_name}' unsupported volume mount entry"
                )));
            }
        }
    }
    Ok(out)
}

fn parse_volume_short_syntax(svc_name: &str, raw: &str) -> Result<DockerMountSpec, AppError> {
    let parts: Vec<&str> = raw.split(':').collect();
    let (source_raw, target_raw, read_only) = match parts.as_slice() {
        [src, tgt] => (*src, *tgt, false),
        [src, tgt, mode] => {
            let ro = match mode.trim() {
                "ro" => true,
                "rw" => false,
                other => {
                    return Err(invalid_in(format!(
                        "service '{svc_name}' invalid volume mode '{other}'; expected 'ro' or 'rw'"
                    )));
                }
            };
            (*src, *tgt, ro)
        }
        _ => {
            return Err(invalid_in(format!(
                "service '{svc_name}' volume '{raw}' must be formatted source:target[:ro|rw]"
            )));
        }
    };
    let source = source_raw.trim();
    let target = target_raw.trim();
    if source.is_empty() || target.is_empty() {
        return Err(invalid_in(format!(
            "service '{svc_name}' volume '{raw}' requires non-empty source and target"
        )));
    }
    let is_path_like = source.starts_with('/')
        || source.starts_with('.')
        || source.starts_with('~')
        || source.contains('/')
        || source.contains('\\');
    let kind = if is_path_like {
        validate_safe_bind_source(source).map_err(invalid_in)?;
        DockerMountKind::Bind
    } else {
        let _ = validate_compose_identifier("volume name", source)?;
        DockerMountKind::Volume
    };
    Ok(DockerMountSpec {
        kind,
        source: source.to_owned(),
        target: target.to_owned(),
        read_only,
    })
}

fn parse_service_networks(val: Option<&Value>) -> Result<Vec<String>, AppError> {
    let Some(v) = val.filter(|x| !x.is_null()) else {
        return Ok(Vec::new());
    };
    let validate_net = |raw: &str| -> Result<String, AppError> {
        let name = validate_compose_identifier("network name", raw)?;
        if is_reserved_network_name(&name) {
            return Err(invalid_in(format!(
                "service network '{name}' is reserved/forbidden"
            )));
        }
        Ok(name)
    };
    match v {
        Value::Array(items) => items
            .iter()
            .map(|item| {
                let s = scalar_to_string(item, "service.networks")?;
                validate_net(&s)
            })
            .collect(),
        Value::Object(map) => map.keys().map(|k| validate_net(k)).collect(),
        _ => Err(invalid_in("service 'networks' must be a list or mapping")),
    }
}

fn parse_bool_opt(val: Option<&Value>, ctx: &str) -> Result<Option<bool>, AppError> {
    match val {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Bool(b)) => Ok(Some(*b)),
        _ => Err(invalid_in(format!("{ctx} must be a boolean"))),
    }
}

fn scalar_to_string(v: &Value, ctx: &str) -> Result<String, AppError> {
    match v {
        Value::String(s) => Ok(s.clone()),
        Value::Number(n) => Ok(n.to_string()),
        Value::Bool(b) => Ok(b.to_string()),
        _ => Err(invalid_in(format!("{ctx} value must be a scalar"))),
    }
}

fn parse_memory_bytes(v: &Value) -> Result<u64, AppError> {
    if let Some(n) = v.as_u64() {
        return Ok(n);
    }
    let raw = v
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| invalid_in("memory limit must be an integer or size string (e.g. 512M)"))?;
    let split_idx = raw.find(|c: char| !c.is_ascii_digit()).unwrap_or(raw.len());
    let (num_part, unit_part) = raw.split_at(split_idx);
    let base: u64 = num_part
        .parse()
        .map_err(|_| invalid_in(format!("invalid memory limit '{raw}'")))?;
    let mult: u64 = match unit_part.trim().to_ascii_lowercase().as_str() {
        "" | "b" => 1,
        "k" | "kb" | "ki" | "kib" => 1024,
        "m" | "mb" | "mi" | "mib" => 1024 * 1024,
        "g" | "gb" | "gi" | "gib" => 1024 * 1024 * 1024,
        _ => return Err(invalid_in(format!("unsupported memory unit in '{raw}'"))),
    };
    base.checked_mul(mult)
        .ok_or_else(|| invalid_in("memory limit overflow"))
}

fn parse_nano_cpus(v: &Value) -> Result<u64, AppError> {
    let cpus = match v {
        Value::Number(n) => n
            .as_f64()
            .ok_or_else(|| invalid_in("cpus limit must be numeric"))?,
        Value::String(s) => s
            .trim()
            .parse::<f64>()
            .map_err(|_| invalid_in(format!("invalid cpus limit '{s}'")))?,
        _ => return Err(invalid_in("cpus limit must be a number or numeric string")),
    };
    if !cpus.is_finite() || cpus <= 0.0 || cpus > 256.0 {
        return Err(invalid_in("cpus limit must be within (0, 256]"));
    }
    Ok((cpus * 1_000_000_000.0).round() as u64)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_standard_compose_yaml_with_deterministic_sha256() -> Result<(), String> {
        let yaml_a = r#"
version: "3.9"
services:
  web:
    image: nginx:1.27
    command: ["nginx", "-g", "daemon off;"]
    environment:
      APP_PORT: 8080
      DEBUG: false
    ports:
      - "8080:80"
      - "127.0.0.1:8443:443/tcp"
    volumes:
      - web_data:/var/www/html:ro
    networks:
      - frontend
    restart: unless-stopped
    deploy:
      replicas: 2
      resources:
        limits:
          memory: 512M
          cpus: "0.5"
  worker:
    image: alpine:3.20
    command: sh -c "echo ok"
    environment:
      - WORKER_MODE=fast
      - EMPTY_KEY=
volumes:
  web_data:
networks:
  frontend:
    driver: bridge
"#;
        let yaml_b = r#"
networks:
  frontend:
    driver: bridge
volumes:
  web_data: {}
services:
  worker:
    environment:
      WORKER_MODE: fast
      EMPTY_KEY: ""
    image: alpine:3.20
    command:
      - sh
      - -c
      - echo ok
  web:
    deploy:
      resources:
        limits:
          cpus: 0.5
          memory: 536870912
      replicas: 2
    restart: unless-stopped
    networks:
      - frontend
    volumes:
      - type: volume
        source: web_data
        target: /var/www/html
        read_only: true
    ports:
      - "8080:80"
      - "127.0.0.1:8443:443/tcp"
    environment:
      DEBUG: "false"
      APP_PORT: "8080"
    command: ["nginx", "-g", "daemon off;"]
    image: nginx:1.27
"#;
        let parsed_a =
            parse_and_validate_compose("prod-web", yaml_a).map_err(|e| e.message().to_owned())?;
        let parsed_b =
            parse_and_validate_compose("prod-web", yaml_b).map_err(|e| e.message().to_owned())?;
        assert_eq!(parsed_a.spec_sha256, parsed_b.spec_sha256);
        assert_eq!(parsed_a.spec_sha256.len(), 64);
        assert!(!parsed_a.spec.has_bind_mounts());
        assert_eq!(parsed_a.spec.services.len(), 2);
        let web = &parsed_a.spec.services["web"];
        assert_eq!(web.replicas, 2);
        assert_eq!(web.memory_limit_bytes, Some(512 * 1024 * 1024));
        assert_eq!(web.nano_cpus, Some(500_000_000));
        assert_eq!(web.ports[1].host_ip.as_deref(), Some("127.0.0.1"));
        assert_eq!(web.ports[1].host_port, Some(8443));
        assert_eq!(web.ports[1].container_port, 443);
        assert!(web.volumes[0].read_only);
        assert_eq!(
            parsed_a.spec.services["worker"].command,
            vec!["sh", "-c", "echo ok"]
        );
        Ok(())
    }

    #[test]
    fn parses_compose_json_with_safe_bind_mount_flag() -> Result<(), String> {
        let json_doc = serde_json::json!({
            "services": {
                "app": {
                    "image": "ghcr.io/acme/app:latest",
                    "volumes": ["/opt/acme/config:/etc/acme:ro"],
                    "ports": [{ "host_ip": "127.0.0.1", "published": 9000, "target": 8000, "protocol": "tcp" }]
                }
            }
        })
        .to_string();
        let parsed = parse_and_validate_compose("acme_app", &json_doc)
            .map_err(|e| e.message().to_owned())?;
        assert!(parsed.spec.has_bind_mounts());
        assert_eq!(
            parsed.spec.services["app"].volumes[0].kind,
            DockerMountKind::Bind
        );
        assert_eq!(parsed.spec.services["app"].ports[0].host_port, Some(9000));
        assert_eq!(parsed.spec.services["app"].ports[0].container_port, 8000);
        Ok(())
    }

    #[test]
    fn rejects_security_violations_invalid_names_oversize_and_bad_ports() -> Result<(), String> {
        let oversized = format!(
            "services:\n  web:\n    image: nginx:1.27\n    labels:\n      pad: \"{}\"\n",
            "x".repeat(MAX_COMPOSE_YAML_BYTES)
        );
        let Err(over_err) = parse_and_validate_compose("ok", &oversized) else {
            return Err("expected oversized compose to fail".to_owned());
        };
        assert_eq!(over_err.code(), ErrorCode::InvalidInput);

        let bad_docs = [
            "services:\n  web:\n    image: nginx\n    privileged: true\n",
            "services:\n  web:\n    image: nginx\n    network_mode: host\n",
            "services:\n  web:\n    image: nginx\n    pid: host\n",
            "services:\n  web:\n    image: nginx\n    ipc: host\n",
            "services:\n  web:\n    image: nginx\n    uts: host\n",
            "services:\n  web:\n    image: nginx\n    userns_mode: host\n",
            "services:\n  web:\n    image: nginx\n    cap_add:\n      - SYS_ADMIN\n",
            "services:\n  web:\n    image: nginx\n    cap_add:\n      - NET_ADMIN\n",
            "services:\n  web:\n    image: nginx\n    cap_add:\n      - ALL\n",
            "services:\n  web:\n    image: nginx\n    cap_add:\n      - DAC_READ_SEARCH\n",
            "services:\n  web:\n    image: nginx\n    volumes:\n      - /var/run/docker.sock:/var/run/docker.sock\n",
            "services:\n  web:\n    image: nginx\n    volumes:\n      - /run/containerd/containerd.sock:/c.sock\n",
            "services:\n  web:\n    image: nginx\n    volumes:\n      - /run/podman/podman.sock:/p.sock\n",
            "services:\n  web:\n    image: nginx\n    volumes:\n      - /var/run:/var_run\n",
            "services:\n  web:\n    image: nginx\n    volumes:\n      - /var/lib/docker:/docker_data\n",
            "services:\n  web:\n    image: nginx\n    volumes:\n      - /root/.ssh:/keys\n",
            "services:\n  web:\n    image: nginx\n    volumes:\n      - /proc/1:/host_proc\n",
            "services:\n  web:\n    image: nginx\n    volumes:\n      - /sys:/host_sys\n",
            "services:\n  web:\n    image: nginx\n    volumes:\n      - /etc/shadow:/shadow\n",
            "services:\n  web:\n    image: nginx\n    volumes:\n      - /dev:/host_dev\n",
            "services:\n  web:\n    image: nginx\n    volumes:\n      - /:/rootfs\n",
            "services:\n  web:\n    image: nginx\n    volumes:\n      - ./rel:/app\n",
            "services:\n  web:\n    image: nginx\n    volumes:\n      - /opt/app/../etc:/bad\n",
            "services:\n  web:\n    image: nginx\n    volumes:\n      - smuggled:/mnt\nvolumes:\n  smuggled:\n    driver: local\n    driver_opts:\n      type: none\n      o: bind\n      device: /var/run/docker.sock\n",
            "services:\n  web:\n    image: nginx\n    volumes:\n      - nfsvol:/mnt\nvolumes:\n  nfsvol:\n    driver: nfs\n",
            "services:\n  web:\n    image: nginx\n    networks:\n      - host\n",
            "services:\n  web:\n    image: nginx\n    networks:\n      - bridge\n",
            "services:\n  web:\n    image: nginx\n    networks:\n      - undeclared\n",
            "services:\n  web:\n    image: nginx\n    networks:\n      - badnet\nnetworks:\n  badnet:\n    driver: macvlan\n",
            "services:\n  web:\n    image: nginx\n    ports:\n      - \"70000:80\"\n",
            "services:\n  web:\n    image: nginx\n    ports:\n      - \"0:80\"\n",
            "services:\n  \"bad name!\":\n    image: nginx\n",
        ];

        for doc in bad_docs {
            let Err(err) = parse_and_validate_compose("valid-stack", doc) else {
                return Err(format!("expected bad doc to fail: {doc}"));
            };
            assert_eq!(err.code(), ErrorCode::InvalidInput, "doc={doc}");
            assert_ne!(
                err.message(),
                "not implemented",
                "stub error in test for doc={doc}"
            );
        }

        for bad_stack in ["", "-starts-dash", "has space", &"a".repeat(64)] {
            let Err(err) =
                parse_and_validate_compose(bad_stack, "services:\n  web:\n    image: nginx\n")
            else {
                return Err(format!("expected bad stack name '{bad_stack}' to fail"));
            };
            assert_eq!(err.code(), ErrorCode::InvalidInput);
            assert_ne!(err.message(), "not implemented");
        }
        Ok(())
    }
}
