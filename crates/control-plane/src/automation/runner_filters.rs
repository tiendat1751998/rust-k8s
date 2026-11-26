//! Playbook trigger filter matching for event-driven automation runner dispatch.

use crate::SystemEvent;

pub(crate) fn trigger_filter_matches(filter: &serde_json::Value, event: &SystemEvent) -> bool {
    let Some(obj) = filter.as_object() else {
        return true;
    };
    match event {
        SystemEvent::IncidentFired(p) => {
            if let Some(sev) = obj.get("severity").and_then(|v| v.as_str())
                && sev != p.severity.as_str()
            {
                return false;
            }
            if let Some(nid) = obj.get("node_id").and_then(|v| v.as_str())
                && p.node_id.is_none_or(|ev_nid| ev_nid.to_string() != nid)
            {
                return false;
            }
            if let Some(rid) = obj.get("rule_id").and_then(|v| v.as_str())
                && p.rule_id.to_string() != rid
            {
                return false;
            }
            true
        }
        SystemEvent::NodeOffline { node_id, .. } => {
            if let Some(nid) = obj.get("node_id").and_then(|v| v.as_str())
                && node_id.to_string() != nid
            {
                return false;
            }
            !obj.get("severity").is_some_and(|v| !v.is_null())
                && !obj.get("rule_id").is_some_and(|v| !v.is_null())
        }
        _ => false,
    }
}
