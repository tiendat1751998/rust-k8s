use std::time::Duration;

use hmac::{Hmac, Mac};
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use sqlx::PgPool;
use sqlx::postgres::PgListener;
use subtle::ConstantTimeEq;
use tokio::sync::broadcast;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use crate::{AppState, SystemEvent};

/// Alias matching Stage 6 HA event bus terminology (`HaEvent::CancelJobStream`).
pub type HaEvent = SystemEvent;

type HmacSha256 = Hmac<Sha256>;

pub const SYSTEM_EVENTS_CHANNEL: &str = "k8sagents_events";
const MAX_NOTIFY_PAYLOAD_BYTES: usize = 2048;
const LISTENER_RECONNECT_DELAY: Duration = Duration::from_secs(1);

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct EventEnvelope {
    origin_replica_id: Uuid,
    event: SystemEvent,
    sig: String,
}

/// Publishes a `SystemEvent` locally onto `event_tx` and, in cluster mode, HMAC-signed via `pg_notify`.
pub async fn publish_system_event(
    pool: &PgPool,
    event_tx: &broadcast::Sender<SystemEvent>,
    origin_replica_id: Uuid,
    mesh_secret: Option<&[u8]>,
    cluster_mode: bool,
    event: SystemEvent,
) {
    if let Err(err) = event_tx.send(event.clone()) {
        tracing::debug!(error = %err, "no local SystemEvent subscribers listening");
    }
    if !cluster_mode {
        return;
    }

    let Some(secret) = mesh_secret else {
        tracing::warn!(
            origin_replica_id = %origin_replica_id,
            "skipping pg_notify because internal mesh secret is missing"
        );
        return;
    };
    let Some(payload) = encode_notify_envelope(origin_replica_id, secret, event) else {
        tracing::warn!(
            origin_replica_id = %origin_replica_id,
            max_bytes = MAX_NOTIFY_PAYLOAD_BYTES,
            "skipping pg_notify because SystemEvent envelope exceeded limit"
        );
        return;
    };

    if let Err(err) = sqlx::query("SELECT pg_notify($1, $2)")
        .bind(SYSTEM_EVENTS_CHANNEL)
        .bind(&payload)
        .execute(pool)
        .await
    {
        tracing::warn!(error = %err, "pg_notify SystemEvent failed");
    }
}

/// Spawns a non-blocking `tokio::spawn` helper to publish an HMAC-signed `SystemEvent` from sync paths.
pub fn spawn_publish_system_event(
    pool: PgPool,
    event_tx: broadcast::Sender<SystemEvent>,
    origin_replica_id: Uuid,
    mesh_secret: Option<SecretString>,
    cluster_mode: bool,
    event: SystemEvent,
) {
    if let Err(err) = event_tx.send(event.clone()) {
        tracing::debug!(error = %err, "no local SystemEvent subscribers listening");
    }
    if !cluster_mode {
        return;
    }

    let Some(secret) = mesh_secret.as_ref().map(|s| s.expose_secret().as_bytes()) else {
        tracing::warn!(
            origin_replica_id = %origin_replica_id,
            "skipping background pg_notify because internal mesh secret is missing"
        );
        return;
    };
    let Some(payload) = encode_notify_envelope(origin_replica_id, secret, event) else {
        tracing::warn!(
            origin_replica_id = %origin_replica_id,
            max_bytes = MAX_NOTIFY_PAYLOAD_BYTES,
            "skipping background pg_notify because SystemEvent envelope exceeded limit"
        );
        return;
    };

    tokio::spawn(async move {
        if let Err(err) = sqlx::query("SELECT pg_notify($1, $2)")
            .bind(SYSTEM_EVENTS_CHANNEL)
            .bind(&payload)
            .execute(&pool)
            .await
        {
            tracing::warn!(error = %err, "background pg_notify SystemEvent failed");
        }
    });
}

/// Cancels any local active job stream for `(workspace_id, job_id)` and broadcasts
/// `HaEvent::CancelJobStream` over the HMAC-signed PostgreSQL `LISTEN/NOTIFY` event bus
/// so peer HA replicas cancel their local stream and send `FrameKind::StreamClose` to agents.
pub async fn publish_cancel_job_stream(
    state: &AppState,
    workspace_id: common::WorkspaceId,
    job_id: Uuid,
) -> usize {
    let local_cancelled = state.active_job_streams.cancel(workspace_id, job_id);
    let mesh_secret = state
        .config
        .ha
        .internal_mesh_shared_secret
        .as_ref()
        .map(|s| s.expose_secret().as_bytes());
    publish_system_event(
        &state.pool,
        &state.event_tx,
        state.replica_id,
        mesh_secret,
        state.config.ha.is_cluster(),
        HaEvent::CancelJobStream {
            workspace_id,
            job_id,
        },
    )
    .await;
    local_cancelled
}

/// Spawns a dedicated `PgListener` verifying HMAC signatures and forwarding remote events onto `event_tx`.
pub fn spawn_event_bus_listener(
    pool: PgPool,
    self_replica_id: Uuid,
    mesh_secret: Option<SecretString>,
    event_tx: broadcast::Sender<SystemEvent>,
    shutdown: CancellationToken,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            if shutdown.is_cancelled() {
                break;
            }
            let mut listener = match PgListener::connect_with(&pool).await {
                Ok(l) => l,
                Err(err) => {
                    tracing::warn!(error = %err, "PgListener connect failed; retrying");
                    tokio::select! {
                        () = shutdown.cancelled() => break,
                        () = tokio::time::sleep(LISTENER_RECONNECT_DELAY) => continue,
                    }
                }
            };
            listener.eager_reconnect(true);
            listener.ignore_pool_close_event(true);

            if let Err(err) = listener.listen(SYSTEM_EVENTS_CHANNEL).await {
                tracing::warn!(error = %err, "LISTEN k8sagents_events failed; reconnecting");
                tokio::select! {
                    () = shutdown.cancelled() => break,
                    () = tokio::time::sleep(LISTENER_RECONNECT_DELAY) => continue,
                }
            }

            tracing::info!(replica_id = %self_replica_id, channel = SYSTEM_EVENTS_CHANNEL, "PG event bus listener active");

            loop {
                tokio::select! {
                    () = shutdown.cancelled() => return,
                    msg = listener.recv() => match msg {
                        Ok(notification) => {
                            let secret_bytes = mesh_secret.as_ref().map(|s| s.expose_secret().as_bytes());
                            forward_remote_notification(
                                notification.payload(),
                                self_replica_id,
                                secret_bytes,
                                &event_tx,
                            );
                        }
                        Err(err) => {
                            tracing::warn!(error = %err, "PgListener recv error; reconnecting");
                            break;
                        }
                    }
                }
            }
        }
    })
}

fn forward_remote_notification(
    raw_payload: &str,
    self_replica_id: Uuid,
    mesh_secret: Option<&[u8]>,
    event_tx: &broadcast::Sender<SystemEvent>,
) {
    if raw_payload.len() > MAX_NOTIFY_PAYLOAD_BYTES {
        tracing::warn!(
            len = raw_payload.len(),
            max_bytes = MAX_NOTIFY_PAYLOAD_BYTES,
            "rejecting oversized k8sagents_events payload before JSON parse"
        );
        return;
    }
    let Some(secret) = mesh_secret else {
        tracing::warn!("rejecting k8sagents_events notification: internal mesh secret missing");
        return;
    };
    let Ok(envelope) = serde_json::from_str::<EventEnvelope>(raw_payload) else {
        tracing::warn!("ignoring malformed k8sagents_events JSON envelope");
        return;
    };
    let Ok(provided_sig) = hex::decode(envelope.sig.trim()) else {
        tracing::warn!("rejecting k8sagents_events notification with invalid HMAC hex");
        return;
    };
    let Some(expected_sig) =
        compute_event_hmac(secret, envelope.origin_replica_id, &envelope.event)
    else {
        tracing::warn!("failed computing expected HMAC for k8sagents_events notification");
        return;
    };
    if provided_sig.len() != expected_sig.len() || !bool::from(provided_sig.ct_eq(&expected_sig)) {
        tracing::warn!("rejecting k8sagents_events notification with invalid HMAC signature");
        return;
    }
    if envelope.origin_replica_id == self_replica_id {
        return;
    }
    if let Err(err) = event_tx.send(envelope.event) {
        tracing::debug!(error = %err, "no local automation subscriber for remote SystemEvent");
    }
}

fn encode_notify_envelope(
    origin_replica_id: Uuid,
    secret: &[u8],
    mut event: SystemEvent,
) -> Option<String> {
    if let Some(json) = serialize_signed_envelope(origin_replica_id, secret, &event)
        && json.len() <= MAX_NOTIFY_PAYLOAD_BYTES
    {
        return Some(json);
    }

    if let SystemEvent::IncidentFired(ref mut payload) = event {
        payload.fingerprint = truncate_utf8(&payload.fingerprint, 64);
        if let Some(json) = serialize_signed_envelope(origin_replica_id, secret, &event)
            && json.len() <= MAX_NOTIFY_PAYLOAD_BYTES
        {
            return Some(json);
        }
    }
    None
}

fn serialize_signed_envelope(
    origin_replica_id: Uuid,
    secret: &[u8],
    event: &SystemEvent,
) -> Option<String> {
    let tag = compute_event_hmac(secret, origin_replica_id, event)?;
    serde_json::to_string(&EventEnvelope {
        origin_replica_id,
        event: event.clone(),
        sig: hex::encode(tag),
    })
    .ok()
}

fn compute_event_hmac(
    secret: &[u8],
    origin_replica_id: Uuid,
    event: &SystemEvent,
) -> Option<[u8; 32]> {
    let event_json = serde_json::to_vec(event).ok()?;
    let mut mac = HmacSha256::new_from_slice(secret).ok()?;
    mac.update(SYSTEM_EVENTS_CHANNEL.as_bytes());
    mac.update(b"\n");
    mac.update(origin_replica_id.as_bytes());
    mac.update(b"\n");
    mac.update(&event_json);
    let bytes = mac.finalize().into_bytes();
    let mut out = [0_u8; 32];
    out.copy_from_slice(&bytes);
    Some(out)
}

fn truncate_utf8(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_owned();
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_owned()
}

#[cfg(test)]
mod tests {
    use common::{IncidentId, NodeId, RuleId, WorkspaceId};

    use super::*;
    use crate::{AlertSeverity, IncidentEventPayload};

    #[test]
    fn signed_envelope_skips_self_echo_and_rejects_forged_oversized_or_unknown_fields()
    -> anyhow::Result<()> {
        let origin = Uuid::new_v4();
        let other = Uuid::new_v4();
        let secret = b"event-bus-shared-secret-32-bytes!";
        let event = SystemEvent::IncidentFired(IncidentEventPayload {
            workspace_id: WorkspaceId::new_v4(),
            incident_id: IncidentId::new_v4(),
            rule_id: Some(RuleId::new_v4()),
            node_id: Some(NodeId::new_v4()),
            severity: AlertSeverity::Critical,
            fingerprint: "very-long-fingerprint-".repeat(25),
        });
        let encoded = encode_notify_envelope(origin, secret, event)
            .ok_or_else(|| anyhow::anyhow!("signed envelope expected"))?;
        assert!(encoded.len() <= MAX_NOTIFY_PAYLOAD_BYTES);

        let (tx, mut rx) = broadcast::channel(8);
        forward_remote_notification(&encoded, origin, Some(secret), &tx);
        assert!(rx.try_recv().is_err(), "self-echo must be skipped");

        // Fail closed on missing secret, forged signature, unknown field, and oversized payload
        forward_remote_notification(&encoded, other, None, &tx);
        assert!(rx.try_recv().is_err());

        forward_remote_notification(
            &encoded,
            other,
            Some(b"wrong-secret-00000000000000000000"),
            &tx,
        );
        assert!(rx.try_recv().is_err());

        let unknown = format!(
            r#"{{"origin_replica_id":"{origin}","extra":1,"sig":"00","event":{{"NodeOnline":{{"workspace_id":"{}","node_id":"{}"}}}}}}"#,
            WorkspaceId::new_v4(),
            NodeId::new_v4()
        );
        forward_remote_notification(&unknown, other, Some(secret), &tx);
        assert!(rx.try_recv().is_err());

        let oversized = "x".repeat(MAX_NOTIFY_PAYLOAD_BYTES + 1);
        forward_remote_notification(&oversized, other, Some(secret), &tx);
        assert!(rx.try_recv().is_err());

        forward_remote_notification(&encoded, other, Some(secret), &tx);
        assert!(matches!(rx.try_recv(), Ok(SystemEvent::IncidentFired(_))));
        Ok(())
    }
}
