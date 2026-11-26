use std::time::Duration;

use serde::{Deserialize, Serialize};
use sqlx::PgPool;
use sqlx::postgres::PgListener;
use tokio::sync::broadcast;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use crate::SystemEvent;

pub const SYSTEM_EVENTS_CHANNEL: &str = "k8sagents_events";
const MAX_NOTIFY_PAYLOAD_BYTES: usize = 511;
const LISTENER_RECONNECT_DELAY: Duration = Duration::from_secs(1);

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct EventEnvelope {
    origin_replica_id: Uuid,
    event: SystemEvent,
}

/// Publishes a `SystemEvent` locally onto `event_tx` and, in cluster mode, cross-replica via `pg_notify`.
pub async fn publish_system_event(
    pool: &PgPool,
    event_tx: &broadcast::Sender<SystemEvent>,
    origin_replica_id: Uuid,
    cluster_mode: bool,
    event: SystemEvent,
) {
    if let Err(err) = event_tx.send(event.clone()) {
        tracing::debug!(error = %err, "no local SystemEvent subscribers listening");
    }
    if !cluster_mode {
        return;
    }

    let Some(payload) = encode_notify_envelope(origin_replica_id, event) else {
        tracing::warn!(
            origin_replica_id = %origin_replica_id,
            "skipping pg_notify because SystemEvent JSON exceeded 511 bytes"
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

/// Spawns a non-blocking `tokio::spawn` helper to publish a `SystemEvent` from synchronous/infallible paths.
pub fn spawn_publish_system_event(
    pool: PgPool,
    event_tx: broadcast::Sender<SystemEvent>,
    origin_replica_id: Uuid,
    cluster_mode: bool,
    event: SystemEvent,
) {
    if let Err(err) = event_tx.send(event.clone()) {
        tracing::debug!(error = %err, "no local SystemEvent subscribers listening");
    }
    if !cluster_mode {
        return;
    }

    let Some(payload) = encode_notify_envelope(origin_replica_id, event) else {
        tracing::warn!(
            origin_replica_id = %origin_replica_id,
            "skipping pg_notify because SystemEvent JSON exceeded 511 bytes"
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

/// Spawns a dedicated `PgListener` forwarding remote `k8sagents_events` onto `event_tx`.
pub fn spawn_event_bus_listener(
    pool: PgPool,
    self_replica_id: Uuid,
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
                            forward_remote_notification(
                                notification.payload(),
                                self_replica_id,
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
    event_tx: &broadcast::Sender<SystemEvent>,
) {
    let Ok(envelope) = serde_json::from_str::<EventEnvelope>(raw_payload) else {
        tracing::warn!("ignoring malformed k8sagents_events JSON envelope");
        return;
    };
    if envelope.origin_replica_id == self_replica_id {
        return;
    }
    if let Err(err) = event_tx.send(envelope.event) {
        tracing::debug!(error = %err, "no local automation subscriber for remote SystemEvent");
    }
}

fn encode_notify_envelope(origin_replica_id: Uuid, mut event: SystemEvent) -> Option<String> {
    let envelope = EventEnvelope {
        origin_replica_id,
        event: event.clone(),
    };
    if let Ok(json) = serde_json::to_string(&envelope)
        && json.len() <= MAX_NOTIFY_PAYLOAD_BYTES
    {
        return Some(json);
    }

    if let SystemEvent::IncidentFired(ref mut payload) = event {
        let truncated = truncate_utf8(&payload.fingerprint, 64);
        payload.fingerprint = truncated;
        let compact = EventEnvelope {
            origin_replica_id,
            event,
        };
        if let Ok(json) = serde_json::to_string(&compact)
            && json.len() <= MAX_NOTIFY_PAYLOAD_BYTES
        {
            return Some(json);
        }
    }
    None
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
    fn envelope_fits_under_512_bytes_and_skips_self_echo() -> anyhow::Result<()> {
        let origin = Uuid::new_v4();
        let other = Uuid::new_v4();
        let event = SystemEvent::IncidentFired(IncidentEventPayload {
            workspace_id: WorkspaceId::new_v4(),
            incident_id: IncidentId::new_v4(),
            rule_id: RuleId::new_v4(),
            node_id: Some(NodeId::new_v4()),
            severity: AlertSeverity::Critical,
            fingerprint: "very-long-fingerprint-".repeat(25),
        });
        let encoded = encode_notify_envelope(origin, event)
            .ok_or_else(|| anyhow::anyhow!("compact envelope expected"))?;
        assert!(encoded.len() < 512, "encodedlen={}", encoded.len());

        let (tx, mut rx) = broadcast::channel(8);
        forward_remote_notification(&encoded, origin, &tx);
        assert!(rx.try_recv().is_err(), "self-echo must be skipped");

        forward_remote_notification(&encoded, other, &tx);
        assert!(matches!(rx.try_recv(), Ok(SystemEvent::IncidentFired(_))));
        Ok(())
    }
}
