use std::sync::Arc;

use super::*;

#[test]
fn ephemeral_token_redaction_and_counts() {
    let store = EphemeralTokenStore::new();
    let payload = EphemeralTokenPayload::ws_ticket(
        UserId::new_v4(),
        WorkspaceId::new_v4(),
        Uuid::new_v4(),
        serde_json::json!({ "scope": "logs" }),
    );
    store
        .insert("ws-1", payload, Duration::from_secs(30))
        .unwrap();
    let debug = format!("{store:?}");
    assert!(debug.contains("[REDACTED]"));
    assert!(debug.contains("entry_count: 1"));
    assert!(!debug.contains("ws-1"));
    assert_eq!(store.active_len(), 1);
    assert!(
        store
            .consume("ws-1", EphemeralTokenKind::WsTicket)
            .is_some()
    );
    assert_eq!(store.active_len(), 0);
}

#[tokio::test]
async fn ephemeral_token_store_enforces_single_use_kind_and_ttl() {
    let store = Arc::new(EphemeralTokenStore::new());
    let payload =
        EphemeralTokenPayload::step_up(UserId::new_v4(), WorkspaceId::new_v4(), Uuid::new_v4());
    store
        .insert("tok-1", payload.clone(), Duration::from_secs(30))
        .unwrap();
    assert!(
        store
            .consume("tok-1", EphemeralTokenKind::WsTicket)
            .is_none()
    );

    assert_eq!(
        store
            .peek_at("tok-1", EphemeralTokenKind::StepUp, Instant::now())
            .as_ref(),
        Some(&payload)
    );

    let (s1, s2) = (store.clone(), store.clone());
    let (r1, r2) = tokio::join!(
        tokio::spawn(async move { s1.consume("tok-1", EphemeralTokenKind::StepUp) }),
        tokio::spawn(async move { s2.consume("tok-1", EphemeralTokenKind::StepUp) }),
    );
    let winners: Vec<_> = [r1.unwrap(), r2.unwrap()].into_iter().flatten().collect();
    assert_eq!(winners, vec![payload.clone()]);

    let t0 = Instant::now();
    store
        .insert_at("tok-exp", payload, Duration::from_secs(30), t0)
        .unwrap();
    assert!(
        store
            .consume_at(
                "tok-exp",
                EphemeralTokenKind::StepUp,
                t0 + Duration::from_secs(31)
            )
            .is_none()
    );
}

#[test]
fn ephemeral_store_rejects_empty_tokens_and_ttl_overflow() {
    let store = EphemeralTokenStore::new();
    let t0 = Instant::now();
    let payload = EphemeralTokenPayload::ws_ticket(
        UserId::new_v4(),
        WorkspaceId::new_v4(),
        Uuid::new_v4(),
        serde_json::json!({}),
    );

    assert!(matches!(
        store.insert_at("", payload.clone(), Duration::from_secs(10), t0),
        Err(DomainError::InvalidInput(_))
    ));
    assert!(matches!(
        store.insert_at("   \t", payload.clone(), Duration::from_secs(10), t0),
        Err(DomainError::InvalidInput(_))
    ));
    assert!(matches!(
        store.insert_at("tok-overflow", payload, Duration::MAX, t0),
        Err(DomainError::InvalidInput(_))
    ));
    assert!(store.consume("   ", EphemeralTokenKind::WsTicket).is_none());
    assert_eq!(store.active_len(), 0);
}
