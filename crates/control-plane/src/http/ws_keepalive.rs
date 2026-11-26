//! Proactive server-side WebSocket Ping (25s) and dead-socket Pong timeout (55s) keepalive.

use std::time::Duration;

use axum::extract::ws::Message;
use tokio::time::Instant;

pub const WS_PING_INTERVAL: Duration = Duration::from_secs(25);
pub const WS_PONG_TIMEOUT: Duration = Duration::from_secs(55);
pub const WS_PING_SEND_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WsKeepaliveAction {
    SendPing,
    TimedOut,
}

/// Tracks proactive `25s` `Message::Ping` frames and `55s` `Message::Pong` dead-socket drop.
#[derive(Debug)]
pub struct WsKeepalive {
    last_pong: Instant,
    pong_timeout: Duration,
    ticker: tokio::time::Interval,
}

impl Default for WsKeepalive {
    fn default() -> Self {
        Self::new()
    }
}

impl WsKeepalive {
    pub fn new() -> Self {
        Self::with_durations(WS_PING_INTERVAL, WS_PONG_TIMEOUT)
    }

    pub fn with_durations(ping_interval: Duration, pong_timeout: Duration) -> Self {
        let now = Instant::now();
        let mut ticker = tokio::time::interval_at(now + ping_interval, ping_interval);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        Self {
            last_pong: now,
            pong_timeout,
            ticker,
        }
    }

    pub fn record_pong(&mut self) {
        self.last_pong = Instant::now();
    }

    pub fn is_timed_out(&self) -> bool {
        self.last_pong.elapsed() >= self.pong_timeout
    }

    pub async fn next_action(&mut self) -> WsKeepaliveAction {
        let deadline = self.last_pong + self.pong_timeout;
        tokio::select! {
            () = tokio::time::sleep_until(deadline) => WsKeepaliveAction::TimedOut,
            _ = self.ticker.tick() => {
                if self.is_timed_out() {
                    WsKeepaliveAction::TimedOut
                } else {
                    WsKeepaliveAction::SendPing
                }
            }
        }
    }

    pub fn ping_message() -> Message {
        Message::Ping(Default::default())
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use axum::Router;
    use axum::extract::ws::WebSocketUpgrade;
    use axum::routing::get;
    use futures_util::StreamExt;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    use super::*;

    #[tokio::test]
    async fn emits_ping_and_drops_dead_websocket_without_pong() -> anyhow::Result<()> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let done = Arc::new(tokio::sync::Notify::new());
        let done_srv = Arc::clone(&done);

        let app = Router::new().route(
            "/ws",
            get(move |ws: WebSocketUpgrade| {
                let done_inner = Arc::clone(&done_srv);
                async move {
                    ws.on_upgrade(move |mut socket| async move {
                        let mut ka = WsKeepalive::with_durations(
                            Duration::from_millis(30),
                            Duration::from_millis(90),
                        );
                        loop {
                            tokio::select! {
                                action = ka.next_action() => match action {
                                    WsKeepaliveAction::TimedOut => break,
                                    WsKeepaliveAction::SendPing => {
                                        if socket.send(WsKeepalive::ping_message()).await.is_err() {
                                            break;
                                        }
                                    }
                                },
                                msg = socket.next() => match msg {
                                    Some(Ok(Message::Pong(_))) => ka.record_pong(),
                                    Some(Ok(Message::Close(_))) | Some(Err(_)) | None => break,
                                    _ => {}
                                }
                            }
                        }
                        done_inner.notify_one();
                    })
                }
            }),
        );

        let server = tokio::spawn(async move {
            let _res = axum::serve(listener, app).await;
        });

        let mut tcp = tokio::net::TcpStream::connect(addr).await?;
        tcp.write_all(
            b"GET /ws HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n",
        )
        .await?;

        let mut buf = [0_u8; 512];
        let n = tcp.read(&mut buf).await?;
        assert!(String::from_utf8_lossy(&buf[..n]).contains("101 Switching Protocols"));

        tokio::time::timeout(Duration::from_secs(2), done.notified()).await?;
        let n2 = tcp.read(&mut buf).await?;
        assert!(
            n2 >= 2 && (buf[0] & 0x0F) == 0x09,
            "expected RFC6455 Ping frame opcode 0x9"
        );
        server.abort();
        Ok(())
    }
}
