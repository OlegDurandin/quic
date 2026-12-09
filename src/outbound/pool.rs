//! Pool of HTTP/3 connections, one per (dial address, TLS server name).
//!
//! RFC 9114 §3.3: clients SHOULD NOT open more than one HTTP/3 connection to
//! a given origin, so every request to a target is multiplexed as a separate
//! bidirectional stream over one shared QUIC connection. Establishment is
//! single-flight per target: concurrent first requests wait for the same
//! handshake instead of racing.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;

use super::UpstreamTarget;
use super::quic::QuicConnector;
use crate::error::BridgeError;
use crate::metrics::{Metrics, UpstreamInfo};

pub type H3SendRequest = h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>;

#[derive(Clone)]
struct PooledConn {
    id: u64,
    conn: quinn::Connection,
    send_request: H3SendRequest,
    alpn: String,
    remote: String,
    connect_time: Duration,
}

impl PooledConn {
    fn is_usable(&self) -> bool {
        self.conn.close_reason().is_none()
    }
}

/// A handle for sending one request on a pooled connection.
pub struct Lease {
    pub send_request: H3SendRequest,
    pub info: UpstreamInfo,
}

type Slot = Arc<tokio::sync::Mutex<Option<PooledConn>>>;

pub struct Pool {
    connector: QuicConnector,
    metrics: Arc<Metrics>,
    slots: Mutex<HashMap<(String, String), Slot>>,
    /// Open connections, for live UDP statistics.
    live: Arc<Mutex<HashMap<u64, quinn::Connection>>>,
    next_id: AtomicU64,
}

/// QUIC statistics: number of open connections and UDP totals over all
/// connections, open and closed.
#[derive(Debug, Default, Clone, Copy)]
pub struct LiveStats {
    pub open: u64,
    pub udp_tx_bytes: u64,
    pub udp_rx_bytes: u64,
    pub udp_tx_datagrams: u64,
}

impl Pool {
    pub fn new(connector: QuicConnector, metrics: Arc<Metrics>) -> Self {
        Self {
            connector,
            metrics,
            slots: Mutex::new(HashMap::new()),
            live: Arc::new(Mutex::new(HashMap::new())),
            next_id: AtomicU64::new(1),
        }
    }

    pub fn connector(&self) -> &QuicConnector {
        &self.connector
    }

    fn slot(&self, target: &UpstreamTarget) -> Slot {
        let key = (target.dial.clone(), target.server_name.clone());
        self.slots
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .entry(key)
            .or_default()
            .clone()
    }

    /// Get a connection for `target`, reusing a live one when possible.
    pub async fn get(&self, target: &UpstreamTarget) -> Result<Lease, BridgeError> {
        let slot = self.slot(target);
        let mut guard = slot.lock().await;
        if let Some(pc) = guard.as_ref() {
            if pc.is_usable() {
                Metrics::inc(&self.metrics.quic_connections_reused);
                return Ok(lease(pc, true));
            }
            tracing::debug!(
                upstream_conn = pc.id,
                "pooled QUIC connection is closed; replacing"
            );
        }
        *guard = None;
        let pc = self.establish(target).await?;
        let l = lease(&pc, false);
        *guard = Some(pc);
        Ok(l)
    }

    /// Forget the pooled connection `id` for `target` (e.g. after GOAWAY).
    pub async fn invalidate(&self, target: &UpstreamTarget, id: u64) {
        let slot = self.slot(target);
        let mut guard = slot.lock().await;
        if guard.as_ref().is_some_and(|pc| pc.id == id) {
            *guard = None;
        }
    }

    async fn establish(&self, target: &UpstreamTarget) -> Result<PooledConn, BridgeError> {
        let connected = match self.connector.connect(target).await {
            Ok(c) => c,
            Err(e) => {
                Metrics::inc(&self.metrics.quic_connect_failures);
                tracing::warn!(target_addr = %target.dial, error = %e, "QUIC connect failed");
                return Err(e);
            }
        };
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let quinn_conn = connected.conn.clone();

        let (mut driver, send_request) = h3::client::builder()
            .build::<_, _, Bytes>(h3_quinn::Connection::new(connected.conn))
            .await
            .map_err(|e| BridgeError::Http3 {
                target: target.dial.clone(),
                reason: format!("HTTP/3 connection setup failed: {e}"),
            })?;

        Metrics::inc(&self.metrics.quic_connections_opened);
        self.live
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(id, quinn_conn.clone());
        tracing::info!(
            target: "quic_bridge::upstream",
            upstream_conn = id,
            remote = %connected.remote,
            server_name = %target.server_name,
            transport = "QUIC",
            alpn = %connected.alpn,
            handshake_ms = connected.handshake_time.as_millis(),
            "QUIC connection established"
        );

        // The h3 connection driver must be polled for the connection's life
        // (control stream, QPACK, GOAWAY).
        let live = self.live.clone();
        let metrics = self.metrics.clone();
        let closing_conn = quinn_conn.clone();
        tokio::spawn(async move {
            let err = driver.wait_idle().await;
            // Move the final numbers from "live" to "closed" under the live
            // lock, which live_stats() also holds: a snapshot never counts
            // this connection twice or not at all, so totals never go down.
            let stats = {
                let mut live = live.lock().unwrap_or_else(|e| e.into_inner());
                let stats = closing_conn.stats();
                metrics
                    .udp_tx_bytes_closed
                    .fetch_add(stats.udp_tx.bytes, Ordering::Relaxed);
                metrics
                    .udp_rx_bytes_closed
                    .fetch_add(stats.udp_rx.bytes, Ordering::Relaxed);
                metrics
                    .udp_tx_datagrams_closed
                    .fetch_add(stats.udp_tx.datagrams, Ordering::Relaxed);
                live.remove(&id);
                stats
            };
            if err.is_h3_no_error() {
                tracing::info!(target: "quic_bridge::upstream", upstream_conn = id,
                    udp_tx_bytes = stats.udp_tx.bytes, udp_rx_bytes = stats.udp_rx.bytes,
                    "QUIC connection closed");
            } else {
                tracing::info!(target: "quic_bridge::upstream", upstream_conn = id,
                    udp_tx_bytes = stats.udp_tx.bytes, udp_rx_bytes = stats.udp_rx.bytes,
                    reason = %err, "QUIC connection closed");
            }
        });

        Ok(PooledConn {
            id,
            conn: quinn_conn,
            send_request,
            alpn: connected.alpn,
            remote: connected.remote.to_string(),
            connect_time: connected.handshake_time,
        })
    }

    pub fn live_stats(&self) -> LiveStats {
        let live = self.live.lock().unwrap_or_else(|e| e.into_inner());
        // Closed totals are read under the same lock the closing task holds
        // while moving a connection from live to closed.
        let m = &self.metrics;
        let mut s = LiveStats {
            open: live.len() as u64,
            udp_tx_bytes: m.udp_tx_bytes_closed.load(Ordering::Relaxed),
            udp_rx_bytes: m.udp_rx_bytes_closed.load(Ordering::Relaxed),
            udp_tx_datagrams: m.udp_tx_datagrams_closed.load(Ordering::Relaxed),
        };
        for c in live.values() {
            let st = c.stats();
            s.udp_tx_bytes += st.udp_tx.bytes;
            s.udp_rx_bytes += st.udp_rx.bytes;
            s.udp_tx_datagrams += st.udp_tx.datagrams;
        }
        s
    }
}

fn lease(pc: &PooledConn, reused: bool) -> Lease {
    Lease {
        send_request: pc.send_request.clone(),
        info: UpstreamInfo {
            transport: "QUIC",
            protocol: "HTTP/3",
            alpn: pc.alpn.clone(),
            remote: pc.remote.clone(),
            connection_id: pc.id,
            reused,
            connect_time: if reused {
                Duration::ZERO
            } else {
                pc.connect_time
            },
        },
    }
}
