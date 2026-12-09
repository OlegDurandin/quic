//! Counters and per-request diagnostics.
//!
//! Nothing here records header values, cookies, query strings or bodies.

use std::fmt::Write as _;
use std::sync::atomic::{AtomicU16, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

#[derive(Debug, Default)]
pub struct Metrics {
    pub inbound_connections: AtomicU64,
    pub inbound_tls_handshakes: AtomicU64,
    pub connect_tunnels: AtomicU64,
    pub requests_total: AtomicU64,
    pub requests_failed: AtomicU64,
    pub requests_rejected: AtomicU64,
    pub quic_connections_opened: AtomicU64,
    pub quic_connect_failures: AtomicU64,
    pub quic_connections_reused: AtomicU64,
    pub request_bytes: AtomicU64,
    pub response_bytes: AtomicU64,
    /// UDP payload bytes and datagrams sent/received by closed QUIC
    /// connections (open connections are added on snapshot by the pool), so
    /// the `_total` counters never go down.
    pub udp_tx_bytes_closed: AtomicU64,
    pub udp_rx_bytes_closed: AtomicU64,
    pub udp_tx_datagrams_closed: AtomicU64,
}

/// A point-in-time copy of the counters plus live QUIC stats.
#[derive(Debug, Clone, Default)]
pub struct MetricsSnapshot {
    pub inbound_connections: u64,
    pub inbound_tls_handshakes: u64,
    pub connect_tunnels: u64,
    pub requests_total: u64,
    pub requests_failed: u64,
    pub requests_rejected: u64,
    pub quic_connections_opened: u64,
    pub quic_connect_failures: u64,
    pub quic_connections_reused: u64,
    pub quic_connections_open: u64,
    pub request_bytes: u64,
    pub response_bytes: u64,
    pub udp_tx_bytes: u64,
    pub udp_rx_bytes: u64,
    pub udp_tx_datagrams: u64,
}

impl Metrics {
    pub fn inc(counter: &AtomicU64) {
        counter.fetch_add(1, Ordering::Relaxed);
    }

    pub fn snapshot(&self) -> MetricsSnapshot {
        let l = |c: &AtomicU64| c.load(Ordering::Relaxed);
        MetricsSnapshot {
            inbound_connections: l(&self.inbound_connections),
            inbound_tls_handshakes: l(&self.inbound_tls_handshakes),
            connect_tunnels: l(&self.connect_tunnels),
            requests_total: l(&self.requests_total),
            requests_failed: l(&self.requests_failed),
            requests_rejected: l(&self.requests_rejected),
            quic_connections_opened: l(&self.quic_connections_opened),
            quic_connect_failures: l(&self.quic_connect_failures),
            quic_connections_reused: l(&self.quic_connections_reused),
            quic_connections_open: 0,
            request_bytes: l(&self.request_bytes),
            response_bytes: l(&self.response_bytes),
            udp_tx_bytes: l(&self.udp_tx_bytes_closed),
            udp_rx_bytes: l(&self.udp_rx_bytes_closed),
            udp_tx_datagrams: l(&self.udp_tx_datagrams_closed),
        }
    }
}

impl MetricsSnapshot {
    /// Prometheus-style text rendering.
    pub fn render(&self) -> String {
        let mut s = String::new();
        let mut line = |name: &str, v: u64| {
            let _ = writeln!(s, "quic_bridge_{name} {v}");
        };
        line("inbound_connections_total", self.inbound_connections);
        line("inbound_tls_handshakes_total", self.inbound_tls_handshakes);
        line("connect_tunnels_total", self.connect_tunnels);
        line("requests_total", self.requests_total);
        line("requests_failed_total", self.requests_failed);
        line("requests_rejected_total", self.requests_rejected);
        line(
            "quic_connections_opened_total",
            self.quic_connections_opened,
        );
        line("quic_connect_failures_total", self.quic_connect_failures);
        line(
            "quic_connections_reused_total",
            self.quic_connections_reused,
        );
        line("quic_connections_open", self.quic_connections_open);
        line("request_body_bytes_total", self.request_bytes);
        line("response_body_bytes_total", self.response_bytes);
        line("udp_tx_bytes_total", self.udp_tx_bytes);
        line("udp_rx_bytes_total", self.udp_rx_bytes);
        line("udp_tx_datagrams_total", self.udp_tx_datagrams);
        s
    }
}

/// Information about the upstream connection used for one request.
#[derive(Debug, Clone)]
pub struct UpstreamInfo {
    pub transport: &'static str,
    pub protocol: &'static str,
    pub alpn: String,
    pub remote: String,
    pub connection_id: u64,
    pub reused: bool,
    /// Time to establish the upstream connection (zero when reused).
    pub connect_time: Duration,
}

/// Per-request diagnostic record; logged once when the response finishes.
#[derive(Debug)]
pub struct RequestDiag {
    pub inbound_conn: u64,
    pub inbound_protocol: &'static str,
    pub inbound_alpn: Option<String>,
    pub method: String,
    pub host: String,
    /// Path only; the query string is never logged.
    pub path: String,
    pub started: Instant,
}

/// Shared by the request handler and the body-pumping tasks; when the last
/// reference is dropped (both directions finished or cancelled) a single
/// structured log line with the full diagnostics is emitted.
#[derive(Debug)]
pub struct RequestTracker {
    metrics: Arc<Metrics>,
    diag: RequestDiag,
    upstream: Mutex<Option<UpstreamInfo>>,
    status: AtomicU16,
    request_bytes: AtomicU64,
    response_bytes: AtomicU64,
    error: Mutex<Option<String>>,
}

impl RequestTracker {
    pub fn new(metrics: Arc<Metrics>, diag: RequestDiag) -> Self {
        Metrics::inc(&metrics.requests_total);
        Self {
            metrics,
            diag,
            upstream: Mutex::new(None),
            status: AtomicU16::new(0),
            request_bytes: AtomicU64::new(0),
            response_bytes: AtomicU64::new(0),
            error: Mutex::new(None),
        }
    }

    pub fn set_upstream(&self, info: UpstreamInfo) {
        *self.upstream.lock().unwrap_or_else(|e| e.into_inner()) = Some(info);
    }

    pub fn set_status(&self, status: u16) {
        self.status.store(status, Ordering::Relaxed);
    }

    /// Record the first error only; later ones are usually consequences.
    pub fn set_error(&self, err: impl Into<String>) {
        let mut slot = self.error.lock().unwrap_or_else(|e| e.into_inner());
        if slot.is_none() {
            *slot = Some(err.into());
        }
    }

    pub fn add_request_bytes(&self, n: usize) {
        self.request_bytes.fetch_add(n as u64, Ordering::Relaxed);
        self.metrics
            .request_bytes
            .fetch_add(n as u64, Ordering::Relaxed);
    }

    pub fn add_response_bytes(&self, n: usize) {
        self.response_bytes.fetch_add(n as u64, Ordering::Relaxed);
        self.metrics
            .response_bytes
            .fetch_add(n as u64, Ordering::Relaxed);
    }
}

impl Drop for RequestTracker {
    fn drop(&mut self) {
        let up = self
            .upstream
            .get_mut()
            .unwrap_or_else(|e| e.into_inner())
            .take();
        let status = *self.status.get_mut();
        let mut err = self
            .error
            .get_mut()
            .unwrap_or_else(|e| e.into_inner())
            .take();
        if status == 0 && err.is_none() {
            // The handler future was dropped: the client went away (or
            // cancelled the HTTP/2 stream) before response headers arrived.
            err = Some("client cancelled before response headers".into());
        }
        if err.is_some() {
            Metrics::inc(&self.metrics.requests_failed);
        }
        let d = &self.diag;
        let (transport, out_proto, out_alpn, remote, up_conn, reused, connect_ms) = match &up {
            Some(u) => (
                u.transport,
                u.protocol,
                u.alpn.as_str(),
                u.remote.as_str(),
                u.connection_id,
                u.reused,
                u.connect_time.as_millis(),
            ),
            None => ("-", "-", "-", "-", 0, false, 0),
        };
        tracing::info!(
            target: "quic_bridge::request",
            conn = d.inbound_conn,
            in_proto = d.inbound_protocol,
            in_alpn = d.inbound_alpn.as_deref().unwrap_or("-"),
            out_proto,
            transport,
            out_alpn,
            remote,
            upstream_conn = up_conn,
            reused,
            connect_ms,
            method = %d.method,
            host = %d.host,
            path = %d.path,
            status,
            req_bytes = *self.request_bytes.get_mut(),
            resp_bytes = *self.response_bytes.get_mut(),
            duration_ms = d.started.elapsed().as_millis(),
            error = err.as_deref().unwrap_or("-"),
            "request finished"
        );
    }
}
