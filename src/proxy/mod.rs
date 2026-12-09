//! The bridge process: shared state, TCP listener and CONNECT handling.

pub mod connect;
pub mod listener;

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::AtomicU64;

use anyhow::Context;
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

use crate::config::{Config, TransportMode};
use crate::inbound;
use crate::metrics::{Metrics, MetricsSnapshot};
use crate::outbound::Outbound;

/// State shared by every connection.
pub struct BridgeState {
    pub config: Config,
    pub metrics: Arc<Metrics>,
    pub tls: Option<TlsAcceptor>,
    pub outbound: Outbound,
    pub(crate) next_conn_id: AtomicU64,
    pub(crate) local_addr: SocketAddr,
}

impl BridgeState {
    pub fn snapshot(&self) -> MetricsSnapshot {
        let mut s = self.metrics.snapshot();
        let live = self.outbound.live_stats();
        s.quic_connections_open = live.open;
        // Totals over open and closed connections, read consistently.
        s.udp_tx_bytes = live.udp_tx_bytes;
        s.udp_rx_bytes = live.udp_rx_bytes;
        s.udp_tx_datagrams = live.udp_tx_datagrams;
        s
    }
}

/// A bound, ready-to-run bridge.
pub struct Bridge {
    state: Arc<BridgeState>,
    listener: TcpListener,
}

impl Bridge {
    /// Validate the config, build TLS and the outbound transport, and bind
    /// the listener.
    pub async fn bind(config: Config) -> anyhow::Result<Self> {
        config.validate()?;
        let metrics = Arc::new(Metrics::default());
        let terminated: Vec<_> = config
            .routes
            .iter()
            .filter(|r| config.mode_for(r) == TransportMode::DirectHttp3)
            .cloned()
            .collect();
        let tls = match &config.tls {
            Some(t) if !terminated.is_empty() => Some(inbound::tls::build_acceptor(t, terminated)?),
            _ => None,
        };
        let outbound = Outbound::from_config(&config, metrics.clone())?;
        let listener = TcpListener::bind(config.listen.addr)
            .await
            .with_context(|| format!("binding {}", config.listen.addr))?;
        let local_addr = listener.local_addr()?;
        tracing::info!(
            listen = %local_addr,
            tls = tls.is_some(),
            routes = ?config
                .routes
                .iter()
                .map(|r| format!("{}={}", r.domain, config.mode_for(r).as_str()))
                .collect::<Vec<_>>(),
            "quic-bridge listening"
        );
        Ok(Self {
            state: Arc::new(BridgeState {
                config,
                metrics,
                tls,
                outbound,
                next_conn_id: AtomicU64::new(1),
                local_addr,
            }),
            listener,
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.state.local_addr
    }

    pub fn state(&self) -> Arc<BridgeState> {
        self.state.clone()
    }

    /// Accept connections until `shutdown` resolves.
    pub async fn run(self, shutdown: impl std::future::Future<Output = ()>) {
        listener::accept_loop(self.listener, self.state, shutdown).await;
    }
}
