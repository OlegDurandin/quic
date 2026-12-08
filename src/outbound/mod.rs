//! Outbound transports.
//!
//! The transport is chosen per route by configuration, never implicitly. In
//! `direct_http3` mode a failed QUIC connection is reported to the client as
//! a diagnostic error; there is no hidden fallback to TCP. In
//! `http3_gateway` mode CONNECT tunnels are carried over QUIC to an
//! authorized gateway, which alone talks TCP to the destination.

pub mod http3;
pub mod pool;
pub mod quic;
pub mod tunnel;

use std::sync::Arc;

use bytes::Bytes;
use http::uri::Authority;
use http::{Request, Response};
use hyper::body::Body;

use crate::bridge::body::BridgeBody;
use crate::config::{Config, TransportMode};
use crate::error::{BoxError, BridgeError};
use crate::metrics::{Metrics, RequestTracker};

/// Where to send a request upstream.
#[derive(Debug, Clone)]
pub struct UpstreamTarget {
    /// `host:port` to resolve and dial.
    pub dial: String,
    /// TLS server name to verify the certificate against.
    pub server_name: String,
}

pub struct Outbound {
    /// HTTP/3 client; also carries the QUIC connection to the gateway.
    http3: http3::Http3Client,
    gateway: Option<tunnel::GatewayClient>,
}

impl Outbound {
    pub fn from_config(cfg: &Config, metrics: Arc<Metrics>) -> anyhow::Result<Self> {
        let connector = quic::QuicConnector::new(&cfg.outbound)?;
        tracing::info!(udp = ?connector.local_addrs(), "QUIC client endpoint ready");
        let pool = pool::Pool::new(connector, metrics);
        let http3 = http3::Http3Client::new(
            pool,
            cfg.outbound.response_timeout(),
            cfg.limits.body_buffer_chunks,
        );
        let gateway = match &cfg.outbound.gateway {
            Some(gw) => {
                let client = tunnel::GatewayClient::from_config(gw)?;
                tracing::info!(gateway = %client.addr(), "HTTP/3 CONNECT gateway configured");
                Some(client)
            }
            None => None,
        };
        if cfg
            .routes
            .iter()
            .any(|r| cfg.mode_for(r) == TransportMode::DirectTcp)
        {
            tracing::warn!(
                "direct_tcp selected explicitly for some routes; it is not implemented in this \
                 build and those requests will fail with 501"
            );
        }
        Ok(Self { http3, gateway })
    }

    /// Forward a decoded HTTP request (direct HTTP/3 only).
    pub async fn send<B>(
        &self,
        mode: TransportMode,
        target: &UpstreamTarget,
        req: Request<()>,
        body: B,
        tracker: Arc<RequestTracker>,
    ) -> Result<Response<BridgeBody>, BridgeError>
    where
        B: Body<Data = Bytes> + Send + Unpin + 'static,
        B::Error: Into<BoxError> + Send,
    {
        match mode {
            TransportMode::DirectHttp3 => self.http3.send(target, req, body, tracker).await,
            TransportMode::Http3Gateway => Err(BridgeError::TransportUnavailable {
                mode: TransportMode::Http3Gateway.as_str(),
                reason: "gateway routes carry HTTPS (CONNECT) tunnels only; use https://".into(),
            }),
            TransportMode::DirectTcp => Err(BridgeError::TransportUnavailable {
                mode: TransportMode::DirectTcp.as_str(),
                reason: "TCP transport is reserved in the design but not implemented".into(),
            }),
        }
    }

    /// Open a CONNECT tunnel to `authority` through the gateway.
    pub async fn open_tunnel(
        &self,
        authority: &Authority,
        tracker: &RequestTracker,
    ) -> Result<(http3::H3Send, http3::H3Recv), BridgeError> {
        let gw = self
            .gateway
            .as_ref()
            .ok_or_else(|| BridgeError::TransportUnavailable {
                mode: TransportMode::Http3Gateway.as_str(),
                reason: "no [outbound.gateway] configured".into(),
            })?;
        gw.open(&self.http3, authority, tracker).await
    }

    /// Live QUIC statistics.
    pub fn live_stats(&self) -> pool::LiveStats {
        self.http3.pool().live_stats()
    }
}
