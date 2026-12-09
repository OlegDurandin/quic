//! HTTP CONNECT handling (HTTP/1.1 and HTTP/2).
//!
//! CONNECT is accepted only for allow-listed domains on the route's allowed
//! ports. What happens next depends on the route's transport:
//!
//! * `direct_http3`: the bridge terminates TLS inside the tunnel with the
//!   test certificate, decodes HTTP and re-encodes it as HTTP/3;
//! * `http3_gateway`: the tunnel is carried as an HTTP/3 CONNECT stream over
//!   QUIC to the authorized gateway; the browser's TLS stays end-to-end.

use std::sync::Arc;
use std::time::Instant;

use http::uri::Authority;
use http::{Request, Response, StatusCode};
use hyper::body::Incoming;
use hyper_util::rt::TokioIo;

use super::BridgeState;
use super::listener::tls_info;
use crate::bridge::body::{self, BridgeBody};
use crate::bridge::response::error_response;
use crate::config::TransportMode;
use crate::error::BridgeError;
use crate::inbound::{self, ConnCtx};
use crate::metrics::{Metrics, RequestDiag, RequestTracker};
use crate::outbound::tunnel;

fn ok_response() -> Response<BridgeBody> {
    let mut resp = Response::new(body::empty());
    *resp.status_mut() = StatusCode::OK;
    resp
}

pub async fn handle_connect(
    state: Arc<BridgeState>,
    ctx: Arc<ConnCtx>,
    req: Request<Incoming>,
) -> Response<BridgeBody> {
    let reject = |e: BridgeError| {
        Metrics::inc(&state.metrics.requests_rejected);
        tracing::info!(conn = ctx.id, error = %e, "CONNECT rejected");
        error_response(&e)
    };

    if ctx.tunnel.is_some() {
        return reject(BridgeError::BadRequest(
            "nested CONNECT is not supported".into(),
        ));
    }
    let Some(authority) = req.uri().authority().cloned() else {
        return reject(BridgeError::BadRequest("CONNECT without authority".into()));
    };
    let host = authority.host().trim_end_matches('.').to_ascii_lowercase();
    let Some(route) = state.config.route_for(&host) else {
        return reject(BridgeError::NotAllowed(host));
    };
    let port = authority.port_u16().unwrap_or(443);
    if !route.connect_ports.contains(&port) {
        return reject(BridgeError::NotAllowed(format!("{host}:{port}")));
    }
    // Normalised `host:port` (the port is mandatory in HTTP/3 CONNECT).
    let Ok(authority) = format!("{host}:{port}").parse::<Authority>() else {
        return reject(BridgeError::BadRequest("invalid CONNECT authority".into()));
    };

    match state.config.mode_for(route) {
        TransportMode::DirectHttp3 => {
            terminate_tls(state.clone(), ctx.clone(), req, authority).unwrap_or_else(&reject)
        }
        TransportMode::Http3Gateway => {
            gateway_tunnel(state.clone(), ctx.clone(), req, authority).await
        }
        TransportMode::DirectTcp => reject(BridgeError::TransportUnavailable {
            mode: TransportMode::DirectTcp.as_str(),
            reason: "TCP transport is reserved in the design but not implemented".into(),
        }),
    }
}

/// `http3_gateway`: open the upstream tunnel first so that failures become a
/// proper HTTP error for the client, then reply 200 and relay bytes.
async fn gateway_tunnel(
    state: Arc<BridgeState>,
    ctx: Arc<ConnCtx>,
    req: Request<Incoming>,
    authority: Authority,
) -> Response<BridgeBody> {
    let tracker = Arc::new(RequestTracker::new(
        state.metrics.clone(),
        RequestDiag {
            inbound_conn: ctx.id,
            inbound_protocol: if req.version() == http::Version::HTTP_2 {
                "HTTP/2"
            } else {
                "HTTP/1.1"
            },
            inbound_alpn: None,
            method: "CONNECT".into(),
            host: authority.to_string(),
            path: "-".into(),
            started: Instant::now(),
        },
    ));

    let (send, recv) = match state.outbound.open_tunnel(&authority, &tracker).await {
        Ok(halves) => halves,
        Err(e) => {
            tracker.set_status(e.status().as_u16());
            tracker.set_error(e.to_string());
            return error_response(&e);
        }
    };
    tracker.set_status(200);
    Metrics::inc(&state.metrics.connect_tunnels);
    tracing::info!(
        target: "quic_bridge::inbound",
        conn = ctx.id, tunnel = %authority, in_proto = ?req.version(),
        "CONNECT accepted; tunnelling over QUIC through the gateway"
    );

    let idle = state.config.limits.tunnel_idle_timeout();
    tokio::spawn(async move {
        match hyper::upgrade::on(req).await {
            Ok(upgraded) => tunnel::relay(TokioIo::new(upgraded), send, recv, tracker, idle).await,
            Err(e) => tracker.set_error(format!("CONNECT upgrade failed: {e}")),
        }
    });
    ok_response()
}

/// `direct_http3`: terminate TLS inside the tunnel and serve HTTP.
fn terminate_tls(
    state: Arc<BridgeState>,
    ctx: Arc<ConnCtx>,
    req: Request<Incoming>,
    authority: Authority,
) -> Result<Response<BridgeBody>, BridgeError> {
    let Some(acceptor) = state.tls.clone() else {
        return Err(BridgeError::TransportUnavailable {
            mode: "connect",
            reason: "CONNECT to a direct_http3 route requires [tls] termination".into(),
        });
    };
    let host = authority.host().to_owned();

    Metrics::inc(&state.metrics.connect_tunnels);
    tracing::info!(
        target: "quic_bridge::inbound",
        conn = ctx.id, host = %host, in_proto = ?req.version(),
        "CONNECT accepted; terminating TLS inside tunnel"
    );
    let state2 = state.clone();
    let parent = ctx.clone();
    tokio::spawn(async move {
        let upgraded = match hyper::upgrade::on(req).await {
            Ok(u) => u,
            Err(e) => {
                tracing::debug!(conn = parent.id, error = %e, "CONNECT upgrade failed");
                return;
            }
        };
        let tls = match acceptor.accept(TokioIo::new(upgraded)).await {
            Ok(s) => s,
            Err(e) => {
                tracing::info!(conn = parent.id, error = %e, "TLS handshake inside tunnel failed");
                return;
            }
        };
        Metrics::inc(&state2.metrics.inbound_tls_handshakes);
        let info = tls_info(tls.get_ref().1);
        if let Some(sni) = &info.sni
            && !sni.eq_ignore_ascii_case(authority.host())
        {
            tracing::warn!(conn = parent.id, sni, tunnel = %authority,
                "SNI does not match CONNECT authority; closing");
            return;
        }
        tracing::info!(
            target: "quic_bridge::inbound",
            conn = parent.id, tunnel = %authority,
            alpn = info.alpn.as_deref().unwrap_or("-"),
            "TLS established inside CONNECT tunnel"
        );
        let ctx = Arc::new(ConnCtx {
            id: parent.id,
            peer: parent.peer,
            tls: Some(info),
            tunnel: Some(authority),
        });
        inbound::serve(TokioIo::new(tls), ctx, state2).await;
    });

    Ok(ok_response())
}
