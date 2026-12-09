//! HTTP-semantic translation between the inbound side (HTTP/1.1, HTTP/2)
//! and the outbound side (HTTP/3). Only decoded messages cross this layer:
//! no HTTP/2 frames are ever written to QUIC streams.

pub mod body;
pub mod headers;
pub mod request;
pub mod response;

use std::sync::Arc;
use std::time::Instant;

use http::header::{CONTENT_TYPE, HeaderValue};
use http::{Method, Request, Response, Version};
use hyper::body::Incoming;

use crate::error::BridgeError;
use crate::inbound::ConnCtx;
use crate::metrics::{Metrics, RequestDiag, RequestTracker};
use crate::outbound::UpstreamTarget;
use crate::proxy::{BridgeState, connect};
use body::BridgeBody;

pub const METRICS_PATH: &str = "/__bridge/metrics";

fn version_str(v: Version) -> &'static str {
    match v {
        Version::HTTP_09 => "HTTP/0.9",
        Version::HTTP_10 => "HTTP/1.0",
        Version::HTTP_11 => "HTTP/1.1",
        Version::HTTP_2 => "HTTP/2",
        Version::HTTP_3 => "HTTP/3",
        _ => "HTTP/?",
    }
}

/// Entry point for every inbound request.
pub async fn handle(
    state: Arc<BridgeState>,
    ctx: Arc<ConnCtx>,
    req: Request<Incoming>,
) -> Response<BridgeBody> {
    if req.method() == Method::CONNECT {
        return connect::handle_connect(state, ctx, req).await;
    }
    if is_local_metrics_request(&state, &ctx, &req) {
        let mut resp = Response::new(body::full(state.snapshot().render()));
        resp.headers_mut().insert(
            CONTENT_TYPE,
            HeaderValue::from_static("text/plain; version=0.0.4"),
        );
        return resp;
    }

    let tracker = Arc::new(RequestTracker::new(
        state.metrics.clone(),
        RequestDiag {
            inbound_conn: ctx.id,
            inbound_protocol: version_str(req.version()),
            inbound_alpn: ctx.tls.as_ref().and_then(|t| t.alpn.clone()),
            method: req.method().to_string(),
            host: host_for_log(&req, &ctx),
            path: req.uri().path().to_owned(),
            started: Instant::now(),
        },
    ));

    match forward(&state, &ctx, req, tracker.clone()).await {
        Ok(resp) => resp,
        Err(e) => {
            if matches!(e, BridgeError::NotAllowed(_)) {
                Metrics::inc(&state.metrics.requests_rejected);
            }
            tracker.set_status(e.status().as_u16());
            tracker.set_error(e.to_string());
            response::error_response(&e)
        }
    }
}

async fn forward(
    state: &BridgeState,
    ctx: &ConnCtx,
    req: Request<Incoming>,
    tracker: Arc<RequestTracker>,
) -> Result<Response<BridgeBody>, BridgeError> {
    let (parts, body) = req.into_parts();
    let target = request::resolve_target(&state.config, &parts, ctx.tunnel.as_ref())?;
    let out_req = request::build_h3_request(&parts, &target)?;
    let upstream = UpstreamTarget {
        dial: target.route.dial_target(&target.host, target.port),
        server_name: target.route.tls_server_name(&target.host).to_owned(),
    };
    let mode = state.config.mode_for(&target.route);
    state
        .outbound
        .send(mode, &upstream, out_req, body, tracker)
        .await
}

/// Metrics are served only to plaintext, non-proxied requests addressed to
/// the bridge itself (`Host: 127.0.0.1:<port>` or `localhost:<port>`).
fn is_local_metrics_request(state: &BridgeState, ctx: &ConnCtx, req: &Request<Incoming>) -> bool {
    if ctx.tls.is_some() || ctx.tunnel.is_some() || req.uri().path() != METRICS_PATH {
        return false;
    }
    if req.uri().authority().is_some() {
        return false;
    }
    let Some(host) = req
        .headers()
        .get(http::header::HOST)
        .and_then(|h| h.to_str().ok())
    else {
        return false;
    };
    let port = state.local_addr.port();
    host == format!("127.0.0.1:{port}") || host == format!("localhost:{port}")
}

fn host_for_log(req: &Request<Incoming>, ctx: &ConnCtx) -> String {
    if let Some(t) = &ctx.tunnel {
        return t.host().to_owned();
    }
    req.uri()
        .host()
        .map(str::to_owned)
        .or_else(|| {
            req.headers()
                .get(http::header::HOST)
                .and_then(|h| h.to_str().ok())
                .map(str::to_owned)
        })
        .unwrap_or_else(|| "-".into())
}
