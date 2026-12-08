//! Client-facing HTTP: HTTP/1.1 and HTTP/2 over plain TCP, TLS, or a TLS
//! session inside a CONNECT tunnel.
//!
//! hyper-util's `auto` server detects the protocol per connection (HTTP/2
//! connection preface vs HTTP/1.x request line), which covers both ALPN
//! results and h2c prior knowledge with one code path, so there are no
//! separate `http1.rs`/`http2.rs` modules.

pub mod tls;

use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::Arc;

use http::uri::Authority;
use hyper::Request;
use hyper::body::Incoming;
use hyper::rt::{Read, Write};
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioTimer};
use hyper_util::server::conn::auto;

use crate::proxy::BridgeState;

/// Facts about one inbound connection, shared by its requests.
#[derive(Debug)]
pub struct ConnCtx {
    pub id: u64,
    pub peer: SocketAddr,
    /// SNI and ALPN when the connection (or tunnel) is TLS.
    pub tls: Option<TlsInfo>,
    /// CONNECT target when serving inside a tunnel.
    pub tunnel: Option<Authority>,
}

#[derive(Debug, Clone)]
pub struct TlsInfo {
    pub sni: Option<String>,
    pub alpn: Option<String>,
}

/// Serve HTTP/1.1 or HTTP/2 on `io` until the client closes it.
pub async fn serve<I>(io: I, ctx: Arc<ConnCtx>, state: Arc<BridgeState>)
where
    I: Read + Write + Unpin + Send + 'static,
{
    let limits = &state.config.limits;
    let mut builder = auto::Builder::new(TokioExecutor::new());
    builder
        .http1()
        .timer(TokioTimer::new())
        .header_read_timeout(std::time::Duration::from_secs(30))
        .max_buf_size(limits.max_header_bytes.max(8192));
    builder
        .http2()
        .timer(TokioTimer::new())
        .max_concurrent_streams(limits.h2_max_concurrent_streams)
        .keep_alive_interval(Some(std::time::Duration::from_secs(30)));

    let svc_state = state.clone();
    let svc_ctx = ctx.clone();
    let service = service_fn(move |req: Request<Incoming>| {
        let state = svc_state.clone();
        let ctx = svc_ctx.clone();
        async move { Ok::<_, Infallible>(crate::bridge::handle(state, ctx, req).await) }
    });

    if let Err(e) = builder.serve_connection_with_upgrades(io, service).await {
        tracing::debug!(conn = ctx.id, peer = %ctx.peer, error = %e, "inbound connection ended with error");
    }
}
