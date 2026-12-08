//! TCP accept loop and per-connection protocol sniffing.

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use hyper_util::rt::TokioIo;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;

use super::BridgeState;
use crate::inbound::{self, ConnCtx, TlsInfo};
use crate::metrics::Metrics;

const TLS_HANDSHAKE_RECORD: u8 = 0x16;
const SNIFF_TIMEOUT: Duration = Duration::from_secs(10);

pub async fn accept_loop(
    listener: TcpListener,
    state: Arc<BridgeState>,
    shutdown: impl std::future::Future<Output = ()>,
) {
    let limit = Arc::new(Semaphore::new(state.config.listen.max_connections));
    tokio::pin!(shutdown);
    loop {
        let (stream, peer) = tokio::select! {
            _ = &mut shutdown => {
                tracing::info!("shutting down listener");
                return;
            }
            r = listener.accept() => match r {
                Ok(v) => v,
                Err(e) => {
                    // e.g. EMFILE: back off instead of spinning.
                    tracing::warn!(error = %e, "accept failed");
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    continue;
                }
            },
        };
        let Ok(permit) = limit.clone().try_acquire_owned() else {
            tracing::warn!(%peer, "connection limit reached, dropping connection");
            continue;
        };
        let state = state.clone();
        tokio::spawn(async move {
            handle_tcp(stream, peer, state).await;
            drop(permit);
        });
    }
}

async fn handle_tcp(stream: TcpStream, peer: SocketAddr, state: Arc<BridgeState>) {
    let id = state.next_conn_id.fetch_add(1, Ordering::Relaxed);
    Metrics::inc(&state.metrics.inbound_connections);
    let _ = stream.set_nodelay(true);

    // Peek at the first byte: a TLS ClientHello starts with a handshake
    // record (0x16); anything else is plaintext HTTP/1.x or h2c.
    let mut first = [0u8; 1];
    let is_tls = match tokio::time::timeout(SNIFF_TIMEOUT, stream.peek(&mut first)).await {
        Ok(Ok(1)) => first[0] == TLS_HANDSHAKE_RECORD,
        Ok(Ok(_)) => return, // closed before sending anything
        Ok(Err(e)) => {
            tracing::debug!(conn = id, %peer, error = %e, "peek failed");
            return;
        }
        Err(_) => {
            tracing::debug!(conn = id, %peer, "no data from client, closing");
            return;
        }
    };

    if !is_tls {
        tracing::debug!(conn = id, %peer, transport = "TCP", "plaintext connection");
        let ctx = Arc::new(ConnCtx {
            id,
            peer,
            tls: None,
            tunnel: None,
        });
        inbound::serve(TokioIo::new(stream), ctx, state).await;
        return;
    }

    let Some(acceptor) = state.tls.clone() else {
        tracing::warn!(conn = id, %peer, "TLS connection but no [tls] configured; closing");
        return;
    };
    let started = std::time::Instant::now();
    let tls = match tokio::time::timeout(SNIFF_TIMEOUT, acceptor.accept(stream)).await {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => {
            tracing::info!(conn = id, %peer, error = %e, "inbound TLS handshake failed");
            return;
        }
        Err(_) => {
            tracing::info!(conn = id, %peer, "inbound TLS handshake timed out");
            return;
        }
    };
    Metrics::inc(&state.metrics.inbound_tls_handshakes);
    let info = tls_info(tls.get_ref().1);
    tracing::info!(
        target: "quic_bridge::inbound",
        conn = id, %peer, transport = "TCP+TLS",
        sni = info.sni.as_deref().unwrap_or("-"),
        alpn = info.alpn.as_deref().unwrap_or("-"),
        handshake_ms = started.elapsed().as_millis(),
        "inbound TLS connection"
    );
    let ctx = Arc::new(ConnCtx {
        id,
        peer,
        tls: Some(info),
        tunnel: None,
    });
    inbound::serve(TokioIo::new(tls), ctx, state).await;
}

pub(crate) fn tls_info(conn: &rustls::ServerConnection) -> TlsInfo {
    TlsInfo {
        sni: conn.server_name().map(str::to_owned),
        alpn: conn
            .alpn_protocol()
            .map(|p| String::from_utf8_lossy(p).into_owned()),
    }
}
