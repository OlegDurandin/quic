//! Minimal HTTP/3-only test origin (`quic-bridge origin`).
//!
//! Endpoints:
//! * `GET /`              — short text greeting
//! * `ANY /echo`          — streams the request body back
//! * `GET /large?bytes=N` — streams N bytes in 16 KiB chunks
//! * `GET /delay?ms=N`    — responds after N ms
//! * `GET /headers`       — lists the received method, URI and header names
//! * `GET /status/NNN`    — responds with status NNN

use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use anyhow::Context;
use bytes::{Buf, Bytes};
use http::{Request, Response, StatusCode};
use quinn::crypto::rustls::QuicServerConfig;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};

type ServerStream = h3::server::RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>;

const CHUNK: usize = 16 * 1024;
const MAX_LARGE: u64 = 1 << 30;

#[derive(Debug, Default)]
pub struct OriginStats {
    pub connections: AtomicU64,
    pub requests: AtomicU64,
    /// Responses that ended with a stream error (e.g. the client sent
    /// STOP_SENDING because it cancelled the request).
    pub aborted_responses: AtomicU64,
}

pub struct OriginServer {
    endpoint: quinn::Endpoint,
    stats: Arc<OriginStats>,
}

impl OriginServer {
    /// Bind a UDP socket and prepare the QUIC server (TLS 1.3, ALPN h3).
    pub fn bind(addr: SocketAddr, cert: &Path, key: &Path) -> anyhow::Result<Self> {
        let certs = CertificateDer::pem_file_iter(cert)
            .with_context(|| format!("reading {}", cert.display()))?
            .collect::<Result<Vec<_>, _>>()?;
        let key = PrivateKeyDer::from_pem_file(key)
            .with_context(|| format!("reading {}", key.display()))?;
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let mut tls = rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])?
            .with_no_client_auth()
            .with_single_cert(certs, key)?;
        tls.alpn_protocols = vec![b"h3".to_vec()];
        let mut server_config =
            quinn::ServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(tls)?));
        let mut transport = quinn::TransportConfig::default();
        transport.max_concurrent_bidi_streams(256u32.into());
        server_config.transport_config(Arc::new(transport));
        let endpoint = quinn::Endpoint::server(server_config, addr)
            .with_context(|| format!("binding UDP {addr}"))?;
        Ok(Self {
            endpoint,
            stats: Arc::default(),
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.endpoint.local_addr().expect("bound endpoint")
    }

    pub fn stats(&self) -> Arc<OriginStats> {
        self.stats.clone()
    }

    /// Serve until the endpoint is closed or the task is dropped.
    pub async fn run(self) {
        tracing::info!(listen = %self.local_addr(), "HTTP/3 test origin listening (UDP)");
        while let Some(incoming) = self.endpoint.accept().await {
            let stats = self.stats.clone();
            tokio::spawn(async move {
                let conn = match incoming.await {
                    Ok(c) => c,
                    Err(e) => {
                        tracing::info!(error = %e, "origin: QUIC handshake failed");
                        return;
                    }
                };
                stats.connections.fetch_add(1, Ordering::Relaxed);
                tracing::info!(remote = %conn.remote_address(), "origin: QUIC connection accepted");
                if let Err(e) = serve_connection(conn, stats).await {
                    tracing::debug!(error = %e, "origin: connection ended");
                }
            });
        }
    }
}

async fn serve_connection(conn: quinn::Connection, stats: Arc<OriginStats>) -> anyhow::Result<()> {
    let mut h3_conn: h3::server::Connection<h3_quinn::Connection, Bytes> =
        h3::server::Connection::new(h3_quinn::Connection::new(conn)).await?;
    loop {
        match h3_conn.accept().await {
            Ok(Some(resolver)) => {
                stats.requests.fetch_add(1, Ordering::Relaxed);
                let stats = stats.clone();
                tokio::spawn(async move {
                    match resolver.resolve_request().await {
                        Ok((req, stream)) => {
                            if let Err(e) = handle(req, stream).await {
                                stats.aborted_responses.fetch_add(1, Ordering::Relaxed);
                                tracing::debug!(error = %e, "origin: request failed");
                            }
                        }
                        Err(e) => tracing::debug!(error = %e, "origin: bad request"),
                    }
                });
            }
            Ok(None) => return Ok(()),
            Err(e) if e.is_h3_no_error() => return Ok(()),
            Err(e) => return Err(e.into()),
        }
    }
}

fn query_u64(req: &Request<()>, key: &str) -> Option<u64> {
    req.uri().query()?.split('&').find_map(|kv| {
        let (k, v) = kv.split_once('=')?;
        (k == key).then(|| v.parse().ok()).flatten()
    })
}

fn head(status: StatusCode, ctype: &str) -> Response<()> {
    Response::builder()
        .status(status)
        .header("content-type", ctype)
        .header("x-origin-protocol", "HTTP/3")
        .body(())
        .expect("static response")
}

async fn handle(req: Request<()>, mut stream: ServerStream) -> anyhow::Result<()> {
    let path = req.uri().path().to_owned();
    match path.as_str() {
        "/" => {
            stream
                .send_response(head(StatusCode::OK, "text/plain"))
                .await?;
            stream
                .send_data(Bytes::from_static(b"hello from h3 origin\n"))
                .await?;
        }
        "/echo" => {
            let mut resp = head(StatusCode::OK, "application/octet-stream");
            resp.headers_mut()
                .insert("x-echo-method", req.method().as_str().parse()?);
            stream.send_response(resp).await?;
            while let Some(mut chunk) = stream.recv_data().await? {
                let data = chunk.copy_to_bytes(chunk.remaining());
                stream.send_data(data).await?;
            }
        }
        "/large" => {
            let total = query_u64(&req, "bytes").unwrap_or(1 << 20).min(MAX_LARGE);
            let mut resp = head(StatusCode::OK, "application/octet-stream");
            resp.headers_mut()
                .insert("content-length", total.to_string().parse()?);
            stream.send_response(resp).await?;
            let pattern: Bytes = (0..CHUNK)
                .map(|i| (i % 251) as u8)
                .collect::<Vec<_>>()
                .into();
            let mut left = total;
            while left > 0 {
                let n = left.min(CHUNK as u64) as usize;
                stream.send_data(pattern.slice(..n)).await?;
                left -= n as u64;
            }
        }
        "/delay" => {
            let ms = query_u64(&req, "ms").unwrap_or(100).min(60_000);
            tokio::time::sleep(Duration::from_millis(ms)).await;
            stream
                .send_response(head(StatusCode::OK, "text/plain"))
                .await?;
            stream
                .send_data(Bytes::from(format!("delayed {ms} ms\n")))
                .await?;
        }
        "/headers" => {
            let mut out = format!("method: {}\nuri: {}\n", req.method(), req.uri());
            for (name, value) in req.headers() {
                out.push_str(&format!(
                    "{}: {}\n",
                    name,
                    value.to_str().unwrap_or("<binary>")
                ));
            }
            stream
                .send_response(head(StatusCode::OK, "text/plain"))
                .await?;
            stream.send_data(Bytes::from(out)).await?;
        }
        p if p.starts_with("/status/") => {
            let code: u16 = p["/status/".len()..].parse().unwrap_or(500);
            let status = StatusCode::from_u16(code).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
            stream.send_response(head(status, "text/plain")).await?;
            stream
                .send_data(Bytes::from(format!("status {code}\n")))
                .await?;
        }
        _ => {
            stream
                .send_response(head(StatusCode::NOT_FOUND, "text/plain"))
                .await?;
            stream.send_data(Bytes::from_static(b"not found\n")).await?;
        }
    }
    stream.finish().await?;
    Ok(())
}
