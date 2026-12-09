//! Authorized HTTP/3 CONNECT gateway (`quic-bridge gateway`).
//!
//! Accepts HTTP/3 `CONNECT host:port` requests over QUIC, authenticates them
//! with a bearer token, opens a TCP connection to the destination and relays
//! bytes in HTTP/3 DATA frames. This is the component that lets TCP-only
//! origins be reached while the client side of the path carries only QUIC.
//!
//! It is not an open proxy:
//! * a token is mandatory (compared in constant time, never logged);
//! * only allowed ports (default 443) and, optionally, allowed host patterns;
//! * destinations resolving to loopback/private/link-local addresses are
//!   refused unless explicitly allowed (SSRF protection).
//!
//! Note: h3 0.0.8 always sends `:scheme`/`:path` with CONNECT; this gateway
//! ignores them and uses only `:authority`.

use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use anyhow::{Context, bail};
use bytes::{Buf, Bytes, BytesMut};
use h3::error::Code;
use http::{Method, Request, Response, StatusCode};
use quinn::crypto::rustls::QuicServerConfig;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::Semaphore;

type ServerStream = h3::server::RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>;
type ServerSend = h3::server::RequestStream<h3_quinn::SendStream<Bytes>, Bytes>;
type ServerRecv = h3::server::RequestStream<h3_quinn::RecvStream, Bytes>;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const READ_CHUNK: usize = 32 * 1024;

#[derive(Debug, Clone)]
pub struct GatewayOptions {
    pub listen: SocketAddr,
    pub cert: std::path::PathBuf,
    pub key: std::path::PathBuf,
    /// Required bearer token.
    pub token: String,
    pub allow_ports: Vec<u16>,
    /// Host patterns (`example.com`, `*.example.com`); empty = any host.
    pub allow_hosts: Vec<String>,
    /// Allow destinations on loopback/private networks (testing only).
    pub allow_private: bool,
    pub max_tunnels: usize,
    pub idle_timeout: Duration,
}

#[derive(Debug, Default)]
pub struct GatewayStats {
    pub tunnels_opened: AtomicU64,
    pub tunnels_refused: AtomicU64,
    pub bytes_up: AtomicU64,
    pub bytes_down: AtomicU64,
}

pub struct GatewayServer {
    endpoint: quinn::Endpoint,
    opts: Arc<GatewayOptions>,
    stats: Arc<GatewayStats>,
    limit: Arc<Semaphore>,
}

impl GatewayServer {
    pub fn bind(opts: GatewayOptions) -> anyhow::Result<Self> {
        if opts.token.len() < 16 {
            bail!("gateway token must be at least 16 characters");
        }
        if opts.allow_ports.is_empty() {
            bail!("at least one allowed port is required");
        }
        let endpoint = build_endpoint(opts.listen, &opts.cert, &opts.key, opts.idle_timeout)?;
        Ok(Self {
            endpoint,
            limit: Arc::new(Semaphore::new(opts.max_tunnels)),
            opts: Arc::new(opts),
            stats: Arc::default(),
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.endpoint.local_addr().expect("bound endpoint")
    }

    pub fn stats(&self) -> Arc<GatewayStats> {
        self.stats.clone()
    }

    pub async fn run(self) {
        tracing::info!(
            listen = %self.local_addr(),
            ports = ?self.opts.allow_ports,
            hosts = ?self.opts.allow_hosts,
            allow_private = self.opts.allow_private,
            "HTTP/3 CONNECT gateway listening (UDP)"
        );
        while let Some(incoming) = self.endpoint.accept().await {
            let opts = self.opts.clone();
            let stats = self.stats.clone();
            let limit = self.limit.clone();
            tokio::spawn(async move {
                let conn = match incoming.await {
                    Ok(c) => c,
                    Err(e) => {
                        tracing::info!(error = %e, "gateway: QUIC handshake failed");
                        return;
                    }
                };
                let remote = conn.remote_address();
                tracing::info!(%remote, "gateway: QUIC connection accepted");
                if let Err(e) = serve_connection(conn, opts, stats, limit).await {
                    tracing::debug!(%remote, error = %e, "gateway: connection ended");
                }
            });
        }
    }
}

fn build_endpoint(
    addr: SocketAddr,
    cert: &Path,
    key: &Path,
    idle: Duration,
) -> anyhow::Result<quinn::Endpoint> {
    let certs = CertificateDer::pem_file_iter(cert)
        .with_context(|| format!("reading {}", cert.display()))?
        .collect::<Result<Vec<_>, _>>()?;
    let key =
        PrivateKeyDer::from_pem_file(key).with_context(|| format!("reading {}", key.display()))?;
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut tls = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_no_client_auth()
        .with_single_cert(certs, key)?;
    tls.alpn_protocols = vec![b"h3".to_vec()];
    let mut server_config =
        quinn::ServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(tls)?));
    let mut transport = quinn::TransportConfig::default();
    transport
        .max_concurrent_bidi_streams(1024u32.into())
        .max_idle_timeout(Some(quinn::IdleTimeout::try_from(idle)?));
    server_config.transport_config(Arc::new(transport));
    quinn::Endpoint::server(server_config, addr).with_context(|| format!("binding UDP {addr}"))
}

async fn serve_connection(
    conn: quinn::Connection,
    opts: Arc<GatewayOptions>,
    stats: Arc<GatewayStats>,
    limit: Arc<Semaphore>,
) -> anyhow::Result<()> {
    let mut h3_conn: h3::server::Connection<h3_quinn::Connection, Bytes> =
        h3::server::Connection::new(h3_quinn::Connection::new(conn)).await?;
    loop {
        match h3_conn.accept().await {
            Ok(Some(resolver)) => {
                let opts = opts.clone();
                let stats = stats.clone();
                let limit = limit.clone();
                tokio::spawn(async move {
                    match resolver.resolve_request().await {
                        Ok((req, stream)) => handle(req, stream, opts, stats, limit).await,
                        Err(e) => tracing::debug!(error = %e, "gateway: bad request"),
                    }
                });
            }
            Ok(None) => return Ok(()),
            Err(e) if e.is_h3_no_error() => return Ok(()),
            Err(e) => return Err(e.into()),
        }
    }
}

/// Refusal with a short machine-readable reason.
struct Refusal(StatusCode, &'static str);

async fn handle(
    req: Request<()>,
    mut stream: ServerStream,
    opts: Arc<GatewayOptions>,
    stats: Arc<GatewayStats>,
    limit: Arc<Semaphore>,
) {
    let started = Instant::now();
    let dest = req
        .uri()
        .authority()
        .map(|a| a.to_string())
        .unwrap_or_default();
    let tcp = match authorize_and_connect(&req, &opts, &limit).await {
        Ok(v) => v,
        Err(Refusal(status, reason)) => {
            stats.tunnels_refused.fetch_add(1, Ordering::Relaxed);
            tracing::info!(target: "quic_bridge::gateway", dest = %dest, status = status.as_u16(),
                reason, "tunnel refused");
            let resp = Response::builder()
                .status(status)
                .header("x-gateway-error", reason)
                .body(())
                .expect("static response");
            let _ = stream.send_response(resp).await;
            let _ = stream.finish().await;
            return;
        }
    };
    let (tcp, _permit, remote) = tcp;
    if stream
        .send_response(Response::builder().status(200).body(()).expect("static"))
        .await
        .is_err()
    {
        return;
    }
    stats.tunnels_opened.fetch_add(1, Ordering::Relaxed);
    let (send, recv) = stream.split();
    let (up, down) = relay(tcp, send, recv, opts.idle_timeout).await;
    stats.bytes_up.fetch_add(up, Ordering::Relaxed);
    stats.bytes_down.fetch_add(down, Ordering::Relaxed);
    tracing::info!(target: "quic_bridge::gateway", dest = %dest, %remote, transport_out = "TCP",
        bytes_up = up, bytes_down = down, duration_ms = started.elapsed().as_millis(),
        "tunnel closed");
}

async fn authorize_and_connect(
    req: &Request<()>,
    opts: &GatewayOptions,
    limit: &Arc<Semaphore>,
) -> Result<(TcpStream, tokio::sync::OwnedSemaphorePermit, SocketAddr), Refusal> {
    if req.method() != Method::CONNECT {
        return Err(Refusal(StatusCode::METHOD_NOT_ALLOWED, "connect-only"));
    }
    let presented = req
        .headers()
        .get(http::header::PROXY_AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .unwrap_or("");
    if !constant_time_eq(presented.as_bytes(), opts.token.as_bytes()) {
        return Err(Refusal(
            StatusCode::PROXY_AUTHENTICATION_REQUIRED,
            "bad-token",
        ));
    }
    let Some(authority) = req.uri().authority() else {
        return Err(Refusal(StatusCode::BAD_REQUEST, "no-authority"));
    };
    let host = authority
        .host()
        .trim_matches(['[', ']'])
        .to_ascii_lowercase();
    let Some(port) = authority.port_u16() else {
        return Err(Refusal(StatusCode::BAD_REQUEST, "no-port"));
    };
    if !opts.allow_ports.contains(&port) {
        return Err(Refusal(StatusCode::FORBIDDEN, "port-not-allowed"));
    }
    if !opts.allow_hosts.is_empty() && !opts.allow_hosts.iter().any(|p| host_matches(p, &host)) {
        return Err(Refusal(StatusCode::FORBIDDEN, "host-not-allowed"));
    }
    let permit = limit
        .clone()
        .try_acquire_owned()
        .map_err(|_| Refusal(StatusCode::SERVICE_UNAVAILABLE, "too-many-tunnels"))?;

    let addrs: Vec<SocketAddr> = tokio::net::lookup_host((host.as_str(), port))
        .await
        .map_err(|_| Refusal(StatusCode::BAD_GATEWAY, "dns-failed"))?
        .collect();
    let allowed: Vec<SocketAddr> = addrs
        .into_iter()
        .filter(|a| opts.allow_private || is_public(a.ip()))
        .collect();
    if allowed.is_empty() {
        return Err(Refusal(StatusCode::FORBIDDEN, "destination-not-public"));
    }
    for addr in allowed {
        match connect_with_retry(addr).await {
            Ok(tcp) => {
                let _ = tcp.set_nodelay(true);
                return Ok((tcp, permit, addr));
            }
            Err(e) => tracing::info!(target: "quic_bridge::gateway", %addr, error = %e,
                "TCP connect failed"),
        }
    }
    Err(Refusal(StatusCode::BAD_GATEWAY, "connect-failed"))
}

/// Transient local resource errors from `connect(2)`. On macOS these show up
/// as ENOMEM/ENOBUFS when a network-filter system extension (antivirus,
/// endpoint security) is overwhelmed by a burst of new connections.
fn is_transient(e: &std::io::Error) -> bool {
    matches!(e.raw_os_error(), Some(12) | Some(55) | Some(105))
        || e.kind() == std::io::ErrorKind::OutOfMemory
}

const CONNECT_RETRIES: u32 = 14;
const RETRY_DELAY_CAP: Duration = Duration::from_millis(500);

/// Concurrent in-flight `connect(2)` calls (handshakes in progress, not open
/// tunnels). Endpoint-security filters on macOS fail bursts with ENOMEM.
static CONNECT_SLOTS: Semaphore = Semaphore::const_new(MAX_CONCURRENT_CONNECTS);
pub const MAX_CONCURRENT_CONNECTS: usize = 4;

async fn connect_with_retry(addr: SocketAddr) -> std::io::Result<TcpStream> {
    let _slot = CONNECT_SLOTS
        .acquire()
        .await
        .expect("semaphore never closed");
    let mut delay = Duration::from_millis(50);
    let mut attempt = 0;
    loop {
        attempt += 1;
        match tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect(addr)).await {
            Ok(Ok(tcp)) => {
                if attempt > 1 {
                    tracing::debug!(%addr, attempt, "gateway: TCP connect succeeded after retry");
                }
                return Ok(tcp);
            }
            Ok(Err(e)) if is_transient(&e) && attempt < CONNECT_RETRIES => {
                tracing::debug!(%addr, attempt, error = %e, "gateway: transient connect error, retrying");
                tokio::time::sleep(delay).await;
                delay = (delay * 2).min(RETRY_DELAY_CAP);
            }
            Ok(Err(e)) => return Err(e),
            Err(_) => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "TCP connect timed out",
                ));
            }
        }
    }
}

/// Relay until both directions close; returns (client→dest, dest→client)
/// bytes. After the client half-closes, the destination may keep sending as
/// long as it makes progress; it is cut off after `idle` without data.
async fn relay(
    tcp: TcpStream,
    mut send: ServerSend,
    mut recv: ServerRecv,
    idle: Duration,
) -> (u64, u64) {
    let (mut rd, mut wr) = tcp.into_split();

    // destination → client (over QUIC)
    let down_progress = Arc::new(AtomicU64::new(0));
    let progress = down_progress.clone();
    let mut down = tokio::spawn(async move {
        let mut total = 0u64;
        let mut buf = BytesMut::with_capacity(READ_CHUNK);
        loop {
            buf.reserve(READ_CHUNK);
            match rd.read_buf(&mut buf).await {
                Ok(0) => {
                    let _ = send.finish().await;
                    return total;
                }
                Ok(n) => {
                    total += n as u64;
                    progress.store(total, Ordering::Relaxed);
                    if send.send_data(buf.split().freeze()).await.is_err() {
                        return total;
                    }
                }
                Err(_) => {
                    send.stop_stream(Code::H3_REQUEST_CANCELLED);
                    return total;
                }
            }
        }
    });

    // client (over QUIC) → destination
    let mut up_total = 0u64;
    let up_ok = loop {
        match recv.recv_data().await {
            Ok(Some(mut data)) => {
                up_total += data.remaining() as u64;
                if wr.write_all_buf(&mut data).await.is_err() {
                    drop(data);
                    recv.stop_sending(Code::H3_REQUEST_CANCELLED);
                    break false;
                }
            }
            Ok(None) => {
                let _ = wr.shutdown().await;
                break true;
            }
            Err(_) => {
                let _ = wr.shutdown().await;
                break false;
            }
        }
    };

    let down_total = if up_ok {
        // Client half-closed: let the destination finish its response, as
        // long as it keeps sending.
        match crate::outbound::tunnel::wait_while_active(&mut down, &down_progress, idle).await {
            Some(res) => res.unwrap_or(0),
            None => {
                tracing::debug!(target: "quic_bridge::gateway",
                    "destination idle after client half-close; closing tunnel");
                down_progress.load(Ordering::Relaxed)
            }
        }
    } else {
        down.abort();
        0
    };
    (up_total, down_total)
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

fn host_matches(pattern: &str, host: &str) -> bool {
    match pattern.strip_prefix("*.") {
        Some(suffix) => {
            host.eq_ignore_ascii_case(suffix)
                || host
                    .to_ascii_lowercase()
                    .ends_with(&format!(".{}", suffix.to_ascii_lowercase()))
        }
        None => host.eq_ignore_ascii_case(pattern),
    }
}

/// True for globally routable unicast addresses.
pub fn is_public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            !(v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || v4.is_multicast()
                || v4.is_documentation()
                || o[0] == 0
                || (o[0] == 100 && (o[1] & 0xc0) == 64) // 100.64/10 CGNAT
                || (o[0] == 198 && (o[1] & 0xfe) == 18) // 198.18/15 benchmarking
                || o[0] >= 240)
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_public(IpAddr::V4(v4));
            }
            let seg = v6.segments();
            !(v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (seg[0] & 0xfe00) == 0xfc00 // unique local
                || (seg[0] & 0xffc0) == 0xfe80 // link local
                || (seg[0] == 0x2001 && seg[1] == 0x0db8)) // documentation
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn public_address_filter() {
        for ip in [
            "127.0.0.1",
            "10.1.2.3",
            "192.168.1.1",
            "172.16.0.1",
            "169.254.1.1",
            "100.64.0.1",
            "0.0.0.0",
            "::1",
            "fd00::1",
            "fe80::1",
            "::ffff:127.0.0.1",
        ] {
            assert!(!is_public(ip.parse().unwrap()), "{ip}");
        }
        for ip in ["8.8.8.8", "104.18.32.47", "2606:4700::6810:84e5"] {
            assert!(is_public(ip.parse().unwrap()), "{ip}");
        }
    }

    #[test]
    fn host_patterns_and_token() {
        assert!(host_matches("*.chatgpt.com", "chatgpt.com"));
        assert!(host_matches("*.chatgpt.com", "ab.chatgpt.com"));
        assert!(!host_matches("*.chatgpt.com", "evilchatgpt.com"));
        assert!(host_matches("qwen.ai", "QWEN.ai"));
        assert!(constant_time_eq(b"secret-token", b"secret-token"));
        assert!(!constant_time_eq(b"secret-token", b"secret-tokem"));
        assert!(!constant_time_eq(b"short", b"secret-token"));
    }
}
