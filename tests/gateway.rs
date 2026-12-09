//! End-to-end tests for `http3_gateway` mode:
//! client CONNECT → bridge ══QUIC/HTTP3 CONNECT══ gateway ──TCP──▶ destination.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, AtomicUsize, Ordering};
use std::sync::{Arc, Once};
use std::time::Duration;

use bytes::Bytes;
use http::{Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use quic_bridge::certs::{self, GeneratedPki};
use quic_bridge::gateway::{GatewayOptions, GatewayServer, GatewayStats};
use quic_bridge::proxy::BridgeState;
use quic_bridge::{Bridge, Config};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const TOKEN: &str = "test-gateway-token-0123456789";
const GOOD_ENV: &str = "QB_TEST_GATEWAY_TOKEN_GOOD";
const BAD_ENV: &str = "QB_TEST_GATEWAY_TOKEN_BAD";

fn init() {
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        // SAFETY: runs once, before any test in this binary reads the
        // environment (every test calls init() first and blocks on ONCE).
        unsafe {
            std::env::set_var(GOOD_ENV, TOKEN);
            std::env::set_var(BAD_ENV, "wrong-token-wrong-token");
        }
        quic_bridge::install_crypto_provider();
        let _ = tracing_subscriber::fmt()
            .with_env_filter(
                tracing_subscriber::EnvFilter::try_from_default_env()
                    .unwrap_or_else(|_| "warn".into()),
            )
            .with_test_writer()
            .try_init();
    });
}

fn temp_dir() -> PathBuf {
    static N: AtomicU32 = AtomicU32::new(0);
    let dir = std::env::temp_dir().join(format!(
        "quic-bridge-gw-test-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = std::fs::remove_dir_all(&dir);
    dir
}

/// TCP echo server; counts accepted connections.
async fn echo_server() -> (u16, Arc<AtomicUsize>) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    let accepted = Arc::new(AtomicUsize::new(0));
    let acc = accepted.clone();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            acc.fetch_add(1, Ordering::Relaxed);
            tokio::spawn(async move {
                let (mut r, mut w) = s.split();
                let _ = tokio::io::copy(&mut r, &mut w).await;
            });
        }
    });
    (port, accepted)
}

/// HTTPS (HTTP/1.1 over TLS) server using the origin certificate (SAN localhost).
async fn https_server(pki: &GeneratedPki) -> u16 {
    let certs: Vec<_> = CertificateDer::pem_file_iter(&pki.origin_cert)
        .unwrap()
        .map(|c| c.unwrap())
        .collect();
    let key = PrivateKeyDer::from_pem_file(&pki.origin_key).unwrap();
    let mut cfg = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(certs, key)
    .unwrap();
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(cfg));
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((s, _)) = l.accept().await {
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(s).await else {
                    return;
                };
                let svc = service_fn(|req: Request<Incoming>| async move {
                    let body = format!("hello over tunnel: {} {}", req.method(), req.uri().path());
                    Ok::<_, std::convert::Infallible>(Response::new(Full::new(Bytes::from(body))))
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(tls), svc)
                    .await;
            });
        }
    });
    port
}

fn start_gateway(
    pki: &GeneratedPki,
    ports: Vec<u16>,
    allow_private: bool,
) -> (SocketAddr, Arc<GatewayStats>) {
    let gw = GatewayServer::bind(GatewayOptions {
        listen: "127.0.0.1:0".parse().unwrap(),
        cert: pki.origin_cert.clone(),
        key: pki.origin_key.clone(),
        token: TOKEN.into(),
        allow_ports: ports,
        allow_hosts: vec!["localhost".into()],
        allow_private,
        max_tunnels: 64,
        idle_timeout: Duration::from_secs(30),
    })
    .unwrap();
    let addr = gw.local_addr();
    let stats = gw.stats();
    tokio::spawn(gw.run());
    (addr, stats)
}

async fn start_bridge(
    pki: &GeneratedPki,
    gateway: &str,
    ports: &[u16],
    token_env: &str,
) -> (SocketAddr, Arc<BridgeState>) {
    start_bridge_with(pki, gateway, ports, token_env, "").await
}

async fn start_bridge_with(
    pki: &GeneratedPki,
    gateway: &str,
    ports: &[u16],
    token_env: &str,
    extra: &str,
) -> (SocketAddr, Arc<BridgeState>) {
    let ports = ports
        .iter()
        .map(|p| p.to_string())
        .collect::<Vec<_>>()
        .join(", ");
    let toml = format!(
        r#"
        [listen]
        addr = "127.0.0.1:0"
        [outbound]
        use_webpki_roots = false
        extra_ca = ["{ca}"]
        connect_timeout_ms = 1500
        [outbound.gateway]
        addr = "{gateway}"
        server_name = "localhost"
        token_env = "{token_env}"
        {extra}
        [[route]]
        domain = "localhost"
        mode = "http3_gateway"
        connect_ports = [{ports}]
        "#,
        ca = pki.ca_cert.display(),
    );
    let cfg: Config = toml::from_str(&toml).unwrap();
    let bridge = Bridge::bind(cfg).await.unwrap();
    let addr = bridge.local_addr();
    let state = bridge.state();
    tokio::spawn(bridge.run(std::future::pending()));
    (addr, state)
}

/// Send `CONNECT authority` and return the stream plus the response head.
async fn connect(bridge: SocketAddr, authority: &str) -> (TcpStream, String) {
    let mut tcp = TcpStream::connect(bridge).await.unwrap();
    tcp.write_all(format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n").as_bytes())
        .await
        .unwrap();
    let mut head = Vec::new();
    let mut b = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        if tcp.read(&mut b).await.unwrap() == 0 {
            break;
        }
        head.push(b[0]);
    }
    (tcp, String::from_utf8_lossy(&head).into_owned())
}

#[tokio::test]
async fn tunnel_relays_bytes_over_quic_gateway() {
    init();
    let pki = certs::generate(&temp_dir(), &["test.local".into()]).unwrap();
    let (echo_port, accepted) = echo_server().await;
    let (gw_addr, gw_stats) = start_gateway(&pki, vec![echo_port], true);
    let (bridge, state) = start_bridge(&pki, &gw_addr.to_string(), &[echo_port], GOOD_ENV).await;

    let (tcp, head) = connect(bridge, &format!("localhost:{echo_port}")).await;
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");

    let payload: Vec<u8> = (0..2 * 1024 * 1024 + 7).map(|i| (i % 253) as u8).collect();
    let (mut r, mut w) = tcp.into_split();
    let to_send = payload.clone();
    let writer = tokio::spawn(async move {
        w.write_all(&to_send).await.unwrap();
        w.shutdown().await.unwrap();
    });
    let mut echoed = Vec::new();
    r.read_to_end(&mut echoed).await.unwrap();
    writer.await.unwrap();
    assert_eq!(echoed.len(), payload.len());
    assert!(echoed == payload, "echo mismatch");

    assert_eq!(accepted.load(Ordering::Relaxed), 1);
    assert_eq!(gw_stats.tunnels_opened.load(Ordering::Relaxed), 1);
    let snap = state.snapshot();
    assert_eq!(snap.quic_connections_opened, 1);
    assert!(snap.udp_tx_bytes > payload.len() as u64, "{snap:?}");
}

#[tokio::test]
async fn https_is_end_to_end_and_tunnels_share_one_quic_connection() {
    init();
    let pki = certs::generate(&temp_dir(), &["test.local".into()]).unwrap();
    let https_port = https_server(&pki).await;
    let (gw_addr, gw_stats) = start_gateway(&pki, vec![https_port], true);
    let (bridge, state) = start_bridge(&pki, &gw_addr.to_string(), &[https_port], GOOD_ENV).await;

    let mut roots = rustls::RootCertStore::empty();
    for c in CertificateDer::pem_file_iter(&pki.ca_cert).unwrap() {
        roots.add(c.unwrap()).unwrap();
    }
    let mut ccfg = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_root_certificates(roots)
    .with_no_client_auth();
    ccfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    let connector = tokio_rustls::TlsConnector::from(Arc::new(ccfg));

    let mut tasks = Vec::new();
    for i in 0..5 {
        let connector = connector.clone();
        tasks.push(tokio::spawn(async move {
            let (tcp, head) = connect(bridge, &format!("localhost:{https_port}")).await;
            assert!(head.starts_with("HTTP/1.1 200"), "{head}");
            // TLS handshake with the destination itself: the certificate is
            // the destination's, not the bridge's.
            let tls = connector
                .connect(ServerName::try_from("localhost").unwrap(), tcp)
                .await
                .unwrap();
            let (mut sr, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls))
                .await
                .unwrap();
            tokio::spawn(conn);
            let resp = sr
                .send_request(
                    Request::get(format!("/n{i}"))
                        .header("host", "localhost")
                        .body(Full::new(Bytes::new()))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::OK);
            resp.into_body().collect().await.unwrap().to_bytes()
        }));
    }
    for (i, t) in tasks.into_iter().enumerate() {
        assert_eq!(t.await.unwrap(), format!("hello over tunnel: GET /n{i}"));
    }
    let snap = state.snapshot();
    assert_eq!(snap.quic_connections_opened, 1, "{snap:?}");
    assert_eq!(snap.connect_tunnels, 5);
    assert_eq!(gw_stats.tunnels_opened.load(Ordering::Relaxed), 5);
}

#[tokio::test]
async fn wrong_token_is_refused_by_gateway() {
    init();
    let pki = certs::generate(&temp_dir(), &["test.local".into()]).unwrap();
    let (echo_port, accepted) = echo_server().await;
    let (gw_addr, gw_stats) = start_gateway(&pki, vec![echo_port], true);
    let (bridge, _) = start_bridge(&pki, &gw_addr.to_string(), &[echo_port], BAD_ENV).await;

    let (_tcp, head) = connect(bridge, &format!("localhost:{echo_port}")).await;
    assert!(head.starts_with("HTTP/1.1 502"), "{head}");
    assert!(head.contains("x-bridge-error: gateway-refused"), "{head}");
    assert_eq!(gw_stats.tunnels_refused.load(Ordering::Relaxed), 1);
    assert_eq!(accepted.load(Ordering::Relaxed), 0);
}

#[tokio::test]
async fn private_destinations_are_refused_by_default() {
    init();
    let pki = certs::generate(&temp_dir(), &["test.local".into()]).unwrap();
    let (echo_port, accepted) = echo_server().await;
    let (gw_addr, _) = start_gateway(&pki, vec![echo_port], false);
    let (bridge, _) = start_bridge(&pki, &gw_addr.to_string(), &[echo_port], GOOD_ENV).await;

    let (mut tcp, head) = connect(bridge, &format!("localhost:{echo_port}")).await;
    assert!(head.starts_with("HTTP/1.1 502"), "{head}");
    let mut buf = vec![0u8; 4096];
    let n = tokio::time::timeout(Duration::from_secs(2), tcp.read(&mut buf))
        .await
        .unwrap()
        .unwrap();
    let body = String::from_utf8_lossy(&buf[..n]);
    assert!(body.contains("destination-not-public"), "{body}");
    assert_eq!(accepted.load(Ordering::Relaxed), 0);
}

#[tokio::test]
async fn disallowed_port_is_refused_by_bridge() {
    init();
    let pki = certs::generate(&temp_dir(), &["test.local".into()]).unwrap();
    let (echo_port, _) = echo_server().await;
    let (gw_addr, _) = start_gateway(&pki, vec![echo_port], true);
    let (bridge, state) = start_bridge(&pki, &gw_addr.to_string(), &[echo_port], GOOD_ENV).await;
    let (_tcp, head) = connect(bridge, "localhost:22").await;
    assert!(head.starts_with("HTTP/1.1 403"), "{head}");
    assert_eq!(state.snapshot().quic_connections_opened, 0);
}

#[tokio::test]
async fn unreachable_gateway_gives_diagnostic_without_tcp_fallback() {
    init();
    let pki = certs::generate(&temp_dir(), &["test.local".into()]).unwrap();
    let (echo_port, accepted) = echo_server().await;
    // Nothing listens on this UDP port.
    let dead = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let dead_addr = dead.local_addr().unwrap();
    drop(dead);
    let (bridge, _) = start_bridge(&pki, &dead_addr.to_string(), &[echo_port], GOOD_ENV).await;

    let (_tcp, head) = connect(bridge, &format!("localhost:{echo_port}")).await;
    assert!(head.starts_with("HTTP/1.1 502"), "{head}");
    assert!(
        head.contains("x-bridge-error: quic-connect-failed"),
        "{head}"
    );
    assert_eq!(
        accepted.load(Ordering::Relaxed),
        0,
        "bridge must not reach the destination over TCP"
    );
}

#[tokio::test]
async fn plain_http_on_gateway_route_is_not_supported() {
    init();
    let pki = certs::generate(&temp_dir(), &["test.local".into()]).unwrap();
    let (echo_port, _) = echo_server().await;
    let (gw_addr, _) = start_gateway(&pki, vec![echo_port], true);
    let (bridge, _) = start_bridge(&pki, &gw_addr.to_string(), &[echo_port], GOOD_ENV).await;
    let mut tcp = TcpStream::connect(bridge).await.unwrap();
    tcp.write_all(
        b"GET http://localhost/ HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    )
    .await
    .unwrap();
    let mut resp = String::new();
    tcp.read_to_string(&mut resp).await.unwrap();
    assert!(resp.starts_with("HTTP/1.1 501"), "{resp}");
}

/// Destination that closes its sending side at once and then reads until EOF.
/// Reports how many bytes it received and when it saw EOF.
async fn upload_sink() -> (
    u16,
    tokio::sync::oneshot::Receiver<(usize, std::time::Instant)>,
) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    let (tx, rx) = tokio::sync::oneshot::channel();
    tokio::spawn(async move {
        let (mut s, _) = l.accept().await.unwrap();
        s.shutdown().await.unwrap();
        let mut got = Vec::new();
        let _ = s.read_to_end(&mut got).await;
        let _ = tx.send((got.len(), std::time::Instant::now()));
    });
    (port, rx)
}

const SHORT_IDLE: &str = "[limits]\n        tunnel_idle_timeout_ms = 300";

#[tokio::test]
async fn active_upload_survives_after_server_finished_sending() {
    init();
    let pki = certs::generate(&temp_dir(), &["test.local".into()]).unwrap();
    let (port, done) = upload_sink().await;
    let (gw_addr, _) = start_gateway(&pki, vec![port], true);
    let (bridge, _) =
        start_bridge_with(&pki, &gw_addr.to_string(), &[port], GOOD_ENV, SHORT_IDLE).await;

    let (tcp, head) = connect(bridge, &format!("localhost:{port}")).await;
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    let (mut r, mut w) = tcp.into_split();
    // The server has finished sending: the client sees EOF first.
    let mut buf = [0u8; 16];
    let n = tokio::time::timeout(Duration::from_secs(2), r.read(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(n, 0);

    // Upload for ~2 s, far longer than the 300 ms idle timeout, but never
    // idle for that long.
    let chunk = vec![7u8; 1024];
    for _ in 0..20 {
        w.write_all(&chunk).await.unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    w.shutdown().await.unwrap();
    let (received, _) = tokio::time::timeout(Duration::from_secs(5), done)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(received, 20 * 1024, "upload was cut");
}

#[tokio::test]
async fn idle_half_closed_tunnel_is_closed() {
    init();
    let pki = certs::generate(&temp_dir(), &["test.local".into()]).unwrap();
    let (port, done) = upload_sink().await;
    let (gw_addr, _) = start_gateway(&pki, vec![port], true);
    let (bridge, _) =
        start_bridge_with(&pki, &gw_addr.to_string(), &[port], GOOD_ENV, SHORT_IDLE).await;

    let (mut tcp, head) = connect(bridge, &format!("localhost:{port}")).await;
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    tcp.write_all(b"partial").await.unwrap();
    let started = std::time::Instant::now();
    // The client keeps the connection open but sends nothing more: the
    // bridge closes its side and the destination sees EOF.
    let (received, at) = tokio::time::timeout(Duration::from_secs(5), done)
        .await
        .expect("idle tunnel was never closed")
        .unwrap();
    assert_eq!(received, 7);
    assert!(at - started < Duration::from_secs(2), "{:?}", at - started);
    drop(tcp);
}
