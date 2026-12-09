//! End-to-end tests: real HTTP/1.1 and HTTP/2 clients → bridge → real
//! HTTP/3 origin over QUIC on loopback.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};

use bytes::Bytes;
use http::{Method, Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper_util::rt::{TokioExecutor, TokioIo};
use quic_bridge::certs::{self, GeneratedPki};
use quic_bridge::origin::{OriginServer, OriginStats};
use quic_bridge::proxy::BridgeState;
use quic_bridge::{Bridge, Config};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const DOMAIN: &str = "test.local";

fn temp_dir(tag: &str) -> PathBuf {
    static N: AtomicU32 = AtomicU32::new(0);
    let dir = std::env::temp_dir().join(format!(
        "quic-bridge-test-{}-{}-{}",
        std::process::id(),
        tag,
        N.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = std::fs::remove_dir_all(&dir);
    dir
}

struct Env {
    bridge_addr: SocketAddr,
    state: Arc<BridgeState>,
    origin_stats: Option<Arc<OriginStats>>,
    pki: GeneratedPki,
}

fn init() {
    quic_bridge::install_crypto_provider();
    let _ = tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "warn".into()),
        )
        .with_test_writer()
        .try_init();
}

fn start_origin(pki: &GeneratedPki) -> (SocketAddr, Arc<OriginStats>) {
    let origin = OriginServer::bind(
        "127.0.0.1:0".parse().unwrap(),
        &pki.origin_cert,
        &pki.origin_key,
    )
    .unwrap();
    let addr = origin.local_addr();
    let stats = origin.stats();
    tokio::spawn(origin.run());
    (addr, stats)
}

async fn start_bridge(
    pki: &GeneratedPki,
    upstream: &str,
    extra: &str,
) -> (SocketAddr, Arc<BridgeState>) {
    let toml = format!(
        r#"
        [listen]
        addr = "127.0.0.1:0"

        [tls]
        cert = '{bc}'
        key = '{bk}'

        [outbound]
        use_webpki_roots = false
        extra_ca = ['{ca}']
        connect_timeout_ms = 1500
        response_timeout_ms = 10000
        {extra}

        [[route]]
        domain = "{DOMAIN}"
        upstream = "{upstream}"
        "#,
        bc = pki.bridge_cert.display(),
        bk = pki.bridge_key.display(),
        ca = pki.ca_cert.display(),
    );
    let cfg: Config = toml::from_str(&toml).unwrap();
    let bridge = Bridge::bind(cfg).await.unwrap();
    let addr = bridge.local_addr();
    let state = bridge.state();
    tokio::spawn(bridge.run(std::future::pending()));
    (addr, state)
}

async fn env() -> Env {
    init();
    let pki = certs::generate(&temp_dir("pki"), &[DOMAIN.to_string()]).unwrap();
    let (origin_addr, stats) = start_origin(&pki);
    let (bridge_addr, state) = start_bridge(&pki, &origin_addr.to_string(), "").await;
    Env {
        bridge_addr,
        state,
        origin_stats: Some(stats),
        pki,
    }
}

// ---------- client helpers ----------

type ReqBody = Full<Bytes>;

async fn h1_plain(addr: SocketAddr) -> hyper::client::conn::http1::SendRequest<ReqBody> {
    let tcp = TcpStream::connect(addr).await.unwrap();
    let (sr, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tcp))
        .await
        .unwrap();
    tokio::spawn(conn);
    sr
}

async fn h2c(addr: SocketAddr) -> hyper::client::conn::http2::SendRequest<ReqBody> {
    let tcp = TcpStream::connect(addr).await.unwrap();
    let (sr, conn) = hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(tcp))
        .await
        .unwrap();
    tokio::spawn(conn);
    sr
}

fn client_tls(pki: &GeneratedPki, alpn: &[u8]) -> tokio_rustls::TlsConnector {
    let mut roots = rustls::RootCertStore::empty();
    for c in CertificateDer::pem_file_iter(&pki.ca_cert).unwrap() {
        roots.add(c.unwrap()).unwrap();
    }
    let mut cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_root_certificates(roots)
    .with_no_client_auth();
    cfg.alpn_protocols = vec![alpn.to_vec()];
    tokio_rustls::TlsConnector::from(Arc::new(cfg))
}

type TlsStream = tokio_rustls::client::TlsStream<TcpStream>;

/// Direct TLS to the bridge listener (SNI test.local).
async fn tls_direct(env: &Env, alpn: &[u8]) -> TlsStream {
    let tcp = TcpStream::connect(env.bridge_addr).await.unwrap();
    let tls = client_tls(&env.pki, alpn)
        .connect(ServerName::try_from(DOMAIN).unwrap(), tcp)
        .await
        .unwrap();
    assert_eq!(tls.get_ref().1.alpn_protocol(), Some(alpn));
    tls
}

/// HTTP/1.1 CONNECT tunnel, then TLS inside it.
async fn tls_via_connect(env: &Env, alpn: &[u8]) -> TlsStream {
    let mut tcp = TcpStream::connect(env.bridge_addr).await.unwrap();
    tcp.write_all(
        format!("CONNECT {DOMAIN}:443 HTTP/1.1\r\nHost: {DOMAIN}:443\r\n\r\n").as_bytes(),
    )
    .await
    .unwrap();
    let mut buf = Vec::new();
    let mut byte = [0u8; 1];
    while !buf.ends_with(b"\r\n\r\n") {
        tcp.read_exact(&mut byte).await.unwrap();
        buf.push(byte[0]);
    }
    let head = String::from_utf8_lossy(&buf);
    assert!(head.starts_with("HTTP/1.1 200"), "CONNECT response: {head}");
    let tls = client_tls(&env.pki, alpn)
        .connect(ServerName::try_from(DOMAIN).unwrap(), tcp)
        .await
        .unwrap();
    assert_eq!(tls.get_ref().1.alpn_protocol(), Some(alpn));
    tls
}

async fn h1_over(io: TlsStream) -> hyper::client::conn::http1::SendRequest<ReqBody> {
    let (sr, conn) = hyper::client::conn::http1::handshake(TokioIo::new(io))
        .await
        .unwrap();
    tokio::spawn(conn);
    sr
}

async fn h2_over(io: TlsStream) -> hyper::client::conn::http2::SendRequest<ReqBody> {
    let (sr, conn) = hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(io))
        .await
        .unwrap();
    tokio::spawn(conn);
    sr
}

fn get(uri: &str) -> Request<ReqBody> {
    Request::get(uri)
        .header("host", DOMAIN)
        .body(Full::new(Bytes::new()))
        .unwrap()
}

fn get_h2(uri: &str) -> Request<ReqBody> {
    Request::get(uri).body(Full::new(Bytes::new())).unwrap()
}

async fn body_bytes(resp: Response<Incoming>) -> Bytes {
    resp.into_body().collect().await.unwrap().to_bytes()
}

fn pattern(n: usize) -> Bytes {
    (0..n).map(|i| (i % 251) as u8).collect::<Vec<_>>().into()
}

// ---------- tests ----------

#[tokio::test]
async fn http1_client_gets_response_from_h3_origin() {
    let env = env().await;
    let mut c = h1_plain(env.bridge_addr).await;
    let resp = c
        .send_request(get(&format!("http://{DOMAIN}/")))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.version(), http::Version::HTTP_11);
    assert_eq!(resp.headers()["x-origin-protocol"], "HTTP/3");
    assert_eq!(body_bytes(resp).await, "hello from h3 origin\n");
}

#[tokio::test]
async fn http2_prior_knowledge_client_gets_response_from_h3_origin() {
    let env = env().await;
    let mut c = h2c(env.bridge_addr).await;
    let resp = c
        .send_request(get_h2(&format!("http://{DOMAIN}/")))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.version(), http::Version::HTTP_2);
    assert_eq!(resp.headers()["x-origin-protocol"], "HTTP/3");
    assert_eq!(body_bytes(resp).await, "hello from h3 origin\n");
}

#[tokio::test]
async fn tls_alpn_http1_and_h2_direct() {
    let env = env().await;
    let mut c1 = h1_over(tls_direct(&env, b"http/1.1").await).await;
    let resp = c1.send_request(get("/")).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(body_bytes(resp).await, "hello from h3 origin\n");

    let mut c2 = h2_over(tls_direct(&env, b"h2").await).await;
    let resp = c2
        .send_request(get_h2(&format!("https://{DOMAIN}/")))
        .await
        .unwrap();
    assert_eq!(resp.version(), http::Version::HTTP_2);
    assert_eq!(body_bytes(resp).await, "hello from h3 origin\n");
}

#[tokio::test]
async fn connect_tunnel_with_h2_and_http1() {
    let env = env().await;
    let mut c = h2_over(tls_via_connect(&env, b"h2").await).await;
    let resp = c
        .send_request(get_h2(&format!("https://{DOMAIN}/")))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(body_bytes(resp).await, "hello from h3 origin\n");

    let mut c = h1_over(tls_via_connect(&env, b"http/1.1").await).await;
    let resp = c.send_request(get("/")).await.unwrap();
    assert_eq!(body_bytes(resp).await, "hello from h3 origin\n");
    assert!(env.state.snapshot().connect_tunnels >= 2);
}

#[tokio::test]
async fn connect_to_non_allowlisted_host_is_refused() {
    let env = env().await;
    let mut tcp = TcpStream::connect(env.bridge_addr).await.unwrap();
    tcp.write_all(b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n")
        .await
        .unwrap();
    let mut buf = vec![0u8; 512];
    let n = tcp.read(&mut buf).await.unwrap();
    let head = String::from_utf8_lossy(&buf[..n]);
    assert!(head.starts_with("HTTP/1.1 403"), "{head}");
    assert!(head.contains("x-bridge-error: not-allowed"), "{head}");

    // Plain absolute-form request for another host: also refused.
    let mut c = h1_plain(env.bridge_addr).await;
    let resp = c
        .send_request(
            Request::get("http://example.com/")
                .header("host", "example.com")
                .body(Full::new(Bytes::new()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    assert_eq!(env.state.snapshot().quic_connections_opened, 0);
}

#[tokio::test]
async fn headers_are_translated_and_hop_by_hop_removed() {
    let env = env().await;
    let mut c = h1_plain(env.bridge_addr).await;
    let req = Request::get(format!("http://{DOMAIN}/headers?q=1"))
        .header("host", DOMAIN)
        .header("connection", "keep-alive, x-hop")
        .header("x-hop", "should-not-pass")
        .header("keep-alive", "timeout=5")
        .header("proxy-authorization", "Basic c2VjcmV0")
        .header("x-custom", "kept")
        .header("accept", "text/plain")
        .body(Full::new(Bytes::new()))
        .unwrap();
    let resp = c.send_request(req).await.unwrap();
    let text = String::from_utf8(body_bytes(resp).await.to_vec()).unwrap();
    assert!(text.contains("method: GET\n"), "{text}");
    assert!(
        text.contains(&format!("uri: https://{DOMAIN}/headers?q=1\n")),
        "{text}"
    );
    assert!(text.contains("x-custom: kept\n"), "{text}");
    assert!(text.contains("accept: text/plain\n"), "{text}");
    for banned in [
        "connection",
        "x-hop",
        "keep-alive",
        "proxy-authorization",
        "host:",
    ] {
        assert!(!text.contains(banned), "{banned} leaked: {text}");
    }
}

#[tokio::test]
async fn post_put_delete_bodies_are_streamed_both_ways() {
    let env = env().await;
    let body = pattern(5 * 1024 * 1024 + 123);

    let mut h1 = h1_plain(env.bridge_addr).await;
    for method in [Method::POST, Method::PUT] {
        let req = Request::builder()
            .method(method.clone())
            .uri(format!("http://{DOMAIN}/echo"))
            .header("host", DOMAIN)
            .body(Full::new(body.clone()))
            .unwrap();
        let resp = h1.send_request(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(resp.headers()["x-echo-method"], method.as_str());
        let got = body_bytes(resp).await;
        assert_eq!(got.len(), body.len());
        assert!(got == body, "{method} echo mismatch");
    }

    let mut h2 = h2c(env.bridge_addr).await;
    let req = Request::builder()
        .method(Method::DELETE)
        .uri(format!("http://{DOMAIN}/echo"))
        .body(Full::new(Bytes::from_static(b"bye")))
        .unwrap();
    let resp = h2.send_request(req).await.unwrap();
    assert_eq!(resp.headers()["x-echo-method"], "DELETE");
    assert_eq!(body_bytes(resp).await, "bye");

    let req = Request::post(format!("http://{DOMAIN}/echo"))
        .body(Full::new(body.clone()))
        .unwrap();
    let resp = h2.send_request(req).await.unwrap();
    assert!(body_bytes(resp).await == body, "h2 POST echo mismatch");
    assert!(env.state.snapshot().request_bytes >= 3 * body.len() as u64);
}

#[tokio::test]
async fn large_response_is_streamed() {
    let env = env().await;
    let size = 32 * 1024 * 1024;
    let mut c = h2c(env.bridge_addr).await;
    let resp = c
        .send_request(get_h2(&format!("http://{DOMAIN}/large?bytes={size}")))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let mut body = resp.into_body();
    let mut total = 0usize;
    while let Some(frame) = body.frame().await {
        if let Ok(d) = frame.unwrap().into_data() {
            total += d.len();
        }
    }
    assert_eq!(total, size);

    let mut c = h1_plain(env.bridge_addr).await;
    let resp = c
        .send_request(get(&format!("http://{DOMAIN}/large?bytes={size}")))
        .await
        .unwrap();
    assert_eq!(resp.headers()["content-length"], size.to_string());
    assert_eq!(body_bytes(resp).await.len(), size);
}

#[tokio::test]
async fn parallel_requests_do_not_block_and_share_one_quic_connection() {
    let env = env().await;
    let c = h2c(env.bridge_addr).await;
    // Warm up so the comparison below measures multiplexing, not handshake.
    let resp = c
        .clone()
        .send_request(get_h2(&format!("http://{DOMAIN}/")))
        .await
        .unwrap();
    body_bytes(resp).await;

    let n = 32;
    let delay_ms = 400;
    let started = Instant::now();
    let mut tasks = Vec::new();
    for _ in 0..n {
        let mut c = c.clone();
        tasks.push(tokio::spawn(async move {
            let resp = c
                .send_request(get_h2(&format!("http://{DOMAIN}/delay?ms={delay_ms}")))
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::OK);
            body_bytes(resp).await
        }));
    }
    // Also a few HTTP/1.1 connections in parallel.
    for _ in 0..4 {
        let addr = env.bridge_addr;
        tasks.push(tokio::spawn(async move {
            let mut c = h1_plain(addr).await;
            let resp = c
                .send_request(get(&format!("http://{DOMAIN}/delay?ms={delay_ms}")))
                .await
                .unwrap();
            body_bytes(resp).await
        }));
    }
    for t in tasks {
        assert_eq!(t.await.unwrap(), format!("delayed {delay_ms} ms\n"));
    }
    let elapsed = started.elapsed();
    // Serialised this would take 36 × 400 ms ≈ 14 s.
    assert!(
        elapsed < Duration::from_millis(delay_ms * 4),
        "parallel requests took {elapsed:?}"
    );
    let snap = env.state.snapshot();
    assert_eq!(snap.quic_connections_opened, 1, "{snap:?}");
    assert!(snap.quic_connections_reused >= n as u64, "{snap:?}");
    let origin = env.origin_stats.as_ref().unwrap();
    assert_eq!(origin.connections.load(Ordering::Relaxed), 1);
    assert_eq!(origin.requests.load(Ordering::Relaxed), (n + 5) as u64);
}

#[tokio::test]
async fn traffic_really_goes_over_udp_quic() {
    let env = env().await;
    let mut c = h1_plain(env.bridge_addr).await;
    let resp = c
        .send_request(get(&format!("http://{DOMAIN}/large?bytes=1048576")))
        .await
        .unwrap();
    assert_eq!(body_bytes(resp).await.len(), 1 << 20);

    let snap = env.state.snapshot();
    assert_eq!(snap.quic_connections_opened, 1);
    // quinn counts bytes in UDP datagrams actually sent/received.
    assert!(snap.udp_rx_bytes > 1 << 20, "{snap:?}");
    assert!(
        snap.udp_tx_bytes > 0 && snap.udp_tx_datagrams > 0,
        "{snap:?}"
    );

    // Metrics endpoint on the bridge itself.
    let mut m = h1_plain(env.bridge_addr).await;
    let resp = m
        .send_request(
            Request::get("/__bridge/metrics")
                .header("host", format!("127.0.0.1:{}", env.bridge_addr.port()))
                .body(Full::new(Bytes::new()))
                .unwrap(),
        )
        .await
        .unwrap();
    let text = String::from_utf8(body_bytes(resp).await.to_vec()).unwrap();
    assert!(
        text.contains("quic_bridge_quic_connections_opened_total 1"),
        "{text}"
    );
    assert!(text.contains("quic_bridge_udp_rx_bytes_total"), "{text}");
}

#[tokio::test]
async fn untrusted_origin_certificate_is_rejected() {
    init();
    let trusted = certs::generate(&temp_dir("trusted"), &[DOMAIN.to_string()]).unwrap();
    let rogue = certs::generate(&temp_dir("rogue"), &[DOMAIN.to_string()]).unwrap();
    // Origin presents a certificate from a CA the bridge does not trust.
    let (origin_addr, origin_stats) = start_origin(&rogue);
    let (bridge_addr, state) = start_bridge(&trusted, &origin_addr.to_string(), "").await;

    let mut c = h1_plain(bridge_addr).await;
    let resp = c
        .send_request(get(&format!("http://{DOMAIN}/")))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_GATEWAY);
    assert_eq!(resp.headers()["x-bridge-error"], "upstream-certificate");
    let text = String::from_utf8(body_bytes(resp).await.to_vec()).unwrap();
    assert!(text.contains("certificate"), "{text}");
    assert_eq!(state.snapshot().quic_connections_opened, 0);
    assert_eq!(origin_stats.requests.load(Ordering::Relaxed), 0);
}

#[tokio::test]
async fn certificate_name_mismatch_is_rejected() {
    init();
    let pki = certs::generate(&temp_dir("pki"), &[DOMAIN.to_string()]).unwrap();
    let (origin_addr, _) = start_origin(&pki);
    // Same CA, but the TLS server name we verify is not in the certificate.
    let toml = format!(
        r#"
        [listen]
        addr = "127.0.0.1:0"
        [outbound]
        use_webpki_roots = false
        extra_ca = ['{ca}']
        connect_timeout_ms = 1500
        [[route]]
        domain = "{DOMAIN}"
        upstream = "{origin_addr}"
        server_name = "wrong.example"
        "#,
        ca = pki.ca_cert.display()
    );
    let bridge = Bridge::bind(toml::from_str(&toml).unwrap()).await.unwrap();
    let addr = bridge.local_addr();
    tokio::spawn(bridge.run(std::future::pending()));
    let mut c = h1_plain(addr).await;
    let resp = c
        .send_request(get(&format!("http://{DOMAIN}/")))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_GATEWAY);
    assert_eq!(resp.headers()["x-bridge-error"], "upstream-certificate");
}

#[tokio::test]
async fn quic_unreachable_gives_diagnostic_and_no_tcp_fallback() {
    init();
    let pki = certs::generate(&temp_dir("pki"), &[DOMAIN.to_string()]).unwrap();
    // A TCP server on the upstream port, with nothing listening on UDP:
    // a bridge that silently fell back to TCP would connect here.
    let tcp_trap = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = tcp_trap.local_addr().unwrap().port();
    let (bridge_addr, state) = start_bridge(&pki, &format!("127.0.0.1:{port}"), "").await;

    let started = Instant::now();
    let mut c = h1_plain(bridge_addr).await;
    let resp = c
        .send_request(get(&format!("http://{DOMAIN}/")))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_GATEWAY);
    assert_eq!(resp.headers()["x-bridge-error"], "quic-connect-failed");
    let text = String::from_utf8(body_bytes(resp).await.to_vec()).unwrap();
    assert!(text.contains("no TCP fallback"), "{text}");
    assert!(started.elapsed() < Duration::from_secs(5));

    let accepted = tokio::time::timeout(Duration::from_millis(300), tcp_trap.accept()).await;
    assert!(
        accepted.is_err(),
        "bridge opened a TCP connection to the origin"
    );
    let snap = state.snapshot();
    assert_eq!(snap.quic_connect_failures, 1);
    assert_eq!(snap.quic_connections_opened, 0);
}

#[tokio::test]
async fn direct_tcp_mode_reports_not_implemented() {
    init();
    let pki = certs::generate(&temp_dir("pki"), &[DOMAIN.to_string()]).unwrap();
    let (bridge_addr, _) = start_bridge(
        &pki,
        "127.0.0.1:9",
        "mode = \"direct_tcp\"\nallow_tcp = true",
    )
    .await;
    let mut c = h1_plain(bridge_addr).await;
    let resp = c
        .send_request(get(&format!("http://{DOMAIN}/")))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::NOT_IMPLEMENTED);
    assert_eq!(resp.headers()["x-bridge-error"], "transport-unavailable");
}

#[tokio::test]
async fn client_cancellation_does_not_break_the_bridge() {
    let env = env().await;
    {
        let mut c = h2c(env.bridge_addr).await;
        let resp = c
            .send_request(get_h2(&format!("http://{DOMAIN}/large?bytes=1073741824")))
            .await
            .unwrap();
        let mut body = resp.into_body();
        // Read a little, then drop the whole client connection.
        let _ = body.frame().await.unwrap().unwrap();
    }
    // Shortly afterwards the shared QUIC connection still serves requests.
    tokio::time::sleep(Duration::from_millis(100)).await;
    let mut c = h1_plain(env.bridge_addr).await;
    let started = Instant::now();
    let resp = c
        .send_request(get(&format!("http://{DOMAIN}/")))
        .await
        .unwrap();
    assert_eq!(body_bytes(resp).await, "hello from h3 origin\n");
    assert!(started.elapsed() < Duration::from_secs(2));
    let snap = env.state.snapshot();
    assert_eq!(snap.quic_connections_opened, 1);
    // The cancellation must reach the origin as STOP_SENDING on its stream.
    let origin = env.origin_stats.as_ref().unwrap();
    let deadline = Instant::now() + Duration::from_secs(3);
    while origin.aborted_responses.load(Ordering::Relaxed) == 0 {
        assert!(
            Instant::now() < deadline,
            "origin never saw the cancellation"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(snap.udp_rx_bytes < 256 * 1024 * 1024, "{snap:?}");
}

#[tokio::test]
async fn upstream_status_codes_are_preserved() {
    let env = env().await;
    let mut c = h2c(env.bridge_addr).await;
    for code in [201u16, 404, 418, 503] {
        let resp = c
            .send_request(get_h2(&format!("http://{DOMAIN}/status/{code}")))
            .await
            .unwrap();
        assert_eq!(resp.status().as_u16(), code);
        assert!(resp.headers().get("x-bridge-error").is_none());
    }
}

#[tokio::test]
async fn udp_counters_do_not_drop_when_a_quic_connection_closes() {
    init();
    let pki = certs::generate(&temp_dir("pki"), &[DOMAIN.to_string()]).unwrap();
    let (origin_addr, _) = start_origin(&pki);
    // Short idle timeout and no keep-alive: the upstream connection closes
    // by itself shortly after the request.
    let (bridge, state) = start_bridge(
        &pki,
        &origin_addr.to_string(),
        "idle_timeout_ms = 300\n        keep_alive_ms = 0",
    )
    .await;

    let mut c = h1_plain(bridge).await;
    let resp = c
        .send_request(get(&format!("http://{DOMAIN}/large?bytes=200000")))
        .await
        .unwrap();
    assert_eq!(body_bytes(resp).await.len(), 200_000);

    let open = state.snapshot();
    assert_eq!(open.quic_connections_open, 1);
    assert!(open.udp_tx_datagrams > 0, "{open:?}");

    let deadline = Instant::now() + Duration::from_secs(5);
    let mut prev = open.clone();
    loop {
        let s = state.snapshot();
        assert!(
            s.udp_tx_datagrams >= prev.udp_tx_datagrams,
            "{prev:?} -> {s:?}"
        );
        assert!(s.udp_tx_bytes >= prev.udp_tx_bytes, "{prev:?} -> {s:?}");
        assert!(s.udp_rx_bytes >= prev.udp_rx_bytes, "{prev:?} -> {s:?}");
        if s.quic_connections_open == 0 {
            assert!(s.udp_tx_datagrams >= open.udp_tx_datagrams);
            break;
        }
        assert!(
            Instant::now() < deadline,
            "QUIC connection did not idle out"
        );
        prev = s;
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// CONNECT to a non-443 port on a direct_http3 route without `upstream`:
/// the bridge must dial that port, not 443.
#[tokio::test]
async fn connect_port_is_used_as_the_quic_destination() {
    init();
    let pki = certs::generate(&temp_dir("pki"), &[DOMAIN.to_string()]).unwrap();
    let (origin_addr, stats) = start_origin(&pki);
    let port = origin_addr.port();
    // Certificates also cover "localhost"; the route has no `upstream`.
    let toml = format!(
        r#"
        [listen]
        addr = "127.0.0.1:0"
        [tls]
        cert = '{bc}'
        key = '{bk}'
        [outbound]
        use_webpki_roots = false
        extra_ca = ['{ca}']
        connect_timeout_ms = 3000
        [[route]]
        domain = "localhost"
        connect_ports = [{port}]
        "#,
        bc = pki.bridge_cert.display(),
        bk = pki.bridge_key.display(),
        ca = pki.ca_cert.display(),
    );
    let bridge = Bridge::bind(toml::from_str::<Config>(&toml).unwrap())
        .await
        .unwrap();
    let addr = bridge.local_addr();
    let state = bridge.state();
    tokio::spawn(bridge.run(std::future::pending()));

    let mut tcp = TcpStream::connect(addr).await.unwrap();
    tcp.write_all(
        format!("CONNECT localhost:{port} HTTP/1.1\r\nHost: localhost:{port}\r\n\r\n").as_bytes(),
    )
    .await
    .unwrap();
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        tcp.read_exact(&mut byte).await.unwrap();
        head.push(byte[0]);
    }
    assert!(
        head.starts_with(b"HTTP/1.1 200"),
        "{}",
        String::from_utf8_lossy(&head)
    );
    let tls = client_tls(&pki, b"http/1.1")
        .connect(ServerName::try_from("localhost").unwrap(), tcp)
        .await
        .unwrap();
    let mut c = h1_over(tls).await;
    let resp = c
        .send_request(
            Request::get("/headers")
                .header("host", format!("localhost:{port}"))
                .body(Full::new(Bytes::new()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        resp.status(),
        StatusCode::OK,
        "{:?}",
        resp.headers().get("x-bridge-error")
    );
    let body = String::from_utf8_lossy(&body_bytes(resp).await).into_owned();
    assert!(body.contains(&format!("localhost:{port}")), "{body}");
    assert_eq!(stats.requests.load(Ordering::Relaxed), 1);
    assert_eq!(state.snapshot().quic_connections_opened, 1);
}
