//! QUIC client endpoint: TLS 1.3, ALPN `h3`, certificate verification,
//! DNS resolution and handshake timeouts.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, bail};
use futures_util::StreamExt;
use futures_util::stream::FuturesUnordered;
use quinn::crypto::rustls::QuicClientConfig;
use rustls::pki_types::CertificateDer;
use rustls::pki_types::pem::PemObject;

use super::UpstreamTarget;
use crate::config::OutboundConfig;
use crate::error::BridgeError;

pub const ALPN_H3: &[u8] = b"h3";

/// Delay before racing the next resolved address (RFC 8305 suggests 250 ms).
pub const ATTEMPT_DELAY: Duration = Duration::from_millis(250);

/// A freshly established QUIC connection.
pub struct Connected {
    pub conn: quinn::Connection,
    pub remote: SocketAddr,
    pub alpn: String,
    pub handshake_time: Duration,
}

pub struct QuicConnector {
    v4: Option<quinn::Endpoint>,
    v6: Option<quinn::Endpoint>,
    client_config: quinn::ClientConfig,
    connect_timeout: Duration,
}

/// Build the rustls client config used for QUIC. Certificate verification is
/// always on: trust comes from webpki-roots and/or explicitly configured CAs.
pub fn client_tls_config(cfg: &OutboundConfig) -> anyhow::Result<rustls::ClientConfig> {
    let mut roots = rustls::RootCertStore::empty();
    if cfg.use_webpki_roots {
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    }
    for path in &cfg.extra_ca {
        let certs = CertificateDer::pem_file_iter(path)
            .with_context(|| format!("reading CA file {}", path.display()))?
            .collect::<Result<Vec<_>, _>>()
            .with_context(|| format!("parsing CA file {}", path.display()))?;
        if certs.is_empty() {
            bail!("CA file {} contains no certificates", path.display());
        }
        for c in certs {
            roots
                .add(c)
                .with_context(|| format!("adding CA from {}", path.display()))?;
        }
    }
    if roots.is_empty() {
        bail!("no trusted roots: enable outbound.use_webpki_roots or set outbound.extra_ca");
    }

    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut tls = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .context("configuring TLS 1.3")?
        .with_root_certificates(roots)
        .with_no_client_auth();
    tls.alpn_protocols = vec![ALPN_H3.to_vec()];
    Ok(tls)
}

impl QuicConnector {
    pub fn new(cfg: &OutboundConfig) -> anyhow::Result<Self> {
        let tls = client_tls_config(cfg)?;
        let quic_tls = QuicClientConfig::try_from(tls).context("building QUIC TLS config")?;
        let mut client_config = quinn::ClientConfig::new(Arc::new(quic_tls));

        let mut transport = quinn::TransportConfig::default();
        transport
            .max_idle_timeout(Some(
                quinn::IdleTimeout::try_from(cfg.idle_timeout()).context("idle timeout")?,
            ))
            .keep_alive_interval(cfg.keep_alive());
        client_config.transport_config(Arc::new(transport));

        let v4 = quinn::Endpoint::client(SocketAddr::from(([0, 0, 0, 0], 0)))
            .map_err(|e| tracing::warn!("IPv4 QUIC endpoint unavailable: {e}"))
            .ok();
        let v6 = quinn::Endpoint::client(SocketAddr::from((std::net::Ipv6Addr::UNSPECIFIED, 0)))
            .map_err(|e| tracing::debug!("IPv6 QUIC endpoint unavailable: {e}"))
            .ok();
        if v4.is_none() && v6.is_none() {
            bail!("could not bind any UDP socket for QUIC");
        }
        Ok(Self {
            v4,
            v6,
            client_config,
            connect_timeout: cfg.connect_timeout(),
        })
    }

    /// Resolve and connect. The whole operation (DNS + handshake to every
    /// candidate address) is bounded by the connect timeout.
    pub async fn connect(&self, target: &UpstreamTarget) -> Result<Connected, BridgeError> {
        let started = Instant::now();
        match tokio::time::timeout(self.connect_timeout, self.connect_inner(target)).await {
            Ok(Ok((conn, remote))) => {
                let alpn = conn
                    .handshake_data()
                    .and_then(|d| d.downcast::<quinn::crypto::rustls::HandshakeData>().ok())
                    .and_then(|h| h.protocol)
                    .map(|p| String::from_utf8_lossy(&p).into_owned())
                    .unwrap_or_else(|| "-".into());
                Ok(Connected {
                    conn,
                    remote,
                    alpn,
                    handshake_time: started.elapsed(),
                })
            }
            Ok(Err(e)) => Err(e),
            Err(_) => Err(BridgeError::QuicConnect {
                target: target.dial.clone(),
                reason: format!(
                    "no QUIC handshake within {} ms (UDP blocked, host down, or origin does not \
                     speak HTTP/3)",
                    self.connect_timeout.as_millis()
                ),
            }),
        }
    }

    async fn connect_inner(
        &self,
        target: &UpstreamTarget,
    ) -> Result<(quinn::Connection, SocketAddr), BridgeError> {
        let addrs: Vec<SocketAddr> = tokio::net::lookup_host(target.dial.as_str())
            .await
            .map_err(|e| BridgeError::Dns {
                target: target.dial.clone(),
                reason: e.to_string(),
            })?
            .collect();
        if addrs.is_empty() {
            return Err(BridgeError::Dns {
                target: target.dial.clone(),
                reason: "no addresses".into(),
            });
        }

        self.connect_addrs(addrs, target).await
    }

    /// Race QUIC handshakes to the resolved addresses (in the spirit of
    /// Happy Eyeballs, RFC 8305): the next address starts after
    /// [`ATTEMPT_DELAY`] or as soon as an earlier attempt fails, and the first
    /// successful handshake wins. One silent address (e.g. broken IPv6) thus
    /// cannot use up the whole connect timeout, which still bounds the total.
    pub async fn connect_addrs(
        &self,
        addrs: Vec<SocketAddr>,
        target: &UpstreamTarget,
    ) -> Result<(quinn::Connection, SocketAddr), BridgeError> {
        let mut pending = addrs.into_iter();
        let mut inflight = FuturesUnordered::new();
        let mut last_err = None;
        loop {
            if inflight.is_empty() {
                match pending.next() {
                    Some(addr) => inflight.push(self.attempt(addr, target)),
                    None => break,
                }
            }
            let more = pending.len() > 0;
            tokio::select! {
                Some(res) = inflight.next() => match res {
                    Ok(v) => return Ok(v),
                    Err(e) => {
                        last_err = Some(e);
                        if let Some(addr) = pending.next() {
                            inflight.push(self.attempt(addr, target));
                        }
                    }
                },
                () = tokio::time::sleep(ATTEMPT_DELAY), if more => {
                    if let Some(addr) = pending.next() {
                        inflight.push(self.attempt(addr, target));
                    }
                }
            }
        }
        Err(last_err.unwrap_or_else(|| BridgeError::QuicConnect {
            target: target.dial.clone(),
            reason: "no usable address family".into(),
        }))
    }

    /// One handshake attempt to `addr`.
    fn attempt(
        &self,
        addr: SocketAddr,
        target: &UpstreamTarget,
    ) -> impl Future<Output = Result<(quinn::Connection, SocketAddr), BridgeError>> + use<> {
        let endpoint = match addr {
            SocketAddr::V4(_) => self.v4.clone(),
            SocketAddr::V6(_) => self.v6.clone(),
        };
        let client_config = self.client_config.clone();
        let dial = target.dial.clone();
        let server_name = target.server_name.clone();
        async move {
            let Some(endpoint) = endpoint else {
                return Err(BridgeError::QuicConnect {
                    target: dial,
                    reason: format!("no UDP socket for the address family of {addr}"),
                });
            };
            tracing::debug!(%addr, %server_name, "QUIC connecting");
            let connecting = endpoint
                .connect_with(client_config, addr, &server_name)
                .map_err(|e| BridgeError::QuicConnect {
                    target: dial.clone(),
                    reason: e.to_string(),
                })?;
            match connecting.await {
                Ok(conn) => Ok((conn, addr)),
                Err(e) => {
                    tracing::debug!(%addr, error = %e, "QUIC attempt failed");
                    Err(classify_connection_error(&dial, &e))
                }
            }
        }
    }

    /// UDP sockets in use (for diagnostics).
    pub fn local_addrs(&self) -> Vec<SocketAddr> {
        [&self.v4, &self.v6]
            .into_iter()
            .flatten()
            .filter_map(|e| e.local_addr().ok())
            .collect()
    }
}

fn classify_connection_error(target: &str, e: &quinn::ConnectionError) -> BridgeError {
    let reason = e.to_string();
    // rustls verification failures surface as a crypto transport error whose
    // reason names the certificate problem (e.g. "invalid peer certificate:
    // UnknownIssuer"); the server rejecting *us* arrives as ConnectionClosed.
    if reason.contains("certificate") {
        BridgeError::UpstreamCertificate {
            target: target.to_owned(),
            reason,
        }
    } else {
        BridgeError::QuicConnect {
            target: target.to_owned(),
            reason,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;

    #[tokio::test]
    async fn silent_first_address_does_not_block_the_next_one() {
        crate::install_crypto_provider();
        let dir = std::env::temp_dir().join(format!("quic-bridge-race-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let pki = crate::certs::generate(&dir, &["test.local".into()]).unwrap();
        let origin = crate::origin::OriginServer::bind(
            "127.0.0.1:0".parse().unwrap(),
            &pki.origin_cert,
            &pki.origin_key,
        )
        .unwrap();
        let origin_addr = origin.local_addr();
        tokio::spawn(origin.run());

        // Bound but never answers: a handshake to it can only time out.
        let silent = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let silent_addr = silent.local_addr().unwrap();

        let cfg: Config = toml::from_str(&format!(
            r#"
            [outbound]
            use_webpki_roots = false
            extra_ca = ["{}"]
            connect_timeout_ms = 3000
            [[route]]
            domain = "test.local"
            "#,
            pki.ca_cert.display()
        ))
        .unwrap();
        let connector = QuicConnector::new(&cfg.outbound).unwrap();
        let target = UpstreamTarget {
            dial: "test.local:443".into(),
            server_name: "test.local".into(),
        };

        let started = Instant::now();
        let (conn, remote) = tokio::time::timeout(
            Duration::from_secs(3),
            connector.connect_addrs(vec![silent_addr, origin_addr], &target),
        )
        .await
        .expect("sequential attempts would hang on the silent address")
        .unwrap();
        assert_eq!(remote, origin_addr);
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "{:?}",
            started.elapsed()
        );
        conn.close(0u32.into(), b"");
        drop(silent);
    }

    #[tokio::test]
    async fn all_addresses_failing_reports_the_error() {
        crate::install_crypto_provider();
        let dir =
            std::env::temp_dir().join(format!("quic-bridge-race-fail-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let pki = crate::certs::generate(&dir, &["test.local".into()]).unwrap();
        let origin = crate::origin::OriginServer::bind(
            "127.0.0.1:0".parse().unwrap(),
            &pki.origin_cert,
            &pki.origin_key,
        )
        .unwrap();
        let origin_addr = origin.local_addr();
        tokio::spawn(origin.run());
        let cfg: Config = toml::from_str(&format!(
            r#"
            [outbound]
            use_webpki_roots = false
            extra_ca = ["{}"]
            [[route]]
            domain = "test.local"
            "#,
            pki.ca_cert.display()
        ))
        .unwrap();
        let connector = QuicConnector::new(&cfg.outbound).unwrap();
        // The certificate does not cover this name: every attempt fails.
        let target = UpstreamTarget {
            dial: "wrong.invalid:443".into(),
            server_name: "wrong.invalid".into(),
        };
        let res = tokio::time::timeout(
            Duration::from_secs(3),
            connector.connect_addrs(vec![origin_addr, origin_addr], &target),
        )
        .await
        .expect("failed attempts must end the race, not hang");
        assert!(
            matches!(res, Err(BridgeError::UpstreamCertificate { .. })),
            "{:?}",
            res.err()
        );
    }
}
