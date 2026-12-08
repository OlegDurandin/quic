//! QUIC client endpoint: TLS 1.3, ALPN `h3`, certificate verification,
//! DNS resolution and handshake timeouts.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, bail};
use quinn::crypto::rustls::QuicClientConfig;
use rustls::pki_types::CertificateDer;
use rustls::pki_types::pem::PemObject;

use super::UpstreamTarget;
use crate::config::OutboundConfig;
use crate::error::BridgeError;

pub const ALPN_H3: &[u8] = b"h3";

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

        let mut last_err = None;
        for addr in addrs {
            let endpoint = match addr {
                SocketAddr::V4(_) => self.v4.as_ref(),
                SocketAddr::V6(_) => self.v6.as_ref(),
            };
            let Some(endpoint) = endpoint else { continue };
            tracing::debug!(%addr, server_name = %target.server_name, "QUIC connecting");
            let connecting = match endpoint.connect_with(
                self.client_config.clone(),
                addr,
                &target.server_name,
            ) {
                Ok(c) => c,
                Err(e) => {
                    last_err = Some(BridgeError::QuicConnect {
                        target: target.dial.clone(),
                        reason: e.to_string(),
                    });
                    continue;
                }
            };
            match connecting.await {
                Ok(conn) => return Ok((conn, addr)),
                Err(e) => last_err = Some(classify_connection_error(&target.dial, &e)),
            }
        }
        Err(last_err.unwrap_or_else(|| BridgeError::QuicConnect {
            target: target.dial.clone(),
            reason: "no usable address family".into(),
        }))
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
