//! TLS termination for explicitly configured test domains.
//!
//! The certificate is presented only when the client's SNI matches a route
//! that uses TLS termination (direct HTTP/3); any other name (or no SNI)
//! aborts the handshake. Gateway routes are never terminated.
//! ALPN offers `h2` and `http/1.1`.

use std::sync::Arc;

use anyhow::{Context, bail};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use tokio_rustls::TlsAcceptor;

use crate::config::{InboundTlsConfig, Route};

#[derive(Debug)]
struct AllowListResolver {
    key: Arc<CertifiedKey>,
    routes: Vec<Route>,
}

impl ResolvesServerCert for AllowListResolver {
    fn resolve(&self, hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let sni = hello.server_name()?;
        if self.routes.iter().any(|r| r.matches(sni)) {
            Some(self.key.clone())
        } else {
            tracing::warn!(sni, "TLS handshake for non-allow-listed name refused");
            None
        }
    }
}

pub fn build_acceptor(cfg: &InboundTlsConfig, routes: Vec<Route>) -> anyhow::Result<TlsAcceptor> {
    let certs = CertificateDer::pem_file_iter(&cfg.cert)
        .with_context(|| format!("reading {}", cfg.cert.display()))?
        .collect::<Result<Vec<_>, _>>()
        .with_context(|| format!("parsing {}", cfg.cert.display()))?;
    if certs.is_empty() {
        bail!("{} contains no certificates", cfg.cert.display());
    }
    let key = PrivateKeyDer::from_pem_file(&cfg.key)
        .with_context(|| format!("reading private key {}", cfg.key.display()))?;

    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let certified = CertifiedKey::from_der(certs, key, &provider)
        .context("certificate and private key do not match")?;

    let mut server = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .context("configuring TLS versions")?
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(AllowListResolver {
            key: Arc::new(certified),
            routes,
        }));
    server.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(TlsAcceptor::from(Arc::new(server)))
}
