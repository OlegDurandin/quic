//! `quic-bridge chrome-flags`: command-line flags for an isolated Chrome
//! profile that uses the bridge for the configured routes only.

use std::sync::Arc;

use anyhow::Context;
use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use rustls::pki_types::PrivateKeyDer;
use rustls::pki_types::pem::PemObject;

use crate::config::{Config, TransportMode};

/// PAC script: allow-listed hosts → bridge, everything else → DIRECT.
pub fn pac_script(cfg: &Config) -> String {
    let conds: Vec<String> = cfg
        .routes
        .iter()
        .map(|r| match r.wildcard_suffix() {
            Some(s) => format!("host == \"{s}\" || dnsDomainIs(host, \".{s}\")"),
            None => format!("host == \"{}\"", r.domain),
        })
        .collect();
    format!(
        "function FindProxyForURL(url, host) {{ host = host.toLowerCase(); if ({}) return \"PROXY {}\"; return \"DIRECT\"; }}",
        conds.join(" || "),
        cfg.listen.addr
    )
}

/// Base64 SHA-256 of the bridge certificate's public key, if any route
/// actually needs the bridge to terminate TLS (direct HTTP/3 routes).
pub fn spki_hash(cfg: &Config) -> anyhow::Result<Option<String>> {
    let Some(tls) = &cfg.tls else { return Ok(None) };
    if !cfg
        .routes
        .iter()
        .any(|r| cfg.mode_for(r) == TransportMode::DirectHttp3)
    {
        return Ok(None);
    }
    let key = PrivateKeyDer::from_pem_file(&tls.key)
        .with_context(|| format!("reading {}", tls.key.display()))?;
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let signing = provider
        .key_provider
        .load_private_key(key)
        .context("loading bridge key")?;
    let spki = signing
        .public_key()
        .context("cannot derive public key from bridge key")?;
    let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, spki.as_ref());
    Ok(Some(B64.encode(digest.as_ref())))
}

/// Flags, one per line, ready for `xargs`/arrays in shell scripts.
pub fn flags(cfg: &Config) -> anyhow::Result<Vec<String>> {
    let pac = B64.encode(pac_script(cfg));
    let mut out = vec![format!(
        "--proxy-pac-url=data:application/x-ns-proxy-autoconfig;base64,{pac}"
    )];
    if let Some(h) = spki_hash(cfg)? {
        out.push(format!("--ignore-certificate-errors-spki-list={h}"));
    }
    Ok(out)
}
