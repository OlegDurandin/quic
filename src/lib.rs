//! Local HTTP/1.1 + HTTP/2 → HTTP/3 (QUIC) bridge.
//!
//! ```text
//! client ──HTTP/1.1|HTTP/2──▶ inbound (TCP, TLS, CONNECT)
//!        ──▶ bridge (HTTP semantics) ──▶ outbound (HTTP/3 over QUIC) ──▶ origin
//! ```

pub mod bridge;
pub mod certs;
pub mod chrome;
pub mod config;
pub mod error;
pub mod gateway;
pub mod inbound;
pub mod metrics;
pub mod origin;
pub mod outbound;
pub mod proxy;

pub use config::Config;
pub use proxy::Bridge;

/// Install aws-lc-rs as the process-wide rustls provider. All configs in this
/// crate pass the provider explicitly; this only guards third-party code.
pub fn install_crypto_provider() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
}
