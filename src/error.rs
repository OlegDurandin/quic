//! Error types shared by the bridge.

use http::StatusCode;

pub type BoxError = Box<dyn std::error::Error + Send + Sync>;

/// Errors produced while forwarding a request. Each variant maps to an HTTP
/// status and a short machine-readable `x-bridge-error` code so clients see a
/// diagnostic instead of a silent failure.
#[derive(Debug, thiserror::Error)]
pub enum BridgeError {
    #[error("bad request: {0}")]
    BadRequest(String),

    #[error("host {0:?} is not in the bridge allow-list")]
    NotAllowed(String),

    #[error("DNS resolution for {target} failed: {reason}")]
    Dns { target: String, reason: String },

    #[error(
        "QUIC connection to {target} failed: {reason} (strict QUIC mode: no TCP fallback attempted)"
    )]
    QuicConnect { target: String, reason: String },

    #[error("upstream TLS certificate for {target} rejected: {reason}")]
    UpstreamCertificate { target: String, reason: String },

    #[error("timed out during {stage} for {target}")]
    Timeout { stage: &'static str, target: String },

    #[error("HTTP/3 error talking to {target}: {reason}")]
    Http3 { target: String, reason: String },

    #[error("request body error: {0}")]
    RequestBody(String),

    #[error("gateway {gateway} refused CONNECT to {destination}: HTTP {status} {reason}")]
    GatewayRefused {
        gateway: String,
        destination: String,
        status: u16,
        reason: String,
    },

    #[error("transport mode {mode} is not available: {reason}")]
    TransportUnavailable { mode: &'static str, reason: String },
}

impl BridgeError {
    pub fn status(&self) -> StatusCode {
        match self {
            BridgeError::BadRequest(_) | BridgeError::RequestBody(_) => StatusCode::BAD_REQUEST,
            BridgeError::NotAllowed(_) => StatusCode::FORBIDDEN,
            BridgeError::Timeout { .. } => StatusCode::GATEWAY_TIMEOUT,
            BridgeError::TransportUnavailable { .. } => StatusCode::NOT_IMPLEMENTED,
            BridgeError::Dns { .. }
            | BridgeError::QuicConnect { .. }
            | BridgeError::UpstreamCertificate { .. }
            | BridgeError::Http3 { .. }
            | BridgeError::GatewayRefused { .. } => StatusCode::BAD_GATEWAY,
        }
    }

    /// Stable short code, sent as `x-bridge-error`.
    pub fn code(&self) -> &'static str {
        match self {
            BridgeError::BadRequest(_) => "bad-request",
            BridgeError::NotAllowed(_) => "not-allowed",
            BridgeError::Dns { .. } => "dns-failed",
            BridgeError::QuicConnect { .. } => "quic-connect-failed",
            BridgeError::UpstreamCertificate { .. } => "upstream-certificate",
            BridgeError::Timeout { .. } => "timeout",
            BridgeError::Http3 { .. } => "http3-error",
            BridgeError::RequestBody(_) => "request-body",
            BridgeError::TransportUnavailable { .. } => "transport-unavailable",
            BridgeError::GatewayRefused { .. } => "gateway-refused",
        }
    }
}
