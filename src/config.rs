//! Bridge configuration (TOML).

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, bail};
use serde::Deserialize;

/// Top-level configuration.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    #[serde(default)]
    pub listen: ListenConfig,
    /// TLS termination for explicitly configured test domains. Optional:
    /// without it only plain HTTP (absolute-form proxy requests, h2c) works.
    #[serde(default)]
    pub tls: Option<InboundTlsConfig>,
    #[serde(default)]
    pub outbound: OutboundConfig,
    #[serde(default)]
    pub limits: LimitsConfig,
    /// Allow-list of domains the bridge will forward to. Anything else is
    /// rejected with 403, so the bridge is never an open proxy.
    #[serde(default, rename = "route")]
    pub routes: Vec<Route>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ListenConfig {
    #[serde(default = "default_listen_addr")]
    pub addr: SocketAddr,
    /// Refuse to bind on non-loopback addresses unless explicitly allowed.
    #[serde(default)]
    pub allow_non_loopback: bool,
    #[serde(default = "default_max_connections")]
    pub max_connections: usize,
}

impl Default for ListenConfig {
    fn default() -> Self {
        Self {
            addr: default_listen_addr(),
            allow_non_loopback: false,
            max_connections: default_max_connections(),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InboundTlsConfig {
    /// PEM certificate chain whose SANs cover the configured test domains.
    pub cert: PathBuf,
    /// PEM private key (PKCS#8, PKCS#1 or SEC1).
    pub key: PathBuf,
}

/// Outbound transport mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum TransportMode {
    /// HTTP/3 over QUIC directly to the origin.
    #[default]
    DirectHttp3,
    /// HTTP/3 extended CONNECT through an authorized external gateway
    /// (reserved for TCP-only origins; not implemented yet).
    Http3Gateway,
    /// Plain TCP (HTTP/1.1 or HTTP/2 over TLS) to the origin. Must be
    /// enabled explicitly; never used silently.
    DirectTcp,
}

impl TransportMode {
    pub fn as_str(self) -> &'static str {
        match self {
            TransportMode::DirectHttp3 => "direct_http3",
            TransportMode::Http3Gateway => "http3_gateway",
            TransportMode::DirectTcp => "direct_tcp",
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OutboundConfig {
    #[serde(default)]
    pub mode: TransportMode,
    /// Must be `true` to allow `mode = "direct_tcp"`.
    #[serde(default)]
    pub allow_tcp: bool,
    /// QUIC handshake (incl. DNS) timeout.
    #[serde(default = "default_connect_timeout_ms")]
    pub connect_timeout_ms: u64,
    /// Timeout waiting for upstream response headers.
    #[serde(default = "default_response_timeout_ms")]
    pub response_timeout_ms: u64,
    /// QUIC idle timeout.
    #[serde(default = "default_idle_timeout_ms")]
    pub idle_timeout_ms: u64,
    /// QUIC keep-alive interval (0 disables).
    #[serde(default = "default_keep_alive_ms")]
    pub keep_alive_ms: u64,
    /// Trust the Mozilla root set (webpki-roots).
    #[serde(default = "default_true")]
    pub use_webpki_roots: bool,
    /// Additional trusted CA certificates (PEM), e.g. the local test CA.
    #[serde(default)]
    pub extra_ca: Vec<PathBuf>,
    /// Future HTTP/3 CONNECT gateway settings.
    #[serde(default)]
    pub gateway: Option<GatewayConfig>,
}

impl Default for OutboundConfig {
    fn default() -> Self {
        Self {
            mode: TransportMode::default(),
            allow_tcp: false,
            connect_timeout_ms: default_connect_timeout_ms(),
            response_timeout_ms: default_response_timeout_ms(),
            idle_timeout_ms: default_idle_timeout_ms(),
            keep_alive_ms: default_keep_alive_ms(),
            use_webpki_roots: true,
            extra_ca: Vec::new(),
            gateway: None,
        }
    }
}

impl OutboundConfig {
    pub fn connect_timeout(&self) -> Duration {
        Duration::from_millis(self.connect_timeout_ms)
    }
    pub fn response_timeout(&self) -> Duration {
        Duration::from_millis(self.response_timeout_ms)
    }
    pub fn idle_timeout(&self) -> Duration {
        Duration::from_millis(self.idle_timeout_ms)
    }
    pub fn keep_alive(&self) -> Option<Duration> {
        (self.keep_alive_ms > 0).then(|| Duration::from_millis(self.keep_alive_ms))
    }
}

/// An authorized HTTP/3 CONNECT gateway (`quic-bridge gateway`). Browser
/// CONNECT tunnels for routes in `http3_gateway` mode are carried as HTTP/3
/// CONNECT streams over one QUIC connection to it; the gateway opens the TCP
/// connection to the destination.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GatewayConfig {
    /// `host:port` of the gateway (UDP).
    pub addr: String,
    /// TLS server name of the gateway certificate; defaults to the host of `addr`.
    #[serde(default)]
    pub server_name: Option<String>,
    /// Name of the environment variable holding the gateway token. The token
    /// itself is never stored in the config file or logged.
    #[serde(default = "default_token_env")]
    pub token_env: String,
}

impl GatewayConfig {
    pub fn tls_server_name(&self) -> String {
        self.server_name.clone().unwrap_or_else(|| {
            self.addr
                .rsplit_once(':')
                .map(|(h, _)| h.trim_matches(['[', ']']).to_owned())
                .unwrap_or_else(|| self.addr.clone())
        })
    }
}

fn default_token_env() -> String {
    "QUIC_BRIDGE_GATEWAY_TOKEN".into()
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LimitsConfig {
    /// Number of body chunks buffered per direction before backpressure.
    #[serde(default = "default_body_buffer_chunks")]
    pub body_buffer_chunks: usize,
    /// Max HTTP/1.1 header buffer on inbound connections.
    #[serde(default = "default_max_header_bytes")]
    pub max_header_bytes: usize,
    /// Max concurrent HTTP/2 streams per inbound connection.
    #[serde(default = "default_h2_max_streams")]
    pub h2_max_concurrent_streams: u32,
    /// CONNECT tunnels: once one direction has closed, the other is closed
    /// after this long without any data. Active transfers are never cut.
    #[serde(default = "default_tunnel_idle_timeout_ms")]
    pub tunnel_idle_timeout_ms: u64,
}

impl LimitsConfig {
    pub fn tunnel_idle_timeout(&self) -> Duration {
        Duration::from_millis(self.tunnel_idle_timeout_ms)
    }
}

impl Default for LimitsConfig {
    fn default() -> Self {
        Self {
            body_buffer_chunks: default_body_buffer_chunks(),
            max_header_bytes: default_max_header_bytes(),
            h2_max_concurrent_streams: default_h2_max_streams(),
            tunnel_idle_timeout_ms: default_tunnel_idle_timeout_ms(),
        }
    }
}

/// One allowed upstream domain.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Route {
    /// Host name clients use (matched case-insensitively, without port).
    /// `*.example.com` matches `example.com` and all of its subdomains.
    pub domain: String,
    /// Per-route transport; defaults to `outbound.mode`.
    #[serde(default)]
    pub mode: Option<TransportMode>,
    /// Ports allowed in CONNECT requests for this route.
    #[serde(default = "default_connect_ports")]
    pub connect_ports: Vec<u16>,
    /// Optional `host:port` to dial over QUIC instead of the requested host
    /// (port 443, or the port named in CONNECT).
    #[serde(default)]
    pub upstream: Option<String>,
    /// TLS server name to verify; defaults to `domain`.
    #[serde(default)]
    pub server_name: Option<String>,
}

impl Route {
    /// `Some(suffix)` for wildcard routes (`*.example.com` → `example.com`).
    pub fn wildcard_suffix(&self) -> Option<&str> {
        self.domain.strip_prefix("*.")
    }

    pub fn matches(&self, host: &str) -> bool {
        match self.wildcard_suffix() {
            Some(suffix) => {
                host.eq_ignore_ascii_case(suffix)
                    || (host.len() > suffix.len() + 1
                        && host.as_bytes()[host.len() - suffix.len() - 1] == b'.'
                        && host[host.len() - suffix.len()..].eq_ignore_ascii_case(suffix))
            }
            None => host.eq_ignore_ascii_case(&self.domain),
        }
    }

    /// QUIC dial target for direct HTTP/3 to `host:port` (the matched host
    /// name and the requested port: the CONNECT port, otherwise 443).
    pub fn dial_target(&self, host: &str, port: u16) -> String {
        match &self.upstream {
            Some(u) => u.clone(),
            None => format!("{host}:{port}"),
        }
    }

    pub fn tls_server_name<'a>(&'a self, host: &'a str) -> &'a str {
        self.server_name.as_deref().unwrap_or(host)
    }
}

fn default_connect_ports() -> Vec<u16> {
    vec![443]
}

fn default_listen_addr() -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], 8443))
}
fn default_max_connections() -> usize {
    1024
}
fn default_connect_timeout_ms() -> u64 {
    5_000
}
fn default_response_timeout_ms() -> u64 {
    30_000
}
fn default_idle_timeout_ms() -> u64 {
    30_000
}
fn default_keep_alive_ms() -> u64 {
    10_000
}
fn default_true() -> bool {
    true
}
fn default_body_buffer_chunks() -> usize {
    8
}
fn default_max_header_bytes() -> usize {
    64 * 1024
}
fn default_h2_max_streams() -> u32 {
    128
}
fn default_tunnel_idle_timeout_ms() -> u64 {
    30_000
}

impl Config {
    /// Load and validate a config file. Relative paths inside it are
    /// resolved against the file's directory.
    pub fn load(path: &Path) -> anyhow::Result<Self> {
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("reading config {}", path.display()))?;
        let mut cfg: Config =
            toml::from_str(&text).with_context(|| format!("parsing config {}", path.display()))?;
        if let Some(dir) = path.parent() {
            cfg.resolve_paths(dir);
        }
        cfg.validate()?;
        Ok(cfg)
    }

    fn resolve_paths(&mut self, base: &Path) {
        let fix = |p: &mut PathBuf| {
            if p.is_relative() {
                *p = base.join(&*p);
            }
        };
        if let Some(tls) = &mut self.tls {
            fix(&mut tls.cert);
            fix(&mut tls.key);
        }
        self.outbound.extra_ca.iter_mut().for_each(fix);
    }

    pub fn validate(&self) -> anyhow::Result<()> {
        if !self.listen.addr.ip().is_loopback() && !self.listen.allow_non_loopback {
            bail!(
                "listen.addr {} is not a loopback address; set listen.allow_non_loopback = true \
                 if this is really intended",
                self.listen.addr
            );
        }
        if self.routes.is_empty() {
            bail!("no [[route]] configured: the bridge only forwards to allow-listed domains");
        }
        for r in &self.routes {
            let name = r.wildcard_suffix().unwrap_or(&r.domain);
            if name.is_empty()
                || name.contains(['/', ':', ' ', '*'])
                || !name.contains('.') && name != "localhost"
            {
                bail!("invalid route domain {:?}", r.domain);
            }
            if r.connect_ports.is_empty() {
                bail!("route {:?}: connect_ports must not be empty", r.domain);
            }
            match self.mode_for(r) {
                TransportMode::DirectTcp if !self.outbound.allow_tcp => {
                    bail!(
                        "route {:?}: mode \"direct_tcp\" requires outbound.allow_tcp = true",
                        r.domain
                    )
                }
                TransportMode::Http3Gateway if self.outbound.gateway.is_none() => {
                    bail!(
                        "route {:?}: mode \"http3_gateway\" requires an [outbound.gateway] section",
                        r.domain
                    )
                }
                _ => {}
            }
        }
        if self.outbound.mode == TransportMode::DirectTcp && !self.outbound.allow_tcp {
            bail!("outbound.mode = \"direct_tcp\" requires outbound.allow_tcp = true");
        }
        if self.limits.body_buffer_chunks == 0 {
            bail!("limits.body_buffer_chunks must be > 0");
        }
        if self.limits.tunnel_idle_timeout_ms == 0 {
            bail!("limits.tunnel_idle_timeout_ms must be > 0");
        }
        Ok(())
    }

    /// Find the route for a host name (port must already be stripped).
    /// Exact routes win over wildcard routes.
    pub fn route_for(&self, host: &str) -> Option<&Route> {
        let host = host.trim_end_matches('.');
        self.routes
            .iter()
            .find(|r| r.wildcard_suffix().is_none() && r.matches(host))
            .or_else(|| self.routes.iter().find(|r| r.matches(host)))
    }

    /// Effective transport for a route.
    pub fn mode_for(&self, route: &Route) -> TransportMode {
        route.mode.unwrap_or(self.outbound.mode)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_minimal_config() {
        let cfg: Config = toml::from_str(
            r#"
            [[route]]
            domain = "test.local"
            upstream = "127.0.0.1:4433"
            "#,
        )
        .unwrap();
        cfg.validate().unwrap();
        assert_eq!(cfg.listen.addr, default_listen_addr());
        assert_eq!(cfg.outbound.mode, TransportMode::DirectHttp3);
        assert!(!cfg.outbound.allow_tcp);
        assert!(cfg.route_for("TEST.local").is_some());
        assert!(cfg.route_for("other.local").is_none());
    }

    #[test]
    fn rejects_non_loopback_and_silent_tcp() {
        let cfg: Config = toml::from_str(
            r#"
            [listen]
            addr = "0.0.0.0:8443"
            [[route]]
            domain = "a.test"
            "#,
        )
        .unwrap();
        assert!(cfg.validate().is_err());

        let cfg: Config = toml::from_str(
            r#"
            [outbound]
            mode = "direct_tcp"
            [[route]]
            domain = "a.test"
            "#,
        )
        .unwrap();
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn wildcard_and_per_route_mode() {
        let cfg: Config = toml::from_str(
            r#"
            [outbound.gateway]
            addr = "127.0.0.1:4434"
            [[route]]
            domain = "*.chatgpt.com"
            mode = "http3_gateway"
            [[route]]
            domain = "test.local"
            "#,
        )
        .unwrap();
        cfg.validate().unwrap();
        for h in ["chatgpt.com", "ab.chatgpt.com", "A.B.ChatGPT.com"] {
            let r = cfg.route_for(h).unwrap_or_else(|| panic!("{h}"));
            assert_eq!(cfg.mode_for(r), TransportMode::Http3Gateway);
        }
        for h in ["notchatgpt.com", "chatgpt.com.evil", "xchatgpt.com"] {
            assert!(cfg.route_for(h).is_none(), "{h}");
        }
        assert_eq!(
            cfg.mode_for(cfg.route_for("test.local").unwrap()),
            TransportMode::DirectHttp3
        );
        assert_eq!(cfg.outbound.gateway.unwrap().tls_server_name(), "127.0.0.1");
    }

    #[test]
    fn gateway_route_requires_gateway_section() {
        let cfg: Config = toml::from_str(
            r#"
            [[route]]
            domain = "chatgpt.com"
            mode = "http3_gateway"
            "#,
        )
        .unwrap();
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn rejects_empty_routes() {
        let cfg: Config = toml::from_str("").unwrap();
        assert!(cfg.validate().is_err());
    }
}
