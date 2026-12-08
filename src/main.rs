use std::net::SocketAddr;
use std::path::PathBuf;

use anyhow::Context;
use clap::{Parser, Subcommand};
use tracing_subscriber::EnvFilter;

use quic_bridge::gateway::{GatewayOptions, GatewayServer};
use quic_bridge::{Bridge, Config, certs, origin::OriginServer};

#[derive(Parser)]
#[command(version, about = "Local HTTP/1.1 + HTTP/2 → HTTP/3 (QUIC) bridge")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Run the bridge.
    Run {
        #[arg(short, long, default_value = "config.toml")]
        config: PathBuf,
    },
    /// Run the HTTP/3-only test origin server.
    Origin {
        #[arg(long, default_value = "127.0.0.1:4433")]
        listen: SocketAddr,
        #[arg(long, default_value = "certs/origin.pem")]
        cert: PathBuf,
        #[arg(long, default_value = "certs/origin-key.pem")]
        key: PathBuf,
    },
    /// Run the authorized HTTP/3 CONNECT gateway (QUIC in, TCP out).
    Gateway {
        #[arg(long, default_value = "127.0.0.1:4434")]
        listen: SocketAddr,
        #[arg(long, default_value = "certs/origin.pem")]
        cert: PathBuf,
        #[arg(long, default_value = "certs/origin-key.pem")]
        key: PathBuf,
        /// Environment variable holding the required bearer token.
        #[arg(long, default_value = "QUIC_BRIDGE_GATEWAY_TOKEN")]
        token_env: String,
        /// Allowed destination port (repeatable).
        #[arg(long = "allow-port", default_values_t = vec![443u16])]
        allow_ports: Vec<u16>,
        /// Allowed destination host pattern, e.g. `*.chatgpt.com` (repeatable;
        /// none = any public host).
        #[arg(long = "allow-host")]
        allow_hosts: Vec<String>,
        /// Allow loopback/private destinations (testing only).
        #[arg(long)]
        allow_private: bool,
        #[arg(long, default_value_t = 4096)]
        max_tunnels: usize,
        #[arg(long, default_value_t = 120)]
        idle_timeout_secs: u64,
    },
    /// Print Chrome flags (PAC + optional SPKI pin) for the given config.
    ChromeFlags {
        #[arg(short, long, default_value = "config.toml")]
        config: PathBuf,
    },
    /// Generate a local test CA and certificates (never installed system-wide).
    GenCerts {
        #[arg(long, default_value = "certs")]
        out: PathBuf,
        /// Test domain to include (repeatable).
        #[arg(long = "domain", default_values_t = vec!["test.local".to_string()])]
        domains: Vec<String>,
    },
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .with_writer(std::io::stderr)
        .with_ansi(std::io::IsTerminal::is_terminal(&std::io::stderr()))
        .init();
    quic_bridge::install_crypto_provider();

    match Cli::parse().command {
        Command::Run { config } => {
            let cfg = Config::load(&config)?;
            let bridge = Bridge::bind(cfg).await?;
            bridge.run(shutdown_signal()).await;
        }
        Command::Origin { listen, cert, key } => {
            let server = OriginServer::bind(listen, &cert, &key)?;
            tokio::select! {
                _ = server.run() => {}
                _ = shutdown_signal() => {}
            }
        }
        Command::Gateway {
            listen,
            cert,
            key,
            token_env,
            allow_ports,
            allow_hosts,
            allow_private,
            max_tunnels,
            idle_timeout_secs,
        } => {
            let token = std::env::var(&token_env)
                .with_context(|| format!("set the gateway token in ${token_env}"))?;
            let server = GatewayServer::bind(GatewayOptions {
                listen,
                cert,
                key,
                token,
                allow_ports,
                allow_hosts,
                allow_private,
                max_tunnels,
                idle_timeout: std::time::Duration::from_secs(idle_timeout_secs),
            })?;
            tokio::select! {
                _ = server.run() => {}
                _ = shutdown_signal() => {}
            }
        }
        Command::ChromeFlags { config } => {
            let cfg = Config::load(&config)?;
            for f in quic_bridge::chrome::flags(&cfg)? {
                println!("{f}");
            }
        }
        Command::GenCerts { out, domains } => {
            let pki = certs::generate(&out, &domains).context("generating certificates")?;
            println!("CA certificate:     {}", pki.ca_cert.display());
            println!(
                "bridge cert / key:  {} / {}",
                pki.bridge_cert.display(),
                pki.bridge_key.display()
            );
            println!(
                "origin cert / key:  {} / {}",
                pki.origin_cert.display(),
                pki.origin_key.display()
            );
            println!(
                "Trust ca.pem explicitly in your client (e.g. curl --cacert); it is not installed anywhere."
            );
        }
    }
    Ok(())
}

async fn shutdown_signal() {
    let _ = tokio::signal::ctrl_c().await;
}
