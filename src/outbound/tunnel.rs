//! CONNECT tunnels through an authorized HTTP/3 gateway (P3).
//!
//! A browser `CONNECT host:443` becomes an HTTP/3 `CONNECT` request stream
//! on the (pooled, multiplexed) QUIC connection to the gateway. The gateway
//! opens the TCP connection to the destination; afterwards opaque bytes flow
//! in HTTP/3 DATA frames. The browser's TLS session runs end-to-end through
//! the tunnel, so the bridge never sees plaintext and needs no certificate
//! for the destination.

use std::sync::Arc;
use std::time::Duration;

use bytes::{Buf, BytesMut};
use h3::error::Code;
use http::header::{HeaderValue, PROXY_AUTHORIZATION};
use http::uri::Authority;
use http::{Method, Request, Uri};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use super::UpstreamTarget;
use super::http3::{H3Recv, H3Send, Http3Client, h3_err};
use crate::config::GatewayConfig;
use crate::error::BridgeError;
use crate::metrics::RequestTracker;

const READ_CHUNK: usize = 32 * 1024;
/// After one direction ends, how long the other may keep going.
const HALF_CLOSE_GRACE: Duration = Duration::from_secs(30);

pub struct GatewayClient {
    target: UpstreamTarget,
    /// Bearer token; read from the environment, never logged.
    token: Option<HeaderValue>,
}

impl GatewayClient {
    pub fn from_config(gw: &GatewayConfig) -> anyhow::Result<Self> {
        let token = match std::env::var(&gw.token_env) {
            Ok(t) if !t.is_empty() => {
                let mut v = HeaderValue::from_str(&format!("Bearer {t}"))
                    .map_err(|_| anyhow::anyhow!("{} contains invalid characters", gw.token_env))?;
                v.set_sensitive(true);
                Some(v)
            }
            _ => {
                tracing::warn!(env = %gw.token_env,
                    "gateway token not set; the gateway will refuse tunnels (407)");
                None
            }
        };
        Ok(Self {
            target: UpstreamTarget {
                dial: gw.addr.clone(),
                server_name: gw.tls_server_name(),
            },
            token,
        })
    }

    pub fn addr(&self) -> &str {
        &self.target.dial
    }

    /// Ask the gateway to open a TCP connection to `authority`. Returns the
    /// stream halves once the gateway answered 2xx.
    pub async fn open(
        &self,
        http3: &Http3Client,
        authority: &Authority,
        tracker: &RequestTracker,
    ) -> Result<(H3Send, H3Recv), BridgeError> {
        let uri = Uri::builder()
            .authority(authority.clone())
            .build()
            .map_err(|e| BridgeError::BadRequest(format!("invalid CONNECT authority: {e}")))?;
        let mut req = Request::new(());
        *req.method_mut() = Method::CONNECT;
        *req.uri_mut() = uri;
        if let Some(t) = &self.token {
            req.headers_mut().insert(PROXY_AUTHORIZATION, t.clone());
        }

        let (mut info, stream) = http3.open_stream(&self.target, req).await?;
        info.protocol = "HTTP/3 CONNECT";
        tracker.set_upstream(info);

        let (send, mut recv) = stream.split();
        let resp = match tokio::time::timeout(http3.response_timeout(), recv.recv_response()).await
        {
            Ok(Ok(r)) => r,
            Ok(Err(e)) => return Err(h3_err(&self.target, e)),
            Err(_) => {
                recv.stop_sending(Code::H3_REQUEST_CANCELLED);
                return Err(BridgeError::Timeout {
                    stage: "waiting for gateway CONNECT response",
                    target: self.target.dial.clone(),
                });
            }
        };
        if !resp.status().is_success() {
            let reason = resp
                .headers()
                .get("x-gateway-error")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .to_owned();
            return Err(BridgeError::GatewayRefused {
                gateway: self.target.dial.clone(),
                destination: authority.to_string(),
                status: resp.status().as_u16(),
                reason,
            });
        }
        Ok((send, recv))
    }
}

/// Copy bytes between the client connection and the gateway stream until
/// both directions are closed.
pub async fn relay<IO>(io: IO, mut send: H3Send, mut recv: H3Recv, tracker: Arc<RequestTracker>)
where
    IO: AsyncRead + AsyncWrite + Send + 'static,
{
    let (mut rd, mut wr) = tokio::io::split(io);

    // client → gateway
    let up_tracker = tracker.clone();
    let mut up = tokio::spawn(async move {
        let mut buf = BytesMut::with_capacity(READ_CHUNK);
        loop {
            buf.reserve(READ_CHUNK);
            match rd.read_buf(&mut buf).await {
                Ok(0) => {
                    let _ = send.finish().await;
                    return;
                }
                Ok(n) => {
                    up_tracker.add_request_bytes(n);
                    // `split().freeze()` hands the filled bytes over without copying.
                    if let Err(e) = send.send_data(buf.split().freeze()).await {
                        up_tracker.set_error(format!("gateway stream closed: {e}"));
                        return;
                    }
                }
                Err(e) => {
                    up_tracker.set_error(format!("client connection error: {e}"));
                    send.stop_stream(Code::H3_REQUEST_CANCELLED);
                    return;
                }
            }
        }
    });

    // gateway → client
    let down_ok = loop {
        match recv.recv_data().await {
            Ok(Some(mut data)) => {
                tracker.add_response_bytes(data.remaining());
                if let Err(e) = wr.write_all_buf(&mut data).await {
                    drop(data);
                    tracker.set_error(format!("client connection error: {e}"));
                    recv.stop_sending(Code::H3_REQUEST_CANCELLED);
                    break false;
                }
            }
            Ok(None) => {
                let _ = wr.shutdown().await;
                break true;
            }
            Err(e) => {
                tracker.set_error(format!("gateway stream error: {e}"));
                let _ = wr.shutdown().await;
                break false;
            }
        }
    };

    if down_ok {
        if tokio::time::timeout(HALF_CLOSE_GRACE, &mut up)
            .await
            .is_err()
        {
            up.abort();
        }
    } else {
        up.abort();
    }
}
