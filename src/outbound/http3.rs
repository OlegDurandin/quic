//! Forwarding one request as an HTTP/3 request stream.
//!
//! Request and response bodies are streamed concurrently on the two halves
//! of the QUIC bidirectional stream; no body is ever fully buffered.

use std::sync::Arc;
use std::time::Duration;

use bytes::{Buf, Bytes};
use h3::error::Code;
use http::{Request, Response};
use http_body_util::BodyExt;
use hyper::body::{Body, Frame};
use tokio::sync::mpsc;

use super::UpstreamTarget;
use super::pool::Pool;
use crate::bridge::body::{BridgeBody, ChannelBody};
use crate::bridge::response;
use crate::error::{BoxError, BridgeError};
use crate::metrics::{RequestTracker, UpstreamInfo};

pub type H3Stream = h3::client::RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>;
pub type H3Send = h3::client::RequestStream<h3_quinn::SendStream<Bytes>, Bytes>;
pub type H3Recv = h3::client::RequestStream<h3_quinn::RecvStream, Bytes>;

pub struct Http3Client {
    pool: Pool,
    response_timeout: Duration,
    buffer_chunks: usize,
}

impl Http3Client {
    pub fn new(pool: Pool, response_timeout: Duration, buffer_chunks: usize) -> Self {
        Self {
            pool,
            response_timeout,
            buffer_chunks,
        }
    }

    pub fn pool(&self) -> &Pool {
        &self.pool
    }

    pub fn response_timeout(&self) -> Duration {
        self.response_timeout
    }

    /// Open a request stream to `target` and send the request head.
    ///
    /// Opening the stream on a pooled connection can fail if the peer closed
    /// it (idle timeout, GOAWAY) right after our liveness check. Nothing of
    /// the request has been sent yet, so one retry on a fresh connection is
    /// safe for every method.
    pub async fn open_stream(
        &self,
        target: &UpstreamTarget,
        req: Request<()>,
    ) -> Result<(UpstreamInfo, H3Stream), BridgeError> {
        let mut lease = self.pool.get(target).await?;
        match lease.send_request.send_request(clone_head(&req)).await {
            Ok(s) => Ok((lease.info, s)),
            Err(e) if lease.info.reused => {
                tracing::debug!(error = %e, upstream_conn = lease.info.connection_id,
                    "stale pooled connection, reconnecting");
                self.pool.invalidate(target, lease.info.connection_id).await;
                lease = self.pool.get(target).await?;
                let s = lease
                    .send_request
                    .send_request(req)
                    .await
                    .map_err(|e| h3_err(target, e))?;
                Ok((lease.info, s))
            }
            Err(e) => Err(h3_err(target, e)),
        }
    }

    pub async fn send<B>(
        &self,
        target: &UpstreamTarget,
        req: Request<()>,
        body: B,
        tracker: Arc<RequestTracker>,
    ) -> Result<Response<BridgeBody>, BridgeError>
    where
        B: Body<Data = Bytes> + Send + Unpin + 'static,
        B::Error: Into<BoxError> + Send,
    {
        let (info, stream) = self.open_stream(target, req).await?;
        tracker.set_upstream(info);

        let (send, mut recv) = stream.split();
        let upload = tokio::spawn(upload(send, body, tracker.clone()));

        let head = match tokio::time::timeout(self.response_timeout, recv.recv_response()).await {
            Ok(Ok(head)) => head,
            Ok(Err(e)) => {
                upload.abort();
                return Err(h3_err(target, e));
            }
            Err(_) => {
                upload.abort();
                recv.stop_sending(Code::H3_REQUEST_CANCELLED);
                return Err(BridgeError::Timeout {
                    stage: "waiting for HTTP/3 response headers",
                    target: target.dial.clone(),
                });
            }
        };
        tracker.set_status(head.status().as_u16());

        let (tx, body) = ChannelBody::channel(self.buffer_chunks);
        tokio::spawn(download(recv, tx, tracker, target.dial.clone()));

        let (parts, ()) = head.into_parts();
        Ok(response::from_h3(parts, body.boxed()))
    }
}

/// `http::Request` is not `Clone`; the head (no extensions) is all we send.
fn clone_head(req: &Request<()>) -> Request<()> {
    let mut r = Request::new(());
    *r.method_mut() = req.method().clone();
    *r.uri_mut() = req.uri().clone();
    *r.version_mut() = req.version();
    *r.headers_mut() = req.headers().clone();
    r
}

pub(crate) fn h3_err(target: &UpstreamTarget, e: impl std::fmt::Display) -> BridgeError {
    BridgeError::Http3 {
        target: target.dial.clone(),
        reason: e.to_string(),
    }
}

/// Client request body → HTTP/3 DATA frames (+ trailers).
async fn upload<B>(mut send: H3Send, mut body: B, tracker: Arc<RequestTracker>)
where
    B: Body<Data = Bytes> + Send + Unpin + 'static,
    B::Error: Into<BoxError> + Send,
{
    while let Some(frame) = body.frame().await {
        let frame = match frame {
            Ok(f) => f,
            Err(e) => {
                let e: BoxError = e.into();
                tracker.set_error(format!("client request body aborted: {e}"));
                send.stop_stream(Code::H3_REQUEST_CANCELLED);
                return;
            }
        };
        let res = match frame.into_data() {
            Ok(data) if data.is_empty() => continue,
            Ok(data) => {
                tracker.add_request_bytes(data.len());
                // `Bytes` is handed over without copying.
                send.send_data(data).await
            }
            Err(frame) => match frame.into_trailers() {
                Ok(trailers) => send.send_trailers(trailers).await,
                Err(_) => continue,
            },
        };
        if let Err(e) = res {
            // The origin may legitimately stop reading (e.g. it already sent
            // an error response); record it but don't treat it as fatal here.
            tracker.set_error(format!("upstream stopped accepting request body: {e}"));
            return;
        }
    }
    if let Err(e) = send.finish().await {
        tracing::debug!(error = %e, "finishing HTTP/3 request stream failed");
    }
}

/// HTTP/3 DATA frames → bounded channel → client response body.
async fn download(
    mut recv: H3Recv,
    tx: mpsc::Sender<Result<Frame<Bytes>, BridgeError>>,
    tracker: Arc<RequestTracker>,
    target: String,
) {
    loop {
        let chunk = tokio::select! {
            // Client went away while we were waiting for upstream data.
            _ = tx.closed() => None,
            r = recv.recv_data() => match r {
                Ok(Some(mut buf)) => Some(Ok(Some(buf.copy_to_bytes(buf.remaining())))),
                Ok(None) => Some(Ok(None)),
                Err(e) => Some(Err(e)),
            },
        };
        match chunk {
            None => return cancelled(&mut recv, &tracker),
            Some(Ok(Some(data))) => {
                tracker.add_response_bytes(data.len());
                // Waits while the channel is full: backpressure.
                if tx.send(Ok(Frame::data(data))).await.is_err() {
                    return cancelled(&mut recv, &tracker);
                }
            }
            Some(Ok(None)) => break,
            Some(Err(e)) => {
                let err = BridgeError::Http3 {
                    target,
                    reason: format!("response body: {e}"),
                };
                tracker.set_error(err.to_string());
                let _ = tx.send(Err(err)).await;
                return;
            }
        }
    }
    match recv.recv_trailers().await {
        Ok(Some(trailers)) => {
            let _ = tx.send(Ok(Frame::trailers(trailers))).await;
        }
        Ok(None) => {}
        Err(e) => tracing::debug!(error = %e, "reading HTTP/3 trailers failed"),
    }
}

fn cancelled(recv: &mut H3Recv, tracker: &RequestTracker) {
    tracker.set_error("client cancelled the response");
    recv.stop_sending(Code::H3_REQUEST_CANCELLED);
}
