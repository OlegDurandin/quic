//! Body types used on the client-facing side.

use std::pin::Pin;
use std::task::{Context, Poll};

use bytes::Bytes;
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Empty, Full};
use hyper::body::{Body, Frame};
use tokio::sync::mpsc;

use crate::error::BridgeError;

/// Response body handed to hyper for every inbound response.
pub type BridgeBody = BoxBody<Bytes, BridgeError>;

pub fn full(data: impl Into<Bytes>) -> BridgeBody {
    Full::new(data.into())
        .map_err(|never| match never {})
        .boxed()
}

pub fn empty() -> BridgeBody {
    Empty::new().map_err(|never| match never {}).boxed()
}

/// Body fed by a bounded channel. The producer (the HTTP/3 download task)
/// blocks when the channel is full, which stops reading from the QUIC stream
/// and lets QUIC flow control push back on the origin: end-to-end
/// backpressure with at most `capacity` chunks buffered. Dropping the body
/// (client went away) closes the channel and the producer cancels the
/// upstream stream.
pub struct ChannelBody {
    rx: mpsc::Receiver<Result<Frame<Bytes>, BridgeError>>,
}

impl ChannelBody {
    pub fn channel(
        capacity: usize,
    ) -> (mpsc::Sender<Result<Frame<Bytes>, BridgeError>>, ChannelBody) {
        let (tx, rx) = mpsc::channel(capacity);
        (tx, ChannelBody { rx })
    }
}

impl Body for ChannelBody {
    type Data = Bytes;
    type Error = BridgeError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BridgeError>>> {
        self.rx.poll_recv(cx)
    }
}
