//! Header normalisation between HTTP/1.1, HTTP/2 and HTTP/3.
//!
//! HTTP/2 and HTTP/3 forbid connection-specific header fields
//! (RFC 9113 §8.2.2, RFC 9114 §4.2). Pseudo-headers never appear in
//! `http::HeaderMap` (hyper and h3 map them to method/URI/status), and
//! HPACK/QPACK are handled by the respective codecs: the bridge works on
//! decoded semantics only.

use http::HeaderMap;
use http::header::{self, HeaderName, HeaderValue};

/// Hop-by-hop headers that must never be forwarded.
const HOP_BY_HOP: &[&str] = &[
    "connection",
    "proxy-connection",
    "keep-alive",
    "transfer-encoding",
    "upgrade",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailer",
    "http2-settings",
];

/// Remove hop-by-hop headers, including any listed in `Connection`.
/// `TE: trailers` is the only TE value allowed in HTTP/2/3 and is kept.
pub fn strip_hop_by_hop(headers: &mut HeaderMap) {
    // Headers nominated by Connection: (RFC 9110 §7.6.1)
    let nominated: Vec<HeaderName> = headers
        .get_all(header::CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .filter_map(|t| HeaderName::from_bytes(t.trim().as_bytes()).ok())
        .collect();
    for name in nominated {
        headers.remove(name);
    }

    let keep_te_trailers = headers
        .get_all(header::TE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .any(|t| t.trim().eq_ignore_ascii_case("trailers"));

    for name in HOP_BY_HOP {
        headers.remove(*name);
    }
    if keep_te_trailers {
        headers.insert(header::TE, HeaderValue::from_static("trailers"));
    }
}

/// Prepare request headers for HTTP/3. `Host` is removed because the target
/// authority travels in the `:authority` pseudo-header built from the URI.
pub fn request_to_h3(headers: &mut HeaderMap) {
    strip_hop_by_hop(headers);
    headers.remove(header::HOST);
    // 100-continue is answered by hyper on the inbound side when the body is
    // first polled; forwarding it would make the origin wait as well.
    headers.remove(header::EXPECT);
}

/// Prepare HTTP/3 response headers for HTTP/1.1 or HTTP/2 clients. hyper
/// derives framing (Content-Length / chunked / DATA frames) itself.
pub fn response_from_h3(headers: &mut HeaderMap) {
    strip_hop_by_hop(headers);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strips_hop_by_hop_and_nominated() {
        let mut h = HeaderMap::new();
        h.insert(
            "connection",
            HeaderValue::from_static("keep-alive, x-secret-hop"),
        );
        h.insert("keep-alive", HeaderValue::from_static("timeout=5"));
        h.insert("x-secret-hop", HeaderValue::from_static("1"));
        h.insert("transfer-encoding", HeaderValue::from_static("chunked"));
        h.insert("upgrade", HeaderValue::from_static("websocket"));
        h.insert(
            "proxy-authorization",
            HeaderValue::from_static("Basic Zm9v"),
        );
        h.insert("host", HeaderValue::from_static("example.test"));
        h.insert("accept", HeaderValue::from_static("*/*"));
        h.append("cookie", HeaderValue::from_static("a=1"));
        h.append("cookie", HeaderValue::from_static("b=2"));
        request_to_h3(&mut h);
        assert_eq!(h.len(), 3, "{h:?}");
        assert_eq!(h.get("accept").unwrap(), "*/*");
        assert_eq!(h.get_all("cookie").iter().count(), 2);
        assert!(h.get("host").is_none());
    }

    #[test]
    fn keeps_te_trailers_only() {
        let mut h = HeaderMap::new();
        h.insert("te", HeaderValue::from_static("gzip, trailers"));
        strip_hop_by_hop(&mut h);
        assert_eq!(h.get("te").unwrap(), "trailers");

        let mut h = HeaderMap::new();
        h.insert("te", HeaderValue::from_static("gzip"));
        strip_hop_by_hop(&mut h);
        assert!(h.get("te").is_none());
    }
}
