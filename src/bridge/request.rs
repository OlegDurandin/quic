//! Inbound (HTTP/1.1, HTTP/2) request → HTTP/3 request.

use http::uri::{Authority, Scheme};
use http::{Request, Uri, request};

use super::headers;
use crate::config::{Config, Route};
use crate::error::BridgeError;

/// The resolved, allow-listed upstream for one request.
#[derive(Debug, Clone)]
pub struct ResolvedTarget {
    /// Lower-cased host name without port.
    pub host: String,
    /// Value for the HTTP/3 `:authority` pseudo-header.
    pub authority: Authority,
    pub route: Route,
}

fn split_host(authority: &str) -> Result<String, BridgeError> {
    let auth: Authority = authority
        .parse()
        .map_err(|_| BridgeError::BadRequest(format!("invalid authority {authority:?}")))?;
    Ok(auth.host().to_owned())
}

/// Work out which allow-listed host a request is for.
///
/// * inside a CONNECT tunnel the tunnel authority is authoritative and any
///   Host/`:authority` in the request must name the same host;
/// * otherwise the absolute-form URI / HTTP/2 `:authority`, then `Host`.
///
/// The upstream `:authority` is the bare host: the dial address comes from
/// the route, and the inbound port (proxy or bridge listener) is meaningless
/// to the origin.
pub fn resolve_target(
    cfg: &Config,
    parts: &request::Parts,
    tunnel: Option<&Authority>,
) -> Result<ResolvedTarget, BridgeError> {
    let from_request: Option<String> = match parts.uri.authority() {
        Some(a) => Some(a.as_str().to_owned()),
        None => parts
            .headers
            .get(http::header::HOST)
            .map(|h| {
                h.to_str()
                    .map(str::to_owned)
                    .map_err(|_| BridgeError::BadRequest("non-ASCII Host header".into()))
            })
            .transpose()?,
    };

    let host = match (tunnel, from_request.as_deref()) {
        (Some(t), req) => {
            let th = t.host();
            if let Some(req) = req {
                let rh = split_host(req)?;
                if !rh.eq_ignore_ascii_case(th) {
                    return Err(BridgeError::BadRequest(format!(
                        "request host {rh:?} does not match CONNECT tunnel host {th:?}"
                    )));
                }
            }
            th.to_owned()
        }
        (None, Some(req)) => split_host(req)?,
        (None, None) => {
            return Err(BridgeError::BadRequest(
                "request has no authority and no Host header".into(),
            ));
        }
    };
    let host = host.trim_end_matches('.').to_ascii_lowercase();

    let route = cfg
        .route_for(&host)
        .ok_or_else(|| BridgeError::NotAllowed(host.clone()))?
        .clone();
    let authority: Authority = host
        .parse()
        .map_err(|_| BridgeError::BadRequest(format!("invalid host {host:?}")))?;
    Ok(ResolvedTarget {
        host,
        authority,
        route,
    })
}

/// Build the HTTP/3 request head (the body is streamed separately).
///
/// Method, path and query are preserved; scheme is always `https` because
/// HTTP/3 only exists over TLS. Connection-specific headers are dropped and
/// `Host` folds into `:authority`.
pub fn build_h3_request(
    parts: &request::Parts,
    target: &ResolvedTarget,
) -> Result<Request<()>, BridgeError> {
    let path_and_query = parts
        .uri
        .path_and_query()
        .cloned()
        .unwrap_or_else(|| http::uri::PathAndQuery::from_static("/"));
    let uri = Uri::builder()
        .scheme(Scheme::HTTPS)
        .authority(target.authority.clone())
        .path_and_query(path_and_query)
        .build()
        .map_err(|e| BridgeError::BadRequest(format!("cannot build upstream URI: {e}")))?;

    let mut headers = parts.headers.clone();
    headers::request_to_h3(&mut headers);

    let mut req = Request::new(());
    *req.method_mut() = parts.method.clone();
    *req.uri_mut() = uri;
    *req.version_mut() = http::Version::HTTP_3;
    *req.headers_mut() = headers;
    Ok(req)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg() -> Config {
        toml::from_str(
            r#"
            [[route]]
            domain = "test.local"
            upstream = "127.0.0.1:4433"
            "#,
        )
        .unwrap()
    }

    fn parts(req: Request<()>) -> request::Parts {
        req.into_parts().0
    }

    #[test]
    fn origin_form_uses_host_header() {
        let p = parts(
            Request::get("/a/b?x=1")
                .header("host", "Test.Local:8443")
                .header("connection", "keep-alive")
                .body(())
                .unwrap(),
        );
        let t = resolve_target(&cfg(), &p, None).unwrap();
        assert_eq!(t.host, "test.local");
        let r = build_h3_request(&p, &t).unwrap();
        assert_eq!(r.uri().to_string(), "https://test.local/a/b?x=1");
        assert!(r.headers().get("host").is_none());
        assert!(r.headers().get("connection").is_none());
    }

    #[test]
    fn absolute_form_and_allow_list() {
        let p = parts(Request::get("http://test.local/x").body(()).unwrap());
        assert!(resolve_target(&cfg(), &p, None).is_ok());
        let p = parts(Request::get("http://evil.example/x").body(()).unwrap());
        assert!(matches!(
            resolve_target(&cfg(), &p, None),
            Err(BridgeError::NotAllowed(_))
        ));
    }

    #[test]
    fn tunnel_host_must_match() {
        let tunnel: Authority = "test.local:443".parse().unwrap();
        let ok = parts(
            Request::get("/")
                .header("host", "test.local")
                .body(())
                .unwrap(),
        );
        assert!(resolve_target(&cfg(), &ok, Some(&tunnel)).is_ok());
        let bad = parts(
            Request::get("/")
                .header("host", "other.local")
                .body(())
                .unwrap(),
        );
        assert!(resolve_target(&cfg(), &bad, Some(&tunnel)).is_err());
    }

    #[test]
    fn missing_host_is_bad_request() {
        let p = parts(Request::get("/").body(()).unwrap());
        assert!(matches!(
            resolve_target(&cfg(), &p, None),
            Err(BridgeError::BadRequest(_))
        ));
    }
}
