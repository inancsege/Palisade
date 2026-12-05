//! Request and response helpers: upstream URL building and the headers stripped before
//! forwarding (TS `src/proxy/interceptor.ts`). The body limit is enforced where the body is read
//! in `server.rs`.

use std::collections::HashMap;

use axum::http::HeaderMap;
use axum::http::header::{CONTENT_TYPE, HeaderName};

/// Request headers never forwarded upstream: the TS list (`host`, `connection`,
/// `content-length`, `accept-encoding`) plus the other hop-by-hop headers. The body is re-sent
/// with its own length, and `accept-encoding: identity` is set so responses arrive uncompressed
/// for scanning.
pub const STRIPPED_REQUEST_HEADERS: [&str; 10] = [
    "host",
    "connection",
    "content-length",
    "accept-encoding",
    "transfer-encoding",
    "keep-alive",
    "proxy-connection",
    "te",
    "trailer",
    "upgrade",
];

/// Upstream response headers not copied to the client: hop-by-hop headers and the length, which
/// the server sets for the body it actually sends.
pub const STRIPPED_RESPONSE_HEADERS: [&str; 8] = [
    "connection",
    "content-length",
    "transfer-encoding",
    "keep-alive",
    "proxy-connection",
    "te",
    "trailer",
    "upgrade",
];

/// Whether the response is a server-sent event stream.
pub fn is_streaming_response(headers: &HeaderMap) -> bool {
    headers
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.contains("text/event-stream"))
}

/// `upstream` (one trailing slash removed) followed by the original path and query.
pub fn build_upstream_url(upstream: &str, original_path: &str) -> String {
    let base = upstream.strip_suffix('/').unwrap_or(upstream);
    format!("{base}{original_path}")
}

/// `headers` without the `exclude`d names (case-insensitive).
pub fn filter_headers(headers: &HeaderMap, exclude: &[&str]) -> HeaderMap {
    let mut filtered = HeaderMap::with_capacity(headers.len());
    for (name, value) in headers {
        if !exclude.iter().any(|e| name.as_str().eq_ignore_ascii_case(e)) {
            filtered.append(name.clone(), value.clone());
        }
    }
    filtered
}

/// Lower-case header name → value, repeated headers joined with `", "` (Node's view of
/// `req.headers`), for provider detection.
pub fn header_map(headers: &HeaderMap) -> HashMap<String, String> {
    let mut map: HashMap<String, String> = HashMap::new();
    for (name, value) in headers {
        let value = String::from_utf8_lossy(value.as_bytes());
        map.entry(name.as_str().to_owned())
            .and_modify(|joined| {
                joined.push_str(", ");
                joined.push_str(&value);
            })
            .or_insert_with(|| value.into_owned());
    }
    map
}

/// The value of a header as text, if it is valid ASCII.
pub fn header_str<'a>(headers: &'a HeaderMap, name: &HeaderName) -> Option<&'a str> {
    headers.get(name).and_then(|v| v.to_str().ok())
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;

    #[test]
    fn build_upstream_url_joins_without_doubling_the_slash() {
        assert_eq!(
            build_upstream_url("https://api.anthropic.com/", "/v1/messages?beta=1"),
            "https://api.anthropic.com/v1/messages?beta=1"
        );
        assert_eq!(
            build_upstream_url("http://127.0.0.1:9/api", "/v1/x"),
            "http://127.0.0.1:9/api/v1/x"
        );
    }

    #[test]
    fn streaming_is_detected_from_the_content_type() {
        let mut headers = HeaderMap::new();
        assert!(!is_streaming_response(&headers));
        headers.insert(CONTENT_TYPE, HeaderValue::from_static("text/event-stream; charset=utf-8"));
        assert!(is_streaming_response(&headers));
        headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        assert!(!is_streaming_response(&headers));
    }

    #[test]
    fn filter_headers_drops_excluded_names_and_keeps_repeats() {
        let mut headers = HeaderMap::new();
        headers.insert("host", HeaderValue::from_static("localhost"));
        headers.insert("x-api-key", HeaderValue::from_static("k"));
        headers.append("x-multi", HeaderValue::from_static("a"));
        headers.append("x-multi", HeaderValue::from_static("b"));
        let filtered = filter_headers(&headers, &STRIPPED_REQUEST_HEADERS);
        assert!(filtered.get("host").is_none());
        assert_eq!(filtered.get_all("x-multi").iter().count(), 2);
        assert_eq!(header_map(&filtered).get("x-multi").map(String::as_str), Some("a, b"));
    }
}
