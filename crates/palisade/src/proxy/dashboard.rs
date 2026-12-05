//! The read-only security dashboard served under `/_palisade/*` (TS `src/proxy/dashboard.ts`):
//! JSON stats, events and skill trust, plus a self-contained HTML page. Enabled with
//! `--dashboard`; these paths are answered by the proxy and never forwarded upstream.

use std::sync::Arc;

use axum::http::header::{CACHE_CONTROL, CONTENT_TYPE};
use axum::http::{StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use jiff::{SignedDuration, Timestamp};
use palisade_core::{DatabaseError, EventQueryFilters, EventType, VerdictAction};
use serde::de::IntoDeserializer;
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::store::{Store, to_js_json};

/// The page, with `__SINCE_SECONDS__` replaced by the stats window.
const DASHBOARD_HTML: &str = include_str!("dashboard.html");

/// Whether `path` is a dashboard route (the reserved prefix).
pub fn matches(path: &str) -> bool {
    path.starts_with("/_palisade")
}

/// Answer a dashboard request.
pub async fn handle(store: Arc<Store>, uri: &Uri) -> Response {
    let query = uri.query().map(url_pairs).unwrap_or_default();
    let param = |name: &str| query.iter().find(|(k, _)| k == name).map(|(_, v)| v.as_str());

    match uri.path() {
        "/_palisade" | "/_palisade/" => {
            let seconds = js_number(param("since").unwrap_or("3600"));
            let seconds = if seconds.is_finite() {
                seconds.floor().clamp(60.0, 3600.0 * 24.0 * 30.0)
            } else {
                3600.0
            };
            let page = DASHBOARD_HTML.replacen("__SINCE_SECONDS__", &format!("{seconds}"), 1);
            ([(CONTENT_TYPE, "text/html; charset=utf-8"), (CACHE_CONTROL, "no-store")], page)
                .into_response()
        }
        "/_palisade/stats" => {
            let since = parse_since(param("since"));
            json_from(store, move |s| s.stats(since)).await
        }
        "/_palisade/events" => match event_filters(&param) {
            Some(filters) => json_from(store, move |s| s.query_events(&filters)).await,
            // An event type no row can have: TS bound it into the query and got nothing back.
            None => pretty_json(StatusCode::OK, &json!([])),
        },
        "/_palisade/skills" => json_from(store, Store::skills).await,
        _ => pretty_json(
            StatusCode::NOT_FOUND,
            &json!({"error": {"type": "not_found", "message": "Unknown dashboard route"}}),
        ),
    }
}

fn url_pairs(query: &str) -> Vec<(String, String)> {
    reqwest::Url::parse(&format!("http://palisade.local/?{query}"))
        .map(|url| url.query_pairs().into_owned().collect())
        .unwrap_or_default()
}

/// Run a store read off the async runtime and answer with its result as pretty JSON.
async fn json_from<T, F>(store: Arc<Store>, read: F) -> Response
where
    T: Serialize + Send + 'static,
    F: FnOnce(&Store) -> Result<T, DatabaseError> + Send + 'static,
{
    match tokio::task::spawn_blocking(move || read(&store)).await {
        Ok(Ok(value)) => pretty_json(StatusCode::OK, &value),
        Ok(Err(err)) => {
            tracing::error!(err = %err, "Dashboard query failed");
            internal_error()
        }
        Err(err) => {
            tracing::error!(err = %err, "Dashboard query panicked");
            internal_error()
        }
    }
}

fn internal_error() -> Response {
    pretty_json(
        StatusCode::INTERNAL_SERVER_ERROR,
        &json!({"error": {"type": "internal_error", "message": "Dashboard query failed"}}),
    )
}

/// `JSON.stringify(value, null, 2)` with the dashboard's JSON headers.
fn pretty_json<T: Serialize + ?Sized>(status: StatusCode, value: &T) -> Response {
    let body = to_js_json(value)
        .and_then(|v| serde_json::to_string_pretty(&v))
        .unwrap_or_else(|_| "null".to_owned());
    (status, [(CONTENT_TYPE, "application/json; charset=utf-8"), (CACHE_CONTROL, "no-store")], body)
        .into_response()
}

/// `since` seconds before now; the last hour when absent, not a number or not positive.
fn parse_since(raw: Option<&str>) -> Timestamp {
    let seconds = js_number(raw.unwrap_or("3600"));
    let seconds = if seconds.is_finite() && seconds > 0.0 { seconds } else { 3600.0 };
    let back = SignedDuration::try_from_secs_f64(seconds).unwrap_or(SignedDuration::MAX);
    Timestamp::now().checked_sub(back).unwrap_or(Timestamp::MIN)
}

/// The `/events` filters; `None` when `eventType` names no event type.
fn event_filters<'a>(param: &impl Fn(&str) -> Option<&'a str>) -> Option<EventQueryFilters> {
    let mut filters = EventQueryFilters::default();
    let limit = js_number(param("limit").unwrap_or("100"));
    if limit.is_finite() && limit >= 0.0 {
        filters.limit = Some(limit.floor().min(500.0) as u32);
    }
    let offset = js_number(param("offset").unwrap_or("0"));
    if offset.is_finite() && offset >= 0.0 {
        filters.offset = Some(offset.floor().min(f64::from(u32::MAX)) as u32);
    }
    filters.since = param("since").filter(|s| !s.is_empty()).and_then(parse_date);
    if let Some(name) = param("eventType").filter(|s| !s.is_empty()) {
        filters.event_type = Some(event_type(name)?);
    }
    filters.action = match param("action") {
        Some("allow") => Some(VerdictAction::Allow),
        Some("warn") => Some(VerdictAction::Warn),
        Some("block") => Some(VerdictAction::Block),
        _ => None,
    };
    Some(filters)
}

/// The event type named `s` (`request_blocked`, ...).
fn event_type(s: &str) -> Option<EventType> {
    EventType::deserialize(s.into_deserializer()).map_err(|_: serde::de::value::Error| ()).ok()
}

/// An ISO-8601 instant, or a bare date as UTC midnight (what `new Date(s)` reads).
fn parse_date(s: &str) -> Option<Timestamp> {
    s.parse::<Timestamp>().ok().or_else(|| {
        let date = s.parse::<jiff::civil::Date>().ok()?;
        jiff::tz::TimeZone::UTC.to_timestamp(date.to_datetime(jiff::civil::Time::midnight())).ok()
    })
}

/// JavaScript's `Number(string)`: surrounding whitespace ignored, empty is 0, `Infinity` and
/// `0x`/`0o`/`0b` literals allowed, anything else that is not a decimal literal is NaN.
fn js_number(s: &str) -> f64 {
    let s = s.trim();
    if s.is_empty() {
        return 0.0;
    }
    match s {
        "Infinity" | "+Infinity" => return f64::INFINITY,
        "-Infinity" => return f64::NEG_INFINITY,
        _ => {}
    }
    for (prefix, radix) in [("0x", 16), ("0X", 16), ("0o", 8), ("0O", 8), ("0b", 2), ("0B", 2)] {
        if let Some(digits) = s.strip_prefix(prefix) {
            return u64::from_str_radix(digits, radix).map_or(f64::NAN, |n| n as f64);
        }
    }
    let decimal = s.trim_start_matches(['+', '-']);
    let valid = decimal.len() + 1 >= s.len()
        && decimal
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'.' | b'e' | b'E' | b'+' | b'-'))
        && decimal.bytes().any(|b| b.is_ascii_digit());
    if valid { s.parse().unwrap_or(f64::NAN) } else { f64::NAN }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn js_number_reads_strings_like_number() {
        assert_eq!(js_number("10"), 10.0);
        assert_eq!(js_number(" 2.5 "), 2.5);
        assert_eq!(js_number(""), 0.0);
        assert_eq!(js_number("1e3"), 1000.0);
        assert_eq!(js_number("0x10"), 16.0);
        assert_eq!(js_number("-5"), -5.0);
        assert!(js_number("Infinity").is_infinite());
        for nan in ["abc", "inf", "NaN", "infinity", "1x", "--1", "."] {
            assert!(js_number(nan).is_nan(), "{nan}");
        }
    }

    #[test]
    fn event_filters_clamp_and_ignore_bad_values() {
        let query = url_pairs("limit=900&offset=-1&action=nope&since=2026-12-05");
        let param = |name: &str| query.iter().find(|(k, _)| k == name).map(|(_, v)| v.as_str());
        let filters = event_filters(&param).unwrap();
        assert_eq!(filters.limit, Some(500));
        assert_eq!(filters.offset, None);
        assert_eq!(filters.action, None);
        assert_eq!(filters.since, Some("2026-12-05T00:00:00Z".parse().unwrap()));

        let query = url_pairs("eventType=request_blocked&action=block");
        let param = |name: &str| query.iter().find(|(k, _)| k == name).map(|(_, v)| v.as_str());
        let filters = event_filters(&param).unwrap();
        assert_eq!(filters.event_type, Some(EventType::RequestBlocked));
        assert_eq!(filters.action, Some(VerdictAction::Block));
        assert_eq!(filters.limit, Some(100));

        let query = url_pairs("eventType=bogus");
        let param = |name: &str| query.iter().find(|(k, _)| k == name).map(|(_, v)| v.as_str());
        assert_eq!(event_filters(&param), None);
    }
}
