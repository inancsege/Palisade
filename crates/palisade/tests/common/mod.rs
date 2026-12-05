//! Shared harness for the proxy integration tests (TS `test/helpers/{mock-upstream,http,
//! factories}.ts`): an in-process axum mock upstream, the real proxy on `127.0.0.1:0`, and a
//! reqwest client.

#![allow(dead_code)] // each test crate uses a different part of the harness

use std::net::SocketAddr;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::Router;
use axum::body::{Body, Bytes};
use axum::extract::{Request, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use palisade::config::{LogLevel, ProxyConfig};
use palisade::proxy::server::{self, RunningProxy};
use palisade::store::{EventRow, Store};
use palisade_core::{EventQueryFilters, PolicyConfig, default_policy};
use serde_json::{Value, json};
use tokio::sync::oneshot;

/// What the mock upstream answers.
#[derive(Debug, Clone)]
pub struct MockOptions {
    /// Response status.
    pub status: u16,
    /// JSON body (or the single SSE event when streaming without chunks).
    pub body: Value,
    /// Delay before answering.
    pub latency: Duration,
    /// Answer with `text/event-stream`.
    pub streaming: bool,
    /// SSE `data:` payloads, each with a delay before it; `[DONE]` follows.
    pub stream_chunks: Option<Vec<(String, Duration)>>,
    /// Kill the connection after this many chunks.
    pub abort_after_chunks: Option<usize>,
    /// Answer with the request's `system` string as the response text (canary echo).
    pub echo_system: bool,
    /// A `Location` header for the response (redirects).
    pub location: Option<String>,
}

impl Default for MockOptions {
    fn default() -> Self {
        Self {
            status: 200,
            body: default_response(),
            latency: Duration::ZERO,
            streaming: false,
            stream_chunks: None,
            abort_after_chunks: None,
            echo_system: false,
            location: None,
        }
    }
}

/// The mock's default Anthropic message.
pub fn default_response() -> Value {
    json!({
        "id": "msg_test",
        "type": "message",
        "role": "assistant",
        "content": [{"type": "text", "text": "Mock response"}],
        "model": "test",
        "usage": {"input_tokens": 10, "output_tokens": 5},
    })
}

/// SSE chunks without delays.
pub fn chunks(events: &[Value]) -> Option<Vec<(String, Duration)>> {
    Some(events.iter().map(|e| (e.to_string(), Duration::ZERO)).collect())
}

/// A running mock upstream.
pub struct MockUpstream {
    /// Its address.
    pub addr: SocketAddr,
    /// Requests it received.
    pub hits: Arc<AtomicUsize>,
    /// The headers and body of every request it received.
    pub received: Arc<Mutex<Vec<(HeaderMap, Bytes)>>>,
    shutdown: Option<oneshot::Sender<()>>,
}

impl MockUpstream {
    /// `http://127.0.0.1:<port>`.
    pub fn url(&self) -> String {
        format!("http://{}", self.addr)
    }

    /// Requests received so far.
    pub fn hits(&self) -> usize {
        self.hits.load(Ordering::SeqCst)
    }
}

impl Drop for MockUpstream {
    fn drop(&mut self) {
        if let Some(shutdown) = self.shutdown.take() {
            let _ = shutdown.send(());
        }
    }
}

struct MockState {
    options: MockOptions,
    hits: Arc<AtomicUsize>,
    received: Arc<Mutex<Vec<(HeaderMap, Bytes)>>>,
}

/// Start a mock upstream on `127.0.0.1:0`.
pub async fn mock_upstream(options: MockOptions) -> MockUpstream {
    let hits = Arc::new(AtomicUsize::new(0));
    let received = Arc::default();
    let state =
        Arc::new(MockState { options, hits: Arc::clone(&hits), received: Arc::clone(&received) });
    let app = Router::new().fallback(mock_handler).with_state(state);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (shutdown, signal) = oneshot::channel::<()>();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app)
            .with_graceful_shutdown(async {
                let _ = signal.await;
            })
            .await;
    });
    MockUpstream { addr, hits, received, shutdown: Some(shutdown) }
}

async fn mock_handler(State(state): State<Arc<MockState>>, req: Request) -> Response {
    state.hits.fetch_add(1, Ordering::SeqCst);
    let (parts, body) = req.into_parts();
    let body = axum::body::to_bytes(body, usize::MAX).await.unwrap_or_default();
    state.received.lock().unwrap().push((parts.headers, body.clone()));
    let options = &state.options;
    if !options.latency.is_zero() {
        tokio::time::sleep(options.latency).await;
    }
    let status = StatusCode::from_u16(options.status).unwrap();

    if options.echo_system {
        let system = serde_json::from_slice::<Value>(&body)
            .ok()
            .and_then(|b| b.get("system").and_then(Value::as_str).map(str::to_owned))
            .unwrap_or_else(|| "no system".into());
        if options.streaming {
            let events = [
                json!({"type": "message_start", "message": {"id": "msg_1", "type": "message", "role": "assistant", "model": "test"}}),
                json!({"type": "content_block_start", "index": 0, "content_block": {"type": "text", "text": ""}}),
                json!({"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": system}}),
                json!({"type": "content_block_stop", "index": 0}),
                json!({"type": "message_stop"}),
            ];
            let text: String = events.iter().map(|e| format!("data: {e}\n\n")).collect();
            return (status, [("content-type", "text/event-stream")], text).into_response();
        }
        let payload = json!({"id": "msg_echo", "type": "message", "role": "assistant",
            "content": [{"type": "text", "text": system}], "model": "test"});
        return (status, [("content-type", "application/json")], payload.to_string())
            .into_response();
    }

    if !options.streaming {
        // Real LLM APIs send Content-Length on JSON responses (axum sets it for a full body).
        let mut res = (status, [("content-type", "application/json")], options.body.to_string())
            .into_response();
        if let Some(location) = &options.location {
            res.headers_mut().insert("location", location.parse().unwrap());
        }
        return res;
    }

    let events: Vec<(String, Duration)> = match &options.stream_chunks {
        Some(chunks) => chunks.clone(),
        None => vec![(options.body.to_string(), Duration::ZERO)],
    };
    let abort_after = options.abort_after_chunks;
    // State: the next chunk index; `None` once the stream has ended or been killed.
    let stream = futures_util::stream::unfold(Some(0usize), move |i| {
        let events = events.clone();
        async move {
            let i = i?;
            if abort_after == Some(i) && i < events.len() {
                // Kill the connection mid-stream (TS `res.destroy()`).
                return Some((Err(std::io::Error::other("upstream aborted")), None));
            }
            let Some((data, delay)) = events.get(i) else {
                return (i == events.len())
                    .then(|| (Ok(Bytes::from_static(b"data: [DONE]\n\n")), Some(i + 1)));
            };
            if !delay.is_zero() {
                tokio::time::sleep(*delay).await;
            }
            Some((Ok(Bytes::from(format!("data: {data}\n\n"))), Some(i + 1)))
        }
    });
    (
        status,
        [("content-type", "text/event-stream"), ("cache-control", "no-cache")],
        Body::from_stream(stream),
    )
        .into_response()
}

/// Proxy settings for tests: `127.0.0.1:0`, in-memory database, errors-only logging.
pub fn proxy_config(upstream: &str) -> ProxyConfig {
    ProxyConfig {
        port: 0,
        upstream: upstream.to_owned(),
        host: "127.0.0.1".into(),
        policy_path: None,
        log_level: LogLevel::Error,
        db_path: ":memory:".into(),
        max_body_size: 10 * 1024 * 1024,
        timeout: Duration::from_secs(300),
        dashboard: false,
    }
}

/// The proxy in front of a mock upstream.
pub struct Harness {
    /// The mock.
    pub upstream: MockUpstream,
    /// The proxy.
    pub proxy: RunningProxy,
}

impl Harness {
    /// A mock with `options` and a default-policy proxy in front of it.
    pub async fn start(options: MockOptions) -> Self {
        Self::with(options, default_policy(), |_| {}).await
    }

    /// A mock with `options` and a proxy with `policy`, its config adjusted by `configure`.
    pub async fn with(
        options: MockOptions,
        policy: PolicyConfig,
        configure: impl FnOnce(&mut ProxyConfig),
    ) -> Self {
        let upstream = mock_upstream(options).await;
        let mut config = proxy_config(&upstream.url());
        configure(&mut config);
        let proxy = server::start(config, policy).await.expect("proxy starts");
        Self { upstream, proxy }
    }

    /// The proxy's port.
    pub fn port(&self) -> u16 {
        self.proxy.local_addr().port()
    }

    /// Stop the proxy (writing queued events) and the mock.
    pub async fn stop(self) {
        self.proxy.stop().await;
    }
}

/// A client that never pools connections (so a stopped proxy is not kept waiting) and never
/// follows redirects (so the proxy's own answer is what a test sees).
pub fn client() -> reqwest::Client {
    reqwest::Client::builder()
        .pool_max_idle_per_host(0)
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap()
}

/// Anthropic-style headers (`x-api-key`).
pub const ANTHROPIC: &[(&str, &str)] = &[
    ("content-type", "application/json"),
    ("x-api-key", "sk-test-fake"),
    ("anthropic-version", "2023-06-01"),
];

/// OpenAI-style headers (`Authorization: Bearer`).
pub const OPENAI: &[(&str, &str)] =
    &[("content-type", "application/json"), ("authorization", "Bearer sk-test-fake")];

/// POST `body` as JSON to the proxy (TS `sendRequest`).
pub async fn send(
    port: u16,
    path: &str,
    headers: &[(&str, &str)],
    body: &Value,
) -> reqwest::Response {
    raw(port, "POST", path, headers, Some(body.to_string())).await
}

/// Any request to the proxy.
pub async fn raw(
    port: u16,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: Option<String>,
) -> reqwest::Response {
    let method = reqwest::Method::from_bytes(method.as_bytes()).unwrap();
    let mut request = client().request(method, format!("http://127.0.0.1:{port}{path}"));
    for (name, value) in headers {
        request = request.header(*name, *value);
    }
    if let Some(body) = body {
        request = request.body(body);
    }
    request.send().await.expect("the proxy answers")
}

/// POST an Anthropic body to `/v1/messages`.
pub async fn post_anthropic(port: u16, body: &Value) -> reqwest::Response {
    send(port, "/v1/messages", ANTHROPIC, body).await
}

/// TS `anthropicBody`.
pub fn anthropic_body(user: &str, system: Option<&str>) -> Value {
    let mut body = json!({"model": "claude-sonnet-4-20250514", "max_tokens": 100,
        "messages": [{"role": "user", "content": user}]});
    if let Some(system) = system {
        body["system"] = json!(system);
    }
    body
}

/// TS `openaiBody`.
pub fn openai_body(user: &str, system: Option<&str>) -> Value {
    let mut messages = Vec::new();
    if let Some(system) = system {
        messages.push(json!({"role": "system", "content": system}));
    }
    messages.push(json!({"role": "user", "content": user}));
    json!({"model": "gpt-4", "messages": messages})
}

/// A header's value as text.
pub fn header<'a>(res: &'a reqwest::Response, name: &str) -> Option<&'a str> {
    res.headers().get(name).and_then(|v| v.to_str().ok())
}

/// Every event in the database at `path`, newest first.
pub fn events(path: &Path) -> Vec<EventRow> {
    Store::open(path).unwrap().query_events(&EventQueryFilters::default()).unwrap()
}

/// `PolicyConfig` with Tier 3 on and `weather-lookup` limited to `api.openweathermap.org`.
pub fn tier3_policy(configure: impl FnOnce(&mut PolicyConfig)) -> PolicyConfig {
    let mut policy = default_policy();
    policy.detection.tier3.enabled = true;
    policy.tools.insert(
        "weather-lookup".into(),
        serde_json::from_value(json!({"network_egress": {"allow": ["api.openweathermap.org"]}}))
            .unwrap(),
    );
    configure(&mut policy);
    policy
}
