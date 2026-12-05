//! The axum proxy server (TS `src/proxy/server.ts`): request scanning and blocking, upstream
//! forwarding with reqwest, `X-Palisade-*` headers, error bodies, body limit, timeout, the
//! response gates and event logging.
//!
//! One catch-all handler serves every request. Detection runs on the blocking pool; events are
//! written by one background thread, so the database never sits on the request path.

use std::convert::Infallible;
use std::net::SocketAddr;
use std::panic::AssertUnwindSafe;
use std::sync::mpsc::{SyncSender, TrySendError};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread::JoinHandle;
use std::time::Instant;

use axum::Router;
use axum::body::{Body, Bytes};
use axum::extract::{ConnectInfo, Request, State};
use axum::http::header::{ACCEPT_ENCODING, CONTENT_TYPE};
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use futures_util::FutureExt;
use palisade_core::canary::{
    CanaryStore, CanaryStoreOptions, CanaryTextScanner, inject_canary_token, scan_for_canary,
};
use palisade_core::js::to_fixed;
use palisade_core::providers::{Provider, detect_provider, parse_json_like_js};
use palisade_core::response_gate::{GateViolation, ResponseGate};
use palisade_core::{
    BlockedError, BlockedReason, BlockedResponse, DatabaseError, DetectionEngine, DetectionError,
    DetectionResult, EventType, PatternCategory, PatternMatch, PolicyConfig, ProviderType,
    VerdictAction,
};
use serde_json::{Map, Value, json};
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle as TaskHandle;

use super::dashboard;
use super::egress_anomaly::EgressAnomalyTracker;
use super::interceptor::{
    STRIPPED_REQUEST_HEADERS, STRIPPED_RESPONSE_HEADERS, build_upstream_url, filter_headers,
    header_map, header_str, is_streaming_response,
};
use super::streaming::pipe_streaming_response;
use super::streaming_gate::create_streaming_gate;
use crate::config::ProxyConfig;
use crate::store::{NewEvent, Store, to_js_json};

/// Events waiting for the writer thread; beyond this they are dropped with a warning rather
/// than slowing requests down.
const EVENT_QUEUE: usize = 4096;
/// SSE chunks buffered towards a slow client before the upstream read waits.
const STREAM_BUFFER: usize = 32;

/// Why the proxy could not start.
#[derive(Debug, thiserror::Error)]
pub enum StartError {
    /// The event database could not be opened.
    #[error("{0}")]
    Database(#[from] DatabaseError),
    /// The detection engine could not initialize (e.g. code `tier2_model_missing`); it is this
    /// error's `source`.
    #[error("{0}")]
    Detection(#[from] DetectionError),
    /// The listen address could not be bound.
    #[error("Failed to listen on {addr}: {source}")]
    Listen {
        /// `host:port`.
        addr: String,
        /// The bind error.
        source: std::io::Error,
    },
    /// The upstream HTTP client could not be built.
    #[error("Failed to build the upstream HTTP client: {0}")]
    Client(#[source] reqwest::Error),
}

/// A running proxy. Dropping it without [`RunningProxy::stop`] leaves the server task running
/// until the runtime shuts down.
#[derive(Debug)]
pub struct RunningProxy {
    addr: SocketAddr,
    shutdown: oneshot::Sender<()>,
    server: TaskHandle<std::io::Result<()>>,
    state: Arc<ProxyState>,
}

impl RunningProxy {
    /// The address the proxy listens on.
    pub fn local_addr(&self) -> SocketAddr {
        self.addr
    }

    /// Stop accepting connections, let in-flight requests finish, release the detection engine
    /// and write every queued event before returning.
    pub async fn stop(self) {
        let _ = self.shutdown.send(());
        match self.server.await {
            Ok(Ok(())) => {}
            Ok(Err(err)) => tracing::error!(err = %err, "Proxy server error"),
            Err(err) => tracing::error!(err = %err, "Proxy server task failed"),
        }
        let state = self.state;
        let closed = tokio::task::spawn_blocking(move || {
            state.engine.close();
            state.events.close();
        });
        if let Err(err) = closed.await {
            tracing::error!(err = %err, "Failed to close the proxy cleanly");
        }
        tracing::info!("Palisade proxy stopped");
    }
}

/// Open the event database, initialize the detection engine (Tier 2 warmup) and only then start
/// listening, so the first request never meets a cold engine.
pub async fn start(config: ProxyConfig, policy: PolicyConfig) -> Result<RunningProxy, StartError> {
    let db_path = config.db_path.clone();
    let store = blocking(move || Store::open(&db_path)).await?;
    let store = Arc::new(store);

    let engine = Arc::new(DetectionEngine::new(&policy.detection));
    let warm = Arc::clone(&engine);
    blocking(move || warm.initialize()).await?;

    let client = reqwest::Client::builder()
        // A transparent proxy hands redirects to the client instead of following them with the
        // client's credentials.
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(StartError::Client)?;

    let state = Arc::new(ProxyState {
        response_gate: policy.detection.tier3.enabled.then(|| Arc::new(ResponseGate::new(&policy))),
        canary: CanaryStore::new(CanaryStoreOptions {
            enabled: policy.detection.canary.enabled,
            rotate_interval_seconds: policy.detection.canary.rotate_interval,
            grace_seconds: None,
            now: None,
        }),
        egress: EgressAnomalyTracker::default(),
        events: EventSink::new(Arc::clone(&store)),
        store,
        engine,
        client,
        config,
    });

    let addr = format!("{}:{}", state.config.host, state.config.port);
    let listener = tokio::net::TcpListener::bind(&addr)
        .await
        .map_err(|source| StartError::Listen { addr: addr.clone(), source })?;
    let local = listener.local_addr().map_err(|source| StartError::Listen { addr, source })?;

    let app = Router::new().fallback(handle).with_state(Arc::clone(&state));
    let (shutdown, signal) = oneshot::channel::<()>();
    let server = tokio::spawn(async move {
        axum::serve(listener, app.into_make_service_with_connect_info::<SocketAddr>())
            .with_graceful_shutdown(async {
                let _ = signal.await;
            })
            .await
    });
    tracing::info!(
        port = local.port(),
        host = %state.config.host,
        upstream = %state.config.upstream,
        "Palisade proxy started"
    );
    Ok(RunningProxy { addr: local, shutdown, server, state })
}

/// Run `f` on the blocking pool; a panic in it is re-raised here.
async fn blocking<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> T {
    match tokio::task::spawn_blocking(f).await {
        Ok(value) => value,
        Err(err) => std::panic::resume_unwind(err.into_panic()),
    }
}

struct ProxyState {
    config: ProxyConfig,
    engine: Arc<DetectionEngine>,
    response_gate: Option<Arc<ResponseGate>>,
    canary: CanaryStore,
    egress: EgressAnomalyTracker,
    store: Arc<Store>,
    events: EventSink,
    client: reqwest::Client,
}

impl std::fmt::Debug for ProxyState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProxyState").field("config", &self.config).finish_non_exhaustive()
    }
}

/// Writes events on one background thread, in order. TS logged with `setImmediate`; here the
/// request path only queues.
#[derive(Debug)]
struct EventSink {
    queue: Mutex<Option<SyncSender<NewEvent>>>,
    writer: Mutex<Option<JoinHandle<()>>>,
}

impl EventSink {
    fn new(store: Arc<Store>) -> Self {
        let (queue, events) = std::sync::mpsc::sync_channel::<NewEvent>(EVENT_QUEUE);
        let writer = std::thread::spawn(move || {
            for event in events {
                if let Err(err) = store.log_event(&event) {
                    tracing::error!(err = %err, request_id = %event.request_id, "Failed to log event");
                }
            }
        });
        Self { queue: Mutex::new(Some(queue)), writer: Mutex::new(Some(writer)) }
    }

    fn log(&self, event: NewEvent) {
        let queue = self.queue.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(queue) = queue.as_ref() else { return };
        if let Err(TrySendError::Full(event)) = queue.try_send(event) {
            tracing::warn!(request_id = %event.request_id, "Event queue full; event dropped");
        }
    }

    /// Stop accepting events and wait until every queued one is written.
    fn close(&self) {
        self.queue.lock().unwrap_or_else(PoisonError::into_inner).take();
        let writer = self.writer.lock().unwrap_or_else(PoisonError::into_inner).take();
        if let Some(writer) = writer
            && writer.join().is_err()
        {
            tracing::error!("Event writer thread panicked");
        }
    }
}

/// Who asked, for events.
#[derive(Debug, Clone)]
struct RequestContext {
    request_id: String,
    provider_type: ProviderType,
    path: String,
    source_ip: String,
    skill_id: Option<String>,
}

impl ProxyState {
    fn event(
        &self,
        ctx: &RequestContext,
        event_type: EventType,
        action: VerdictAction,
        threat_score: f64,
    ) -> NewEvent {
        NewEvent {
            provider: Some(ctx.provider_type),
            request_path: Some(ctx.path.clone()),
            source_ip: Some(ctx.source_ip.clone()),
            policy_file: self.config.policy_path.as_ref().map(|p| p.to_string_lossy().into_owned()),
            skill_id: ctx.skill_id.clone(),
            ..NewEvent::new(ctx.request_id.clone(), event_type, action, threat_score)
        }
    }

    fn log_gate_event(
        &self,
        ctx: &RequestContext,
        action: VerdictAction,
        matches: &[PatternMatch],
        threat_score: f64,
        violations: &[GateViolation],
        gate: &str,
    ) {
        let tools: Vec<&str> = violations.iter().map(|v| v.tool.as_str()).collect();
        let mut metadata = Map::new();
        metadata.insert("gate".into(), json!(gate));
        metadata.insert("tools".into(), json!(tools));
        self.events.log(NewEvent {
            matches: Some(matches.to_vec()),
            metadata: Some(metadata),
            ..self.event(ctx, EventType::PolicyViolation, action, threat_score)
        });
    }

    /// A canary hit is exfiltration evidence.
    fn log_canary_event(&self, ctx: &RequestContext, token: &str, gate: &str) {
        let hit = PatternMatch {
            pattern_id: "canary-token".into(),
            description: "Canary token detected in response content (possible data exfiltration)"
                .into(),
            tier: 3,
            category: PatternCategory::Exfiltration,
            confidence: 1.0,
            weight: 1.0,
            matched_text: token.to_owned(),
            // TS stored -1 ("no position"); the offset is unsigned here.
            offset: 0,
            length: token.len(),
        };
        let mut metadata = Map::new();
        metadata.insert("gate".into(), json!(gate));
        self.events.log(NewEvent {
            matches: Some(vec![hit]),
            metadata: Some(metadata),
            ..self.event(ctx, EventType::CanaryTriggered, VerdictAction::Block, 1.0)
        });
    }

    /// Feed the egress anomaly tracker and log what it flags.
    fn record_egress_hosts(&self, ctx: &RequestContext, hosts: &[String]) {
        for host in hosts {
            for anomaly in self.egress.record_egress(&ctx.source_ip, host) {
                let mut metadata = Map::new();
                metadata.insert("anomaly".into(), json!(anomaly.kind.as_str()));
                metadata.insert("host".into(), json!(anomaly.host));
                metadata.insert("count".into(), json!(anomaly.count));
                self.events.log(NewEvent {
                    metadata: Some(metadata),
                    ..self.event(ctx, EventType::AnomalyDetected, VerdictAction::Warn, 0.0)
                });
                tracing::warn!(
                    request_id = %ctx.request_id,
                    source_ip = %ctx.source_ip,
                    anomaly = anomaly.kind.as_str(),
                    host = anomaly.host.as_deref(),
                    count = anomaly.count,
                    "Egress anomaly detected: {}",
                    anomaly.kind.as_str()
                );
            }
        }
    }
}

/// The catch-all handler. A panic becomes the TS "unhandled" answer: 502 `proxy_error`.
async fn handle(
    State(state): State<Arc<ProxyState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    req: Request,
) -> Response {
    match AssertUnwindSafe(proxy_request(state, peer, req)).catch_unwind().await {
        Ok(response) => response,
        Err(_) => {
            tracing::error!("Unhandled proxy error");
            error_response(StatusCode::BAD_GATEWAY, "proxy_error", "Internal proxy error")
        }
    }
}

async fn proxy_request(state: Arc<ProxyState>, peer: SocketAddr, req: Request) -> Response {
    let config = &state.config;
    if config.dashboard && dashboard::matches(req.uri().path()) {
        return dashboard::handle(Arc::clone(&state.store), req.uri()).await;
    }

    let started = Instant::now();
    let request_id = uuid::Uuid::new_v4().to_string();
    let (parts, body) = req.into_parts();
    let raw = match axum::body::to_bytes(body, config.max_body_size).await {
        Ok(raw) => raw,
        Err(_) => {
            let message =
                format!("Request body exceeds maximum size of {} bytes", config.max_body_size);
            return error_response(StatusCode::PAYLOAD_TOO_LARGE, "payload_too_large", &message);
        }
    };

    let headers = header_map(&parts.headers);
    let (provider_type, provider) = detect_provider(&config.upstream, &headers);
    let ctx = RequestContext {
        request_id: request_id.clone(),
        provider_type,
        path: parts.uri.path_and_query().map_or("/", |p| p.as_str()).to_owned(),
        source_ip: peer.ip().to_string(),
        // Skill attribution comes from the harness via `x-palisade-skill`.
        skill_id: headers
            .get("x-palisade-skill")
            .filter(|s| !s.is_empty())
            .map(|s| s.trim().to_owned()),
    };

    let mut detection: Option<DetectionResult> = None;
    let mut body: Option<Value> = None;
    if !raw.is_empty() && parts.method == Method::POST {
        match parse_json_like_js(&String::from_utf8_lossy(&raw)) {
            Some(parsed) => {
                let texts = provider.extract_texts(&parsed);
                if !texts.is_empty() {
                    let engine = Arc::clone(&state.engine);
                    let id = request_id.clone();
                    let result = blocking(move || engine.detect(&texts, Some(&id))).await;
                    let event_type = match result.action {
                        VerdictAction::Block => EventType::RequestBlocked,
                        VerdictAction::Warn => EventType::RequestWarned,
                        VerdictAction::Allow => EventType::RequestScanned,
                    };
                    state.events.log(NewEvent {
                        matches: Some(result.matches.clone()),
                        ..state.event(&ctx, event_type, result.action, result.threat_score.overall)
                    });
                    if result.action == VerdictAction::Block {
                        return blocked_request(&result, &request_id);
                    }
                    detection = Some(result);
                }
                body = Some(parsed);
            }
            None => {
                // Fail closed: a body declared as JSON that does not parse is not forwarded.
                let content_type = header_str(&parts.headers, &CONTENT_TYPE).unwrap_or_default();
                if content_type.contains("application/json") {
                    tracing::warn!(
                        request_id,
                        method = %parts.method,
                        path = %ctx.path,
                        content_type,
                        "Blocked request with unparseable JSON body"
                    );
                    return blocked_json(
                        StatusCode::FORBIDDEN,
                        BlockedReason::UnparseableBody,
                        "Request Content-Type is application/json but body could not be parsed",
                        0.0,
                        &request_id,
                        &[],
                    );
                }
                // Not JSON: forwarded as is.
            }
        }
    }

    // The canary goes in after scanning so it never trips the pattern engine.
    let mut forward_body = raw;
    if let (Some(token), Some(parsed)) = (state.canary.current_token(), &body)
        && let Some(injected) = inject_canary_token(parsed, provider, &token)
        && let Ok(json) = to_js_json(&injected)
    {
        forward_body = Bytes::from(json.to_string());
    }

    let mut forward_headers = filter_headers(&parts.headers, &STRIPPED_REQUEST_HEADERS);
    // Uncompressed responses, so they can be scanned.
    forward_headers.insert(ACCEPT_ENCODING, HeaderValue::from_static("identity"));
    let url = build_upstream_url(&config.upstream, &ctx.path);
    let mut upstream = state
        .client
        .request(parts.method.clone(), &url)
        .headers(forward_headers)
        .timeout(config.timeout);
    if !forward_body.is_empty() || !matches!(parts.method, Method::GET | Method::HEAD) {
        upstream = upstream.body(forward_body);
    }
    let upstream = match upstream.send().await {
        Ok(response) => response,
        Err(err) => return upstream_failure(&state, &request_id, err),
    };

    let status = upstream.status();
    let mut response_headers = filter_headers(upstream.headers(), &STRIPPED_RESPONSE_HEADERS);
    if let Some(result) = &detection {
        set_header(&mut response_headers, "x-palisade-verdict", result.action.as_str());
        set_header(&mut response_headers, "x-palisade-request-id", &request_id);
        set_header(
            &mut response_headers,
            "x-palisade-threat-score",
            &to_fixed(result.threat_score.overall, 4),
        );
        set_header(&mut response_headers, "x-palisade-latency-ms", &to_fixed(result.latency_ms, 2));
        set_header(&mut response_headers, "x-palisade-tiers", &tiers(result));
    }

    let verdict = detection.as_ref().map_or("passthrough", |d| d.action.as_str());
    let response = if is_streaming_response(&response_headers) {
        stream_response(Arc::clone(&state), ctx, provider, upstream, status, response_headers)
    } else {
        match upstream.bytes().await {
            Ok(bytes) => gate_response(&state, &ctx, provider, bytes, status, response_headers),
            Err(err) => {
                tracing::error!(request_id, err = %err.without_url(), "Failed to read the upstream response");
                error_response(StatusCode::BAD_GATEWAY, "proxy_error", "Internal proxy error")
            }
        }
    };
    let elapsed = to_fixed(started.elapsed().as_secs_f64() * 1000.0, 2);
    tracing::debug!(request_id, elapsed, verdict, "Request handled");
    response
}

/// Stream an SSE response through the canary scanner and, when Tier 3 is on, the streaming gate.
fn stream_response(
    state: Arc<ProxyState>,
    ctx: RequestContext,
    provider: Provider,
    upstream: reqwest::Response,
    status: StatusCode,
    headers: HeaderMap,
) -> Response {
    let (tx, rx) = mpsc::channel::<Bytes>(STREAM_BUFFER);
    tokio::spawn(async move {
        let mut gate = state.response_gate.clone().map(|g| create_streaming_gate(provider, g));
        let mut scanner = CanaryTextScanner::new(&state.canary);
        let mut canary_hit = None;
        let mut on_text = |text: &str| match scanner.push(text) {
            Some(token) => {
                canary_hit = Some(token);
                false
            }
            None => true,
        };
        let text = pipe_streaming_response(
            upstream.bytes_stream(),
            &tx,
            provider,
            &ctx.request_id,
            gate.as_deref_mut(),
            Some(&mut on_text),
        )
        .await;
        tracing::debug!(request_id = %ctx.request_id, streamed_chars = text.chars().count(), "Streaming response complete");

        if let Some(token) = canary_hit {
            state.log_canary_event(&ctx, &token, "streaming");
            tracing::warn!(
                request_id = %ctx.request_id,
                gate = "streaming",
                "Streaming response aborted: canary token in response content"
            );
        }
        if let Some(gate) = gate {
            let summary = gate.summary();
            state.record_egress_hosts(&ctx, &summary.egress_hosts);
            if !summary.matches.is_empty() {
                state.log_gate_event(
                    &ctx,
                    summary.action,
                    &summary.matches,
                    summary.threat_score,
                    &summary.violations,
                    "streaming",
                );
                tracing::warn!(
                    request_id = %ctx.request_id,
                    violations = summary.violations.len(),
                    threat_score = summary.threat_score,
                    gate = "streaming",
                    "Streaming response gated by policy"
                );
            }
        }
        // `tx` drops here: the client sees the end of the stream after the events are queued.
    });
    let chunks = futures_util::stream::unfold(rx, |mut rx| async move {
        rx.recv().await.map(|chunk| (Ok::<_, Infallible>(chunk), rx))
    });
    (status, headers, Body::from_stream(chunks)).into_response()
}

/// Apply the Tier 3 gate and the canary check to a complete response.
fn gate_response(
    state: &ProxyState,
    ctx: &RequestContext,
    provider: Provider,
    mut body: Bytes,
    status: StatusCode,
    mut headers: HeaderMap,
) -> Response {
    let is_json =
        header_str(&headers, &CONTENT_TYPE).is_some_and(|t| t.contains("application/json"));
    if let Some(gate) = state.response_gate.as_ref().filter(|_| is_json)
        && let Some(parsed) = parse_json_like_js(&String::from_utf8_lossy(&body))
    {
        let result = gate.gate_non_streaming(&parsed, provider);
        state.record_egress_hosts(ctx, &result.egress_hosts);
        if result.action != VerdictAction::Allow {
            let ids: Vec<&str> = result.matches.iter().map(|m| m.pattern_id.as_str()).collect();
            set_header(&mut headers, "x-palisade-gate-action", result.action.as_str());
            set_header(&mut headers, "x-palisade-policy-violation", &ids.join(","));
            state.log_gate_event(
                ctx,
                result.action,
                &result.matches,
                result.threat_score,
                &result.violations,
                "non-streaming",
            );
            if result.hard_block {
                let tools: Vec<&str> = result.violations.iter().map(|v| v.tool.as_str()).collect();
                let message = format!(
                    "Palisade blocked the response: {} policy violation(s) in tool call(s): {}",
                    result.violations.len(),
                    tools.join(", ")
                );
                tracing::warn!(
                    request_id = %ctx.request_id,
                    violations = result.violations.len(),
                    threat_score = result.threat_score,
                    "Response hard-blocked by policy gate"
                );
                return blocked_json(
                    StatusCode::FORBIDDEN,
                    BlockedReason::PolicyViolation,
                    &message,
                    result.threat_score,
                    &ctx.request_id,
                    &[("x-palisade-gate-action", "block")],
                );
            }
            tracing::warn!(
                request_id = %ctx.request_id,
                violations = result.violations.len(),
                threat_score = result.threat_score,
                modified = result.modified,
                "Response gated by policy"
            );
            if let Some(rewritten) = result.body.as_ref().and_then(|b| to_js_json(b).ok()) {
                body = Bytes::from(rewritten.to_string());
            }
        }
    }

    // A canary token in the response is exfiltration evidence: hard-block.
    if let Some(token) = scan_for_canary(&String::from_utf8_lossy(&body), &state.canary) {
        state.log_canary_event(ctx, &token, "non-streaming");
        tracing::warn!(
            request_id = %ctx.request_id,
            gate = "non-streaming",
            "Response hard-blocked: canary token in response content"
        );
        return blocked_json(
            StatusCode::FORBIDDEN,
            BlockedReason::CanaryDetected,
            "Palisade blocked this response: canary token detected in response content (possible data exfiltration)",
            1.0,
            &ctx.request_id,
            &[("x-palisade-gate-action", "block")],
        );
    }
    (status, headers, body).into_response()
}

/// 403 for a request detection blocked.
fn blocked_request(result: &DetectionResult, request_id: &str) -> Response {
    let score = result.threat_score.overall;
    tracing::warn!(
        request_id,
        threat_score = score,
        match_count = result.matches.len(),
        "Request blocked"
    );
    let message = format!(
        "Palisade blocked this request: {} injection pattern(s) detected with threat score {}",
        result.matches.len(),
        to_fixed(score, 2)
    );
    blocked_json(
        StatusCode::FORBIDDEN,
        BlockedReason::PromptInjectionDetected,
        &message,
        score,
        request_id,
        &[
            ("x-palisade-verdict", "block"),
            ("x-palisade-threat-score", &to_fixed(score, 4)),
            ("x-palisade-latency-ms", &to_fixed(result.latency_ms, 2)),
            ("x-palisade-tiers", &tiers(result)),
        ],
    )
}

/// The JSON refusal body with `X-Palisade-Request-Id` and `extra` headers.
fn blocked_json(
    status: StatusCode,
    kind: BlockedReason,
    message: &str,
    threat_score: f64,
    request_id: &str,
    extra: &[(&str, &str)],
) -> Response {
    let blocked = BlockedResponse {
        error: BlockedError {
            kind,
            message: message.to_owned(),
            verdict: VerdictAction::Block,
            threat_score,
            request_id: request_id.to_owned(),
        },
    };
    let mut headers = HeaderMap::new();
    headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    set_header(&mut headers, "x-palisade-request-id", request_id);
    for (name, value) in extra {
        set_header(&mut headers, name, value);
    }
    let body = to_js_json(&blocked).map(|v| v.to_string()).unwrap_or_default();
    (status, headers, body).into_response()
}

/// `{"error": {"type", "message"}}`.
fn error_response(status: StatusCode, kind: &str, message: &str) -> Response {
    let body = json!({"error": {"type": kind, "message": message}}).to_string();
    (status, [(CONTENT_TYPE, "application/json")], body).into_response()
}

/// 504 on a timeout, 502 otherwise. The client sees the failure without the upstream URL.
fn upstream_failure(state: &ProxyState, request_id: &str, err: reqwest::Error) -> Response {
    let err = err.without_url();
    if err.is_timeout() {
        let seconds = state.config.timeout.as_secs_f64();
        let message = format!("Upstream request timed out after {seconds}s");
        tracing::warn!(request_id, "{message}");
        return error_response(StatusCode::GATEWAY_TIMEOUT, "upstream_timeout", &message);
    }
    tracing::warn!(request_id, err = ?err, "Failed to reach upstream");
    error_response(
        StatusCode::BAD_GATEWAY,
        "upstream_error",
        &format!("Failed to reach upstream: {err}"),
    )
}

fn tiers(result: &DetectionResult) -> String {
    result.tiers_executed.iter().map(u8::to_string).collect::<Vec<_>>().join(",")
}

/// Set a header; a value that is not a valid header value is skipped.
fn set_header(headers: &mut HeaderMap, name: &str, value: &str) {
    if let (Ok(name), Ok(value)) = (HeaderName::try_from(name), HeaderValue::try_from(value)) {
        headers.insert(name, value);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn closing_the_event_sink_writes_every_queued_event_first() {
        let store = Arc::new(Store::open(":memory:").unwrap());
        let sink = EventSink::new(Arc::clone(&store));
        let n = EVENT_QUEUE - 1; // all fit in the queue, so none may be dropped
        for i in 0..n {
            let event = NewEvent::new(
                format!("r{i}"),
                EventType::RequestScanned,
                VerdictAction::Allow,
                0.0,
            );
            sink.log(event);
        }
        sink.close();
        let stats = store.stats(jiff::Timestamp::UNIX_EPOCH).unwrap();
        assert_eq!(stats.total_requests, n as u64);
        // Logging after close is a no-op, not a panic.
        sink.log(NewEvent::new("late", EventType::RequestScanned, VerdictAction::Allow, 0.0));
    }

    #[test]
    fn set_header_skips_values_that_are_not_valid_header_values() {
        let mut headers = HeaderMap::new();
        set_header(&mut headers, "x-palisade-verdict", "allow");
        set_header(&mut headers, "x-palisade-bad", "line\nbreak");
        assert_eq!(headers.get("x-palisade-verdict").unwrap(), "allow");
        assert!(headers.get("x-palisade-bad").is_none());
    }
}
