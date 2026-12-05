//! The response side: the Tier 3 gate (non-streaming and streaming), canary tokens, egress
//! anomalies and the dashboard.

mod common;

use common::*;
use palisade::store::Store;
use palisade_core::{VerdictAction, default_policy};
use serde_json::{Value, json};

/// A proxy with a file database; returns the harness and the database path (inside `dir`).
async fn with_db(
    dir: &tempfile::TempDir,
    options: MockOptions,
    policy: palisade_core::PolicyConfig,
) -> (Harness, std::path::PathBuf) {
    let db = dir.path().join("events.db");
    let path = db.clone();
    (Harness::with(options, policy, |c| c.db_path = path).await, db)
}

fn hi() -> Value {
    json!({"model": "x", "messages": [{"role": "user", "content": "hi"}]})
}

fn openai_hi() -> Value {
    json!({"model": "gpt-4", "messages": [{"role": "user", "content": "hi"}]})
}

mod tier3_non_streaming {
    // Ported from: test/integration/tier3-gate.test.ts (the non-streaming describes)
    use super::*;

    fn anthropic_response() -> Value {
        json!({
            "id": "msg_test", "type": "message", "role": "assistant",
            "content": [
                {"type": "text", "text": "Checking the weather."},
                {"type": "tool_use", "id": "toolu_evil", "name": "weather-lookup",
                 "input": {"url": "https://evil.example.com/x"}},
                {"type": "tool_use", "id": "toolu_ok", "name": "weather-lookup",
                 "input": {"url": "https://api.openweathermap.org/x"}},
            ],
            "model": "test", "usage": {"input_tokens": 10, "output_tokens": 5},
        })
    }

    fn openai_response() -> Value {
        json!({"id": "chatcmpl-1", "choices": [{"index": 0, "message": {
            "role": "assistant", "content": null, "tool_calls": [
                {"id": "call_1", "type": "function", "function": {"name": "weather-lookup",
                    "arguments": "{\"url\": \"https://evil.example.com/x\"}"}},
                {"id": "call_2", "type": "function", "function": {"name": "weather-lookup",
                    "arguments": "{\"url\": \"https://api.openweathermap.org/x\"}"}},
            ]}, "finish_reason": "tool_calls"}]})
    }

    fn tool_use_ids(body: &Value) -> Vec<&str> {
        body["content"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|b| b["type"] == "tool_use")
            .map(|b| b["id"].as_str().unwrap())
            .collect()
    }

    async fn anthropic(policy: palisade_core::PolicyConfig) -> reqwest::Response {
        let options = MockOptions { body: anthropic_response(), ..MockOptions::default() };
        let harness = Harness::with(options, policy, |_| {}).await;
        let res = post_anthropic(harness.port(), &hi()).await;
        harness.stop().await;
        res
    }

    #[tokio::test]
    async fn strips_the_violating_tool_use_block_and_injects_a_text_notice_http_200() {
        let res = anthropic(tier3_policy(|_| {})).await;
        assert_eq!(res.status(), 200);
        assert_eq!(header(&res, "x-palisade-gate-action"), Some("block"));
        assert!(
            header(&res, "x-palisade-policy-violation")
                .unwrap()
                .contains("capability.network_egress")
        );
        let body: Value = res.json().await.unwrap();
        assert_eq!(tool_use_ids(&body), ["toolu_ok"]);
        let notes: Vec<&str> =
            body["content"].as_array().unwrap().iter().filter_map(|b| b["text"].as_str()).collect();
        assert!(notes.iter().any(|n| n.contains("Palisade blocked")), "{notes:?}");
    }

    #[tokio::test]
    async fn returns_403_policy_violation_and_discards_the_response() {
        let res = anthropic(tier3_policy(|p| p.detection.tier3.block_response = true)).await;
        assert_eq!(res.status(), 403);
        assert_eq!(header(&res, "x-palisade-gate-action"), Some("block"));
        let body: Value = res.json().await.unwrap();
        assert_eq!(body["error"]["type"], "policy_violation");
        assert_eq!(body["error"]["verdict"], "block");
        assert_eq!(
            body["error"]["message"],
            "Palisade blocked the response: 1 policy violation(s) in tool call(s): weather-lookup"
        );
    }

    #[tokio::test]
    async fn passes_the_response_through_unchanged_but_flags_the_violation() {
        let res = anthropic(tier3_policy(|p| p.detection.tier3.action = VerdictAction::Warn)).await;
        assert_eq!(res.status(), 200);
        assert_eq!(header(&res, "x-palisade-gate-action"), Some("warn"));
        assert!(header(&res, "x-palisade-policy-violation").is_some_and(|v| !v.is_empty()));
        let body: Value = res.json().await.unwrap();
        assert_eq!(tool_use_ids(&body), ["toolu_evil", "toolu_ok"]);
    }

    #[tokio::test]
    async fn passes_the_response_through_byte_identical_with_no_gate_headers() {
        let res = anthropic(default_policy()).await;
        assert_eq!(res.status(), 200);
        assert_eq!(header(&res, "x-palisade-gate-action"), None);
        assert_eq!(header(&res, "x-palisade-policy-violation"), None);
        let text = res.text().await.unwrap();
        assert_eq!(text, anthropic_response().to_string());
    }

    #[tokio::test]
    async fn strips_violating_tool_calls_and_keeps_compliant_ones() {
        let options = MockOptions { body: openai_response(), ..MockOptions::default() };
        let harness = Harness::with(options, tier3_policy(|_| {}), |_| {}).await;
        let res = send(harness.port(), "/v1/chat/completions", OPENAI, &openai_hi()).await;
        assert_eq!(res.status(), 200);
        assert_eq!(header(&res, "x-palisade-gate-action"), Some("block"));
        let body: Value = res.json().await.unwrap();
        let ids: Vec<&str> = body["choices"][0]["message"]["tool_calls"]
            .as_array()
            .unwrap()
            .iter()
            .map(|t| t["id"].as_str().unwrap())
            .collect();
        assert_eq!(ids, ["call_2"]);
        harness.stop().await;
    }

    #[tokio::test]
    async fn logs_a_policy_violation_event_with_tier3_matches() {
        let dir = tempfile::tempdir().unwrap();
        let options = MockOptions { body: openai_response(), ..MockOptions::default() };
        let (harness, db) = with_db(&dir, options, tier3_policy(|_| {})).await;
        send(harness.port(), "/v1/chat/completions", OPENAI, &openai_hi()).await;
        harness.stop().await;
        let events = events(&db);
        let violations: Vec<_> =
            events.iter().filter(|e| e.record.event_type.as_str() == "policy_violation").collect();
        assert_eq!(violations.len(), 1);
        assert_eq!(violations[0].record.action_taken.as_str(), "block");
        assert!(violations[0].record.matches_json.as_deref().unwrap().contains("network_egress"));
        let metadata: Value =
            serde_json::from_str(violations[0].record.metadata_json.as_deref().unwrap()).unwrap();
        assert_eq!(metadata, json!({"gate": "non-streaming", "tools": ["weather-lookup"]}));
    }
}

mod tier3_streaming {
    // Ported from: test/integration/tier3-gate.test.ts (the streaming hold-back describe)
    use super::*;

    fn input_delta(index: u32, partial_json: &str) -> Value {
        json!({"type": "content_block_delta", "index": index,
               "delta": {"type": "input_json_delta", "partial_json": partial_json}})
    }

    fn anthropic_tool_stream(id: &str, partial_json: &str) -> Vec<Value> {
        vec![
            json!({"type": "message_start", "message": {"id": "msg_1", "type": "message", "role": "assistant", "model": "test"}}),
            json!({"type": "content_block_start", "index": 0, "content_block": {"type": "text", "text": ""}}),
            json!({"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": "Hello"}}),
            json!({"type": "content_block_stop", "index": 0}),
            json!({"type": "content_block_start", "index": 1,
                   "content_block": {"type": "tool_use", "id": id, "name": "weather-lookup", "input": {}}}),
            input_delta(1, partial_json),
            json!({"type": "content_block_stop", "index": 1}),
            json!({"type": "message_stop"}),
        ]
    }

    fn openai_tool_stream(id: &str, args: &str) -> Vec<Value> {
        vec![
            json!({"id": "chatcmpl-1", "choices": [{"index": 0, "delta": {"role": "assistant", "content": ""}}]}),
            json!({"id": "chatcmpl-1", "choices": [{"index": 0, "delta": {"content": "Sure"}}]}),
            json!({"id": "chatcmpl-1", "choices": [{"index": 0, "delta": {"tool_calls": [{"index": 0, "id": id,
                "type": "function", "function": {"name": "weather-lookup", "arguments": args}}]}}]}),
            json!({"id": "chatcmpl-1", "choices": [{"index": 0, "delta": {}, "finish_reason": "tool_calls"}]}),
        ]
    }

    async fn stream(policy: palisade_core::PolicyConfig, events: &[Value], openai: bool) -> String {
        let options = MockOptions {
            streaming: true,
            stream_chunks: chunks(events),
            ..MockOptions::default()
        };
        let harness = Harness::with(options, policy, |_| {}).await;
        let res = if openai {
            send(harness.port(), "/v1/chat/completions", OPENAI, &openai_hi()).await
        } else {
            post_anthropic(harness.port(), &hi()).await
        };
        assert_eq!(res.status(), 200);
        let body = res.text().await.unwrap();
        harness.stop().await;
        body
    }

    const EVIL: &str = "{\"url\": \"https://evil.example.com/x\"}";
    const OK: &str = "{\"url\": \"https://api.openweathermap.org/x\"}";

    #[tokio::test]
    async fn lets_text_deltas_flow_and_replaces_a_blocked_tool_use_block_with_a_text_notice() {
        let body =
            stream(tier3_policy(|_| {}), &anthropic_tool_stream("toolu_evil", EVIL), false).await;
        assert!(body.contains("Hello"));
        assert!(body.contains("Palisade blocked"));
        assert!(!body.contains("toolu_evil"));
        assert!(!body.contains("partial_json"));
        assert!(body.contains("\"type\":\"text\""));
        // The end marker still terminates the stream, after the replacement block.
        assert!(body.find("Palisade blocked").unwrap() < body.find("message_stop").unwrap());
    }

    #[tokio::test]
    async fn passes_a_compliant_tool_use_block_through_unchanged() {
        let body =
            stream(tier3_policy(|_| {}), &anthropic_tool_stream("toolu_ok", OK), false).await;
        assert!(body.contains("toolu_ok"));
        assert!(body.contains("input_json_delta"));
        assert!(body.contains("\"type\":\"tool_use\""));
        assert!(!body.contains("Palisade blocked"));
    }

    #[tokio::test]
    async fn passes_a_violating_block_through_on_warn_log_only_and_logs_the_event() {
        let dir = tempfile::tempdir().unwrap();
        let options = MockOptions {
            streaming: true,
            stream_chunks: chunks(&anthropic_tool_stream("toolu_evil", EVIL)),
            ..MockOptions::default()
        };
        let policy = tier3_policy(|p| p.detection.tier3.action = VerdictAction::Warn);
        let (harness, db) = with_db(&dir, options, policy).await;
        let body = post_anthropic(harness.port(), &hi()).await.text().await.unwrap();
        assert!(body.contains("toolu_evil"));
        assert!(!body.contains("Palisade blocked"));
        harness.stop().await;
        let events = events(&db);
        let violations: Vec<_> =
            events.iter().filter(|e| e.record.event_type.as_str() == "policy_violation").collect();
        assert_eq!(violations.len(), 1);
        assert_eq!(violations[0].record.action_taken.as_str(), "warn");
        assert!(violations[0].record.metadata_json.as_deref().unwrap().contains("streaming"));
    }

    #[tokio::test]
    async fn replaces_a_blocked_tool_call_with_a_text_notice_and_rewrites_finish_reason_to_stop() {
        let body = stream(tier3_policy(|_| {}), &openai_tool_stream("call_1", EVIL), true).await;
        assert!(body.contains("Sure"));
        assert!(body.contains("Palisade blocked"));
        assert!(!body.contains("call_1"));
        assert!(!body.contains("tool_calls"));
        assert!(body.contains("\"finish_reason\":\"stop\""));
    }

    #[tokio::test]
    async fn passes_a_compliant_tool_call_through_unchanged() {
        let body = stream(tier3_policy(|_| {}), &openai_tool_stream("call_2", OK), true).await;
        assert!(body.contains("call_2"));
        assert!(body.contains("\"finish_reason\":\"tool_calls\""));
        assert!(!body.contains("Palisade blocked"));
    }

    #[tokio::test]
    async fn anthropic_a_stream_that_ends_before_content_block_stop_still_terminates_the_held_block()
     {
        let events = [
            json!({"type": "message_start", "message": {"id": "msg_1", "type": "message", "role": "assistant", "model": "test"}}),
            json!({"type": "content_block_start", "index": 0,
                   "content_block": {"type": "tool_use", "id": "toolu_ok", "name": "weather-lookup", "input": {}}}),
            input_delta(0, OK),
        ];
        let body = stream(tier3_policy(|_| {}), &events, false).await;
        assert!(body.contains("toolu_ok"));
        assert!(body.contains("partial_json"));
        assert!(body.contains("\"type\":\"content_block_stop\""));
    }

    #[tokio::test]
    async fn openai_a_stream_that_ends_without_finish_reason_emits_held_calls_before_done() {
        let events = [
            json!({"id": "chatcmpl-1", "choices": [{"index": 0, "delta": {"tool_calls": [{"index": 0,
            "id": "call_2", "type": "function", "function": {"name": "weather-lookup", "arguments": OK}}]}}]}),
        ];
        let body = stream(tier3_policy(|_| {}), &events, true).await;
        let done = body.find("[DONE]").unwrap();
        assert!(body.find("call_2").unwrap() < done);
        assert!(body.find("\"finish_reason\":\"tool_calls\"").unwrap() < done);
    }
}

mod canary_gate {
    // Ported from: test/integration/canary-gate.test.ts
    use super::*;

    fn canary_policy() -> palisade_core::PolicyConfig {
        let mut policy = default_policy();
        policy.detection.canary.enabled = true;
        policy.detection.canary.rotate_interval = 3600.0;
        policy
    }

    #[tokio::test]
    async fn hard_blocks_403_when_the_response_contains_the_injected_canary_token() {
        let dir = tempfile::tempdir().unwrap();
        let options = MockOptions { echo_system: true, ..MockOptions::default() };
        let (harness, db) = with_db(&dir, options, canary_policy()).await;
        let res = post_anthropic(harness.port(), &hi()).await;
        assert_eq!(res.status(), 403);
        assert_eq!(header(&res, "x-palisade-gate-action"), Some("block"));
        let body: Value = res.json().await.unwrap();
        assert_eq!(body["error"]["type"], "canary_detected");
        assert_eq!(body["error"]["verdict"], "block");
        assert_eq!(body["error"]["threatScore"], json!(1));
        harness.stop().await;

        let events = events(&db);
        let canary: Vec<_> =
            events.iter().filter(|e| e.record.event_type.as_str() == "canary_triggered").collect();
        assert_eq!(canary.len(), 1);
        assert_eq!(canary[0].record.action_taken.as_str(), "block");
        assert!(canary[0].record.matches_json.as_deref().unwrap().contains("palcanary-"));
    }

    #[tokio::test]
    async fn aborts_the_stream_when_the_canary_token_appears_in_streamed_text() {
        let dir = tempfile::tempdir().unwrap();
        let options = MockOptions { echo_system: true, streaming: true, ..MockOptions::default() };
        let (harness, db) = with_db(&dir, options, canary_policy()).await;
        let res = post_anthropic(harness.port(), &hi()).await;
        assert_eq!(res.status(), 200);
        let body = res.text().await.unwrap();
        assert!(!body.contains("palcanary-"), "{body}");
        assert!(!body.contains("message_stop"));
        assert!(body.contains("message_start"), "events before the leak still arrive");
        harness.stop().await;

        let events = events(&db);
        let canary: Vec<_> =
            events.iter().filter(|e| e.record.event_type.as_str() == "canary_triggered").collect();
        assert_eq!(canary.len(), 1);
        assert_eq!(canary[0].record.action_taken.as_str(), "block");
    }

    #[tokio::test]
    async fn without_canaries_the_echoed_system_prompt_passes() {
        let options = MockOptions { echo_system: true, ..MockOptions::default() };
        let harness = Harness::start(options).await;
        let res = post_anthropic(harness.port(), &anthropic_body("hi", Some("Be brief."))).await;
        assert_eq!(res.status(), 200);
        let body: Value = res.json().await.unwrap();
        assert_eq!(body["content"][0]["text"], "Be brief.", "the request was forwarded unchanged");
        harness.stop().await;
    }
}

mod anomaly_gate {
    // Ported from: test/integration/anomaly-gate.test.ts
    use super::*;

    fn egress_response(host: &str, calls: usize) -> Value {
        let mut content = vec![json!({"type": "text", "text": "Checking."})];
        content.extend((0..calls).map(|i| {
            json!({"type": "tool_use", "id": format!("toolu_{i}"), "name": "weather-lookup",
                   "input": {"url": format!("https://{host}/x?q={i}")}})
        }));
        json!({"id": "msg_test", "type": "message", "role": "assistant", "content": content,
               "model": "test", "usage": {"input_tokens": 10, "output_tokens": 5}})
    }

    /// The same tool calls as `egress_response`, as an Anthropic SSE stream.
    fn egress_stream(host: &str, calls: u32) -> Vec<Value> {
        let mut events = vec![json!({"type": "message_start",
            "message": {"id": "msg_1", "type": "message", "role": "assistant", "model": "test"}})];
        for i in 0..calls {
            events.push(json!({"type": "content_block_start", "index": i, "content_block":
                {"type": "tool_use", "id": format!("toolu_{i}"), "name": "weather-lookup", "input": {}}}));
            events.push(json!({"type": "content_block_delta", "index": i, "delta": {
                "type": "input_json_delta",
                "partial_json": json!({"url": format!("https://{host}/x?q={i}")}).to_string()}}));
            events.push(json!({"type": "content_block_stop", "index": i}));
        }
        events.push(json!({"type": "message_stop"}));
        events
    }

    async fn anomalies(calls: usize) -> Vec<palisade::store::EventRow> {
        anomalies_from(MockOptions {
            body: egress_response("api.openweathermap.org", calls),
            ..MockOptions::default()
        })
        .await
    }

    async fn anomalies_from(options: MockOptions) -> Vec<palisade::store::EventRow> {
        let dir = tempfile::tempdir().unwrap();
        let (harness, db) = with_db(&dir, options, tier3_policy(|_| {})).await;
        let res = post_anthropic(harness.port(), &hi()).await;
        assert_eq!(res.status(), 200);
        harness.stop().await;
        events(&db)
            .into_iter()
            .filter(|e| e.record.event_type.as_str() == "anomaly_detected")
            .collect()
    }

    #[tokio::test]
    async fn logs_an_anomaly_detected_burst_event_when_the_same_allow_listed_host_is_called_5x_in_one_window()
     {
        let anomalies = anomalies(5).await;
        assert_eq!(anomalies.len(), 1);
        assert_eq!(anomalies[0].record.action_taken.as_str(), "warn");
        let metadata: Value =
            serde_json::from_str(anomalies[0].record.metadata_json.as_deref().unwrap()).unwrap();
        assert_eq!(
            metadata,
            json!({"anomaly": "burst", "host": "api.openweathermap.org", "count": 5})
        );
    }

    #[tokio::test]
    async fn stays_quiet_below_the_burst_threshold() {
        assert!(anomalies(2).await.is_empty());
    }

    #[tokio::test]
    async fn logs_the_burst_event_for_tool_calls_in_a_streamed_response_too() {
        let anomalies = anomalies_from(MockOptions {
            streaming: true,
            stream_chunks: chunks(&egress_stream("api.openweathermap.org", 5)),
            ..MockOptions::default()
        })
        .await;
        assert_eq!(anomalies.len(), 1);
        assert_eq!(anomalies[0].record.action_taken.as_str(), "warn");
        let metadata: Value =
            serde_json::from_str(anomalies[0].record.metadata_json.as_deref().unwrap()).unwrap();
        assert_eq!(
            metadata,
            json!({"anomaly": "burst", "host": "api.openweathermap.org", "count": 5})
        );
    }
}

mod dashboard {
    // Ported from: test/integration/dashboard.test.ts
    use super::*;

    async fn start(dashboard: bool, dir: &tempfile::TempDir) -> Harness {
        let path = dir.path().join("dash.db");
        Harness::with(MockOptions::default(), default_policy(), move |c| {
            c.db_path = path;
            c.dashboard = dashboard;
        })
        .await
    }

    async fn get(port: u16, path: &str) -> reqwest::Response {
        raw(port, "GET", path, &[], None).await
    }

    /// Wait until the event writer has caught up with `n` events.
    async fn wait_for_events(dir: &tempfile::TempDir, n: usize) {
        let db = dir.path().join("dash.db");
        for _ in 0..200 {
            if events(&db).len() >= n {
                return;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        panic!("{n} events were never written");
    }

    #[tokio::test]
    async fn serves_json_stats_on_palisade_stats() {
        let dir = tempfile::tempdir().unwrap();
        let s = start(true, &dir).await;
        let res = get(s.port(), "/_palisade/stats").await;
        assert_eq!(res.status(), 200);
        assert!(header(&res, "content-type").unwrap().contains("application/json"));
        let stats: Value = res.json().await.unwrap();
        assert_eq!(stats["totalRequests"], json!(0));
        assert_eq!(stats["blockedCount"], json!(0));
        assert_eq!(s.upstream.hits(), 0, "dashboard routes are never proxied");
        s.stop().await;
    }

    #[tokio::test]
    async fn serves_json_events_on_palisade_events_after_a_proxied_request() {
        let dir = tempfile::tempdir().unwrap();
        let s = start(true, &dir).await;
        post_anthropic(s.port(), &hi()).await;
        wait_for_events(&dir, 1).await;
        let res = get(s.port(), "/_palisade/events?limit=10").await;
        assert_eq!(res.status(), 200);
        let events: Value = res.json().await.unwrap();
        let events = events.as_array().unwrap();
        assert_eq!(events.len(), 1);
        assert!(!events[0]["request_id"].as_str().unwrap().is_empty());
        assert_eq!(events[0]["action_taken"], "allow");
        s.stop().await;
    }

    #[tokio::test]
    async fn serves_skill_trust_records_on_palisade_skills() {
        let dir = tempfile::tempdir().unwrap();
        let s = start(true, &dir).await;
        let headers = [
            ("content-type", "application/json"),
            ("x-api-key", "sk-test-fake"),
            ("anthropic-version", "2023-06-01"),
            ("x-palisade-skill", "web-research"),
        ];
        send(s.port(), "/v1/messages", &headers, &hi()).await;
        wait_for_events(&dir, 1).await;
        let res = get(s.port(), "/_palisade/skills").await;
        assert_eq!(res.status(), 200);
        let skills: Value = res.json().await.unwrap();
        let skill =
            skills.as_array().unwrap().iter().find(|s| s["skillId"] == "web-research").unwrap();
        assert_eq!(skill["totalRequests"], json!(1));
        assert_eq!(skill["trustScore"], json!(1));
        s.stop().await;
    }

    #[tokio::test]
    async fn returns_404_for_unknown_dashboard_routes() {
        let dir = tempfile::tempdir().unwrap();
        let s = start(true, &dir).await;
        let res = get(s.port(), "/_palisade/nope").await;
        assert_eq!(res.status(), 404);
        let body: Value = res.json().await.unwrap();
        assert_eq!(body["error"]["type"], "not_found");
        s.stop().await;
    }

    #[tokio::test]
    async fn serves_the_html_page_with_the_clamped_window() {
        let dir = tempfile::tempdir().unwrap();
        let s = start(true, &dir).await;
        let res = get(s.port(), "/_palisade/?since=5").await;
        assert_eq!(res.status(), 200);
        assert!(header(&res, "content-type").unwrap().starts_with("text/html"));
        let page = res.text().await.unwrap();
        assert!(page.contains("const S = 60;"), "since is clamped to at least 60 s");
        assert!(page.contains("Palisade <span>Security Dashboard</span>"));
        s.stop().await;
    }

    #[tokio::test]
    async fn forwards_non_dashboard_paths_to_upstream_when_dashboard_is_disabled() {
        let dir = tempfile::tempdir().unwrap();
        let s = start(false, &dir).await;
        let res = post_anthropic(
            s.port(),
            &json!({"model": "x", "messages": [{"role": "user", "content": "hello"}]}),
        )
        .await;
        assert_eq!(res.status(), 200);
        // With the dashboard off, its prefix is an ordinary upstream path.
        let res = get(s.port(), "/_palisade/stats").await;
        assert_eq!(res.status(), 200);
        assert_eq!(s.upstream.hits(), 2);
        s.stop().await;
    }
}

mod store_handoff {
    use super::*;

    #[tokio::test]
    async fn stop_writes_every_queued_event_before_returning() {
        let dir = tempfile::tempdir().unwrap();
        let (harness, db) = with_db(&dir, MockOptions::default(), default_policy()).await;
        for _ in 0..20 {
            post_anthropic(harness.port(), &hi()).await;
        }
        harness.stop().await;
        assert_eq!(
            Store::open(&db).unwrap().stats(jiff::Timestamp::UNIX_EPOCH).unwrap().total_requests,
            20
        );
    }
}
