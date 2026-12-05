//! The streaming response gate: Tier 3 checks on SSE responses as they stream (TS
//! `src/proxy/streaming-gate.ts`). Text deltas flow through untouched; tool calls are held until
//! complete, classified, and then released, rewritten or replaced.

use std::sync::Arc;

use palisade_core::detection::tier1::scorer::compute_threat_score;
use palisade_core::detection::tier3::{BlockedCall, Tier3Evaluation};
use palisade_core::providers::{Provider, parse_json_like_js};
use palisade_core::response_gate::{GateViolation, ResponseGate, block_notice, violations};
use palisade_core::{PatternMatch, ToolCall, VerdictAction};
use serde_json::{Value, json};

use super::streaming::{StreamingGate, StreamingGateSummary};

/// The per-request streaming gate for `provider`.
pub fn create_streaming_gate(
    provider: Provider,
    response_gate: Arc<ResponseGate>,
) -> Box<dyn StreamingGate> {
    match provider {
        Provider::Anthropic => Box::new(AnthropicStreamingGate::new(response_gate)),
        Provider::OpenAI => Box::new(OpenAIStreamingGate::new(response_gate)),
    }
}

/// Findings accumulated over one stream.
#[derive(Debug, Default)]
struct Findings {
    matches: Vec<PatternMatch>,
    violations: Vec<GateViolation>,
    egress_hosts: Vec<String>,
    worst: Option<VerdictAction>,
}

impl Findings {
    fn record(&mut self, evaluation: &Tier3Evaluation) {
        self.matches.extend(evaluation.matches.iter().cloned());
        self.violations.extend(violations(&evaluation.blocked_calls));
        self.worst = Some(self.worst.map_or(evaluation.action, |w| w.max(evaluation.action)));
    }

    fn summary(&self) -> StreamingGateSummary {
        StreamingGateSummary {
            action: self.worst.unwrap_or(VerdictAction::Allow),
            matches: self.matches.clone(),
            violations: self.violations.clone(),
            threat_score: compute_threat_score(&self.matches).overall,
            egress_hosts: self.egress_hosts.clone(),
        }
    }
}

/// An event's numeric `index` (key, original JSON), 0 when absent or not a number.
fn event_index(event: &Value) -> (f64, Value) {
    match event.get("index") {
        Some(index @ Value::Number(n)) => (n.as_f64().unwrap_or(0.0), index.clone()),
        _ => (0.0, json!(0)),
    }
}

/// A `tool_use` block held from `content_block_start` to `content_block_stop`.
#[derive(Debug)]
struct HeldBlock {
    key: f64,
    index: Value,
    payloads: Vec<String>,
    id: Option<String>,
    name: Option<String>,
    start_input: Value,
    json_fragments: String,
}

impl HeldBlock {
    /// The concatenated input fragments parsed as JSON, else the start input.
    fn call(&self) -> ToolCall {
        let arguments = if self.json_fragments.is_empty() {
            None
        } else {
            parse_json_like_js(&self.json_fragments)
        };
        ToolCall {
            id: self.id.clone(),
            name: self.name.clone().unwrap_or_else(|| "unknown".to_owned()),
            arguments: arguments.unwrap_or_else(|| self.start_input.clone()),
        }
    }
}

/// Anthropic: holds each `tool_use` content block until its `content_block_stop`, then passes
/// it, or replaces it with a text block carrying the block notice at the same index.
struct AnthropicStreamingGate {
    response_gate: Arc<ResponseGate>,
    held: Vec<HeldBlock>,
    findings: Findings,
    end_payload: Option<String>,
}

impl AnthropicStreamingGate {
    fn new(response_gate: Arc<ResponseGate>) -> Self {
        Self { response_gate, held: Vec::new(), findings: Findings::default(), end_payload: None }
    }

    fn held_mut(&mut self, key: f64) -> Option<&mut HeldBlock> {
        self.held.iter_mut().find(|h| h.key == key)
    }

    fn resolve(&mut self, held: HeldBlock, with_stop: bool) -> Vec<String> {
        let evaluation = self.response_gate.evaluate_calls(&[held.call()]);
        self.findings.egress_hosts.extend(evaluation.egress_hosts.iter().cloned());
        if evaluation.action != VerdictAction::Allow {
            self.findings.record(&evaluation);
        }
        if evaluation.action == VerdictAction::Block {
            return text_block_payloads(&held.index, &block_notice(&evaluation.blocked_calls));
        }
        // Allowed, or warn (log-only): the block flows through. `with_stop` terminates a block
        // the stream ended inside.
        let mut payloads = held.payloads;
        if with_stop {
            payloads.push(json!({"type": "content_block_stop", "index": held.index}).to_string());
        }
        payloads
    }
}

/// A text block at `index` carrying `text`.
fn text_block_payloads(index: &Value, text: &str) -> Vec<String> {
    vec![
        json!({"type": "content_block_start", "index": index, "content_block": {"type": "text", "text": ""}})
            .to_string(),
        json!({"type": "content_block_delta", "index": index, "delta": {"type": "text_delta", "text": text}})
            .to_string(),
        json!({"type": "content_block_stop", "index": index}).to_string(),
    ]
}

impl StreamingGate for AnthropicStreamingGate {
    fn process(&mut self, data: &str) -> Vec<String> {
        let Some(event) = parse_json_like_js(data).filter(|e| e.is_object() || e.is_array()) else {
            return vec![data.to_owned()];
        };
        let (key, index) = event_index(&event);
        match event.get("type").and_then(Value::as_str) {
            Some("message_stop") => {
                // Held until flush: blocks still open at the end are resolved first.
                self.end_payload = Some(data.to_owned());
                Vec::new()
            }
            Some("content_block_start") => {
                let block = event.get("content_block");
                if block.and_then(|b| b.get("type")).and_then(Value::as_str) != Some("tool_use") {
                    return vec![data.to_owned()];
                }
                let string = |field: &str| {
                    block.and_then(|b| b.get(field)).and_then(Value::as_str).map(str::to_owned)
                };
                let held = HeldBlock {
                    key,
                    index,
                    payloads: vec![data.to_owned()],
                    id: string("id"),
                    name: string("name"),
                    start_input: block.and_then(|b| b.get("input")).cloned().unwrap_or(Value::Null),
                    json_fragments: String::new(),
                };
                match self.held_mut(key) {
                    Some(existing) => *existing = held,
                    None => self.held.push(held),
                }
                Vec::new()
            }
            Some("content_block_delta") => {
                // {"type":"content_block_delta","index":1,"delta":{"type":"input_json_delta","partial_json":"..."}}
                let delta = event.get("delta");
                if delta.and_then(|d| d.get("type")).and_then(Value::as_str)
                    == Some("input_json_delta")
                    && let Some(held) = self.held_mut(key)
                {
                    held.payloads.push(data.to_owned());
                    if let Some(fragment) =
                        delta.and_then(|d| d.get("partial_json")).and_then(Value::as_str)
                    {
                        held.json_fragments.push_str(fragment);
                    }
                    return Vec::new();
                }
                vec![data.to_owned()]
            }
            Some("content_block_stop") => {
                let Some(at) = self.held.iter().position(|h| h.key == key) else {
                    return vec![data.to_owned()];
                };
                let mut held = self.held.remove(at);
                held.payloads.push(data.to_owned());
                self.resolve(held, false)
            }
            _ => vec![data.to_owned()],
        }
    }

    fn flush(&mut self) -> Vec<String> {
        let mut emitted = Vec::new();
        for held in std::mem::take(&mut self.held) {
            emitted.extend(self.resolve(held, true));
        }
        emitted.extend(self.end_payload.take());
        emitted
    }

    fn summary(&self) -> StreamingGateSummary {
        self.findings.summary()
    }
}

/// A streamed OpenAI tool call, keyed by its `index`.
#[derive(Debug, Default)]
struct HeldCall {
    key: f64,
    id: Option<String>,
    name: Option<String>,
    arguments: String,
}

/// OpenAI: holds every chunk carrying `tool_calls` deltas until `finish_reason: "tool_calls"`
/// (or the end of the stream), then releases them, or replaces the whole tool-call section with
/// the block notice and `finish_reason: "stop"`: a fragment stream cannot be partially stripped
/// without rebuilding valid JSON per index.
struct OpenAIStreamingGate {
    response_gate: Arc<ResponseGate>,
    chunks: Vec<String>,
    calls: Vec<HeldCall>,
    findings: Findings,
    saw_end: bool,
}

impl OpenAIStreamingGate {
    fn new(response_gate: Arc<ResponseGate>) -> Self {
        Self {
            response_gate,
            chunks: Vec::new(),
            calls: Vec::new(),
            findings: Findings::default(),
            saw_end: false,
        }
    }

    fn resolve_all(&mut self) -> Vec<String> {
        let mut blocked: Vec<BlockedCall> = Vec::new();
        for held in std::mem::take(&mut self.calls) {
            let arguments = if held.arguments.is_empty() {
                Value::String(String::new())
            } else {
                parse_json_like_js(&held.arguments).unwrap_or(Value::String(held.arguments))
            };
            let call = ToolCall {
                id: held.id,
                name: held.name.unwrap_or_else(|| "unknown".to_owned()),
                arguments,
            };
            let evaluation = self.response_gate.evaluate_calls(&[call]);
            self.findings.egress_hosts.extend(evaluation.egress_hosts.iter().cloned());
            if evaluation.action == VerdictAction::Allow {
                continue;
            }
            // TS replaces the section for warn too, unlike the Anthropic gate.
            self.findings.record(&evaluation);
            blocked.extend(evaluation.blocked_calls);
        }

        let chunks = std::mem::take(&mut self.chunks);
        if blocked.is_empty() {
            let mut emitted = chunks;
            emitted.push(
                json!({"choices": [{"index": 0, "delta": {}, "finish_reason": "tool_calls"}]})
                    .to_string(),
            );
            emitted
        } else {
            vec![
                json!({"choices": [{"index": 0, "delta": {"content": block_notice(&blocked)}}]})
                    .to_string(),
                json!({"choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}]})
                    .to_string(),
            ]
        }
    }
}

impl StreamingGate for OpenAIStreamingGate {
    fn process(&mut self, data: &str) -> Vec<String> {
        if data == "[DONE]" {
            // Held until flush so held calls are emitted before it.
            self.saw_end = true;
            return Vec::new();
        }
        let Some(event) = parse_json_like_js(data).filter(|e| e.is_object() || e.is_array()) else {
            return vec![data.to_owned()];
        };
        let Some(choice) = event.get("choices").and_then(Value::as_array).and_then(|c| c.first())
        else {
            return vec![data.to_owned()];
        };
        if !(choice.is_object() || choice.is_array()) {
            return vec![data.to_owned()];
        }

        let tool_calls =
            choice.get("delta").and_then(|d| d.get("tool_calls")).and_then(Value::as_array);
        if let Some(tool_calls) = tool_calls.filter(|t| !t.is_empty()) {
            // The whole chunk is withheld until the calls are complete.
            self.chunks.push(data.to_owned());
            for tool_call in tool_calls.iter().filter(|t| t.is_object() || t.is_array()) {
                let key = tool_call.get("index").and_then(Value::as_f64).unwrap_or(0.0);
                let at = match self.calls.iter().position(|c| c.key == key) {
                    Some(at) => at,
                    None => {
                        self.calls.push(HeldCall { key, ..HeldCall::default() });
                        self.calls.len() - 1
                    }
                };
                let held = &mut self.calls[at];
                if let Some(id) = tool_call.get("id").and_then(Value::as_str) {
                    held.id = Some(id.to_owned());
                }
                let function = tool_call.get("function");
                if let Some(name) = function.and_then(|f| f.get("name")).and_then(Value::as_str) {
                    held.name = Some(name.to_owned());
                }
                if let Some(fragment) =
                    function.and_then(|f| f.get("arguments")).and_then(Value::as_str)
                {
                    held.arguments.push_str(fragment);
                }
            }
            return Vec::new();
        }

        if choice.get("finish_reason").and_then(Value::as_str) == Some("tool_calls") {
            if self.calls.is_empty() && self.chunks.is_empty() {
                // Already resolved by an earlier finish chunk.
                return vec![data.to_owned()];
            }
            return self.resolve_all();
        }
        vec![data.to_owned()]
    }

    fn flush(&mut self) -> Vec<String> {
        let mut emitted = Vec::new();
        if !self.calls.is_empty() || !self.chunks.is_empty() {
            // A clean end without a finish_reason: resolve the held calls now.
            emitted.extend(self.resolve_all());
        }
        if self.saw_end {
            emitted.push("[DONE]".to_owned());
        }
        emitted
    }

    fn summary(&self) -> StreamingGateSummary {
        self.findings.summary()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use palisade_core::policy::default_policy;
    use palisade_core::{EgressAllowList, NetworkEgressPolicy, ToolPolicy};

    fn gate(provider: Provider, action: VerdictAction) -> Box<dyn StreamingGate> {
        let mut policy = default_policy();
        policy.detection.tier3.enabled = true;
        policy.detection.tier3.action = action;
        policy.tools.insert(
            "weather-lookup".into(),
            ToolPolicy {
                network_egress: Some(NetworkEgressPolicy::Hosts(EgressAllowList {
                    allow: vec!["api.openweathermap.org".into()],
                })),
                ..ToolPolicy::default()
            },
        );
        create_streaming_gate(provider, Arc::new(ResponseGate::new(&policy)))
    }

    fn run(gate: &mut dyn StreamingGate, events: &[Value]) -> Vec<String> {
        let mut out: Vec<String> =
            events.iter().flat_map(|e| gate.process(&e.to_string())).collect();
        out.extend(gate.flush());
        out
    }

    fn anthropic_tool_stream(id: &str, url: &str) -> Vec<Value> {
        vec![
            json!({"type": "content_block_start", "index": 0, "content_block": {"type": "text", "text": ""}}),
            json!({"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": "Hello"}}),
            json!({"type": "content_block_stop", "index": 0}),
            json!({"type": "content_block_start", "index": 1,
                   "content_block": {"type": "tool_use", "id": id, "name": "weather-lookup", "input": {}}}),
            json!({"type": "content_block_delta", "index": 1,
                   "delta": {"type": "input_json_delta", "partial_json": format!(r#"{{"url": "{url}"}}"#)}}),
            json!({"type": "content_block_stop", "index": 1}),
            json!({"type": "message_stop"}),
        ]
    }

    #[test]
    fn anthropic_block_replaces_the_tool_block_with_a_notice_at_the_same_index() {
        let mut gate = gate(Provider::Anthropic, VerdictAction::Block);
        let out =
            run(gate.as_mut(), &anthropic_tool_stream("toolu_evil", "https://evil.example.com/x"));
        assert_eq!(out.len(), 3 + 3 + 1);
        assert!(
            out[3].contains(r#""content_block":{"type":"text","text":""}"#)
                && out[3].contains(r#""index":1"#)
        );
        assert!(
            out[4]
                .contains("Palisade blocked tool call 'weather-lookup' (network_egress) by policy")
        );
        assert_eq!(out[5], r#"{"type":"content_block_stop","index":1}"#);
        assert_eq!(out[6], r#"{"type":"message_stop"}"#, "the end marker comes last");
        let summary = gate.summary();
        assert_eq!(summary.action, VerdictAction::Block);
        assert_eq!(summary.violations[0].tool, "weather-lookup");
        assert!(summary.threat_score > 0.0);
        assert_eq!(summary.egress_hosts, ["evil.example.com"]);
    }

    #[test]
    fn anthropic_allowed_and_warned_blocks_flow_through_unchanged() {
        for (action, url) in [
            (VerdictAction::Block, "https://api.openweathermap.org/x"),
            (VerdictAction::Warn, "https://evil.example.com/x"),
        ] {
            let mut gate = gate(Provider::Anthropic, action);
            let events = anthropic_tool_stream("toolu_1", url);
            let out = run(gate.as_mut(), &events);
            let expected: Vec<String> = events.iter().map(Value::to_string).collect();
            assert_eq!(out, expected, "{action:?}");
        }
    }

    #[test]
    fn anthropic_truncated_stream_terminates_the_held_block() {
        let mut gate = gate(Provider::Anthropic, VerdictAction::Block);
        let events = &anthropic_tool_stream("toolu_ok", "https://api.openweathermap.org/x")[3..5];
        let out = run(gate.as_mut(), events);
        assert_eq!(out.len(), 3);
        assert_eq!(out[2], r#"{"type":"content_block_stop","index":1}"#);
    }

    #[test]
    fn anthropic_text_and_unknown_payloads_pass_immediately() {
        let mut gate = gate(Provider::Anthropic, VerdictAction::Block);
        assert_eq!(gate.process("not json"), ["not json"]);
        assert_eq!(gate.process("[DONE]"), ["[DONE]"]);
        assert_eq!(gate.process(r#"{"type":"ping"}"#), [r#"{"type":"ping"}"#]);
    }

    fn openai_tool_stream(id: &str, url: &str) -> Vec<Value> {
        vec![
            json!({"id": "c", "choices": [{"index": 0, "delta": {"content": "Sure"}}]}),
            json!({"id": "c", "choices": [{"index": 0, "delta": {"tool_calls": [{"index": 0, "id": id,
                "type": "function", "function": {"name": "weather-lookup", "arguments": format!(r#"{{"url": "{url}"}}"#)}}]}}]}),
            json!({"id": "c", "choices": [{"index": 0, "delta": {}, "finish_reason": "tool_calls"}]}),
        ]
    }

    #[test]
    fn openai_block_replaces_the_tool_call_section_and_finishes_with_stop() {
        let mut gate = gate(Provider::OpenAI, VerdictAction::Block);
        let mut events = openai_tool_stream("call_1", "https://evil.example.com/x");
        let out = {
            let mut out: Vec<String> =
                events.iter().flat_map(|e| gate.process(&e.to_string())).collect();
            out.extend(gate.process("[DONE]"));
            out.extend(gate.flush());
            out
        };
        events.truncate(1);
        assert_eq!(out[0], events[0].to_string());
        assert!(out[1].contains("Palisade blocked tool call 'weather-lookup'"));
        assert_eq!(out[2], r#"{"choices":[{"index":0,"delta":{},"finish_reason":"stop"}]}"#);
        assert_eq!(out[3], "[DONE]");
        assert!(!out.concat().contains("call_1"));
        assert_eq!(gate.summary().action, VerdictAction::Block);
    }

    #[test]
    fn openai_allowed_calls_are_released_before_the_finish_reason() {
        let mut gate = gate(Provider::OpenAI, VerdictAction::Block);
        let events = openai_tool_stream("call_2", "https://api.openweathermap.org/x");
        let out = run(gate.as_mut(), &events);
        assert_eq!(out[1], events[1].to_string());
        assert_eq!(out[2], r#"{"choices":[{"index":0,"delta":{},"finish_reason":"tool_calls"}]}"#);
        assert_eq!(gate.summary().action, VerdictAction::Allow);
        assert_eq!(gate.summary().egress_hosts, ["api.openweathermap.org"]);
    }

    #[test]
    fn openai_held_calls_are_emitted_before_done_when_no_finish_reason_arrives() {
        let mut gate = gate(Provider::OpenAI, VerdictAction::Block);
        let events = &openai_tool_stream("call_2", "https://api.openweathermap.org/x")[1..2];
        let mut out: Vec<String> =
            events.iter().flat_map(|e| gate.process(&e.to_string())).collect();
        out.extend(gate.process("[DONE]"));
        out.extend(gate.flush());
        assert_eq!(out.len(), 3);
        assert!(out[0].contains("call_2"));
        assert!(out[1].contains(r#""finish_reason":"tool_calls""#));
        assert_eq!(out[2], "[DONE]");
    }

    #[test]
    fn openai_fragmented_arguments_are_joined_before_classification() {
        let mut gate = gate(Provider::OpenAI, VerdictAction::Block);
        let fragment = |args: &str| json!({"choices": [{"delta": {"tool_calls": [{"index": 0, "function": {"arguments": args}}]}}]});
        let mut events =
            vec![json!({"choices": [{"delta": {"tool_calls": [{"index": 0, "id": "c1",
            "function": {"name": "weather-lookup", "arguments": ""}}]}}]})];
        events.extend([fragment(r#"{"url": "https://ev"#), fragment(r#"il.example.com/x"}"#)]);
        events.push(json!({"choices": [{"delta": {}, "finish_reason": "tool_calls"}]}));
        let out = run(gate.as_mut(), &events);
        assert!(out[0].contains("Palisade blocked"), "{out:?}");
        assert_eq!(gate.summary().egress_hosts, ["evil.example.com"]);
    }
}
