//! The non-streaming response gate: Tier 3 tool-call classification on a complete response body
//! (TS `src/proxy/response-gate.ts`). Canary checks on responses are [`crate::canary`]'s.

use serde_json::{Value, json};

use crate::detection::tier1::scorer::compute_threat_score;
use crate::detection::tier3::{BlockedCall, Tier3Engine, Tier3Evaluation};
use crate::providers::{Provider, parse_json_like_js};
use crate::types::{PatternMatch, PolicyConfig, ToolCall, VerdictAction};

/// One refused tool call, as reported in headers and events.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GateViolation {
    /// Tool name.
    pub tool: String,
    /// Violated capabilities (`network_egress`, `filesystem`, `shell_exec`, `unknown_tool`).
    pub capabilities: Vec<String>,
}

/// What the gate decided about one response.
#[derive(Debug, Clone, PartialEq)]
pub struct GateResult {
    /// The verdict.
    pub action: VerdictAction,
    /// The proxy must answer 403 and discard the response.
    pub hard_block: bool,
    /// `body` is a rewritten copy of the response.
    pub modified: bool,
    /// The rewritten body, when `modified`.
    pub body: Option<Value>,
    /// Tier 3 matches.
    pub matches: Vec<PatternMatch>,
    /// Threat score of the matches (0 when allowed).
    pub threat_score: f64,
    /// The refused calls.
    pub violations: Vec<GateViolation>,
    /// Every egress host evaluated (allowed and blocked), for the anomaly tracker.
    pub egress_hosts: Vec<String>,
}

/// Response-side action gate (Tier 3). Runs once the upstream response is complete:
/// allow passes it through untouched; warn passes it through with violation headers and events;
/// block either rewrites the violating tool calls out of the body (`block_response: false`, the
/// default) or hard-blocks the response (`block_response: true`).
#[derive(Debug, Clone)]
pub struct ResponseGate {
    engine: Tier3Engine,
    block_response: bool,
}

impl ResponseGate {
    /// A gate for `policy`.
    pub fn new(policy: &PolicyConfig) -> Self {
        Self {
            engine: Tier3Engine::new(policy),
            block_response: policy.detection.tier3.block_response,
        }
    }

    /// Gate a complete response body.
    pub fn gate_non_streaming(&self, body: &Value, provider: Provider) -> GateResult {
        let evaluation = self.engine.evaluate(&provider.extract_tool_calls(body));
        let mut result = GateResult {
            action: VerdictAction::Allow,
            hard_block: false,
            modified: false,
            body: None,
            matches: Vec::new(),
            threat_score: 0.0,
            violations: Vec::new(),
            egress_hosts: Vec::new(),
        };
        if !evaluation.consulted || evaluation.action == VerdictAction::Allow {
            return GateResult {
                matches: evaluation.matches,
                egress_hosts: evaluation.egress_hosts,
                ..result
            };
        }

        result.action = evaluation.action;
        result.violations = violations(&evaluation.blocked_calls);
        result.threat_score = compute_threat_score(&evaluation.matches).overall;
        if evaluation.action == VerdictAction::Block {
            if self.block_response {
                result.hard_block = true;
            } else {
                result.modified = true;
                result.body = Some(rewrite(body, provider, &evaluation.blocked_calls));
            }
        }
        GateResult { matches: evaluation.matches, egress_hosts: evaluation.egress_hosts, ..result }
    }

    /// Evaluate a batch of tool calls (the streaming gate calls this per completed call).
    pub fn evaluate_calls(&self, calls: &[ToolCall]) -> Tier3Evaluation {
        self.engine.evaluate(calls)
    }
}

/// The violations of `blocked_calls`, for headers and events.
pub fn violations(blocked_calls: &[BlockedCall]) -> Vec<GateViolation> {
    blocked_calls
        .iter()
        .map(|b| GateViolation {
            tool: b.call.name.clone(),
            capabilities: b.capabilities.iter().map(|c| (*c).to_owned()).collect(),
        })
        .collect()
}

/// The text that replaces refused tool calls.
pub fn block_notice(blocked_calls: &[BlockedCall]) -> String {
    blocked_calls
        .iter()
        .map(|b| {
            format!(
                "Palisade blocked tool call '{}' ({}) by policy",
                b.call.name,
                b.capabilities.join(", ")
            )
        })
        .collect::<Vec<_>>()
        .join("; ")
}

fn rewrite(body: &Value, provider: Provider, blocked_calls: &[BlockedCall]) -> Value {
    match provider {
        Provider::Anthropic => rewrite_anthropic(body, blocked_calls),
        Provider::OpenAI => rewrite_openai(body, blocked_calls),
    }
}

/// Whether `call` names this response entry: same non-empty id, or same name and arguments.
fn same_call(call: &ToolCall, id: Option<&Value>, name: Option<&Value>, arguments: &Value) -> bool {
    let call_id = call.id.as_deref().filter(|id| !id.is_empty());
    if call_id.is_some() && call_id == id.and_then(Value::as_str) {
        return true;
    }
    name.and_then(Value::as_str) == Some(call.name.as_str()) && call.arguments == *arguments
}

/// Drop the refused `tool_use` blocks and append the notice as a text block.
fn rewrite_anthropic(body: &Value, blocked_calls: &[BlockedCall]) -> Value {
    let content = body.get("content").and_then(Value::as_array).cloned().unwrap_or_default();
    let mut remaining: Vec<Value> = content
        .into_iter()
        .filter(|block| {
            block.get("type").and_then(Value::as_str) != Some("tool_use")
                || !blocked_calls.iter().any(|b| {
                    let input = block.get("input").unwrap_or(&Value::Null);
                    same_call(&b.call, block.get("id"), block.get("name"), input)
                })
        })
        .collect();
    remaining.push(json!({"type": "text", "text": block_notice(blocked_calls)}));
    let mut rewritten = body.clone();
    if let Some(fields) = rewritten.as_object_mut() {
        fields.insert("content".to_owned(), Value::Array(remaining));
    }
    rewritten
}

/// Drop the refused `tool_calls`; a message left without any gets the notice as its content.
///
/// Arguments are compared after parsing them the way extraction did. TS compared
/// `JSON.stringify(call.arguments)` with the raw argument string, so a call without an id whose
/// arguments were not compact JSON survived the rewrite.
fn rewrite_openai(body: &Value, blocked_calls: &[BlockedCall]) -> Value {
    let mut rewritten = body.clone();
    let Some(choices) = rewritten.get_mut("choices").and_then(Value::as_array_mut) else {
        return rewritten;
    };
    for choice in choices {
        let Some(message) = choice.get_mut("message").and_then(Value::as_object_mut) else {
            continue;
        };
        let tool_calls = message.get("tool_calls").and_then(Value::as_array).cloned();
        let tool_calls = tool_calls.unwrap_or_default();
        let before = tool_calls.len();
        let remaining: Vec<Value> = tool_calls
            .into_iter()
            .filter(|tool_call| !is_blocked_openai_call(tool_call, blocked_calls))
            .collect();
        if remaining.len() == before {
            continue;
        }
        let emptied = remaining.is_empty();
        message.insert("tool_calls".to_owned(), Value::Array(remaining));
        if emptied {
            message.insert("content".to_owned(), Value::String(block_notice(blocked_calls)));
        }
    }
    rewritten
}

fn is_blocked_openai_call(tool_call: &Value, blocked_calls: &[BlockedCall]) -> bool {
    let function = tool_call.get("function");
    let arguments = match function.and_then(|f| f.get("arguments")) {
        Some(Value::String(raw)) => {
            parse_json_like_js(raw).unwrap_or_else(|| Value::String(raw.clone()))
        }
        other => other.cloned().unwrap_or(Value::Null),
    };
    blocked_calls.iter().any(|b| {
        let call_id = b.call.id.as_deref().filter(|id| !id.is_empty());
        if call_id.is_some() && call_id == tool_call.get("id").and_then(Value::as_str) {
            return true;
        }
        function.is_some_and(|f| same_call(&b.call, None, f.get("name"), &arguments))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::default_policy;
    use crate::types::{EgressAllowList, NetworkEgressPolicy, ToolPolicy};

    fn tier3_policy(block_response: bool, action: VerdictAction) -> PolicyConfig {
        let mut policy = default_policy();
        policy.detection.tier3.enabled = true;
        policy.detection.tier3.block_response = block_response;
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
        policy
    }

    fn anthropic_response() -> Value {
        json!({
            "id": "msg_test",
            "content": [
                {"type": "text", "text": "Checking the weather."},
                {"type": "tool_use", "id": "toolu_evil", "name": "weather-lookup",
                 "input": {"url": "https://evil.example.com/x"}},
                {"type": "tool_use", "id": "toolu_ok", "name": "weather-lookup",
                 "input": {"url": "https://api.openweathermap.org/x"}},
            ],
        })
    }

    fn openai_response(with_ids: bool) -> Value {
        let call = |id: &str, url: &str| {
            let mut call = json!({"type": "function", "function": {
                "name": "weather-lookup", "arguments": format!(r#"{{"url": "{url}"}}"#)}});
            if with_ids {
                call["id"] = json!(id);
            }
            call
        };
        json!({"choices": [{"index": 0, "message": {"role": "assistant", "content": null,
            "tool_calls": [call("call_1", "https://evil.example.com/x"),
                           call("call_2", "https://api.openweathermap.org/x")]},
            "finish_reason": "tool_calls"}]})
    }

    #[test]
    fn block_rewrites_the_violating_anthropic_block_out_and_appends_a_notice() {
        let gate = ResponseGate::new(&tier3_policy(false, VerdictAction::Block));
        let result = gate.gate_non_streaming(&anthropic_response(), Provider::Anthropic);
        assert_eq!(
            (result.action, result.hard_block, result.modified),
            (VerdictAction::Block, false, true)
        );
        assert!(result.threat_score > 0.0);
        assert_eq!(
            result.violations,
            [GateViolation {
                tool: "weather-lookup".into(),
                capabilities: vec!["network_egress".into()],
            }]
        );
        let content = result.body.unwrap()["content"].clone();
        let ids: Vec<_> = content.as_array().unwrap().iter().filter_map(|b| b.get("id")).collect();
        assert_eq!(ids, [&json!("toolu_ok")]);
        assert_eq!(
            content[2],
            json!({"type": "text", "text": "Palisade blocked tool call 'weather-lookup' (network_egress) by policy"})
        );
        assert_eq!(result.egress_hosts, ["evil.example.com", "api.openweathermap.org"]);
    }

    #[test]
    fn block_response_hard_blocks_without_a_body() {
        let gate = ResponseGate::new(&tier3_policy(true, VerdictAction::Block));
        let result = gate.gate_non_streaming(&anthropic_response(), Provider::Anthropic);
        assert_eq!(
            (result.action, result.hard_block, result.modified),
            (VerdictAction::Block, true, false)
        );
        assert_eq!(result.body, None);
    }

    #[test]
    fn warn_flags_without_touching_the_body() {
        let gate = ResponseGate::new(&tier3_policy(true, VerdictAction::Warn));
        let result = gate.gate_non_streaming(&anthropic_response(), Provider::Anthropic);
        assert_eq!(
            (result.action, result.hard_block, result.modified),
            (VerdictAction::Warn, false, false)
        );
        assert_eq!(result.violations.len(), 1);
        assert!(!result.matches.is_empty());
    }

    #[test]
    fn compliant_responses_are_allowed_with_their_egress_hosts() {
        let gate = ResponseGate::new(&tier3_policy(false, VerdictAction::Block));
        let body = json!({"content": [{"type": "tool_use", "id": "t", "name": "weather-lookup",
            "input": {"url": "https://api.openweathermap.org/x"}}]});
        let result = gate.gate_non_streaming(&body, Provider::Anthropic);
        assert_eq!((result.action, result.threat_score), (VerdictAction::Allow, 0.0));
        assert!(result.violations.is_empty());
        assert_eq!(result.egress_hosts, ["api.openweathermap.org"]);
    }

    #[test]
    fn openai_rewrite_drops_the_violating_call_by_id() {
        let gate = ResponseGate::new(&tier3_policy(false, VerdictAction::Block));
        let result = gate.gate_non_streaming(&openai_response(true), Provider::OpenAI);
        let message = &result.body.unwrap()["choices"][0]["message"];
        let ids: Vec<_> =
            message["tool_calls"].as_array().unwrap().iter().map(|c| &c["id"]).collect();
        assert_eq!(ids, [&json!("call_2")]);
        assert_eq!(message["content"], Value::Null, "content stays while calls remain");
    }

    #[test]
    fn openai_rewrite_matches_id_less_calls_by_parsed_arguments() {
        // The arguments are not compact JSON, so a string comparison would never match them.
        let gate = ResponseGate::new(&tier3_policy(false, VerdictAction::Block));
        let result = gate.gate_non_streaming(&openai_response(false), Provider::OpenAI);
        let message = &result.body.unwrap()["choices"][0]["message"];
        let urls: Vec<_> = message["tool_calls"]
            .as_array()
            .unwrap()
            .iter()
            .map(|c| c["function"]["arguments"].as_str().unwrap())
            .collect();
        assert_eq!(urls, [r#"{"url": "https://api.openweathermap.org/x"}"#]);
    }

    #[test]
    fn openai_message_left_without_calls_gets_the_notice_as_content() {
        let gate = ResponseGate::new(&tier3_policy(false, VerdictAction::Block));
        let mut body = openai_response(true);
        body["choices"][0]["message"]["tool_calls"].as_array_mut().unwrap().truncate(1);
        let result = gate.gate_non_streaming(&body, Provider::OpenAI);
        let message = &result.body.unwrap()["choices"][0]["message"];
        assert_eq!(message["tool_calls"], json!([]));
        assert_eq!(
            message["content"],
            "Palisade blocked tool call 'weather-lookup' (network_egress) by policy"
        );
        // Key order is kept: the rewritten fields stay where they were.
        let keys: Vec<_> = message.as_object().unwrap().keys().collect();
        assert_eq!(keys, ["role", "content", "tool_calls"]);
    }

    #[test]
    fn disabled_tier3_is_never_consulted() {
        let gate = ResponseGate::new(&default_policy());
        let result = gate.gate_non_streaming(&anthropic_response(), Provider::Anthropic);
        assert_eq!(result.action, VerdictAction::Allow);
        assert!(result.egress_hosts.is_empty());
    }
}
