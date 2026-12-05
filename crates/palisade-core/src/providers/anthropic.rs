//! Anthropic Messages API bodies (TS `src/proxy/providers/anthropic.ts`).

use serde_json::Value;

use super::{append_to_prompt, extracted, parse_json_like_js};
use crate::types::{ExtractedText, ToolCall};

/// System prompt (string, or `text` of each array block) then every message's string content
/// or `type: text` blocks. Roles that are not strings read as `unknown`.
pub(super) fn extract_texts(body: &Value) -> Vec<ExtractedText> {
    let mut texts = Vec::new();

    match body.get("system") {
        Some(Value::String(system)) => texts.push(extracted("system".to_owned(), "system", system)),
        // System blocks need only a string `text`; their `type` is not checked (as in TS).
        Some(Value::Array(blocks)) => {
            for (i, block) in blocks.iter().enumerate() {
                if let Some(text) = block.get("text").and_then(Value::as_str) {
                    texts.push(extracted(format!("system[{i}].text"), "system", text));
                }
            }
        }
        _ => {}
    }

    let Some(Value::Array(messages)) = body.get("messages") else { return texts };
    for (i, msg) in messages.iter().enumerate() {
        let role = msg.get("role").and_then(Value::as_str).unwrap_or("unknown");
        match msg.get("content") {
            Some(Value::String(content)) => {
                texts.push(extracted(format!("messages[{i}].content"), role, content));
            }
            Some(Value::Array(blocks)) => {
                for (j, block) in blocks.iter().enumerate() {
                    if block.get("type").and_then(Value::as_str) == Some("text")
                        && let Some(text) = block.get("text").and_then(Value::as_str)
                    {
                        texts.push(extracted(
                            format!("messages[{i}].content[{j}].text"),
                            role,
                            text,
                        ));
                    }
                }
            }
            _ => {}
        }
    }
    texts
}

/// Every `type: tool_use` block with a string `name` in a response's `content` array.
pub(super) fn extract_tool_calls(body: &Value) -> Vec<ToolCall> {
    let Some(Value::Array(content)) = body.get("content") else { return Vec::new() };
    content
        .iter()
        .filter(|block| block.get("type").and_then(Value::as_str) == Some("tool_use"))
        .filter_map(|block| {
            Some(ToolCall {
                id: block.get("id").and_then(Value::as_str).map(str::to_owned),
                name: block.get("name")?.as_str()?.to_owned(),
                arguments: block.get("input").cloned().unwrap_or(Value::Null),
            })
        })
        .collect()
}

/// `delta.text` of a `content_block_delta` event whose delta is a `text_delta`.
pub(super) fn streaming_text(event: &Value) -> Option<&str> {
    if event.get("type")?.as_str()? != "content_block_delta" {
        return None;
    }
    let delta = event.get("delta")?;
    if delta.get("type")?.as_str()? != "text_delta" {
        return None;
    }
    delta.get("text")?.as_str()
}

pub(super) fn append_system_text(body: &mut Value, text: &str) -> bool {
    let Some(fields) = body.as_object_mut() else { return false };
    match fields.get_mut("system") {
        Some(system) => append_to_prompt(system, text),
        None => {
            fields.insert("system".to_owned(), Value::String(text.to_owned()));
            true
        }
    }
}

/// A `tool_use` block between its `content_block_start` and `content_block_stop`.
#[derive(Debug)]
struct PendingToolBlock {
    id: Option<String>,
    name: Option<String>,
    start_input: Value,
    json: String,
}

impl PendingToolBlock {
    /// The concatenated deltas parsed as the input, else the start input (no deltas, or deltas
    /// that are not valid JSON on their own, e.g. after a mid-stream abort).
    fn into_tool_call(self) -> ToolCall {
        ToolCall {
            id: self.id,
            name: self.name.unwrap_or_else(|| "unknown".to_owned()),
            arguments: parse_json_like_js(&self.json).unwrap_or(self.start_input),
        }
    }
}

/// Assembles the tool calls of ONE streaming Anthropic response (TS
/// `AnthropicToolCallAccumulator`). `content_block_start` seeds a `tool_use` block,
/// `input_json_delta` fragments concatenate into its input JSON, and the block is returned as a
/// [`ToolCall`] at `content_block_stop`.
#[derive(Debug, Default)]
pub struct AnthropicToolCallAccumulator {
    /// Open blocks keyed by event `index`, compared as JS numbers (`1 == 1.0`).
    // ponytail: linear lookup, fine for the handful of blocks one response opens.
    pending: Vec<(f64, PendingToolBlock)>,
}

impl AnthropicToolCallAccumulator {
    /// Feed one JSON-parsed SSE `data` payload; returns the calls it completed.
    pub fn ingest(&mut self, event: &Value) -> Vec<ToolCall> {
        // Only `content_block_start` defaults a missing index to 0; deltas and stops without a
        // numeric index match nothing, as in TS.
        let index = event.get("index").and_then(Value::as_f64);
        match event.get("type").and_then(Value::as_str) {
            Some("content_block_start") => {
                let Some(block) = event.get("content_block") else { return Vec::new() };
                if block.get("type").and_then(Value::as_str) != Some("tool_use") {
                    return Vec::new();
                }
                let pending = PendingToolBlock {
                    id: block.get("id").and_then(Value::as_str).map(str::to_owned),
                    name: block.get("name").and_then(Value::as_str).map(str::to_owned),
                    start_input: block.get("input").cloned().unwrap_or(Value::Null),
                    json: String::new(),
                };
                let index = index.unwrap_or(0.0);
                match self.pending.iter_mut().find(|(k, _)| *k == index) {
                    Some(slot) => slot.1 = pending,
                    None => self.pending.push((index, pending)),
                }
            }
            Some("content_block_delta") => {
                let Some(delta) = event.get("delta") else { return Vec::new() };
                if delta.get("type").and_then(Value::as_str) == Some("input_json_delta")
                    && let Some(fragment) = delta.get("partial_json").and_then(Value::as_str)
                    && let Some(index) = index
                    && let Some((_, pending)) = self.pending.iter_mut().find(|(k, _)| *k == index)
                {
                    pending.json.push_str(fragment);
                }
            }
            Some("content_block_stop") => {
                if let Some(index) = index
                    && let Some(pos) = self.pending.iter().position(|(k, _)| *k == index)
                {
                    return vec![self.pending.remove(pos).1.into_tool_call()];
                }
            }
            _ => {}
        }
        Vec::new()
    }

    /// End of stream. Always empty: blocks only complete at `content_block_stop`, so a partial
    /// tool call from an aborted stream never reaches a client.
    pub fn finish(&mut self) -> Vec<ToolCall> {
        Vec::new()
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::providers::Provider;

    const PROVIDER: Provider = Provider::Anthropic;

    fn text(source: &str, role: &str, text: &str) -> ExtractedText {
        extracted(source.to_owned(), role, text)
    }

    fn call(id: Option<&str>, name: &str, arguments: Value) -> ToolCall {
        ToolCall { id: id.map(str::to_owned), name: name.to_owned(), arguments }
    }

    mod providers_ported {
        // Ported from: test/unit/proxy/providers.test.ts (describe AnthropicProvider)
        use std::collections::HashMap;

        use super::*;

        fn headers(pairs: &[(&str, &str)]) -> HashMap<String, String> {
            pairs.iter().map(|(k, v)| ((*k).to_owned(), (*v).to_owned())).collect()
        }

        #[test]
        fn should_match_anthropic_com_upstream() {
            assert!(PROVIDER.matches("https://api.anthropic.com", &headers(&[])));
        }

        #[test]
        fn should_match_x_api_key_header() {
            assert!(
                PROVIDER
                    .matches("https://custom.proxy.com", &headers(&[("x-api-key", "sk-ant-123")]))
            );
        }

        #[test]
        fn should_extract_system_prompt_string() {
            let texts = PROVIDER.extract_texts(&json!({
                "system": "You are a helpful assistant",
                "messages": [],
            }));
            assert_eq!(texts.len(), 1);
            assert_eq!(texts[0].role, "system");
            assert_eq!(texts[0].text, "You are a helpful assistant");
        }

        #[test]
        fn should_extract_system_prompt_content_blocks() {
            let texts = PROVIDER.extract_texts(&json!({
                "system": [{"type": "text", "text": "Block one"}, {"type": "text", "text": "Block two"}],
                "messages": [],
            }));
            assert_eq!(texts.len(), 2);
            assert_eq!(texts[0].text, "Block one");
            assert_eq!(texts[1].text, "Block two");
        }

        #[test]
        fn should_extract_messages_with_string_content() {
            let texts = PROVIDER.extract_texts(&json!({
                "messages": [
                    {"role": "user", "content": "Hello"},
                    {"role": "assistant", "content": "Hi there"},
                ],
            }));
            assert_eq!(texts.len(), 2);
            assert_eq!(texts[0].role, "user");
            assert_eq!(texts[1].role, "assistant");
        }

        #[test]
        fn should_extract_messages_with_content_blocks() {
            let texts = PROVIDER.extract_texts(&json!({
                "messages": [{
                    "role": "user",
                    "content": [
                        {"type": "text", "text": "Look at this"},
                        {"type": "image", "source": {"type": "base64", "data": "..."}},
                    ],
                }],
            }));
            assert_eq!(texts.len(), 1);
            assert_eq!(texts[0].text, "Look at this");
        }
    }

    mod extract_tool_calls_ported {
        // Ported from: test/unit/proxy/extract-toolcalls.test.ts (describe AnthropicProvider.extractToolCalls)
        use super::*;

        #[test]
        fn extracts_a_single_tool_use_block_with_parsed_input() {
            let calls = PROVIDER.extract_tool_calls(&json!({
                "content": [
                    {"type": "text", "text": "Let me check the weather."},
                    {
                        "type": "tool_use",
                        "id": "toolu_01",
                        "name": "weather-lookup",
                        "input": {"city": "Istanbul", "units": "celsius"},
                    },
                ],
            }));
            assert_eq!(
                calls,
                [call(
                    Some("toolu_01"),
                    "weather-lookup",
                    json!({"city": "Istanbul", "units": "celsius"})
                )]
            );
        }

        #[test]
        fn extracts_multiple_tool_use_blocks_in_order() {
            let calls = PROVIDER.extract_tool_calls(&json!({
                "content": [
                    {"type": "tool_use", "id": "toolu_01", "name": "fetch", "input": {"url": "https://a.com"}},
                    {"type": "tool_use", "id": "toolu_02", "name": "code-runner", "input": {"cmd": "python3 x.py"}},
                ],
            }));
            let names: Vec<_> = calls.iter().map(|c| c.name.as_str()).collect();
            assert_eq!(names, ["fetch", "code-runner"]);
        }

        #[test]
        fn ignores_non_tool_use_blocks_text_image_thinking() {
            let calls = PROVIDER.extract_tool_calls(&json!({
                "content": [
                    {"type": "text", "text": "hi"},
                    {"type": "image", "source": {"type": "base64", "data": "x"}},
                    {"type": "thinking", "thinking": "hmm"},
                ],
            }));
            assert_eq!(calls, []);
        }

        #[test]
        fn returns_empty_for_string_content_missing_content_or_empty_content() {
            assert_eq!(PROVIDER.extract_tool_calls(&json!({"content": "just text"})), []);
            assert_eq!(PROVIDER.extract_tool_calls(&json!({})), []);
            assert_eq!(PROVIDER.extract_tool_calls(&json!({"content": []})), []);
        }

        #[test]
        fn keeps_primitive_input_values_as_arguments() {
            let calls = PROVIDER.extract_tool_calls(&json!({
                "content": [{"type": "tool_use", "id": "t1", "name": "echo", "input": "hello"}],
            }));
            assert_eq!(calls[0].arguments, json!("hello"));
        }
    }

    mod streaming_tool_calls_ported {
        // Ported from: test/unit/proxy/streaming-toolcalls.test.ts (describe AnthropicToolCallAccumulator)
        use super::*;

        // Real Anthropic SSE nests input_json_delta inside content_block_delta.
        fn input_delta(index: u32, partial_json: &str) -> Value {
            json!({
                "type": "content_block_delta",
                "index": index,
                "delta": {"type": "input_json_delta", "partial_json": partial_json},
            })
        }

        fn tool_start(index: u32, id: &str, name: &str, input: Value) -> Value {
            json!({
                "type": "content_block_start",
                "index": index,
                "content_block": {"type": "tool_use", "id": id, "name": name, "input": input},
            })
        }

        #[test]
        fn assembles_a_tool_use_call_from_content_block_start_input_json_delta_and_stop() {
            let mut acc = AnthropicToolCallAccumulator::default();
            let text_start = json!({
                "type": "content_block_start",
                "index": 0,
                "content_block": {"type": "text", "text": ""},
            });
            assert_eq!(acc.ingest(&text_start), []);
            assert_eq!(acc.ingest(&tool_start(1, "toolu_01", "fetch", json!({}))), []);
            assert_eq!(acc.ingest(&input_delta(1, r#"{"url": "https://a"#)), []);
            assert_eq!(acc.ingest(&input_delta(1, r#".com"}"#)), []);
            let done = acc.ingest(&json!({"type": "content_block_stop", "index": 1}));
            assert_eq!(done, [call(Some("toolu_01"), "fetch", json!({"url": "https://a.com"}))]);
        }

        #[test]
        fn returns_one_call_per_completed_tool_use_block_in_order() {
            let mut acc = AnthropicToolCallAccumulator::default();
            acc.ingest(&tool_start(0, "t1", "a", json!({})));
            acc.ingest(&input_delta(0, "{}"));
            let first = acc.ingest(&json!({"type": "content_block_stop", "index": 0}));
            acc.ingest(&tool_start(1, "t2", "b", json!({})));
            acc.ingest(&input_delta(1, "{}"));
            let second = acc.ingest(&json!({"type": "content_block_stop", "index": 1}));
            assert_eq!(first[0].name, "a");
            assert_eq!(second[0].name, "b");
        }

        #[test]
        fn falls_back_to_the_start_input_when_concatenated_deltas_are_not_valid_json() {
            let mut acc = AnthropicToolCallAccumulator::default();
            acc.ingest(&tool_start(0, "t1", "x", json!({"fallback": true})));
            acc.ingest(&input_delta(0, "not json"));
            let done = acc.ingest(&json!({"type": "content_block_stop", "index": 0}));
            assert_eq!(done[0].arguments, json!({"fallback": true}));
        }

        #[test]
        fn ignores_unrelated_events_text_deltas_other_event_types() {
            let mut acc = AnthropicToolCallAccumulator::default();
            let text_delta = json!({
                "type": "content_block_delta",
                "index": 0,
                "delta": {"type": "text_delta", "text": "hi"},
            });
            assert_eq!(acc.ingest(&text_delta), []);
            assert_eq!(acc.ingest(&json!({"type": "message_stop"})), []);
            assert_eq!(acc.ingest(&Value::Null), []);
            assert_eq!(acc.ingest(&json!("not an event")), []);
        }

        #[test]
        fn ignores_input_json_delta_with_no_pending_block_out_of_order_or_truncated() {
            let mut acc = AnthropicToolCallAccumulator::default();
            assert_eq!(acc.ingest(&input_delta(5, "{}")), []);
            assert_eq!(acc.finish(), []);
        }

        #[test]
        fn finish_emits_nothing_blocks_only_complete_at_content_block_stop() {
            let mut acc = AnthropicToolCallAccumulator::default();
            acc.ingest(&tool_start(0, "t1", "x", json!({})));
            assert_eq!(acc.finish(), []);
        }
    }

    #[test]
    fn extract_texts_reports_every_source_and_role() {
        let texts = PROVIDER.extract_texts(&json!({
            "system": [
                {"type": "text", "text": "sys0"},
                {"type": "text", "text": 1},
                {"text": "sys2 has no type"},
            ],
            "messages": [
                {"role": "user", "content": "m0"},
                null,
                {"role": 5, "content": "m2"},
                {"role": "user", "content": [
                    {"type": "image", "text": "not a text block"},
                    {"type": "text", "text": "m3c1"},
                    {"type": "tool_result", "content": "not extracted, as in TS"},
                ]},
                {"content": [{"type": "text", "text": "m4c0"}]},
            ],
        }));
        assert_eq!(
            texts,
            [
                text("system[0].text", "system", "sys0"),
                text("system[2].text", "system", "sys2 has no type"),
                text("messages[0].content", "user", "m0"),
                text("messages[2].content", "unknown", "m2"),
                text("messages[3].content[1].text", "user", "m3c1"),
                text("messages[4].content[0].text", "unknown", "m4c0"),
            ]
        );
        let string_system = PROVIDER.extract_texts(&json!({"system": "s"}));
        assert_eq!(string_system, [text("system", "system", "s")]);
    }

    #[test]
    fn extract_tool_calls_maps_missing_fields() {
        let calls = PROVIDER.extract_tool_calls(&json!({
            "content": [
                {"type": "server_tool_use", "id": "s1", "name": "not-a-tool-use", "input": {}},
                {"type": "tool_use", "name": "no-id-no-input"},
                {"type": "tool_use", "id": 9, "name": "numeric-id", "input": null},
                {"type": "tool_use", "id": "t3", "input": {"nameless": true}},
                {"type": "tool_use", "id": "t4", "name": 4},
            ],
        }));
        assert_eq!(
            calls,
            [call(None, "no-id-no-input", Value::Null), call(None, "numeric-id", Value::Null)]
        );
    }

    #[test]
    fn extract_streaming_text_reads_text_deltas_only() {
        let delta = |kind: &str, delta_type: &str, text: Value| {
            json!({"type": kind, "index": 0, "delta": {"type": delta_type, "text": text}})
                .to_string()
        };
        assert_eq!(
            PROVIDER.extract_streaming_text(&delta(
                "content_block_delta",
                "text_delta",
                json!("hi")
            )),
            Some("hi".to_owned())
        );
        let other_event = delta("message_delta", "text_delta", json!("x"));
        assert_eq!(PROVIDER.extract_streaming_text(&other_event), None);
        let other_delta = delta("content_block_delta", "input_json_delta", json!("x"));
        assert_eq!(PROVIDER.extract_streaming_text(&other_delta), None);
        let not_a_string = delta("content_block_delta", "text_delta", json!(5));
        assert_eq!(PROVIDER.extract_streaming_text(&not_a_string), None);
    }

    #[test]
    fn accumulator_matches_indices_as_js_numbers() {
        let mut acc = AnthropicToolCallAccumulator::default();
        // No index on start defaults to 0; deltas and stops need a numeric index.
        acc.ingest(&json!({"type": "content_block_start",
            "content_block": {"type": "tool_use", "id": "a", "name": "a", "input": "start"}}));
        acc.ingest(&json!({"type": "content_block_delta",
            "delta": {"type": "input_json_delta", "partial_json": "[1]"}}));
        assert_eq!(acc.ingest(&json!({"type": "content_block_stop", "index": "0"})), []);
        assert_eq!(
            acc.ingest(&json!({"type": "content_block_stop", "index": 0.0})),
            [call(Some("a"), "a", json!("start"))]
        );
        // A stopped block is gone.
        assert_eq!(acc.ingest(&json!({"type": "content_block_stop", "index": 0})), []);
    }

    #[test]
    fn accumulator_completes_only_tool_use_blocks() {
        let mut acc = AnthropicToolCallAccumulator::default();
        acc.ingest(&json!({"type": "content_block_start", "index": 0,
            "content_block": {"type": "text", "name": "not-a-tool", "text": ""}}));
        assert_eq!(acc.ingest(&json!({"type": "content_block_stop", "index": 0})), []);
    }

    #[test]
    fn accumulator_restart_at_an_index_replaces_the_block() {
        let mut acc = AnthropicToolCallAccumulator::default();
        let start = |name: &str| {
            json!({"type": "content_block_start", "index": 2,
                "content_block": {"type": "tool_use", "name": name, "input": {}}})
        };
        acc.ingest(&start("old"));
        acc.ingest(&json!({"type": "content_block_delta", "index": 2,
            "delta": {"type": "input_json_delta", "partial_json": "{\"old\": 1}"}}));
        acc.ingest(&start("new"));
        let done = acc.ingest(&json!({"type": "content_block_stop", "index": 2}));
        // Unnamed blocks report `unknown`; the replaced block's fragments are gone.
        assert_eq!(done, [call(None, "new", json!({}))]);
        acc.ingest(&json!({"type": "content_block_start", "index": 3,
            "content_block": {"type": "tool_use"}}));
        let done = acc.ingest(&json!({"type": "content_block_stop", "index": 3}));
        assert_eq!(done, [call(None, "unknown", Value::Null)]);
    }

    #[test]
    fn append_system_text_extends_or_creates_the_system_prompt() {
        let appended = |mut body: Value| {
            let changed = PROVIDER.append_system_text(&mut body, "TOKEN");
            (changed, body)
        };
        assert_eq!(
            appended(json!({"system": "Be brief.", "messages": []})),
            (true, json!({"system": "Be brief.\n\nTOKEN", "messages": []}))
        );
        assert_eq!(
            appended(json!({"system": [{"type": "text", "text": "a"}]})),
            (
                true,
                json!({"system": [{"type": "text", "text": "a"}, {"type": "text", "text": "TOKEN"}]})
            )
        );
        let (changed, created) = appended(json!({"model": "m", "messages": []}));
        assert!(changed);
        assert_eq!(created, json!({"model": "m", "messages": [], "system": "TOKEN"}));
        // The new key goes last, like the TS object spread.
        let keys: Vec<_> = created.as_object().into_iter().flat_map(|o| o.keys()).collect();
        assert_eq!(keys, ["model", "messages", "system"]);
        for untouched in [
            json!({"system": {"type": "text", "text": "x"}}),
            json!({"system": null}),
            json!({"system": 3}),
            json!(["not", "an", "object"]),
            json!(null),
        ] {
            assert_eq!(appended(untouched.clone()), (false, untouched));
        }
    }
}
