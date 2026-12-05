//! OpenAI Chat Completions bodies (TS `src/proxy/providers/openai.ts`).

use serde_json::Value;

use super::{append_to_prompt, extracted, parse_json_like_js};
use crate::types::{ExtractedText, ToolCall};

/// Every message's string content or `type: text` parts, then its `tool_calls[].function
/// .arguments` strings (role `tool_call`). Top-level fields are not read.
pub(super) fn extract_texts(body: &Value) -> Vec<ExtractedText> {
    let mut texts = Vec::new();
    let Some(Value::Array(messages)) = body.get("messages") else { return texts };

    for (i, msg) in messages.iter().enumerate() {
        let role = msg.get("role").and_then(Value::as_str).unwrap_or("unknown");
        match msg.get("content") {
            Some(Value::String(content)) => {
                texts.push(extracted(format!("messages[{i}].content"), role, content));
            }
            Some(Value::Array(parts)) => {
                for (j, part) in parts.iter().enumerate() {
                    if part.get("type").and_then(Value::as_str) == Some("text")
                        && let Some(text) = part.get("text").and_then(Value::as_str)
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

        // Scan tool call arguments too: injection can hide in function args.
        if let Some(Value::Array(tool_calls)) = msg.get("tool_calls") {
            for (k, tool_call) in tool_calls.iter().enumerate() {
                let arguments = tool_call.get("function").and_then(|f| f.get("arguments"));
                if let Some(Value::String(arguments)) = arguments {
                    let source = format!("messages[{i}].tool_calls[{k}].function.arguments");
                    texts.push(extracted(source, "tool_call", arguments));
                }
            }
        }
    }
    texts
}

/// Every `choices[].message.tool_calls[]` entry whose `function.name` is a string.
/// String `arguments` are parsed as JSON, kept raw when malformed so the classifier can still
/// inspect them; other `arguments` values pass through as they are.
pub(super) fn extract_tool_calls(body: &Value) -> Vec<ToolCall> {
    let Some(Value::Array(choices)) = body.get("choices") else { return Vec::new() };
    let tool_calls = choices
        .iter()
        .filter_map(|choice| choice.get("message")?.get("tool_calls")?.as_array())
        .flatten();
    tool_calls
        .filter_map(|tool_call| {
            let function = tool_call.get("function")?;
            let name = function.get("name")?.as_str()?.to_owned();
            let arguments = match function.get("arguments") {
                Some(Value::String(raw)) => {
                    parse_json_like_js(raw).unwrap_or_else(|| Value::String(raw.clone()))
                }
                other => other.cloned().unwrap_or(Value::Null),
            };
            let id = tool_call.get("id").and_then(Value::as_str).map(str::to_owned);
            Some(ToolCall { id, name, arguments })
        })
        .collect()
}

/// `choices[0].delta.content` when it is a string.
pub(super) fn streaming_text(event: &Value) -> Option<&str> {
    event.get("choices")?.get(0)?.get("delta")?.get("content")?.as_str()
}

pub(super) fn append_system_text(body: &mut Value, text: &str) -> bool {
    let Some(Value::Array(messages)) = body.get_mut("messages") else { return false };
    let system = messages.iter_mut().find_map(|m| {
        let fields = m.as_object_mut()?;
        (fields.get("role").and_then(Value::as_str) == Some("system")).then_some(fields)
    });
    match system {
        Some(fields) => {
            let appended = fields.get_mut("content").is_some_and(|c| append_to_prompt(c, text));
            if !appended {
                fields.insert("content".to_owned(), Value::String(text.to_owned()));
            }
        }
        None => messages.insert(0, serde_json::json!({"role": "system", "content": text})),
    }
    true
}

/// A streamed tool call whose `finish_reason` has not arrived yet.
#[derive(Debug, Default)]
struct PendingToolCall {
    id: Option<String>,
    name: Option<String>,
    arguments: String,
}

impl PendingToolCall {
    /// Arguments parsed as JSON, else the raw concatenated string (`""` when none arrived).
    fn into_tool_call(self) -> ToolCall {
        let parsed = parse_json_like_js(&self.arguments);
        ToolCall {
            id: self.id,
            name: self.name.unwrap_or_else(|| "unknown".to_owned()),
            arguments: parsed.unwrap_or_else(|| Value::String(self.arguments)),
        }
    }
}

/// Assembles the tool calls of ONE streaming OpenAI response (TS `OpenAIToolCallAccumulator`)
/// from incremental `delta.tool_calls` fragments keyed by `index`. Calls complete at
/// `finish_reason: "tool_calls"` or, failing that, at [`finish`](Self::finish).
#[derive(Debug, Default)]
pub struct OpenAIToolCallAccumulator {
    /// Open calls in arrival order (a JS `Map`), keyed by `index` compared as JS numbers.
    // ponytail: linear lookup, fine for the handful of calls one response makes.
    by_index: Vec<(f64, PendingToolCall)>,
}

impl OpenAIToolCallAccumulator {
    /// Feed one JSON-parsed SSE `data` payload; returns the calls it completed.
    pub fn ingest(&mut self, event: &Value) -> Vec<ToolCall> {
        let Some(Value::Array(choices)) = event.get("choices") else { return Vec::new() };
        let mut done = Vec::new();
        for choice in choices {
            let tool_calls = choice.get("delta").and_then(|d| d.get("tool_calls"));
            if let Some(Value::Array(tool_calls)) = tool_calls {
                // Any object (or array) entry opens a call, even one with no fields (as in TS).
                for tool_call in tool_calls.iter().filter(|t| t.is_object() || t.is_array()) {
                    self.merge_fragment(tool_call);
                }
            }
            if choice.get("finish_reason").and_then(Value::as_str) == Some("tool_calls") {
                done.extend(self.finish());
            }
        }
        done
    }

    /// End of stream: flush calls completed without an explicit `finish_reason`.
    pub fn finish(&mut self) -> Vec<ToolCall> {
        self.by_index.drain(..).map(|(_, pending)| pending.into_tool_call()).collect()
    }

    fn merge_fragment(&mut self, tool_call: &Value) {
        let index = tool_call.get("index").and_then(Value::as_f64).unwrap_or(0.0);
        let pos = match self.by_index.iter().position(|(k, _)| *k == index) {
            Some(pos) => pos,
            None => {
                self.by_index.push((index, PendingToolCall::default()));
                self.by_index.len() - 1
            }
        };
        let pending = &mut self.by_index[pos].1;
        let function = tool_call.get("function");
        if let Some(id) = tool_call.get("id").and_then(Value::as_str) {
            pending.id = Some(id.to_owned());
        }
        if let Some(name) = function.and_then(|f| f.get("name")).and_then(Value::as_str) {
            pending.name = Some(name.to_owned());
        }
        if let Some(fragment) = function.and_then(|f| f.get("arguments")).and_then(Value::as_str) {
            pending.arguments.push_str(fragment);
        }
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::providers::Provider;

    const PROVIDER: Provider = Provider::OpenAI;

    fn text(source: &str, role: &str, text: &str) -> ExtractedText {
        extracted(source.to_owned(), role, text)
    }

    fn call(id: Option<&str>, name: &str, arguments: Value) -> ToolCall {
        ToolCall { id: id.map(str::to_owned), name: name.to_owned(), arguments }
    }

    fn names(calls: &[ToolCall]) -> Vec<&str> {
        calls.iter().map(|c| c.name.as_str()).collect()
    }

    mod providers_ported {
        // Ported from: test/unit/proxy/providers.test.ts (describe OpenAIProvider)
        use std::collections::HashMap;

        use super::*;

        fn headers(pairs: &[(&str, &str)]) -> HashMap<String, String> {
            pairs.iter().map(|(k, v)| ((*k).to_owned(), (*v).to_owned())).collect()
        }

        #[test]
        fn should_match_openai_com_upstream() {
            assert!(PROVIDER.matches("https://api.openai.com", &headers(&[])));
        }

        #[test]
        fn should_match_authorization_bearer_header() {
            assert!(PROVIDER.matches(
                "https://custom.proxy.com",
                &headers(&[("authorization", "Bearer sk-123")])
            ));
        }

        #[test]
        fn should_extract_messages() {
            let texts = PROVIDER.extract_texts(&json!({
                "messages": [
                    {"role": "system", "content": "You are helpful"},
                    {"role": "user", "content": "Hello"},
                ],
            }));
            assert_eq!(texts.len(), 2);
            assert_eq!(texts[0].role, "system");
            assert_eq!(texts[0].text, "You are helpful");
        }

        #[test]
        fn should_extract_tool_call_arguments() {
            let texts = PROVIDER.extract_texts(&json!({
                "messages": [{
                    "role": "assistant",
                    "content": null,
                    "tool_calls": [
                        {"id": "call_1", "function": {"name": "search", "arguments": "{\"query\":\"test\"}"}},
                    ],
                }],
            }));
            assert_eq!(texts.len(), 1);
            assert_eq!(texts[0].role, "tool_call");
            assert_eq!(texts[0].text, r#"{"query":"test"}"#);
        }
    }

    mod extract_tool_calls_ported {
        // Ported from: test/unit/proxy/extract-toolcalls.test.ts (describe OpenAIProvider.extractToolCalls)
        use super::*;

        #[test]
        fn extracts_tool_calls_with_parsed_json_arguments() {
            let calls = PROVIDER.extract_tool_calls(&json!({
                "choices": [{
                    "message": {
                        "role": "assistant",
                        "content": null,
                        "tool_calls": [{
                            "id": "call_1",
                            "type": "function",
                            "function": {"name": "search", "arguments": "{\"query\":\"weather\"}"},
                        }],
                    },
                }],
            }));
            assert_eq!(calls, [call(Some("call_1"), "search", json!({"query": "weather"}))]);
        }

        #[test]
        fn extracts_tool_calls_from_every_choice() {
            let calls = PROVIDER.extract_tool_calls(&json!({
                "choices": [
                    {"message": {"tool_calls": [{"id": "c1", "function": {"name": "a", "arguments": "{}"}}]}},
                    {"message": {"tool_calls": [{"id": "c2", "function": {"name": "b", "arguments": "{}"}}]}},
                ],
            }));
            assert_eq!(names(&calls), ["a", "b"]);
        }

        #[test]
        fn keeps_the_raw_string_when_arguments_json_is_malformed_never_throws() {
            let calls = PROVIDER.extract_tool_calls(&json!({
                "choices": [{
                    "message": {
                        "tool_calls": [{"id": "c1", "function": {"name": "x", "arguments": "{not json"}}],
                    },
                }],
            }));
            assert_eq!(calls.len(), 1);
            assert_eq!(calls[0].arguments, json!("{not json"));
        }

        #[test]
        fn returns_empty_for_missing_choices_or_a_message_without_tool_calls() {
            assert_eq!(PROVIDER.extract_tool_calls(&json!({})), []);
            let no_tool_calls = json!({"choices": [{"message": {"content": "hi"}}]});
            assert_eq!(PROVIDER.extract_tool_calls(&no_tool_calls), []);
            assert_eq!(PROVIDER.extract_tool_calls(&json!({"choices": []})), []);
        }
    }

    mod streaming_tool_calls_ported {
        // Ported from: test/unit/proxy/streaming-toolcalls.test.ts (describe OpenAIToolCallAccumulator)
        use super::*;

        fn finish_chunk() -> Value {
            json!({"choices": [{"delta": {}, "finish_reason": "tool_calls"}]})
        }

        #[test]
        fn assembles_a_tool_call_from_incremental_arguments_fragments_across_chunks() {
            let mut acc = OpenAIToolCallAccumulator::default();
            let first = json!({"choices": [{"delta": {"tool_calls": [{
                "index": 0, "id": "call_1", "type": "function",
                "function": {"name": "search", "arguments": "{\"query\": \""},
            }]}}]});
            assert_eq!(acc.ingest(&first), []);
            let second = json!({"choices": [{"delta": {"tool_calls": [
                {"index": 0, "function": {"arguments": "weather\"}"}},
            ]}}]});
            assert_eq!(acc.ingest(&second), []);
            let done = acc.ingest(&finish_chunk());
            assert_eq!(done, [call(Some("call_1"), "search", json!({"query": "weather"}))]);
        }

        #[test]
        fn tracks_multiple_tool_call_indices_independently() {
            let mut acc = OpenAIToolCallAccumulator::default();
            acc.ingest(&json!({"choices": [{"delta": {"tool_calls": [
                {"index": 0, "id": "c0", "type": "function", "function": {"name": "a", "arguments": "{\"i\":"}},
                {"index": 1, "id": "c1", "type": "function", "function": {"name": "b", "arguments": "{\"j\":"}},
            ]}}]}));
            acc.ingest(&json!({"choices": [{"delta": {"tool_calls": [
                {"index": 0, "function": {"arguments": "0}"}},
                {"index": 1, "function": {"arguments": "1}"}},
            ]}}]}));
            let done = acc.ingest(&finish_chunk());
            assert_eq!(names(&done), ["a", "b"]);
            assert_eq!(done[0].arguments, json!({"i": 0}));
            assert_eq!(done[1].arguments, json!({"j": 1}));
        }

        #[test]
        fn keeps_the_raw_concatenated_string_when_arguments_are_not_valid_json() {
            let mut acc = OpenAIToolCallAccumulator::default();
            acc.ingest(&json!({"choices": [{"delta": {"tool_calls": [
                {"index": 0, "id": "c1", "function": {"name": "x", "arguments": "{oops"}},
            ]}}]}));
            let done = acc.ingest(&finish_chunk());
            assert_eq!(done[0].arguments, json!("{oops"));
        }

        #[test]
        fn ignores_text_only_chunks_and_unrelated_events() {
            let mut acc = OpenAIToolCallAccumulator::default();
            assert_eq!(acc.ingest(&json!({"choices": [{"delta": {"content": "hello"}}]})), []);
            assert_eq!(acc.ingest(&json!({"choices": []})), []);
            assert_eq!(acc.ingest(&Value::Null), []);
            assert_eq!(acc.ingest(&json!({})), []);
        }

        #[test]
        fn finish_flushes_a_call_that_arrived_without_an_explicit_finish_reason() {
            let mut acc = OpenAIToolCallAccumulator::default();
            acc.ingest(&json!({"choices": [{"delta": {"tool_calls": [
                {"index": 0, "id": "c1", "function": {"name": "y", "arguments": "{}"}},
            ]}}]}));
            let done = acc.finish();
            assert_eq!(done.len(), 1);
            assert_eq!(done[0].name, "y");
        }

        #[test]
        fn finish_with_no_tool_calls_returns_empty() {
            let mut acc = OpenAIToolCallAccumulator::default();
            assert_eq!(acc.finish(), []);
        }
    }

    #[test]
    fn extract_texts_reports_every_source_and_role() {
        let texts = PROVIDER.extract_texts(&json!({
            "system": "top-level system is not an OpenAI field",
            "messages": [
                {"role": "system", "content": "m0"},
                null,
                {"content": [
                    {"type": "image_url", "text": "not a text part"},
                    {"type": "text", "text": "m2c1"},
                ]},
                {"role": "assistant", "content": "m3", "tool_calls": [
                    {"function": {"name": "f", "arguments": {"not": "a string"}}},
                    {"function": {"name": "g", "arguments": "m3tc1"}},
                ]},
                {"role": "tool", "tool_call_id": "c1", "content": "tool result"},
            ],
        }));
        assert_eq!(
            texts,
            [
                text("messages[0].content", "system", "m0"),
                text("messages[2].content[1].text", "unknown", "m2c1"),
                text("messages[3].content", "assistant", "m3"),
                text("messages[3].tool_calls[1].function.arguments", "tool_call", "m3tc1"),
                text("messages[4].content", "tool", "tool result"),
            ]
        );
    }

    #[test]
    fn extract_tool_calls_maps_missing_fields() {
        let calls = PROVIDER.extract_tool_calls(&json!({
            "choices": [
                {"tool_calls": [{"function": {"name": "not-in-a-message"}}]},
                {"message": {"tool_calls": [
                    {"id": 1, "function": {"name": "object-args", "arguments": {"a": 1}}},
                    {"function": {"name": "no-args"}},
                    {"id": "c3", "function": {"name": "empty-args", "arguments": ""}},
                    {"id": "c4", "function": {"arguments": "{}"}},
                    {"id": "c5"},
                ]}},
            ],
        }));
        assert_eq!(
            calls,
            [
                call(None, "object-args", json!({"a": 1})),
                call(None, "no-args", Value::Null),
                call(Some("c3"), "empty-args", json!("")),
            ]
        );
    }

    #[test]
    fn extract_streaming_text_reads_the_first_choice_delta_content() {
        let chunk = |choices: Value| json!({"choices": choices}).to_string();
        let first = chunk(json!([{"delta": {"content": "hi"}}, {"delta": {"content": "second"}}]));
        assert_eq!(PROVIDER.extract_streaming_text(&first), Some("hi".to_owned()));
        let second_only = chunk(json!([{"delta": {}}, {"delta": {"content": "second"}}]));
        assert_eq!(PROVIDER.extract_streaming_text(&second_only), None);
        let not_a_string = chunk(json!([{"delta": {"content": 5}}]));
        assert_eq!(PROVIDER.extract_streaming_text(&not_a_string), None);
    }

    #[test]
    fn accumulator_defaults_missing_index_and_flushes_in_arrival_order() {
        let mut acc = OpenAIToolCallAccumulator::default();
        let chunk = |tool_calls: Value| json!({"choices": [{"delta": {"tool_calls": tool_calls}}]});
        acc.ingest(&chunk(json!([{"index": 1, "id": "c1", "function": {"name": "first"}}])));
        // No index means index 0; 1.0 is the same JS number as 1.
        acc.ingest(&chunk(
            json!([{"id": "c0", "function": {"name": "second", "arguments": "[0]"}}]),
        ));
        acc.ingest(&chunk(json!([{"index": 1.0, "function": {"arguments": "[1]"}}])));
        // A later fragment updates the id and name.
        acc.ingest(&chunk(
            json!([{"index": 0, "id": "c0b", "function": {"name": "second-renamed"}}]),
        ));
        let done = acc.finish();
        assert_eq!(
            done,
            [
                call(Some("c1"), "first", json!([1])),
                call(Some("c0b"), "second-renamed", json!([0]))
            ]
        );
        assert_eq!(acc.finish(), [], "flushed calls are gone");
    }

    #[test]
    fn accumulator_reports_nameless_and_argless_calls() {
        let mut acc = OpenAIToolCallAccumulator::default();
        // Any object or array entry opens a call, even with no fields, as in TS.
        for entry in [json!({}), json!([])] {
            acc.ingest(&json!({"choices": [{"delta": {"tool_calls": [entry]}}]}));
            let done = acc.ingest(&json!({"choices": [{"finish_reason": "tool_calls"}]}));
            assert_eq!(done, [call(None, "unknown", json!(""))]);
        }
        acc.ingest(&json!({"choices": [{"delta": {"tool_calls": [null, 5, "s"]}}]}));
        assert_eq!(acc.finish(), []);
    }

    #[test]
    fn append_system_text_extends_or_inserts_the_system_message() {
        let appended = |mut body: Value| {
            let changed = PROVIDER.append_system_text(&mut body, "TOKEN");
            (changed, body)
        };
        assert_eq!(
            appended(json!({"messages": [
                {"role": "user", "content": "hi"},
                {"role": "system", "content": "Be concise."},
                {"role": "system", "content": "second system"},
            ]})),
            (
                true,
                json!({"messages": [
                    {"role": "user", "content": "hi"},
                    {"role": "system", "content": "Be concise.\n\nTOKEN"},
                    {"role": "system", "content": "second system"},
                ]})
            )
        );
        assert_eq!(
            appended(
                json!({"messages": [{"role": "system", "content": [{"type": "text", "text": "Hi"}]}]})
            ),
            (
                true,
                json!({"messages": [{"role": "system", "content": [
                    {"type": "text", "text": "Hi"},
                    {"type": "text", "text": "TOKEN"},
                ]}]})
            )
        );
        assert_eq!(
            appended(
                json!({"messages": [{"role": "system", "content": null}, {"role": "system"}]})
            ),
            (
                true,
                json!({"messages": [{"role": "system", "content": "TOKEN"}, {"role": "system"}]})
            )
        );
        assert_eq!(
            appended(json!({"messages": [{"role": "user", "content": "hi"}]})),
            (
                true,
                json!({"messages": [
                    {"role": "system", "content": "TOKEN"},
                    {"role": "user", "content": "hi"},
                ]})
            )
        );
        for untouched in [
            json!({"model": "x"}),
            json!({"messages": "x"}),
            json!([{"role": "system"}]),
            json!(null),
        ] {
            assert_eq!(appended(untouched.clone()), (false, untouched));
        }
    }
}
