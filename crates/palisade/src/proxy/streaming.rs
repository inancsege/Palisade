//! SSE pass-through: stream the upstream response to the client chunk by chunk while
//! accumulating its text, and the streaming gate trait (TS `src/proxy/streaming.ts`).

use std::fmt::Display;

use axum::body::Bytes;
use futures_util::{Stream, StreamExt};
use palisade_core::providers::Provider;
use palisade_core::response_gate::GateViolation;
use palisade_core::{PatternMatch, VerdictAction};
use tokio::sync::mpsc;

/// What a streaming gate saw over one response.
#[derive(Debug, Clone, PartialEq)]
pub struct StreamingGateSummary {
    /// The worst verdict any tool call earned.
    pub action: VerdictAction,
    /// Tier 3 matches.
    pub matches: Vec<PatternMatch>,
    /// The refused (or flagged) calls.
    pub violations: Vec<GateViolation>,
    /// Threat score of the matches.
    pub threat_score: f64,
    /// Every egress host evaluated, allowed and blocked, for the anomaly tracker.
    pub egress_hosts: Vec<String>,
}

/// Per-SSE-event hook on the streaming response path. The pipe calls `process` with each `data:`
/// payload and writes the returned payloads as `data: <payload>\n\n`; returning nothing holds the
/// event back.
pub trait StreamingGate: Send {
    /// Payloads to emit for one `data:` payload.
    fn process(&mut self, data: &str) -> Vec<String>;
    /// Payloads held until the end of the stream (called on completion and on upstream errors).
    fn flush(&mut self) -> Vec<String>;
    /// What the gate saw.
    fn summary(&self) -> StreamingGateSummary;
}

/// One SSE line as `(field, value)`; `None` for a comment. A line without a colon is a field
/// with an empty value; one space after the colon is dropped.
pub fn parse_sse_line(line: &str) -> Option<(&str, &str)> {
    if line.starts_with(':') {
        return None;
    }
    Some(match line.split_once(':') {
        None => (line, ""),
        Some((field, value)) => (field, value.strip_prefix(' ').unwrap_or(value)),
    })
}

/// Called on every streamed text delta before its event is written; `false` aborts the stream.
pub type TextHook<'a> = &'a mut (dyn FnMut(&str) -> bool + Send);

/// Pipe an upstream SSE body to `out`, returning the text it carried.
///
/// Without `gate` and `on_text` the chunks are forwarded unchanged. With either, the stream is
/// forwarded line by line: `on_text` runs on each text delta before the event is written, and
/// `gate` may hold or rewrite each `data:` payload. When `on_text` returns `false` the stream is
/// aborted: the triggering event and anything held are dropped and the response ends.
///
/// An upstream error ends the response after logging it. Held gate payloads are flushed on
/// completion and on errors (so held tool blocks still terminate), but not on an abort. A
/// client that went away stops the upstream read.
pub async fn pipe_streaming_response<S, E>(
    upstream: S,
    out: &mpsc::Sender<Bytes>,
    provider: Provider,
    request_id: &str,
    mut gate: Option<&mut (dyn StreamingGate + 'static)>,
    mut on_text: Option<TextHook<'_>>,
) -> String
where
    S: Stream<Item = Result<Bytes, E>>,
    E: Display,
{
    let line_mode = gate.is_some() || on_text.is_some();
    let mut upstream = std::pin::pin!(upstream);
    let mut text = String::new();
    let mut buffer: Vec<u8> = Vec::new();
    let mut clean_finish = false;
    let mut aborted = false;
    let mut client_gone = false;
    loop {
        let chunk = match upstream.next().await {
            None => {
                clean_finish = true;
                break;
            }
            Some(Err(err)) => {
                tracing::error!(request_id, err = %err, "Error during streaming response piping");
                break;
            }
            Some(Ok(chunk)) => chunk,
        };

        buffer.extend_from_slice(&chunk);
        if !line_mode {
            if !send(out, chunk.to_vec()).await {
                client_gone = true;
            }
            for line in take_lines(&mut buffer) {
                if let Some(("data", data)) = parse_sse_line(&line)
                    && data != "[DONE]"
                {
                    text.push_str(&provider.extract_streaming_text(data).unwrap_or_default());
                }
            }
            if client_gone {
                break;
            }
            continue;
        }

        for line in take_lines(&mut buffer) {
            let mut emitted = Vec::new();
            match parse_sse_line(&line) {
                Some(("data", data)) => {
                    if data != "[DONE]"
                        && let Some(delta) = provider.extract_streaming_text(data)
                    {
                        text.push_str(&delta);
                        if on_text.as_mut().is_some_and(|hook| !hook(&delta)) {
                            aborted = true;
                            break;
                        }
                    }
                    match gate.as_mut() {
                        Some(gate) => {
                            for payload in gate.process(data) {
                                emitted
                                    .extend_from_slice(format!("data: {payload}\n\n").as_bytes());
                            }
                        }
                        None => emitted.extend_from_slice(format!("data: {data}\n\n").as_bytes()),
                    }
                }
                _ => {
                    emitted.extend_from_slice(line.as_bytes());
                    emitted.push(b'\n');
                }
            }
            if !emitted.is_empty() && !send(out, emitted).await {
                client_gone = true;
                break;
            }
        }
        if aborted || client_gone {
            break;
        }
    }

    // Flush held payloads, also after an upstream error, so the client's stream terminates every
    // tool block it already saw. End markers ([DONE] / message_stop) are held by the gate and
    // only re-emitted here, after the held payloads. On an abort nothing is flushed: the
    // response is truncated on purpose.
    if let Some(gate) = gate.as_mut().filter(|_| !aborted) {
        let mut emitted = Vec::new();
        for payload in gate.flush() {
            emitted.extend_from_slice(format!("data: {payload}\n\n").as_bytes());
        }
        if !emitted.is_empty() {
            send(out, emitted).await;
        }
        if !buffer.is_empty() && clean_finish {
            // A trailing incomplete line after the final chunk.
            buffer.push(b'\n');
            send(out, String::from_utf8_lossy(&buffer).into_owned().into_bytes()).await;
        }
    }
    text
}

/// Send to the client; `false` once it has gone away. A full channel waits for the client
/// (backpressure on the upstream read).
async fn send(out: &mpsc::Sender<Bytes>, bytes: Vec<u8>) -> bool {
    out.send(Bytes::from(bytes)).await.is_ok()
}

/// Remove every complete line (through its `\n`) from `buffer`, decoded as UTF-8 with
/// replacement characters. `\n` never occurs inside a multi-byte character, so a character
/// split across chunks stays whole in the remainder.
fn take_lines(buffer: &mut Vec<u8>) -> Vec<String> {
    let Some(last_newline) = buffer.iter().rposition(|&b| b == b'\n') else { return Vec::new() };
    let rest = buffer.split_off(last_newline + 1);
    let complete = std::mem::replace(buffer, rest);
    let complete = &complete[..complete.len() - 1];
    complete.split(|&b| b == b'\n').map(|line| String::from_utf8_lossy(line).into_owned()).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io;
    use std::sync::{Arc, Mutex};

    type Chunks = Vec<Result<Bytes, &'static str>>;

    fn ok(s: &str) -> Result<Bytes, &'static str> {
        Ok(Bytes::copy_from_slice(s.as_bytes()))
    }

    /// Run the pipe over `chunks`; returns (text, client output).
    async fn run(
        chunks: Chunks,
        provider: Provider,
        gate: Option<&mut (dyn StreamingGate + 'static)>,
        on_text: Option<TextHook<'_>>,
    ) -> (String, String) {
        let (tx, mut rx) = mpsc::channel(1024);
        let text = pipe_streaming_response(
            futures_util::stream::iter(chunks),
            &tx,
            provider,
            "req",
            gate,
            on_text,
        )
        .await;
        drop(tx);
        let mut out = Vec::new();
        while let Some(bytes) = rx.recv().await {
            out.extend_from_slice(&bytes);
        }
        (text, String::from_utf8(out).unwrap())
    }

    #[test]
    fn parse_sse_line_splits_field_and_value() {
        assert_eq!(parse_sse_line("data: {\"a\":1}"), Some(("data", "{\"a\":1}")));
        assert_eq!(parse_sse_line("data:x"), Some(("data", "x")));
        assert_eq!(parse_sse_line("data:  two"), Some(("data", " two")));
        assert_eq!(parse_sse_line("event"), Some(("event", "")));
        assert_eq!(parse_sse_line(""), Some(("", "")));
        assert_eq!(parse_sse_line(": keep-alive"), None);
    }

    #[tokio::test]
    async fn passthrough_forwards_chunks_unchanged_and_accumulates_text() {
        let delta = |t: &str| {
            format!(
                r#"data: {{"type":"content_block_delta","delta":{{"type":"text_delta","text":"{t}"}}}}"#
            )
        };
        let whole = format!("{}\n\n{}\n\ndata: [DONE]\n\n", delta("Hel"), delta("lo"));
        let (head, tail) = whole.split_at(20);
        let (text, out) = run(vec![ok(head), ok(tail)], Provider::Anthropic, None, None).await;
        assert_eq!(out, whole);
        assert_eq!(text, "Hello");
    }

    #[tokio::test]
    async fn line_mode_rewrites_data_lines_and_keeps_other_lines() {
        let mut hook = |_: &str| true;
        let input = ": ping\nevent: x\ndata: {\"choices\":[{\"delta\":{\"content\":\"hi\"}}]}\n\n";
        let (text, out) = run(vec![ok(input)], Provider::OpenAI, None, Some(&mut hook)).await;
        assert_eq!(text, "hi");
        assert_eq!(
            out,
            ": ping\nevent: x\ndata: {\"choices\":[{\"delta\":{\"content\":\"hi\"}}]}\n\n\n"
        );
    }

    #[tokio::test]
    async fn a_multi_byte_character_split_across_chunks_stays_whole() {
        let mut hook = |_: &str| true;
        let line = "data: {\"choices\":[{\"delta\":{\"content\":\"héllo\"}}]}\n\n".as_bytes();
        let at = line.iter().position(|&b| b == 0xC3).unwrap() + 1;
        let chunks =
            vec![Ok(Bytes::copy_from_slice(&line[..at])), Ok(Bytes::copy_from_slice(&line[at..]))];
        let (text, _) = run(chunks, Provider::OpenAI, None, Some(&mut hook)).await;
        assert_eq!(text, "héllo");
    }

    #[tokio::test]
    async fn on_text_false_aborts_before_the_event_is_written() {
        let mut hook = |t: &str| !t.contains("SECRET");
        let input = concat!(
            "data: {\"choices\":[{\"delta\":{\"content\":\"ok\"}}]}\n\n",
            "data: {\"choices\":[{\"delta\":{\"content\":\"SECRET\"}}]}\n\n",
            "data: {\"choices\":[{\"delta\":{\"content\":\"after\"}}]}\n\n",
            "data: [DONE]\n\n",
        );
        let (_, out) = run(vec![ok(input)], Provider::OpenAI, None, Some(&mut hook)).await;
        assert!(out.contains("\"ok\""));
        assert!(!out.contains("SECRET"));
        assert!(!out.contains("after"));
        assert!(!out.contains("[DONE]"));
    }

    struct RecordingGate {
        flushed: usize,
    }

    impl StreamingGate for RecordingGate {
        fn process(&mut self, _: &str) -> Vec<String> {
            Vec::new()
        }
        fn flush(&mut self) -> Vec<String> {
            self.flushed += 1;
            vec![r#"{"type":"content_block_stop","index":0}"#.to_owned()]
        }
        fn summary(&self) -> StreamingGateSummary {
            StreamingGateSummary {
                action: VerdictAction::Allow,
                matches: Vec::new(),
                violations: Vec::new(),
                threat_score: 0.0,
                egress_hosts: Vec::new(),
            }
        }
    }

    #[tokio::test]
    async fn a_trailing_partial_line_is_kept_on_a_clean_finish_with_a_gate() {
        let mut gate = RecordingGate { flushed: 0 };
        let (_, out) =
            run(vec![ok("event: tail")], Provider::Anthropic, Some(&mut gate), None).await;
        assert_eq!(out, "data: {\"type\":\"content_block_stop\",\"index\":0}\n\nevent: tail\n");
    }

    #[tokio::test]
    async fn an_abort_flushes_nothing() {
        let mut gate = RecordingGate { flushed: 0 };
        let mut hook = |_: &str| false;
        let input = "data: {\"choices\":[{\"delta\":{\"content\":\"x\"}}]}\n\n";
        let (_, out) =
            run(vec![ok(input)], Provider::OpenAI, Some(&mut gate), Some(&mut hook)).await;
        assert_eq!(gate.flushed, 0);
        assert_eq!(out, "");
    }

    mod error_visibility {
        // Ported from: test/unit/proxy/error-visibility.test.ts
        use super::*;

        #[derive(Clone, Default)]
        struct Captured(Arc<Mutex<Vec<u8>>>);

        impl io::Write for Captured {
            fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }

        /// One partial event, then the upstream connection fails.
        fn failing() -> Chunks {
            vec![
                ok(
                    "data: {\"type\":\"content_block_delta\",\"delta\":{\"type\":\"text_delta\",\"text\":\"partial\"}}\n\n",
                ),
                Err("stream interrupted"),
            ]
        }

        /// Run the pipe on a current-thread runtime with logs captured as JSON lines.
        fn run_logged(
            request_id: &str,
            gate: Option<&mut (dyn StreamingGate + 'static)>,
        ) -> (String, String, Vec<serde_json::Value>) {
            let captured = Captured::default();
            let writer = captured.clone();
            let subscriber = tracing_subscriber::fmt()
                .json()
                .flatten_event(true)
                .with_writer(move || writer.clone())
                .finish();
            let _default = tracing::subscriber::set_default(subscriber);
            let runtime = tokio::runtime::Builder::new_current_thread().build().unwrap();
            let (tx, mut rx) = mpsc::channel(64);
            let text = runtime.block_on(pipe_streaming_response(
                futures_util::stream::iter(failing()),
                &tx,
                Provider::Anthropic,
                request_id,
                gate,
                None,
            ));
            drop(tx);
            let mut out = Vec::new();
            while let Ok(bytes) = rx.try_recv() {
                out.extend_from_slice(&bytes);
            }
            let logs = String::from_utf8(captured.0.lock().unwrap().clone()).unwrap();
            let logs = logs.lines().map(|l| serde_json::from_str(l).unwrap()).collect();
            (text, String::from_utf8(out).unwrap(), logs)
        }

        fn errors(logs: &[serde_json::Value]) -> Vec<&serde_json::Value> {
            logs.iter().filter(|l| l["level"] == "ERROR").collect()
        }

        #[test]
        fn logs_error_via_logger_error_when_reader_read_throws_during_streaming() {
            let (_, _, logs) = run_logged("test-req-id", None);
            let errors = errors(&logs);
            assert_eq!(errors.len(), 1, "{logs:?}");
            assert_eq!(errors[0]["message"], "Error during streaming response piping");
            assert_eq!(errors[0]["err"], "stream interrupted");
            assert_eq!(errors[0]["request_id"], "test-req-id");
        }

        #[test]
        fn still_calls_on_complete_with_accumulated_text_after_stream_error() {
            let (text, out, _) = run_logged("test-req-id", None);
            assert_eq!(text, "partial");
            assert!(out.contains("partial"), "what arrived before the error was forwarded");
        }

        #[test]
        fn passes_request_id_in_the_logger_error_context_object() {
            let (_, _, logs) = run_logged("my-request-123", None);
            assert_eq!(errors(&logs)[0]["request_id"], "my-request-123");
        }

        #[test]
        fn flushes_the_gate_on_a_stream_error_so_held_tool_blocks_still_terminate() {
            let mut gate = RecordingGate { flushed: 0 };
            let (_, out, _) = run_logged("test-req-id", Some(&mut gate));
            assert_eq!(gate.flushed, 1);
            assert!(
                out.contains("data: {\"type\":\"content_block_stop\",\"index\":0}\n\n"),
                "{out}"
            );
        }
    }
}
