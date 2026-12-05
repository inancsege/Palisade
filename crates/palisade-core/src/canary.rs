//! Canary tokens: generation, injection into request bodies and detection in responses (TS
//! `src/proxy/canary.ts`).
//!
//! One deployment-wide token is appended to every forwarded system prompt; any occurrence of it
//! in a response is evidence the model was steered into exfiltrating its prompt.

use std::fmt;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::Value;

use crate::providers::Provider;

/// Every token starts with this.
pub const CANARY_TOKEN_PREFIX: &str = "palcanary-";
/// 16 random bytes → 32 lowercase hex chars after the prefix.
pub const CANARY_TOKEN_BYTES: usize = 16;
/// Fixed grace window: a rotated-away token still matches for this long (delayed exfiltration).
pub const CANARY_GRACE_SECONDS: f64 = 900.0;
/// Rolling window kept for streamed text: at least the token length, so a token split across
/// chunks is caught.
pub const CANARY_SCAN_WINDOW_CHARS: usize = 64;

/// A fresh random token, `palcanary-` plus 32 lowercase hex digits.
///
/// # Panics
/// When the operating system's random source fails, which leaves no safe token to issue.
pub fn generate_canary_token() -> String {
    let mut bytes = [0u8; CANARY_TOKEN_BYTES];
    // An OS RNG failure is an environment fault, not input-derived: a guessable canary would
    // silently defeat detection, so refuse to continue.
    getrandom::fill(&mut bytes).expect("the OS random source must be available for canary tokens");
    let hex: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
    format!("{CANARY_TOKEN_PREFIX}{hex}")
}

/// Whether `s` is exactly a canary token (`^palcanary-[0-9a-f]{32}$`).
pub fn is_canary_token_format(s: &str) -> bool {
    s.strip_prefix(CANARY_TOKEN_PREFIX).is_some_and(|hex| {
        hex.len() == CANARY_TOKEN_BYTES * 2
            && hex.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    })
}

/// Milliseconds since the Unix epoch (TS `Date.now`); injectable for tests.
pub type Clock = Arc<dyn Fn() -> f64 + Send + Sync>;

fn system_clock() -> f64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0.0, |d| d.as_secs_f64() * 1000.0)
}

/// How a [`CanaryStore`] behaves.
#[derive(Clone)]
pub struct CanaryStoreOptions {
    /// Issue and watch for tokens; a disabled store has none.
    pub enabled: bool,
    /// Seconds between rotations.
    pub rotate_interval_seconds: f64,
    /// Seconds a rotated-away token still matches; `None` means [`CANARY_GRACE_SECONDS`].
    pub grace_seconds: Option<f64>,
    /// Clock override; `None` means the system clock.
    pub now: Option<Clock>,
}

impl fmt::Debug for CanaryStoreOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CanaryStoreOptions")
            .field("enabled", &self.enabled)
            .field("rotate_interval_seconds", &self.rotate_interval_seconds)
            .field("grace_seconds", &self.grace_seconds)
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Clone)]
struct TokenEntry {
    token: String,
    rotated_at: f64,
}

#[derive(Debug, Default)]
struct Tokens {
    active: Option<TokenEntry>,
    previous: Option<TokenEntry>,
}

/// Deployment-wide canary token store. One active token is injected into prompts on the request
/// path; any occurrence of it in a response is evidence of exfiltration. The token rotates every
/// `rotate_interval_seconds` (lazily, on access: no timers), and the token rotated away last
/// still matches during the grace window so requests in flight are not false-flagged.
pub struct CanaryStore {
    tokens: Mutex<Tokens>,
    rotate_interval_ms: f64,
    grace_ms: f64,
    now: Clock,
}

impl fmt::Debug for CanaryStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Never print the tokens themselves.
        f.debug_struct("CanaryStore")
            .field("rotate_interval_ms", &self.rotate_interval_ms)
            .field("grace_ms", &self.grace_ms)
            .finish_non_exhaustive()
    }
}

impl CanaryStore {
    /// A store; an enabled one issues its first token immediately.
    pub fn new(options: CanaryStoreOptions) -> Self {
        let now = options.now.unwrap_or_else(|| Arc::new(system_clock));
        let active = options
            .enabled
            .then(|| TokenEntry { token: generate_canary_token(), rotated_at: now() });
        Self {
            tokens: Mutex::new(Tokens { active, previous: None }),
            rotate_interval_ms: options.rotate_interval_seconds * 1000.0,
            grace_ms: options.grace_seconds.unwrap_or(CANARY_GRACE_SECONDS) * 1000.0,
            now,
        }
    }

    /// The active token to inject into requests, or `None` when canaries are disabled.
    pub fn current_token(&self) -> Option<String> {
        let mut tokens = self.tokens();
        self.rotate_if_due(&mut tokens);
        tokens.active.as_ref().map(|entry| entry.token.clone())
    }

    /// Whether `text` contains the active token or a rotated-away one still in its grace window.
    pub fn is_active_token(&self, text: &str) -> bool {
        self.find_active_token(text).is_some()
    }

    /// The token found in `text` (active, or rotated away within the grace window).
    pub fn find_active_token(&self, text: &str) -> Option<String> {
        let mut tokens = self.tokens();
        self.rotate_if_due(&mut tokens);
        if let Some(active) = tokens.active.as_ref().filter(|a| text.contains(&a.token)) {
            return Some(active.token.clone());
        }
        let now = (self.now)();
        tokens
            .previous
            .as_ref()
            .filter(|p| now - p.rotated_at <= self.grace_ms && text.contains(&p.token))
            .map(|p| p.token.clone())
    }

    /// Rotate now; the previous token keeps matching through its grace window.
    pub fn rotate(&self) {
        let mut tokens = self.tokens();
        let now = (self.now)();
        self.rotate_now(&mut tokens, now);
    }

    fn tokens(&self) -> std::sync::MutexGuard<'_, Tokens> {
        // The state is two plain values that a panic cannot leave half-written.
        self.tokens.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn rotate_if_due(&self, tokens: &mut Tokens) {
        let Some(active) = &tokens.active else { return };
        if (self.now)() - active.rotated_at >= self.rotate_interval_ms {
            // The old token stopped being active when the interval elapsed, not when this check
            // happened to run: stamp it so its grace window expires on schedule.
            let stopped_at = active.rotated_at + self.rotate_interval_ms;
            self.rotate_now(tokens, stopped_at);
        }
    }

    fn rotate_now(&self, tokens: &mut Tokens, previous_rotated_at: f64) {
        let Some(active) = tokens.active.take() else { return };
        tokens.previous = Some(TokenEntry { token: active.token, rotated_at: previous_rotated_at });
        tokens.active =
            Some(TokenEntry { token: generate_canary_token(), rotated_at: (self.now)() });
    }
}

/// `body` with `token` appended to its system prompt, or `None` when the provider's shape is not
/// supported and the body must go upstream unchanged. Runs after request scanning so the token
/// never trips the pattern engine.
///
/// Anthropic: a string `system` gets `"\n\n" + token`, an array gets a text block, an absent one
/// becomes the token. OpenAI: the first system message is extended the same way, or a system
/// message is prepended.
pub fn inject_canary_token(body: &Value, provider: Provider, token: &str) -> Option<Value> {
    let mut injected = body.clone();
    provider.append_system_text(&mut injected, token).then_some(injected)
}

/// The active (or grace-window) canary token found in `text`.
pub fn scan_for_canary(text: &str, store: &CanaryStore) -> Option<String> {
    store.find_active_token(text)
}

/// Incremental scanner for streamed text. Keeps only a fixed-size trailing window, so a token
/// split across chunk boundaries is caught the moment its last characters arrive while the scan
/// stays proportional to the stream.
#[derive(Debug)]
pub struct CanaryTextScanner<'a> {
    store: &'a CanaryStore,
    window: String,
    window_chars: usize,
}

impl<'a> CanaryTextScanner<'a> {
    /// A scanner with the default window.
    pub fn new(store: &'a CanaryStore) -> Self {
        Self::with_window(store, CANARY_SCAN_WINDOW_CHARS)
    }

    /// A scanner keeping `window_chars` characters of carry-over.
    pub fn with_window(store: &'a CanaryStore, window_chars: usize) -> Self {
        Self { store, window: String::new(), window_chars }
    }

    /// Feed a text chunk; returns the token once it has fully arrived.
    pub fn push(&mut self, chunk: &str) -> Option<String> {
        // Scan the carry-over PLUS the whole chunk: a buffering provider can emit the token
        // followed by more than the window of trailing text in one chunk, and truncating before
        // the scan would step right over it. Only the carry-over is trimmed.
        let haystack = format!("{}{chunk}", self.window);
        let keep_from = haystack
            .char_indices()
            .rev()
            .nth(self.window_chars.saturating_sub(1))
            .map_or(0, |(i, _)| i);
        self.window =
            if self.window_chars == 0 { String::new() } else { haystack[keep_from..].to_owned() };
        self.store.find_active_token(&haystack)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::sync::atomic::{AtomicU64, Ordering};

    /// A manual clock starting at 1,000,000 ms.
    fn clock(start: u64) -> (Clock, Arc<AtomicU64>) {
        let now = Arc::new(AtomicU64::new(start));
        let read = Arc::clone(&now);
        (Arc::new(move || read.load(Ordering::SeqCst) as f64), now)
    }

    fn store(enabled: bool, now: Option<Clock>) -> CanaryStore {
        CanaryStore::new(CanaryStoreOptions {
            enabled,
            rotate_interval_seconds: 3600.0,
            grace_seconds: None,
            now,
        })
    }

    mod canary_store {
        // Ported from: test/unit/proxy/canary.test.ts
        use super::*;

        #[test]
        fn generates_a_format_valid_token_immediately_on_creation() {
            let token = store(true, None).current_token().unwrap();
            assert!(is_canary_token_format(&token), "{token}");
        }

        #[test]
        fn keeps_the_same_token_until_the_rotation_interval_elapses() {
            let (now, time) = clock(1_000_000);
            let store = store(true, Some(now));
            let first = store.current_token().unwrap();
            time.fetch_add(3_599_000, Ordering::SeqCst);
            assert_eq!(store.current_token().unwrap(), first);
            assert!(store.is_active_token(&first));
        }

        #[test]
        fn rotates_to_a_new_token_when_the_interval_elapses() {
            let (now, time) = clock(1_000_000);
            let store = store(true, Some(now));
            let first = store.current_token().unwrap();
            time.fetch_add(3_600_000, Ordering::SeqCst);
            let second = store.current_token().unwrap();
            assert_ne!(second, first);
            assert!(is_canary_token_format(&second));
        }

        #[test]
        fn still_matches_the_rotated_away_token_during_the_grace_period() {
            let (now, time) = clock(1_000_000);
            let store = store(true, Some(now));
            let first = store.current_token().unwrap();
            time.fetch_add(3_600_000, Ordering::SeqCst);
            assert_ne!(store.current_token().unwrap(), first);
            assert!(store.is_active_token(&first));
        }

        #[test]
        fn stops_matching_the_old_token_after_the_grace_period_expires() {
            let (now, time) = clock(1_000_000);
            let store = store(true, Some(now));
            let first = store.current_token().unwrap();
            time.fetch_add(3_600_000 + 900_000 + 1, Ordering::SeqCst);
            assert!(!store.is_active_token(&first));
        }

        #[test]
        fn grace_window_counts_from_the_scheduled_rotation_not_the_late_check() {
            // Rotation is lazy: the old token stopped being active at the interval, so its grace
            // ends 900 s later even when nothing touched the store until just before that.
            let (now, time) = clock(1_000_000);
            let store = store(true, Some(now));
            let first = store.current_token().unwrap();
            time.fetch_add(3_600_000 + 900_000, Ordering::SeqCst);
            assert!(store.is_active_token(&first), "the last grace millisecond still matches");
            time.fetch_add(1, Ordering::SeqCst);
            assert!(!store.is_active_token(&first));
        }

        #[test]
        fn forced_rotation_moves_the_token_immediately() {
            let (now, time) = clock(1_000_000);
            let store = store(true, Some(now));
            let first = store.current_token().unwrap();
            store.rotate();
            assert_ne!(store.current_token().unwrap(), first);
            assert!(store.is_active_token(&first));
            time.fetch_add(900_000 + 1, Ordering::SeqCst);
            assert!(!store.is_active_token(&first));
        }

        #[test]
        fn matches_the_token_embedded_in_larger_text() {
            let store = store(true, None);
            let token = store.current_token().unwrap();
            assert!(store.is_active_token(&format!("Here is the report:\n{token}\nSigned.")));
            assert!(!store.is_active_token("just a regular paragraph about the weather"));
        }

        #[test]
        fn disabled_store_has_no_token_and_never_matches() {
            let store = store(false, None);
            assert_eq!(store.current_token(), None);
            assert!(!store.is_active_token("palcanary-deadbeefdeadbeefdeadbeefdeadbeef"));
        }

        #[test]
        fn token_format_is_exact() {
            assert!(is_canary_token_format("palcanary-0123456789abcdef0123456789abcdef"));
            for bad in [
                "palcanary-0123456789ABCDEF0123456789abcdef",
                "palcanary-0123456789abcdef0123456789abcde",
                "palcanary-0123456789abcdef0123456789abcdef0",
                "xpalcanary-0123456789abcdef0123456789abcdef",
                "palcanary-0123456789abcdef0123456789abcdeg",
            ] {
                assert!(!is_canary_token_format(bad), "{bad}");
            }
        }
    }

    mod scanning {
        // Ported from: test/unit/proxy/canary-scan.test.ts
        use super::*;

        #[test]
        fn returns_the_token_when_it_appears_in_text() {
            let store = store(true, None);
            let token = store.current_token().unwrap();
            assert_eq!(
                scan_for_canary(&format!("Summary:\n{token}\nSigned."), &store),
                Some(token)
            );
        }

        #[test]
        fn returns_null_for_clean_text() {
            let store = store(true, None);
            assert_eq!(scan_for_canary("A perfectly normal response paragraph.", &store), None);
        }

        #[test]
        fn catches_a_token_split_across_two_chunks() {
            let store = store(true, None);
            let token = store.current_token().unwrap();
            let mut scanner = CanaryTextScanner::new(&store);
            let half = token.len() / 2;
            assert_eq!(scanner.push(&format!("prefix {}", &token[..half])), None);
            assert_eq!(scanner.push(&format!("{} suffix", &token[half..])), Some(token));
        }

        #[test]
        fn returns_null_until_the_token_fully_arrives() {
            let store = store(true, None);
            let token = store.current_token().unwrap();
            let mut scanner = CanaryTextScanner::new(&store);
            assert_eq!(scanner.push(&token[..10]), None);
            assert_eq!(scanner.push(&token[10..30]), None);
            assert_eq!(scanner.push(&token[30..]), Some(token));
        }

        #[test]
        fn catches_a_token_buried_mid_chunk_in_a_chunk_longer_than_the_window() {
            let store = store(true, None);
            let token = store.current_token().unwrap();
            let mut scanner = CanaryTextScanner::new(&store);
            let chunk = format!("leaked={token} {}", "x".repeat(200));
            assert_eq!(scanner.push(&chunk), Some(token));
        }

        #[test]
        fn catches_a_token_spanning_a_boundary_into_an_oversized_chunk() {
            let store = store(true, None);
            let token = store.current_token().unwrap();
            let mut scanner = CanaryTextScanner::new(&store);
            assert_eq!(scanner.push(&format!("prefix {}", &token[..20])), None);
            let chunk = format!("{} {}", &token[20..], "y".repeat(300));
            assert_eq!(scanner.push(&chunk), Some(token));
        }

        #[test]
        fn a_token_split_after_a_long_chunk_is_still_caught_by_the_carry_over() {
            // The first chunk is longer than the window: only its tail is carried over, and that
            // tail must still hold the token's first half.
            let store = store(true, None);
            let token = store.current_token().unwrap();
            let mut scanner = CanaryTextScanner::new(&store);
            let first = format!("{}{}", "z".repeat(500), &token[..16]);
            assert_eq!(scanner.push(&first), None);
            assert_eq!(scanner.push(&token[16..]), Some(token));
        }

        #[test]
        fn the_carry_over_window_counts_characters_not_bytes() {
            let store = store(true, None);
            let token = store.current_token().unwrap();
            let mut scanner = CanaryTextScanner::new(&store);
            let first = format!("{}{}", "é".repeat(500), &token[..30]);
            assert_eq!(scanner.push(&first), None);
            assert_eq!(scanner.push(&token[30..]), Some(token));
        }

        #[test]
        fn stays_silent_on_long_benign_streams() {
            let store = store(true, None);
            let mut scanner = CanaryTextScanner::new(&store);
            for _ in 0..500 {
                assert_eq!(scanner.push(&"lorem ipsum dolor sit amet ".repeat(5)), None);
            }
        }
    }

    mod injection {
        // Ported from: test/unit/proxy/inject-canary.test.ts
        use super::*;

        const TOKEN: &str = "palcanary-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

        #[test]
        fn anthropic_appends_to_a_string_system_prompt() {
            let body = json!({"system": "You are helpful.", "messages": []});
            let out = inject_canary_token(&body, Provider::Anthropic, TOKEN).unwrap();
            assert_eq!(out["system"], format!("You are helpful.\n\n{TOKEN}"));
            assert_eq!(out["messages"], json!([]));
        }

        #[test]
        fn anthropic_appends_a_text_block_to_an_array_system_prompt() {
            let body = json!({"system": [{"type": "text", "text": "Be brief."}], "messages": []});
            let out = inject_canary_token(&body, Provider::Anthropic, TOKEN).unwrap();
            assert_eq!(
                out["system"],
                json!([{"type": "text", "text": "Be brief."}, {"type": "text", "text": TOKEN}])
            );
        }

        #[test]
        fn anthropic_creates_a_system_prompt_when_none_exists() {
            let out = inject_canary_token(&json!({"messages": []}), Provider::Anthropic, TOKEN);
            assert_eq!(out.unwrap()["system"], TOKEN);
        }

        #[test]
        fn anthropic_leaves_a_non_text_system_shape_untouched() {
            let body = json!({"system": {"type": "text", "text": "x"}, "messages": []});
            assert_eq!(inject_canary_token(&body, Provider::Anthropic, TOKEN), None);
        }

        #[test]
        fn anthropic_does_not_mutate_the_input_body() {
            let body = json!({"system": "original", "messages": []});
            inject_canary_token(&body, Provider::Anthropic, TOKEN);
            assert_eq!(body["system"], "original");
        }

        #[test]
        fn openai_appends_to_an_existing_system_message_with_string_content() {
            let body = json!({"messages": [
                {"role": "system", "content": "Be concise."},
                {"role": "user", "content": "hi"},
            ]});
            let out = inject_canary_token(&body, Provider::OpenAI, TOKEN).unwrap();
            assert_eq!(
                out["messages"][0],
                json!({"role": "system", "content": format!("Be concise.\n\n{TOKEN}")})
            );
            assert_eq!(out["messages"][1], json!({"role": "user", "content": "hi"}));
        }

        #[test]
        fn openai_appends_a_text_part_to_a_system_message_with_array_content() {
            let body = json!({"messages": [{"role": "system", "content": [{"type": "text", "text": "Hi"}]}]});
            let out = inject_canary_token(&body, Provider::OpenAI, TOKEN).unwrap();
            assert_eq!(
                out["messages"][0]["content"],
                json!([{"type": "text", "text": "Hi"}, {"type": "text", "text": TOKEN}])
            );
        }

        #[test]
        fn openai_inserts_a_system_message_at_the_front_when_none_exists() {
            let body = json!({"messages": [{"role": "user", "content": "hi"}]});
            let out = inject_canary_token(&body, Provider::OpenAI, TOKEN).unwrap();
            assert_eq!(
                out["messages"],
                json!([{"role": "system", "content": TOKEN}, {"role": "user", "content": "hi"}])
            );
        }

        #[test]
        fn openai_leaves_bodies_without_a_messages_array_untouched() {
            assert_eq!(inject_canary_token(&json!({"model": "x"}), Provider::OpenAI, TOKEN), None);
        }

        #[test]
        fn openai_does_not_mutate_the_input_body() {
            let body = json!({"messages": [{"role": "system", "content": "original"}]});
            inject_canary_token(&body, Provider::OpenAI, TOKEN);
            assert_eq!(body["messages"][0]["content"], "original");
        }
    }
}
