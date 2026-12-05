//! Shared data types, ported from `src/types/{verdict,detection,proxy,policy,events}.ts`.
//!
//! Serde names match the TS JSON exactly (camelCase result fields, snake_case policy and event
//! fields, the same enum strings): database JSON columns, `--format json` output and the golden
//! files depend on it. Optional TS fields are `Option`s skipped when `None`, as `JSON.stringify`
//! drops `undefined`.
//!
//! Not ported: `CompiledPattern` (its matcher lives with the Tier 1 registry, which also has to
//! express the one lookahead pattern without a regex), `ProxyConfig` (the binary's
//! `config.rs`), and `ProxyRequest`/`ProxyResponse` (declared but never used in TS).

use std::collections::BTreeMap;
use std::fmt;

use serde::de::{Deserializer, MapAccess, Visitor};
use serde::ser::{SerializeMap, Serializer};
use serde::{Deserialize, Serialize};

// ---------------------------------------------------------------------------------------------
// verdict.ts
// ---------------------------------------------------------------------------------------------

/// The action taken on a request. Ordered by severity: `Allow < Warn < Block`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum VerdictAction {
    /// Forward the request.
    Allow,
    /// Forward the request and flag it.
    Warn,
    /// Refuse the request.
    Block,
}

impl VerdictAction {
    /// The wire string (`allow`, `warn`, `block`).
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::Warn => "warn",
            Self::Block => "block",
        }
    }
}

impl fmt::Display for VerdictAction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The family a pattern (or a Tier 3 capability finding) belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PatternCategory {
    /// Fake chat-role markers (`system:`, `<|im_start|>`).
    RoleMarker,
    /// Attempts to close the prompt's delimiters.
    DelimiterEscape,
    /// "Ignore previous instructions" and similar.
    OverridePhrase,
    /// Encoded or obfuscated payloads.
    EncodedPayload,
    /// Data exfiltration attempts.
    Exfiltration,
    /// Unicode homoglyph tricks.
    UnicodeHomoglyph,
    /// User-supplied patterns.
    Custom,
    /// Tier 3: network egress capability.
    NetworkEgress,
    /// Tier 3: filesystem capability.
    Filesystem,
    /// Tier 3: shell execution capability.
    ShellExec,
}

impl PatternCategory {
    /// The wire string, e.g. `role_marker`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::RoleMarker => "role_marker",
            Self::DelimiterEscape => "delimiter_escape",
            Self::OverridePhrase => "override_phrase",
            Self::EncodedPayload => "encoded_payload",
            Self::Exfiltration => "exfiltration",
            Self::UnicodeHomoglyph => "unicode_homoglyph",
            Self::Custom => "custom",
            Self::NetworkEgress => "network_egress",
            Self::Filesystem => "filesystem",
            Self::ShellExec => "shell_exec",
        }
    }
}

impl fmt::Display for PatternCategory {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// One pattern hit. `offset`/`length` are UTF-16 code units (JavaScript string indices), as in
/// TS; slice a Rust `str` with them only after converting to bytes.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PatternMatch {
    /// Pattern id, `category:descriptor`.
    pub pattern_id: String,
    /// Pattern description, prefixed with `[<encoding> decoded]` for decoded-variant hits.
    pub description: String,
    /// The tier that produced the match (1, 2 or 3).
    pub tier: u8,
    /// Pattern category.
    pub category: PatternCategory,
    /// Confidence in `[0, 1]`.
    pub confidence: f64,
    /// Scoring weight.
    pub weight: f64,
    /// The matched text.
    pub matched_text: String,
    /// Offset of the match in the scanned text, in UTF-16 code units.
    pub offset: usize,
    /// Length of the match in UTF-16 code units.
    pub length: usize,
}

/// Aggregated Tier 1 threat score.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ThreatScore {
    /// Overall score in `[0, 1]`.
    pub overall: f64,
    /// Per-category scores.
    pub category_scores: CategoryScores,
    /// Number of Tier 1 matches.
    pub match_count: usize,
}

/// Per-category scores in first-hit order, serialised as a JSON object like the TS
/// `Partial<Record<PatternCategory, number>>` (whose keys keep insertion order).
#[derive(Debug, Clone, Default, PartialEq)]
pub struct CategoryScores(Vec<(PatternCategory, f64)>);

impl CategoryScores {
    /// The score for `category`, if it was hit.
    pub fn get(&self, category: PatternCategory) -> Option<f64> {
        self.0.iter().find(|(c, _)| *c == category).map(|&(_, score)| score)
    }

    /// Set the score for `category`, keeping its position if it is already present.
    pub fn insert(&mut self, category: PatternCategory, score: f64) {
        match self.0.iter_mut().find(|(c, _)| *c == category) {
            Some(entry) => entry.1 = score,
            None => self.0.push((category, score)),
        }
    }

    /// Number of categories hit.
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Whether no category was hit.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// The `(category, score)` pairs in first-hit order.
    pub fn iter(&self) -> impl Iterator<Item = (PatternCategory, f64)> + '_ {
        self.0.iter().copied()
    }
}

impl FromIterator<(PatternCategory, f64)> for CategoryScores {
    fn from_iter<I: IntoIterator<Item = (PatternCategory, f64)>>(iter: I) -> Self {
        let mut scores = Self::default();
        for (category, score) in iter {
            scores.insert(category, score);
        }
        scores
    }
}

impl Serialize for CategoryScores {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut map = serializer.serialize_map(Some(self.0.len()))?;
        for (category, score) in &self.0 {
            map.serialize_entry(category, score)?;
        }
        map.end()
    }
}

impl<'de> Deserialize<'de> for CategoryScores {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct ScoresVisitor;

        impl<'de> Visitor<'de> for ScoresVisitor {
            type Value = CategoryScores;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a map of pattern category to score")
            }

            fn visit_map<A: MapAccess<'de>>(self, mut access: A) -> Result<Self::Value, A::Error> {
                let mut scores = CategoryScores::default();
                while let Some((category, score)) = access.next_entry()? {
                    scores.insert(category, score);
                }
                Ok(scores)
            }
        }

        deserializer.deserialize_map(ScoresVisitor)
    }
}

/// Tier 2 (local ML classifier) result. All zero when Tier 2 is disabled, has no model, is
/// over its inflight cap or failed.
#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Tier2Result {
    /// Temperature/bias-calibrated injection probability in `[0, 1]`, used in fusion.
    pub calibrated_confidence: f64,
    /// Time spent in Tier 2.
    pub latency_ms: f64,
    /// Uncalibrated model probability, kept for diagnostics.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub raw: Option<f64>,
}

/// Tier 3 (behavioural policy engine) result from the response-side action gate.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Tier3Result {
    /// Confidence that the response violates policy, in `[0, 1]`.
    pub calibrated_confidence: f64,
    /// Time spent in Tier 3.
    pub latency_ms: f64,
    /// False when Tier 3 was wired but skipped (disabled, gated or short-circuited).
    pub consulted: bool,
    /// Why Tier 3 decided as it did.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// The provider whose response was inspected.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider: Option<String>,
}

/// How per-tier scores were fused. Only `max` exists.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FusionStrategy {
    /// `overall = max(present tier scores)`.
    #[default]
    Max,
}

/// The tier scores that went into a fusion.
#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize, Deserialize)]
pub struct FusionInputs {
    /// Tier 1 score.
    pub tier1: f64,
    /// Tier 2 calibrated confidence, when Tier 2 was consulted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tier2: Option<f64>,
    /// Tier 3 confidence, when Tier 3 was consulted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tier3: Option<f64>,
}

/// Result of fusing per-tier scores; `inputs` echoes what was fused so the decision is auditable.
#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize, Deserialize)]
pub struct FusionResult {
    /// The fused score.
    pub overall: f64,
    /// The fusion strategy (`max`).
    pub strategy: FusionStrategy,
    /// The fused tier scores.
    pub inputs: FusionInputs,
}

/// The outcome of scanning one request.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DetectionResult {
    /// The verdict.
    pub action: VerdictAction,
    /// The threat score (fused when Tier 2 was consulted).
    pub threat_score: ThreatScore,
    /// Tier 1 matches.
    pub matches: Vec<PatternMatch>,
    /// Tiers that ran, in order.
    pub tiers_executed: Vec<u8>,
    /// Detection latency.
    pub latency_ms: f64,
    /// ISO-8601 UTC timestamp with milliseconds (`Date.prototype.toISOString` format).
    pub timestamp: String,
    /// Request id.
    pub request_id: String,
    /// Tier 1 score before fusion.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tier1_score: Option<f64>,
    /// Tier 2 result, when Tier 2 was consulted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tier2: Option<Tier2Result>,
    /// Tier 3 result, when the response gate ran.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tier3: Option<Tier3Result>,
    /// Fusion details.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fusion: Option<FusionResult>,
}

// ---------------------------------------------------------------------------------------------
// detection.ts
// ---------------------------------------------------------------------------------------------

/// A Tier 1 pattern definition. Builtin patterns are `const` data.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct PatternDefinition {
    /// Unique id, `category:descriptor`.
    pub id: &'static str,
    /// Display name.
    pub name: &'static str,
    /// Category.
    pub category: PatternCategory,
    /// The pattern in Rust `regex` syntax.
    pub regex: &'static str,
    /// The TS flags (`g`, `i`, `m`, `s`); `None` means the TS default `gi`. `g` scans every
    /// match, otherwise only the first.
    pub flags: Option<&'static str>,
    /// Confidence reported for a hit.
    pub base_confidence: f64,
    /// Scoring weight.
    pub weight: f64,
    /// What the pattern detects.
    pub description: &'static str,
    /// Metadata tags, e.g. `requires_decode`.
    pub tags: &'static [&'static str],
    /// Disabled patterns are skipped when the registry loads.
    pub enabled: bool,
}

// ---------------------------------------------------------------------------------------------
// proxy.ts
// ---------------------------------------------------------------------------------------------

/// Which LLM API a request is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ProviderType {
    /// Anthropic Messages API.
    Anthropic,
    /// OpenAI Chat Completions API.
    Openai,
    /// Neither could be detected.
    Unknown,
}

impl ProviderType {
    /// The wire string (`anthropic`, `openai`, `unknown`).
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Anthropic => "anthropic",
            Self::Openai => "openai",
            Self::Unknown => "unknown",
        }
    }
}

impl fmt::Display for ProviderType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A piece of text pulled out of a request or response for scanning.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExtractedText {
    /// Where the text came from, e.g. `messages[2].content`.
    pub source: String,
    /// The chat role (`user`, `system`, `document`, ...).
    pub role: String,
    /// The text.
    pub text: String,
}

/// A tool call the model requested in a response. `arguments` is the parsed invocation payload
/// (Anthropic `input`; OpenAI parsed `arguments` JSON, or the raw string when it does not parse).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ToolCall {
    /// Provider-assigned call id.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    /// Tool name.
    pub name: String,
    /// Invocation arguments.
    pub arguments: serde_json::Value,
}

/// Why a request or response was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BlockedReason {
    /// Tier 1/2 detection blocked the request.
    PromptInjectionDetected,
    /// A JSON body could not be parsed (fail-closed).
    UnparseableBody,
    /// Tier 3 refused a tool call.
    PolicyViolation,
    /// A canary token leaked into a response.
    CanaryDetected,
}

/// The JSON body sent instead of the upstream response when Palisade refuses.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BlockedResponse {
    /// The error payload.
    pub error: BlockedError,
}

/// The `error` object of a [`BlockedResponse`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BlockedError {
    /// Why it was refused (serialised as `type`).
    #[serde(rename = "type")]
    pub kind: BlockedReason,
    /// Human-readable explanation.
    pub message: String,
    /// The verdict.
    pub verdict: VerdictAction,
    /// The threat score.
    pub threat_score: f64,
    /// Request id.
    pub request_id: String,
}

// ---------------------------------------------------------------------------------------------
// policy.ts
// ---------------------------------------------------------------------------------------------
//
// Deserialising a policy document straight into these types *is* the TS
// `mergePolicyWithDefaults`: each struct is `#[serde(default)]`, so absent fields take the
// values from `policy::defaults`, field by field. Unknown keys are rejected and a present
// `null` is rejected rather than read as "absent", as the TS JSON Schema did.

/// A complete, effective policy.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct PolicyConfig {
    /// Schema version; only `"1"` is valid.
    pub version: String,
    /// Capability defaults for tools without their own entry.
    pub defaults: CapabilityDefaults,
    /// Per-tool capability policies.
    pub tools: BTreeMap<String, ToolPolicy>,
    /// Detection settings.
    pub detection: DetectionPolicyConfig,
}

/// `allow` or `deny`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Permission {
    /// Allowed.
    Allow,
    /// Denied.
    Deny,
}

/// Default filesystem access.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FilesystemAccess {
    /// No access.
    None,
    /// Read only.
    ReadOnly,
    /// Read and write.
    ReadWrite,
}

/// Capabilities granted to tools that have no entry under `tools`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct CapabilityDefaults {
    /// Network egress.
    pub network_egress: Permission,
    /// Filesystem access.
    pub filesystem: FilesystemAccess,
    /// Shell execution.
    pub shell_exec: Permission,
}

/// One tool's capability overrides.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ToolPolicy {
    /// Network egress.
    #[serde(default, deserialize_with = "present", skip_serializing_if = "Option::is_none")]
    pub network_egress: Option<NetworkEgressPolicy>,
    /// Filesystem access.
    #[serde(default, deserialize_with = "present", skip_serializing_if = "Option::is_none")]
    pub filesystem: Option<FilesystemPolicy>,
    /// Shell execution.
    #[serde(default, deserialize_with = "present", skip_serializing_if = "Option::is_none")]
    pub shell_exec: Option<ShellExecPolicy>,
}

/// `'allow' | 'deny' | { allow: string[] }`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum NetworkEgressPolicy {
    /// Allow or deny all egress.
    Mode(Permission),
    /// Allow egress to the listed hosts only.
    Hosts(EgressAllowList),
}

/// `{ allow: string[] }`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EgressAllowList {
    /// Allowed hosts.
    pub allow: Vec<String>,
}

/// `'none' | { read_only: string[] } | { read_write: string[] }`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FilesystemPolicy {
    /// No filesystem access.
    None,
    /// Read access under the listed path prefixes.
    ReadOnly(Vec<String>),
    /// Read and write access under the listed path prefixes.
    ReadWrite(Vec<String>),
}

/// `'allow' | 'deny' | { allow: string[]; deny?: string[] }`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum ShellExecPolicy {
    /// Allow or deny all shell execution.
    Mode(Permission),
    /// Allow and deny lists of commands.
    Rules(ShellExecRules),
}

/// `{ allow: string[]; deny?: string[] }`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShellExecRules {
    /// Allowed commands.
    pub allow: Vec<String>,
    /// Denied commands.
    #[serde(default, deserialize_with = "present", skip_serializing_if = "Option::is_none")]
    pub deny: Option<Vec<String>>,
}

/// Detection settings per tier.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct DetectionPolicyConfig {
    /// Tier 1 (patterns).
    pub tier1: Tier1PolicyConfig,
    /// Tier 2 (ML classifier).
    pub tier2: Tier2PolicyConfig,
    /// Canary tokens.
    pub canary: CanaryPolicyConfig,
    /// Tier 3 (behavioural response gate).
    pub tier3: Tier3PolicyConfig,
}

/// Tier 1 settings.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Tier1PolicyConfig {
    /// Run Tier 1.
    pub enabled: bool,
    /// The strongest action Tier 1 may take.
    pub action: VerdictAction,
    /// Score at or above which a request is blocked.
    pub block_threshold: f64,
    /// Score at or above which a request is warned.
    pub warn_threshold: f64,
    /// Characters per text field scanned; longer text is truncated.
    #[serde(deserialize_with = "integer")]
    pub max_input_length: usize,
}

/// Tier 2 settings.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Tier2PolicyConfig {
    /// Run Tier 2.
    pub enabled: bool,
    /// Confidence above which Tier 2 counts as firing.
    pub threshold: f64,
    /// The strongest action Tier 2 evidence alone may escalate to.
    pub action: VerdictAction,
    /// Directory of the installed model.
    #[serde(default, deserialize_with = "present", skip_serializing_if = "Option::is_none")]
    pub model_path: Option<String>,
    /// Tier 1 scores in `[low, high]` consult Tier 2.
    pub ambiguous_band: [f64; 2],
    /// Calibration applied to the raw model probability.
    pub calibration: CalibrationConfig,
    /// Characters of raw text passed to Tier 2.
    #[serde(deserialize_with = "integer")]
    pub max_input_chars: usize,
}

/// `calibrated = sigmoid((logit(raw) - bias) / temperature)`.
///
/// Fields default individually: TS replaced the whole object, so a policy giving only
/// `temperature` left `bias` undefined and every calibrated score `NaN`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct CalibrationConfig {
    /// Temperature, `> 0`.
    pub temperature: f64,
    /// Bias in logit space.
    pub bias: f64,
}

/// Canary token settings.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct CanaryPolicyConfig {
    /// Inject and watch for canary tokens.
    pub enabled: bool,
    /// Seconds between token rotations, `>= 60`.
    pub rotate_interval: f64,
}

/// Tier 3 settings.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Tier3PolicyConfig {
    /// Run the response-side gate.
    pub enabled: bool,
    /// The strongest action Tier 3 may take.
    pub action: VerdictAction,
    /// Replace a violating response instead of only flagging it.
    pub block_response: bool,
    /// What to do with a tool call no policy covers.
    pub unknown_tool: UnknownToolAction,
}

/// Tier 3 handling of tools without a policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum UnknownToolAction {
    /// Flag the call.
    Warn,
    /// Refuse the call.
    Block,
}

impl From<UnknownToolAction> for VerdictAction {
    fn from(action: UnknownToolAction) -> Self {
        match action {
            UnknownToolAction::Warn => Self::Warn,
            UnknownToolAction::Block => Self::Block,
        }
    }
}

/// Deserialise a present value; a `null` is an error instead of `None` (JSON Schema `type`).
fn present<'de, D: Deserializer<'de>, T: Deserialize<'de>>(d: D) -> Result<Option<T>, D::Error> {
    T::deserialize(d).map(Some)
}

/// Deserialise a non-negative integer, accepting integral floats (`4000.0`) like JSON Schema's
/// `integer` type did.
fn integer<'de, D: Deserializer<'de>>(d: D) -> Result<usize, D::Error> {
    let n = f64::deserialize(d)?;
    if n.fract() != 0.0 || !(0.0..=u32::MAX as f64).contains(&n) {
        return Err(serde::de::Error::custom("must be a non-negative integer"));
    }
    // Exact: `n` is an integer no larger than u32::MAX.
    Ok(n as usize)
}

// ---------------------------------------------------------------------------------------------
// events.ts
// ---------------------------------------------------------------------------------------------

/// Kind of an audit event.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EventType {
    /// A request was scanned.
    RequestScanned,
    /// An injection was detected.
    InjectionDetected,
    /// A request was blocked.
    RequestBlocked,
    /// A request was warned.
    RequestWarned,
    /// Tier 3 found a policy violation.
    PolicyViolation,
    /// A canary token leaked.
    CanaryTriggered,
    /// The egress anomaly tracker fired.
    AnomalyDetected,
    /// A `palisade scan` run completed.
    ScanCompleted,
}

impl EventType {
    /// The wire string, e.g. `request_blocked`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::RequestScanned => "request_scanned",
            Self::InjectionDetected => "injection_detected",
            Self::RequestBlocked => "request_blocked",
            Self::RequestWarned => "request_warned",
            Self::PolicyViolation => "policy_violation",
            Self::CanaryTriggered => "canary_triggered",
            Self::AnomalyDetected => "anomaly_detected",
            Self::ScanCompleted => "scan_completed",
        }
    }
}

impl fmt::Display for EventType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// One row of the `events` table, with its column names.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EventRecord {
    /// Row id.
    pub id: i64,
    /// Request id.
    pub request_id: String,
    /// UTC timestamp, `strftime('%Y-%m-%dT%H:%M:%fZ', 'now')` (millisecond ISO-8601).
    pub timestamp: String,
    /// Event kind.
    pub event_type: EventType,
    /// Provider, when known.
    pub provider: Option<ProviderType>,
    /// Action taken.
    pub action_taken: VerdictAction,
    /// Threat score.
    pub threat_score: f64,
    /// JSON array of [`PatternMatch`]es, or `NULL`.
    pub matches_json: Option<String>,
    /// Request path.
    pub request_path: Option<String>,
    /// Client IP.
    pub source_ip: Option<String>,
    /// Policy file in force.
    pub policy_file: Option<String>,
    /// Extra JSON metadata.
    pub metadata_json: Option<String>,
    /// Skill the request was attributed to.
    pub skill_id: Option<String>,
}

/// Filters for querying events. Unset fields do not filter.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct EventQueryFilters {
    /// Events at or after this instant.
    pub since: Option<jiff::Timestamp>,
    /// Events at or before this instant.
    pub until: Option<jiff::Timestamp>,
    /// Only this kind.
    pub event_type: Option<EventType>,
    /// Only this action.
    pub action: Option<VerdictAction>,
    /// Maximum rows (TS default 100).
    pub limit: Option<u32>,
    /// Rows to skip.
    pub offset: Option<u32>,
}

/// Aggregate statistics over the event log.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EventStats {
    /// Events in range.
    pub total_requests: u64,
    /// Of which blocked.
    pub blocked_count: u64,
    /// Of which warned.
    pub warned_count: u64,
    /// Of which allowed.
    pub allowed_count: u64,
    /// Most-hit patterns, most first.
    pub top_patterns: Vec<PatternCount>,
    /// Threat score histogram (always empty in TS).
    pub threat_score_distribution: Vec<ScoreBucket>,
}

/// A pattern and how often it hit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PatternCount {
    /// Pattern id.
    pub pattern_id: String,
    /// Hit count.
    pub count: u64,
}

/// One threat score histogram bucket.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScoreBucket {
    /// Bucket label.
    pub bucket: String,
    /// Events in the bucket.
    pub count: u64,
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn category_scores_keep_first_hit_order_and_update_in_place() {
        let mut scores = CategoryScores::default();
        scores.insert(PatternCategory::OverridePhrase, 0.5);
        scores.insert(PatternCategory::RoleMarker, 0.4);
        scores.insert(PatternCategory::OverridePhrase, 0.9);
        assert_eq!(
            serde_json::to_string(&scores).unwrap(),
            r#"{"override_phrase":0.9,"role_marker":0.4}"#
        );
        let back: CategoryScores =
            serde_json::from_str(r#"{"exfiltration":1,"custom":0.2}"#).unwrap();
        assert_eq!(
            back.iter().collect::<Vec<_>>(),
            [(PatternCategory::Exfiltration, 1.0), (PatternCategory::Custom, 0.2)]
        );
    }

    #[test]
    fn detection_result_serialises_with_the_typescript_field_names() {
        let result = DetectionResult {
            action: VerdictAction::Block,
            threat_score: ThreatScore {
                overall: 1.0,
                category_scores: [(PatternCategory::OverridePhrase, 0.5)].into_iter().collect(),
                match_count: 1,
            },
            matches: vec![PatternMatch {
                pattern_id: "override:forget-everything".into(),
                description: "Attempts to reset model memory".into(),
                tier: 1,
                category: PatternCategory::OverridePhrase,
                confidence: 0.85,
                weight: 0.9,
                matched_text: "Forget everything".into(),
                offset: 3,
                length: 17,
            }],
            tiers_executed: vec![1],
            latency_ms: 0.5,
            timestamp: "2026-12-05T00:00:00.000Z".into(),
            request_id: "r".into(),
            tier1_score: Some(1.0),
            tier2: None,
            tier3: None,
            fusion: Some(FusionResult {
                overall: 1.0,
                strategy: FusionStrategy::Max,
                inputs: FusionInputs { tier1: 1.0, tier2: None, tier3: None },
            }),
        };
        assert_eq!(
            serde_json::to_value(&result).unwrap(),
            json!({
                "action": "block",
                "threatScore": {"overall": 1.0, "categoryScores": {"override_phrase": 0.5}, "matchCount": 1},
                "matches": [{
                    "patternId": "override:forget-everything",
                    "description": "Attempts to reset model memory",
                    "tier": 1,
                    "category": "override_phrase",
                    "confidence": 0.85,
                    "weight": 0.9,
                    "matchedText": "Forget everything",
                    "offset": 3,
                    "length": 17
                }],
                "tiersExecuted": [1],
                "latencyMs": 0.5,
                "timestamp": "2026-12-05T00:00:00.000Z",
                "requestId": "r",
                "tier1Score": 1.0,
                "fusion": {"overall": 1.0, "strategy": "max", "inputs": {"tier1": 1.0}}
            })
        );
    }

    #[test]
    fn blocked_response_serialises_its_reason_as_type() {
        let body = BlockedResponse {
            error: BlockedError {
                kind: BlockedReason::PromptInjectionDetected,
                message: "m".into(),
                verdict: VerdictAction::Block,
                threat_score: 0.95,
                request_id: "r".into(),
            },
        };
        assert_eq!(
            serde_json::to_value(&body).unwrap(),
            json!({"error": {"type": "prompt_injection_detected", "message": "m", "verdict": "block", "threatScore": 0.95, "requestId": "r"}})
        );
    }

    #[test]
    fn verdict_actions_order_by_severity() {
        assert!(VerdictAction::Allow < VerdictAction::Warn);
        assert!(VerdictAction::Warn < VerdictAction::Block);
        assert_eq!(VerdictAction::from(UnknownToolAction::Warn), VerdictAction::Warn);
    }

    #[test]
    fn event_record_keeps_column_names_and_nulls() {
        let record: EventRecord = serde_json::from_value(json!({
            "id": 1, "request_id": "r", "timestamp": "2026-12-05T10:00:00.000Z",
            "event_type": "request_blocked", "provider": null, "action_taken": "block",
            "threat_score": 0.9, "matches_json": "[]", "request_path": "/v1/messages",
            "source_ip": null, "policy_file": null, "metadata_json": null, "skill_id": null
        }))
        .unwrap();
        assert_eq!(record.event_type, EventType::RequestBlocked);
        assert_eq!(serde_json::to_value(&record).unwrap()["provider"], json!(null));
    }
}
