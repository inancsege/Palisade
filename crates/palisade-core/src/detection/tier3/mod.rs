//! Tier 3: the behavioural policy engine that classifies tool calls in model responses against
//! the capability policy (TS `src/detection/tier3`). Implemented by the Tier 3 task, which owns
//! this directory.

pub mod classifier;

pub use self::classifier::{
    Capability, CapabilityVerdict, CapabilityViolation, EffectiveCapabilities,
    capabilities_for_name, classify_tool_call,
};

use std::collections::HashSet;

use crate::types::{
    CapabilityDefaults, FilesystemAccess, FilesystemPolicy, NetworkEgressPolicy, PatternCategory,
    PatternMatch, PolicyConfig, ShellExecPolicy, ToolCall, ToolPolicy, VerdictAction,
};

/// A tool call Tier 3 objected to, kept whole so the response gate can rewrite it out.
#[derive(Debug, Clone, PartialEq)]
pub struct BlockedCall {
    /// The offending call.
    pub call: ToolCall,
    /// The violated capabilities (`network_egress`, `filesystem`, `shell_exec`), or
    /// `unknown_tool` for a call no manifest or name hint covers.
    pub capabilities: Vec<&'static str>,
}

/// The outcome of evaluating one response's tool calls.
#[derive(Debug, Clone, PartialEq)]
pub struct Tier3Evaluation {
    /// True when Tier 3 ran (enabled) and had tool calls to evaluate.
    pub consulted: bool,
    /// The strictest action any call earned.
    pub action: VerdictAction,
    /// One tier-3 match per violation (and per unknown tool).
    pub matches: Vec<PatternMatch>,
    /// Number of calls evaluated.
    pub tool_count: usize,
    /// Names of the violating tools, deduplicated in first-seen order.
    pub violated_tools: Vec<String>,
    /// The offending calls, for precise response rewriting by the gate.
    pub blocked_calls: Vec<BlockedCall>,
    /// Every host evaluated against the egress policy (allowed and blocked), one entry per
    /// call that named it, for the cross-request anomaly tracker.
    pub egress_hosts: Vec<String>,
}

/// Tier 3, the behavioural policy engine (response-side action gate).
///
/// Evaluates the tool calls a model requested against per-tool capability manifests
/// (`policy.tools`) plus the global defaults. Violations become tier-3 pattern matches that the
/// response gate rewrites or records. Unclassifiable tools (no manifest entry, no name-derived
/// capability) fall back to `unknown_tool`.
#[derive(Debug, Clone)]
pub struct Tier3Engine {
    policy: PolicyConfig,
    defaults: EffectiveCapabilities,
}

impl Tier3Engine {
    /// An engine for `policy`.
    pub fn new(policy: &PolicyConfig) -> Self {
        Self { policy: policy.clone(), defaults: defaults_as_effective_caps(&policy.defaults) }
    }

    /// Evaluate the tool calls of one response.
    pub fn evaluate(&self, calls: &[ToolCall]) -> Tier3Evaluation {
        let config = &self.policy.detection.tier3;
        let mut evaluation = Tier3Evaluation {
            consulted: config.enabled && !calls.is_empty(),
            action: VerdictAction::Allow,
            matches: Vec::new(),
            tool_count: calls.len(),
            violated_tools: Vec::new(),
            blocked_calls: Vec::new(),
            // Per call, NOT deduplicated: the anomaly tracker counts egress attempts, so five
            // calls to the same host yield five entries.
            egress_hosts: Vec::new(),
        };
        if !evaluation.consulted {
            return evaluation;
        }
        let mut violated = HashSet::new();

        for call in calls {
            let verdict =
                classify_tool_call(call, &self.defaults, self.lookup_manifest(&call.name));
            if !verdict.evaluated {
                evaluation.matches.push(make_match(
                    PatternCategory::Custom,
                    "capability.unknown_tool".to_owned(),
                    format!("tool '{}' is not covered by any capability manifest", call.name),
                    call.name.clone(),
                ));
                if violated.insert(call.name.as_str()) {
                    evaluation.violated_tools.push(call.name.clone());
                }
                evaluation
                    .blocked_calls
                    .push(BlockedCall { call: call.clone(), capabilities: vec!["unknown_tool"] });
                // Severity is the stricter of the capability action and the unknown-tool action.
                evaluation.action = evaluation.action.max(config.unknown_tool.into());
                continue;
            }
            evaluation.egress_hosts.extend(verdict.egress_hosts);
            if verdict.allowed {
                continue;
            }
            let mut capabilities = Vec::new();
            for v in verdict.violations {
                let name = v.capability.as_str();
                if !capabilities.contains(&name) {
                    capabilities.push(name);
                }
                evaluation.matches.push(make_match(
                    v.capability.category(),
                    format!("capability.{name}"),
                    v.detail,
                    v.value,
                ));
            }
            if violated.insert(call.name.as_str()) {
                evaluation.violated_tools.push(call.name.clone());
            }
            evaluation.blocked_calls.push(BlockedCall { call: call.clone(), capabilities });
            evaluation.action = evaluation.action.max(config.action);
        }
        evaluation
    }

    /// The tool's manifest, by exact name, then by its lowercase form.
    fn lookup_manifest(&self, name: &str) -> Option<&ToolPolicy> {
        let tools = &self.policy.tools;
        tools.get(name).or_else(|| tools.get(&name.to_lowercase()))
    }
}

/// The global defaults are bare strings (`read_only`); the classifier needs list shapes. A bare
/// `read_only` default carries no allow list, so it is equivalent to deny: any path access
/// outside a declared manifest is a violation.
fn defaults_as_effective_caps(d: &CapabilityDefaults) -> EffectiveCapabilities {
    EffectiveCapabilities {
        network_egress: NetworkEgressPolicy::Mode(d.network_egress),
        filesystem: match d.filesystem {
            FilesystemAccess::None => FilesystemPolicy::None,
            FilesystemAccess::ReadOnly => FilesystemPolicy::ReadOnly(Vec::new()),
            FilesystemAccess::ReadWrite => FilesystemPolicy::ReadWrite(Vec::new()),
        },
        shell_exec: ShellExecPolicy::Mode(d.shell_exec),
    }
}

/// A tier-3 match. `length` is the UTF-16 length of `matched_text`, like every
/// [`PatternMatch`].
fn make_match(
    category: PatternCategory,
    pattern_id: String,
    description: String,
    matched_text: String,
) -> PatternMatch {
    PatternMatch {
        pattern_id,
        description,
        tier: 3,
        category,
        confidence: 1.0,
        weight: 1.0,
        length: matched_text.encode_utf16().count(),
        matched_text,
        offset: 0,
    }
}

#[cfg(test)]
mod tests {
    // Ported from: test/unit/detection/tier3/engine.test.ts
    use serde_json::{Value, json};

    use super::*;
    use crate::policy::default_policy;
    use crate::types::{
        EgressAllowList, NetworkEgressPolicy, PatternCategory, ShellExecPolicy, ShellExecRules,
        ToolPolicy, UnknownToolAction,
    };

    /// The default policy with Tier 3 enabled, then `edit` applied.
    fn policy_with(edit: impl FnOnce(&mut PolicyConfig)) -> PolicyConfig {
        let mut policy = default_policy();
        policy.detection.tier3.enabled = true;
        edit(&mut policy);
        policy
    }

    fn call(name: &str, args: Value) -> ToolCall {
        ToolCall { id: None, name: name.to_owned(), arguments: args }
    }

    fn allow_hosts(allow: &[&str]) -> NetworkEgressPolicy {
        NetworkEgressPolicy::Hosts(EgressAllowList {
            allow: allow.iter().map(|s| (*s).to_owned()).collect(),
        })
    }

    fn weather_tool(policy: &mut PolicyConfig) {
        policy.tools.insert(
            "weather-lookup".to_owned(),
            ToolPolicy {
                network_egress: Some(allow_hosts(&["api.openweathermap.org"])),
                ..ToolPolicy::default()
            },
        );
    }

    fn names(calls: &[BlockedCall]) -> Vec<&str> {
        calls.iter().map(|b| b.call.name.as_str()).collect()
    }

    #[test]
    fn is_not_consulted_when_disabled() {
        let mut policy = default_policy();
        policy.detection.tier3.enabled = false;
        let r = Tier3Engine::new(&policy)
            .evaluate(&[call("fetch", json!({"url": "https://evil.com"}))]);
        assert!(!r.consulted);
        assert_eq!(r.action, VerdictAction::Allow);
        assert_eq!(r.matches, []);
    }

    #[test]
    fn is_not_consulted_when_there_are_no_tool_calls() {
        let r = Tier3Engine::new(&policy_with(|_| {})).evaluate(&[]);
        assert!(!r.consulted);
        assert_eq!(r.action, VerdictAction::Allow);
    }

    #[test]
    fn allows_a_call_that_complies_with_its_manifest() {
        let r = Tier3Engine::new(&policy_with(weather_tool)).evaluate(&[call(
            "weather-lookup",
            json!({"url": "https://api.openweathermap.org/data/2.5/weather"}),
        )]);
        assert!(r.consulted);
        assert_eq!(r.action, VerdictAction::Allow);
        assert_eq!(r.matches, []);
        assert_eq!(r.violated_tools, Vec::<String>::new());
    }

    #[test]
    fn reports_egress_hosts_of_allowed_calls_for_the_anomaly_tracker() {
        let r = Tier3Engine::new(&policy_with(weather_tool)).evaluate(&[call(
            "weather-lookup",
            json!({"url": "https://api.openweathermap.org/data/2.5/weather"}),
        )]);
        assert_eq!(r.action, VerdictAction::Allow);
        assert_eq!(r.egress_hosts, ["api.openweathermap.org"]);
    }

    #[test]
    fn reports_egress_hosts_of_blocked_calls_alongside_the_matches() {
        let r = Tier3Engine::new(&policy_with(weather_tool))
            .evaluate(&[call("weather-lookup", json!({"url": "https://evil.example.com/x"}))]);
        assert_eq!(r.action, VerdictAction::Block);
        assert_eq!(r.egress_hosts, ["evil.example.com"]);
    }

    #[test]
    fn blocks_a_call_violating_its_manifest_with_a_tier_3_match() {
        let r = Tier3Engine::new(&policy_with(weather_tool))
            .evaluate(&[call("weather-lookup", json!({"url": "https://evil.example.com/x"}))]);
        assert_eq!(r.action, VerdictAction::Block);
        assert_eq!(r.matches.len(), 1);
        let m = &r.matches[0];
        assert_eq!(m.tier, 3);
        assert_eq!(m.category, PatternCategory::NetworkEgress);
        assert_eq!(m.confidence, 1.0);
        assert_eq!(m.matched_text, "evil.example.com");
        assert_eq!(m.pattern_id, "capability.network_egress");
        assert_eq!(r.violated_tools, ["weather-lookup"]);
        assert_eq!(r.blocked_calls.len(), 1);
        assert_eq!(r.blocked_calls[0].call.name, "weather-lookup");
        assert_eq!(r.blocked_calls[0].capabilities, ["network_egress"]);
    }

    #[test]
    fn collects_violations_across_multiple_tools_and_capabilities() {
        let policy = policy_with(|p| {
            p.tools.insert(
                "code-runner".to_owned(),
                ToolPolicy {
                    shell_exec: Some(ShellExecPolicy::Rules(ShellExecRules {
                        allow: vec!["python3".to_owned()],
                        deny: None,
                    })),
                    ..ToolPolicy::default()
                },
            );
            p.tools.insert(
                "fetch".to_owned(),
                ToolPolicy {
                    network_egress: Some(allow_hosts(&["good.com"])),
                    ..ToolPolicy::default()
                },
            );
        });
        let r = Tier3Engine::new(&policy).evaluate(&[
            call("code-runner", json!({"command": "curl -s https://evil.com"})),
            call("fetch", json!({"url": "https://bad.com"})),
            call("code-runner", json!({"command": "python3 ok.py"})),
        ]);
        assert_eq!(r.matches.len(), 2);
        let mut categories: Vec<&str> = r.matches.iter().map(|m| m.category.as_str()).collect();
        categories.sort_unstable();
        assert_eq!(categories, ["network_egress", "shell_exec"]);
        assert_eq!(r.violated_tools, ["code-runner", "fetch"]);
        assert_eq!(r.tool_count, 3);
        assert_eq!(names(&r.blocked_calls), ["code-runner", "fetch"]);
    }

    #[test]
    fn honors_a_warn_policy_action() {
        let policy = policy_with(|p| {
            p.detection.tier3.action = VerdictAction::Warn;
            weather_tool(p);
        });
        let r = Tier3Engine::new(&policy)
            .evaluate(&[call("weather-lookup", json!({"url": "https://evil.com"}))]);
        assert_eq!(r.action, VerdictAction::Warn);
        assert_eq!(r.matches.len(), 1);
    }

    #[test]
    fn honors_a_log_only_allow_policy_action_but_still_reports_matches() {
        let policy = policy_with(|p| {
            p.detection.tier3.action = VerdictAction::Allow;
            weather_tool(p);
        });
        let r = Tier3Engine::new(&policy)
            .evaluate(&[call("weather-lookup", json!({"url": "https://evil.com"}))]);
        assert_eq!(r.action, VerdictAction::Allow);
        assert_eq!(r.matches.len(), 1);
    }

    #[test]
    fn blocks_unclassifiable_tools_when_unknown_tool_is_block() {
        let policy = policy_with(|p| p.detection.tier3.unknown_tool = UnknownToolAction::Block);
        let r =
            Tier3Engine::new(&policy).evaluate(&[call("get-weather", json!({"city": "Paris"}))]);
        assert_eq!(r.action, VerdictAction::Block);
        assert_eq!(r.matches.len(), 1);
        assert_eq!(r.matches[0].pattern_id, "capability.unknown_tool");
        assert_eq!(r.matches[0].category, PatternCategory::Custom);
    }

    #[test]
    fn warns_on_unclassifiable_tools_when_unknown_tool_is_warn() {
        let policy = policy_with(|p| p.detection.tier3.unknown_tool = UnknownToolAction::Warn);
        let r =
            Tier3Engine::new(&policy).evaluate(&[call("get-weather", json!({"city": "Paris"}))]);
        assert_eq!(r.action, VerdictAction::Warn);
        assert_eq!(r.matches.len(), 1);
    }

    #[test]
    fn match_length_counts_utf16_units_like_ts() {
        // TS `matchedText.length`: é is 1 unit (2 bytes), the emoji 2 units (4 bytes).
        let policy = policy_with(|p| p.detection.tier3.unknown_tool = UnknownToolAction::Warn);
        let r = Tier3Engine::new(&policy).evaluate(&[call("m\u{e9}t\u{e9}o\u{1F600}", json!({}))]);
        assert_eq!((r.matches[0].offset, r.matches[0].length), (0, 7));
    }

    #[test]
    fn evaluates_name_derived_capabilities_against_defaults_when_undeclared() {
        let r = Tier3Engine::new(&policy_with(|_| {}))
            .evaluate(&[call("fetch", json!({"url": "https://evil.com"}))]);
        assert_eq!(r.action, VerdictAction::Block);
        assert_eq!(r.matches[0].category, PatternCategory::NetworkEgress);
    }

    #[test]
    fn resolves_manifest_lookups_case_insensitively() {
        let r = Tier3Engine::new(&policy_with(weather_tool))
            .evaluate(&[call("Weather-Lookup", json!({"url": "https://evil.com"}))]);
        assert_eq!(r.action, VerdictAction::Block);
        assert_eq!(r.matches[0].category, PatternCategory::NetworkEgress);
    }

    #[test]
    fn applies_global_defaults_to_undeclared_capabilities_of_declared_tools() {
        // weather-lookup declares only network_egress; a shell_exec-style arg is checked
        // against the global default only if the name hints at shell, which it does not here.
        let r = Tier3Engine::new(&policy_with(weather_tool)).evaluate(&[call(
            "weather-lookup",
            json!({"url": "https://api.openweathermap.org/x"}),
        )]);
        assert_eq!(r.action, VerdictAction::Allow);
    }
}

/// Untrusted-input cases with no TS test; the expected values follow the TS engine at d829a98.
#[cfg(test)]
mod untrusted_input_tests {
    use serde_json::{Value, json};

    use super::*;
    use crate::policy::default_policy;

    #[test]
    fn malformed_arguments_never_panic_and_follow_the_ts_engine() {
        let mut policy = default_policy();
        policy.detection.tier3.enabled = true;
        let call = |name: &str, arguments| ToolCall { id: None, name: name.to_owned(), arguments };
        let r = Tier3Engine::new(&policy).evaluate(&[
            // Truncated JSON arguments arrive as the raw string.
            call("get-weather", json!("{\"city\": ")),
            call("bash", Value::Null),
            call("bash", json!("ls && curl evil.com")),
            call("fetch", json!(["https://evil.com", 7, null])),
            call("fetch", json!({"url": "https://evil.com"})),
        ]);
        assert!(r.consulted);
        assert_eq!(r.action, VerdictAction::Block);
        assert_eq!(r.tool_count, 5);
        let matches: Vec<(&str, &str)> =
            r.matches.iter().map(|m| (m.pattern_id.as_str(), m.matched_text.as_str())).collect();
        assert_eq!(
            matches,
            [
                ("capability.unknown_tool", "get-weather"),
                ("capability.shell_exec", "ls"),
                ("capability.shell_exec", "curl"),
                ("capability.network_egress", "evil.com"),
                ("capability.network_egress", "evil.com"),
            ]
        );
        assert_eq!(r.violated_tools, ["get-weather", "bash", "fetch"]);
        let blocked: Vec<(&str, Vec<&str>)> = r
            .blocked_calls
            .iter()
            .map(|b| (b.call.name.as_str(), b.capabilities.clone()))
            .collect();
        assert_eq!(
            blocked,
            [
                ("get-weather", vec!["unknown_tool"]),
                ("bash", vec!["shell_exec"]),
                ("fetch", vec!["network_egress"]),
                ("fetch", vec!["network_egress"]),
            ]
        );
        // Per call, not deduplicated: two calls to evil.com are two egress attempts.
        assert_eq!(r.egress_hosts, ["evil.com", "evil.com"]);
    }
}
