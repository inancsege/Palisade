//! Policy loading, validation and merging, ported from `src/policy/{loader,schema}.ts`.
//!
//! YAML is read with YAML 1.2 semantics (the npm `yaml` package's): only `true`/`false`
//! spellings are booleans, so `y`, `yes` and `on` stay strings; `<<` is an ordinary key, not a
//! merge. The document becomes a `serde_json::Value` and then a typed [`PolicyConfig`]; the serde
//! types replace the JSON Schema (unknown keys, enums, types) and [`validate_policy`] adds the
//! numeric ranges. Errors carry the JSON-pointer path AJV reported.

mod defaults;

use std::path::Path;

use serde_json::Value;
use serde_saphyr::options::MergeKeyPolicy;

pub use self::defaults::default_policy;
use crate::error::{PolicyError, ValidationIssue};
use crate::types::PolicyConfig;

/// Read, parse, validate and merge a policy file (TS `loadPolicy`).
pub fn load_policy(file_path: impl AsRef<Path>) -> Result<PolicyConfig, PolicyError> {
    let file_path = file_path.as_ref();
    let raw = std::fs::read_to_string(file_path).map_err(|err| {
        PolicyError::new(format!("Failed to read policy file: {err}"), Some(file_path.into()))
    })?;
    let parsed = parse_yaml(&raw).map_err(|err| {
        PolicyError::new(format!("Failed to parse YAML: {err}"), Some(file_path.into()))
    })?;
    validate_and_merge(&parsed, Some(file_path))
}

/// Parse YAML text into JSON with the YAML 1.2 rules described in the module docs.
fn parse_yaml(raw: &str) -> Result<Value, serde_saphyr::Error> {
    let options = serde_saphyr::options! {
        strict_booleans: true,
        merge_keys: MergeKeyPolicy::AsOrdinary,
        underscored_numbers_as_strings: true,
    };
    serde_saphyr::from_str_with_options(raw, options)
}

/// Every schema violation in a parsed policy document; empty when it is valid (TS
/// `validatePolicy`). Type and key errors stop at the first one; range errors are all reported.
pub fn validate_policy(policy: &Value) -> Vec<ValidationIssue> {
    check(policy).1
}

/// Validate a parsed policy document, merge it over the defaults and apply the cross-field
/// rules (TS `validateAndMerge`).
pub fn validate_and_merge(
    parsed: &Value,
    file_path: Option<&Path>,
) -> Result<PolicyConfig, PolicyError> {
    let file_path = file_path.map(Path::to_path_buf);
    let (merged, issues) = check(parsed);
    let merged = match merged {
        Some(merged) if issues.is_empty() => merged,
        _ => {
            let summary: Vec<String> =
                issues.iter().map(|i| format!("{}: {}", i.path, i.message)).collect();
            return Err(PolicyError {
                message: format!("Invalid policy: {}", summary.join("; ")),
                file_path,
                validation_errors: issues,
            });
        }
    };

    let tier1 = &merged.detection.tier1;
    if tier1.block_threshold <= tier1.warn_threshold {
        return Err(PolicyError::new(
            format!(
                "Invalid policy: detection.tier1.block_threshold ({}) must be greater than warn_threshold ({})",
                tier1.block_threshold, tier1.warn_threshold
            ),
            file_path,
        ));
    }

    // The band is the cascade's "consult Tier 2" window: Tier 1 below it allows, inside it
    // consults Tier 2, at or above block_threshold blocks. The cascade gates on the hard matches'
    // score, and soft-pattern matches alone only warn. So the band must
    // be a monotonic sub-interval of [0, block_threshold].
    let [low, high] = merged.detection.tier2.ambiguous_band;
    let block_threshold = tier1.block_threshold;
    if low >= high {
        return Err(PolicyError::new(
            format!(
                "Invalid policy: detection.tier2.ambiguous_band low ({low}) must be less than high ({high})"
            ),
            file_path,
        ));
    }
    if low < 0.0 || high > block_threshold {
        return Err(PolicyError::new(
            format!(
                "Invalid policy: detection.tier2.ambiguous_band [{low}, {high}] must sit within the Tier 1 cascade window [0, {block_threshold}] (low >= 0, high <= block_threshold)"
            ),
            file_path,
        ));
    }

    Ok(merged)
}

/// Merge a (possibly partial) policy document over the defaults, field by field (TS
/// `mergePolicyWithDefaults`). Unlike [`validate_and_merge`] it checks no ranges and does not
/// require `version`; it fails only when a value has the wrong shape for its field.
pub fn merge_policy_with_defaults(partial: &Value) -> Result<PolicyConfig, PolicyError> {
    deserialize(partial).map_err(|issue| PolicyError {
        message: format!("Invalid policy: {}: {}", issue.path, issue.message),
        file_path: None,
        validation_errors: vec![issue],
    })
}

/// The merged policy when the document has the right shape, plus every violation found.
fn check(policy: &Value) -> (Option<PolicyConfig>, Vec<ValidationIssue>) {
    let mut issues = Vec::new();
    if policy.as_object().is_some_and(|obj| !obj.contains_key("version")) {
        issues.push(issue("/", "must have required property 'version'"));
    }
    match deserialize(policy) {
        Ok(merged) => {
            range_issues(&merged, &mut issues);
            (Some(merged), issues)
        }
        Err(err) => {
            issues.push(err);
            (None, issues)
        }
    }
}

fn deserialize(policy: &Value) -> Result<PolicyConfig, ValidationIssue> {
    serde_path_to_error::deserialize(policy).map_err(|err| {
        let path = json_pointer(err.path());
        ValidationIssue { path, message: err.into_inner().to_string() }
    })
}

/// The JSON Schema constraints serde types cannot express. Defaults always pass, so every
/// issue points at a value the document supplied.
fn range_issues(policy: &PolicyConfig, issues: &mut Vec<ValidationIssue>) {
    if policy.version != "1" {
        issues.push(issue("/version", "must be equal to one of the allowed values"));
    }
    let detection = &policy.detection;
    let tier1 = &detection.tier1;
    range(issues, "/detection/tier1/block_threshold", tier1.block_threshold, 0.0, 1.0);
    range(issues, "/detection/tier1/warn_threshold", tier1.warn_threshold, 0.0, 1.0);
    range(issues, "/detection/tier1/max_input_length", tier1.max_input_length as f64, 100.0, 1e6);

    let tier2 = &detection.tier2;
    range(issues, "/detection/tier2/threshold", tier2.threshold, 0.0, 1.0);
    for (i, bound) in tier2.ambiguous_band.iter().enumerate() {
        range(issues, &format!("/detection/tier2/ambiguous_band/{i}"), *bound, 0.0, 1.0);
    }
    if tier2.calibration.temperature <= 0.0 {
        issues.push(issue("/detection/tier2/calibration/temperature", "must be > 0"));
    }
    range(issues, "/detection/tier2/max_input_chars", tier2.max_input_chars as f64, 1.0, 1e5);

    let rotate = detection.canary.rotate_interval;
    range(issues, "/detection/canary/rotate_interval", rotate, 60.0, f64::INFINITY);
}

/// `min <= value <= max`. Values come from JSON, which cannot hold NaN.
fn range(issues: &mut Vec<ValidationIssue>, path: &str, value: f64, min: f64, max: f64) {
    if value < min {
        issues.push(issue(path, &format!("must be >= {min}")));
    } else if value > max {
        issues.push(issue(path, &format!("must be <= {max}")));
    }
}

fn issue(path: &str, message: &str) -> ValidationIssue {
    ValidationIssue { path: path.to_owned(), message: message.to_owned() }
}

/// `detection.tier1.action` → `/detection/tier1/action` (RFC 6901 escaping), root → `/`.
fn json_pointer(path: &serde_path_to_error::Path) -> String {
    use serde_path_to_error::Segment;
    let mut pointer = String::new();
    for segment in path.iter() {
        let part = match segment {
            Segment::Seq { index } => index.to_string(),
            Segment::Map { key } => key.replace('~', "~0").replace('/', "~1"),
            Segment::Enum { variant } => variant.replace('~', "~0").replace('/', "~1"),
            Segment::Unknown => continue,
        };
        pointer.push('/');
        pointer.push_str(&part);
    }
    if pointer.is_empty() {
        pointer.push('/');
    }
    pointer
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{ShellExecPolicy, ShellExecRules};

    #[test]
    fn yaml_1_1_boolean_spellings_load_as_strings() {
        let parsed =
            parse_yaml("allow: [y, yes, on, n, no, off]\nreal: [true, False, TRUE]").unwrap();
        assert_eq!(parsed["allow"], serde_json::json!(["y", "yes", "on", "n", "no", "off"]));
        assert_eq!(parsed["real"], serde_json::json!([true, false, true]));
    }

    #[test]
    fn yes_is_not_accepted_where_a_boolean_is_required() {
        let parsed = parse_yaml("version: '1'\ndetection:\n  tier3:\n    enabled: yes\n").unwrap();
        let err = validate_and_merge(&parsed, None).unwrap_err();
        assert_eq!(err.validation_errors[0].path, "/detection/tier3/enabled");
    }

    #[test]
    fn merge_keys_are_ordinary_keys_as_in_yaml_1_2() {
        let parsed = parse_yaml("base: &b {x: 1}\nother:\n  <<: *b\n").unwrap();
        assert_eq!(parsed["other"], serde_json::json!({"<<": {"x": 1}}));
    }

    #[test]
    fn underscored_numbers_are_strings_as_in_yaml_1_2() {
        assert_eq!(parse_yaml("n: 1_000").unwrap()["n"], serde_json::json!("1_000"));
    }

    #[test]
    fn integral_floats_are_accepted_for_integer_fields() {
        let parsed = serde_json::json!({"version": "1", "detection": {"tier1": {"max_input_length": 4000.0}}});
        assert_eq!(
            validate_and_merge(&parsed, None).unwrap().detection.tier1.max_input_length,
            4000
        );
        let fractional = serde_json::json!({"version": "1", "detection": {"tier1": {"max_input_length": 4000.5}}});
        assert_eq!(validate_policy(&fractional)[0].path, "/detection/tier1/max_input_length");
    }

    #[test]
    fn null_is_rejected_instead_of_read_as_absent() {
        for doc in [
            serde_json::json!({"version": "1", "detection": null}),
            serde_json::json!({"version": "1", "detection": {"tier2": {"model_path": null}}}),
            serde_json::json!({"version": "1", "tools": {"t": {"shell_exec": null}}}),
        ] {
            assert!(!validate_policy(&doc).is_empty(), "{doc} should be rejected");
        }
    }

    #[test]
    fn tool_policy_shapes_follow_the_schema() {
        let ok = serde_json::json!({"version": "1", "tools": {"t": {
            "network_egress": {"allow": ["a.com"]}, "filesystem": {"read_only": ["./x"]},
            "shell_exec": {"allow": ["python3"], "deny": ["curl"]}
        }}});
        let merged = validate_and_merge(&ok, None).unwrap();
        assert_eq!(
            merged.tools["t"].shell_exec,
            Some(ShellExecPolicy::Rules(ShellExecRules {
                allow: vec!["python3".into()],
                deny: Some(vec!["curl".into()])
            }))
        );
        for bad in [
            serde_json::json!({"network_egress": {"allow": ["a"], "extra": 1}}),
            serde_json::json!({"network_egress": "sometimes"}),
            serde_json::json!({"filesystem": "read_only"}),
            serde_json::json!({"filesystem": {"read_only": ["a"], "read_write": ["b"]}}),
            serde_json::json!({"shell_exec": {"deny": ["curl"]}}),
            serde_json::json!({"bogus": "allow"}),
        ] {
            let doc = serde_json::json!({"version": "1", "tools": {"t": bad}});
            let issues = validate_policy(&doc);
            assert!(issues.iter().any(|i| i.path.starts_with("/tools/t")), "{doc}: {issues:?}");
        }
    }

    #[test]
    fn range_errors_are_all_reported_with_their_paths() {
        let doc = serde_json::json!({"version": "1", "detection": {
            "tier1": {"block_threshold": 1.5, "max_input_length": 50},
            "tier2": {"ambiguous_band": [-0.1, 0.5], "calibration": {"temperature": 0}},
            "canary": {"rotate_interval": 59}
        }});
        let paths: Vec<String> = validate_policy(&doc).into_iter().map(|i| i.path).collect();
        assert_eq!(
            paths,
            [
                "/detection/tier1/block_threshold",
                "/detection/tier1/max_input_length",
                "/detection/tier2/ambiguous_band/0",
                "/detection/tier2/calibration/temperature",
                "/detection/canary/rotate_interval",
            ]
        );
    }

    /// `{"version": "1"}` with `value` at `pointer` (creating the objects on the way).
    fn doc_with(pointer: &str, value: serde_json::Value) -> serde_json::Value {
        let mut doc = serde_json::json!({"version": "1"});
        let mut node = &mut doc;
        let keys: Vec<&str> = pointer.trim_start_matches('/').split('/').collect();
        for key in &keys[..keys.len() - 1] {
            node = node.as_object_mut().unwrap().entry(*key).or_insert(serde_json::json!({}));
        }
        node[keys[keys.len() - 1]] = value;
        doc
    }

    #[test]
    fn every_numeric_range_matches_the_json_schema_bounds() {
        use serde_json::json;
        // (pointer, values on the boundary that pass, values just outside that fail)
        let cases = [
            (
                "/detection/tier1/block_threshold",
                vec![json!(0), json!(1)],
                vec![json!(-0.01), json!(1.01)],
            ),
            (
                "/detection/tier1/warn_threshold",
                vec![json!(0), json!(1)],
                vec![json!(-0.01), json!(1.01)],
            ),
            (
                "/detection/tier1/max_input_length",
                vec![json!(100), json!(1_000_000)],
                vec![json!(99), json!(1_000_001)],
            ),
            (
                "/detection/tier2/threshold",
                vec![json!(0), json!(1)],
                vec![json!(-0.01), json!(1.01)],
            ),
            (
                "/detection/tier2/calibration/temperature",
                vec![json!(0.001), json!(50)],
                vec![json!(0), json!(-1)],
            ),
            (
                "/detection/tier2/max_input_chars",
                vec![json!(1), json!(100_000)],
                vec![json!(0), json!(100_001)],
            ),
            ("/detection/canary/rotate_interval", vec![json!(60), json!(1e9)], vec![json!(59.9)]),
        ];
        for (pointer, good, bad) in cases {
            for value in good {
                let doc = doc_with(pointer, value);
                assert_eq!(validate_policy(&doc), [], "{doc}");
            }
            for value in bad {
                let doc = doc_with(pointer, value);
                let paths: Vec<String> =
                    validate_policy(&doc).into_iter().map(|i| i.path).collect();
                assert_eq!(paths, [pointer], "{doc}");
            }
        }
        let band = "/detection/tier2/ambiguous_band";
        assert_eq!(validate_policy(&doc_with(band, json!([0, 1]))), []);
        for (bad, element) in [(json!([-0.01, 0.5]), "/0"), (json!([0.1, 1.01]), "/1")] {
            let issues = validate_policy(&doc_with(band, bad));
            assert_eq!(issues[0].path, format!("{band}{element}"));
        }
    }

    #[test]
    fn unknown_keys_are_rejected_at_every_level() {
        for pointer in [
            "/bogus",
            "/defaults/bogus",
            "/detection/bogus",
            "/detection/tier1/bogus",
            "/detection/tier2/bogus",
            "/detection/tier2/calibration/bogus",
            "/detection/canary/bogus",
            "/detection/tier3/bogus",
            "/tools/t/bogus",
            "/tools/t/shell_exec/bogus",
        ] {
            let mut doc = doc_with(pointer, serde_json::json!(1));
            if pointer == "/tools/t/shell_exec/bogus" {
                doc["tools"]["t"]["shell_exec"]["allow"] = serde_json::json!([]);
            }
            let issues = validate_policy(&doc);
            let at_pointer = |path: &str| path != "/" && pointer.starts_with(path);
            assert!(issues.iter().any(|i| at_pointer(&i.path)), "{doc}: {issues:?}");
        }
    }

    #[test]
    fn json_pointer_escapes_slashes_and_tildes_in_keys() {
        let doc = serde_json::json!({"version": "1", "tools": {"a/b~c": {"shell_exec": "maybe"}}});
        assert_eq!(validate_policy(&doc)[0].path, "/tools/a~1b~0c/shell_exec");
    }

    #[test]
    fn a_non_object_document_is_rejected_at_the_root() {
        let issues = validate_policy(&serde_json::json!(null));
        assert_eq!(issues[0].path, "/");
    }

    #[test]
    fn calibration_fields_default_individually() {
        let doc = serde_json::json!({"version": "1", "detection": {"tier2": {"calibration": {"temperature": 2}}}});
        let calibration = validate_and_merge(&doc, None).unwrap().detection.tier2.calibration;
        assert_eq!((calibration.temperature, calibration.bias), (2.0, 0.0));
    }
}
