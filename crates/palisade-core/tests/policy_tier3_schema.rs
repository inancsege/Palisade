// Ported from: test/unit/policy/tier3-schema.test.ts
//! The v0.3 Tier 3 policy extension.

use std::path::Path;

use palisade_core::{
    UnknownToolAction, VerdictAction, load_policy, merge_policy_with_defaults, validate_policy,
};
use serde_json::json;

mod backwards_compatibility_v0_1_v0_2_policies {
    use super::*;

    #[test]
    fn validates_a_policy_without_a_tier3_section() {
        let errors =
            validate_policy(&json!({"version": "1", "detection": {"tier1": {"enabled": true}}}));
        assert_eq!(errors, []);
    }

    #[test]
    fn validates_a_fully_specified_v0_3_tier3_block() {
        let errors = validate_policy(&json!({
            "version": "1",
            "detection": {"tier3": {"enabled": true, "action": "block", "block_response": true, "unknown_tool": "warn"}}
        }));
        assert_eq!(errors, []);
    }

    #[test]
    fn loads_the_shipped_policy_example_yaml_under_the_v0_3_schema() {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../policy.example.yaml");
        let policy = load_policy(path).unwrap();
        assert!(!policy.detection.tier3.enabled);
        assert_eq!(policy.detection.tier3.action, VerdictAction::Block);
        assert!(!policy.detection.tier3.block_response);
        assert_eq!(policy.detection.tier3.unknown_tool, UnknownToolAction::Block);
    }

    #[test]
    fn rejects_an_invalid_tier3_action_enum_value() {
        let errors = validate_policy(
            &json!({"version": "1", "detection": {"tier3": {"action": "explode"}}}),
        );
        assert!(!errors.is_empty());
    }

    #[test]
    fn rejects_an_invalid_unknown_tool_enum_value() {
        let errors = validate_policy(
            &json!({"version": "1", "detection": {"tier3": {"unknown_tool": "allow"}}}),
        );
        assert!(!errors.is_empty());
    }

    #[test]
    fn rejects_a_non_boolean_block_response() {
        let errors = validate_policy(
            &json!({"version": "1", "detection": {"tier3": {"block_response": "yes"}}}),
        );
        assert!(!errors.is_empty());
    }

    #[test]
    fn rejects_a_non_boolean_enabled() {
        let errors =
            validate_policy(&json!({"version": "1", "detection": {"tier3": {"enabled": "yes"}}}));
        assert!(!errors.is_empty());
    }

    #[test]
    fn rejects_an_unknown_key_under_tier3() {
        let errors =
            validate_policy(&json!({"version": "1", "detection": {"tier3": {"bogus": 1}}}));
        assert!(!errors.is_empty());
    }
}

mod defaults_flow_through_merge_policy_with_defaults {
    use super::*;

    #[test]
    fn fills_in_tier3_defaults_when_no_tier3_section_is_supplied() {
        let merged = merge_policy_with_defaults(&json!({"version": "1"})).unwrap();
        assert!(!merged.detection.tier3.enabled);
        assert_eq!(merged.detection.tier3.action, VerdictAction::Block);
        assert!(!merged.detection.tier3.block_response);
        assert_eq!(merged.detection.tier3.unknown_tool, UnknownToolAction::Block);
    }

    #[test]
    fn lets_a_partial_tier3_override_only_the_supplied_fields() {
        let merged = merge_policy_with_defaults(
            &json!({"version": "1", "detection": {"tier3": {"enabled": true}}}),
        )
        .unwrap();
        assert!(merged.detection.tier3.enabled);
        // Unsupplied fields still fall back to defaults.
        assert_eq!(merged.detection.tier3.action, VerdictAction::Block);
        assert!(!merged.detection.tier3.block_response);
        assert_eq!(merged.detection.tier3.unknown_tool, UnknownToolAction::Block);
    }
}
