// Ported from: test/unit/policy/tier2-schema.test.ts
//! The v0.2 Tier 2 policy extension.

use std::path::Path;

use palisade_core::{
    CalibrationConfig, VerdictAction, load_policy, merge_policy_with_defaults, validate_and_merge,
    validate_policy,
};
use serde_json::json;

fn example_policy_path() -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../policy.example.yaml")
}

fn default_calibration() -> CalibrationConfig {
    CalibrationConfig { temperature: 1.0, bias: 0.0 }
}

mod backwards_compatibility_v0_1_policies {
    use super::*;

    #[test]
    fn validates_a_v0_1_tier2_shape_with_only_enabled_threshold_action() {
        let errors = validate_policy(&json!({
            "version": "1",
            "detection": {"tier2": {"enabled": false, "threshold": 0.75, "action": "warn"}}
        }));
        assert_eq!(errors, []);
    }

    #[test]
    fn validates_a_fully_specified_v0_2_tier2_block() {
        let errors = validate_policy(&json!({
            "version": "1",
            "detection": {"tier2": {
                "enabled": false,
                "threshold": 0.75,
                "action": "warn",
                "ambiguous_band": [0.3, 0.7],
                "calibration": {"temperature": 1.0, "bias": 0},
                "max_input_chars": 4000,
                "model_path": "/x"
            }}
        }));
        assert_eq!(errors, []);
    }

    #[test]
    fn loads_the_shipped_policy_example_yaml_under_the_v0_2_schema() {
        let policy = load_policy(example_policy_path()).unwrap();
        // The example sets tier2.{enabled,threshold,action,ambiguous_band}; defaults fill the rest.
        assert_eq!(policy.detection.tier2.action, VerdictAction::Warn);
        assert_eq!(policy.detection.tier2.threshold, 0.75);
        assert_eq!(policy.detection.tier2.ambiguous_band, [0.0, 0.7]);
        assert_eq!(policy.detection.tier2.calibration, default_calibration());
        assert_eq!(policy.detection.tier2.max_input_chars, 4000);
    }

    #[test]
    fn rejects_an_unknown_key_under_tier2() {
        let errors =
            validate_policy(&json!({"version": "1", "detection": {"tier2": {"bogus": 1}}}));
        assert!(!errors.is_empty());
    }

    #[test]
    fn rejects_an_ambiguous_band_with_the_wrong_number_of_elements() {
        let errors = validate_policy(
            &json!({"version": "1", "detection": {"tier2": {"ambiguous_band": [0.3]}}}),
        );
        assert!(!errors.is_empty());
    }

    #[test]
    fn rejects_an_ambiguous_band_value_outside_0_to_1() {
        let errors = validate_policy(
            &json!({"version": "1", "detection": {"tier2": {"ambiguous_band": [0.3, 1.5]}}}),
        );
        assert!(!errors.is_empty());
    }

    #[test]
    fn rejects_a_non_positive_calibration_temperature() {
        let errors = validate_policy(&json!({
            "version": "1",
            "detection": {"tier2": {"calibration": {"temperature": 0, "bias": 0}}}
        }));
        assert!(!errors.is_empty());
    }

    #[test]
    fn rejects_an_unknown_key_under_calibration() {
        let errors = validate_policy(&json!({
            "version": "1",
            "detection": {"tier2": {"calibration": {"temperature": 1.0, "bias": 0, "bogus": 1}}}
        }));
        assert!(!errors.is_empty());
    }
}

mod defaults_flow_through_merge_policy_with_defaults {
    use super::*;

    #[test]
    fn fills_in_tier2_v0_2_defaults_while_keeping_v0_1_fields() {
        let merged = merge_policy_with_defaults(&json!({"version": "1"})).unwrap();
        assert_eq!(merged.detection.tier2.ambiguous_band, [0.0, 0.7]);
        assert_eq!(merged.detection.tier2.calibration, default_calibration());
        assert_eq!(merged.detection.tier2.max_input_chars, 4000);
        assert!(!merged.detection.tier2.enabled);
        assert_eq!(merged.detection.tier2.threshold, 0.75);
        assert_eq!(merged.detection.tier2.action, VerdictAction::Warn);
    }

    #[test]
    fn lets_a_partial_tier2_override_only_the_supplied_fields() {
        let merged = merge_policy_with_defaults(&json!({
            "version": "1",
            "detection": {"tier2": {"enabled": true, "max_input_chars": 8000}}
        }))
        .unwrap();
        assert!(merged.detection.tier2.enabled);
        assert_eq!(merged.detection.tier2.max_input_chars, 8000);
        // Unsupplied fields still fall back to defaults.
        assert_eq!(merged.detection.tier2.ambiguous_band, [0.0, 0.7]);
        assert_eq!(merged.detection.tier2.calibration, default_calibration());
    }
}

mod cross_field_ambiguous_band_validation_post_merge {
    use super::*;

    fn band_error(policy: serde_json::Value) -> String {
        validate_and_merge(&policy, None).expect_err("expected a PolicyError").message
    }

    #[test]
    fn accepts_the_default_cascade_band_under_default_t1_thresholds() {
        let result = validate_and_merge(&json!({"version": "1"}), None).unwrap();
        assert_eq!(result.detection.tier2.ambiguous_band, [0.0, 0.7]);
    }

    #[test]
    fn accepts_a_monotonic_band_within_the_t1_cascade_window() {
        let result = validate_and_merge(
            &json!({"version": "1", "detection": {"tier2": {"ambiguous_band": [0.4, 0.7]}}}),
            None,
        )
        .unwrap();
        assert_eq!(result.detection.tier2.ambiguous_band, [0.4, 0.7]);
    }

    #[test]
    fn throws_policy_error_for_a_non_monotonic_band() {
        let message = band_error(
            json!({"version": "1", "detection": {"tier2": {"ambiguous_band": [0.7, 0.3]}}}),
        );
        assert!(message.contains("ambiguous_band"), "{message}");
    }

    #[test]
    fn throws_policy_error_for_equal_band_endpoints() {
        let message = band_error(
            json!({"version": "1", "detection": {"tier2": {"ambiguous_band": [0.5, 0.5]}}}),
        );
        assert!(message.contains("ambiguous_band"), "{message}");
    }

    #[test]
    fn throws_policy_error_when_band_high_exceeds_tier1_block_threshold() {
        // Default block_threshold = 0.7; high 0.8 sits above the T1 block ceiling.
        let message = band_error(
            json!({"version": "1", "detection": {"tier2": {"ambiguous_band": [0.5, 0.8]}}}),
        );
        assert!(message.contains("ambiguous_band"), "{message}");
    }

    #[test]
    fn respects_custom_tier1_block_threshold_when_validating_the_band_ceiling() {
        // Widen the T1 window so a [0.4, 0.85] band is legal (high <= block_threshold).
        let result = validate_and_merge(
            &json!({"version": "1", "detection": {
                "tier1": {"warn_threshold": 0.4, "block_threshold": 0.85},
                "tier2": {"ambiguous_band": [0.4, 0.85]}
            }}),
            None,
        )
        .unwrap();
        assert_eq!(result.detection.tier2.ambiguous_band, [0.4, 0.85]);
    }

    #[test]
    fn rejects_a_band_whose_high_exceeds_a_lowered_custom_block_threshold() {
        // Lower block_threshold to 0.6 so the band's high (0.7) is out of range.
        let message = band_error(json!({"version": "1", "detection": {
            "tier1": {"warn_threshold": 0.4, "block_threshold": 0.6},
            "tier2": {"ambiguous_band": [0.3, 0.7]}
        }}));
        assert!(message.contains("ambiguous_band"), "{message}");
    }

    #[test]
    fn includes_the_offending_band_values_in_the_error_message() {
        let err = validate_and_merge(
            &json!({"version": "1", "detection": {"tier2": {"ambiguous_band": [0.7, 0.3]}}}),
            None,
        )
        .unwrap_err();
        assert_eq!(err.code(), "POLICY_ERROR");
        assert!(err.message.contains("ambiguous_band"), "{}", err.message);
        assert!(err.message.contains("0.7"), "{}", err.message);
        assert!(err.message.contains("0.3"), "{}", err.message);
    }

    #[test]
    fn rejects_a_negative_band_bound_at_its_element_path() {
        // The schema rejects -0.1 before the cross-field check and names the element.
        let err = validate_and_merge(
            &json!({"version": "1", "detection": {"tier2": {"ambiguous_band": [-0.1, 0.5]}}}),
            None,
        )
        .unwrap_err();
        assert_eq!(err.validation_errors[0].path, "/detection/tier2/ambiguous_band/0");
    }
}
