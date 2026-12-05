// Ported from: test/unit/policy/loader.test.ts
//! Policy validation, merging and loading.

use palisade_core::{
    Permission, ShellExecPolicy, VerdictAction, default_policy, load_policy,
    merge_policy_with_defaults, validate_and_merge, validate_policy,
};
use serde_json::json;

mod validate_policy {
    use super::*;

    #[test]
    fn should_accept_a_valid_minimal_policy() {
        assert_eq!(validate_policy(&json!({"version": "1"})), []);
    }

    #[test]
    fn should_accept_a_full_policy() {
        let errors = validate_policy(&json!({
            "version": "1",
            "defaults": {"network_egress": "deny", "filesystem": "read_only", "shell_exec": "deny"},
            "tools": {
                "weather-lookup": {
                    "network_egress": {"allow": ["api.weather.com"]},
                    "filesystem": "none",
                    "shell_exec": "deny"
                }
            },
            "detection": {
                "tier1": {"enabled": true, "action": "block"},
                "tier2": {"enabled": false, "threshold": 0.75, "action": "warn"},
                "canary": {"enabled": false, "rotate_interval": 3600}
            }
        }));
        assert_eq!(errors, []);
    }

    #[test]
    fn should_reject_missing_version() {
        assert!(!validate_policy(&json!({})).is_empty());
    }

    #[test]
    fn should_reject_invalid_version() {
        assert!(!validate_policy(&json!({"version": "99"})).is_empty());
    }

    #[test]
    fn should_reject_invalid_detection_action() {
        let errors = validate_policy(
            &json!({"version": "1", "detection": {"tier1": {"action": "invalid"}}}),
        );
        assert!(!errors.is_empty());
    }
}

mod merge_policy_with_defaults {
    use super::*;

    #[test]
    fn should_fill_in_defaults_for_empty_partial() {
        let merged = merge_policy_with_defaults(&json!({"version": "1"})).unwrap();
        assert_eq!(merged.defaults.network_egress, Permission::Deny);
        assert!(merged.detection.tier1.enabled);
        assert!(!merged.detection.tier2.enabled);
    }

    #[test]
    fn should_override_defaults_with_provided_values() {
        let merged = merge_policy_with_defaults(&json!({
            "version": "1",
            "defaults": {"network_egress": "allow", "filesystem": "none", "shell_exec": "allow"}
        }))
        .unwrap();
        assert_eq!(merged.defaults.network_egress, Permission::Allow);
    }

    #[test]
    fn should_preserve_tools() {
        let merged = merge_policy_with_defaults(&json!({
            "version": "1",
            "tools": {"my-tool": {"shell_exec": "deny"}}
        }))
        .unwrap();
        let tool = merged.tools.get("my-tool").expect("my-tool is kept");
        assert_eq!(tool.shell_exec, Some(ShellExecPolicy::Mode(Permission::Deny)));
    }
}

mod validate_and_merge {
    use super::*;

    #[test]
    fn should_throw_policy_error_for_invalid_input() {
        assert!(validate_and_merge(&json!({}), None).is_err());
    }

    #[test]
    fn should_return_merged_config_for_valid_input() {
        let result = validate_and_merge(&json!({"version": "1"}), None).unwrap();
        assert_eq!(result.version, "1");
        assert_eq!(result.detection.tier1.action, VerdictAction::Block);
    }

    #[test]
    fn unknown_key_is_rejected_with_its_field_path() {
        let err = validate_and_merge(
            &json!({"version": "1", "detection": {"tier2": {"bogus": 1}}}),
            None,
        )
        .unwrap_err();
        assert_eq!(err.code(), "POLICY_ERROR");
        assert_eq!(err.validation_errors.len(), 1);
        assert_eq!(err.validation_errors[0].path, "/detection/tier2/bogus");
        assert!(err.message.contains("/detection/tier2/bogus"), "{}", err.message);
    }

    #[test]
    fn out_of_range_value_is_rejected_with_its_field_path() {
        let err = validate_and_merge(
            &json!({"version": "1", "detection": {"tier1": {"warn_threshold": 0.5, "block_threshold": 1.5}}}),
            None,
        )
        .unwrap_err();
        assert_eq!(err.validation_errors.len(), 1);
        assert_eq!(err.validation_errors[0].path, "/detection/tier1/block_threshold");
        assert_eq!(err.validation_errors[0].message, "must be <= 1");
        assert!(err.message.contains("/detection/tier1/block_threshold"), "{}", err.message);
    }

    #[test]
    fn block_threshold_must_exceed_warn_threshold() {
        let err = validate_and_merge(
            &json!({"version": "1", "detection": {"tier1": {"block_threshold": 0.5, "warn_threshold": 0.5}}}),
            None,
        )
        .unwrap_err();
        assert_eq!(
            err.message,
            "Invalid policy: detection.tier1.block_threshold (0.5) must be greater than warn_threshold (0.5)"
        );
    }
}

mod load_policy {
    use super::*;
    use std::io::Write;

    fn policy_file(yaml: &str) -> tempfile::NamedTempFile {
        let mut file = tempfile::Builder::new().suffix(".yaml").tempfile().unwrap();
        file.write_all(yaml.as_bytes()).unwrap();
        file
    }

    #[test]
    fn y_yes_and_on_load_as_strings() {
        let file = policy_file(
            "version: \"1\"\ntools:\n  runner:\n    shell_exec:\n      allow: [y, yes, on]\n      deny: [n, no, off]\n",
        );
        let policy = load_policy(file.path()).unwrap();
        let Some(ShellExecPolicy::Rules(rules)) = &policy.tools["runner"].shell_exec else {
            panic!("expected allow/deny rules");
        };
        assert_eq!(rules.allow, ["y", "yes", "on"]);
        assert_eq!(rules.deny.as_deref(), Some(&["n".to_owned(), "no".into(), "off".into()][..]));
    }

    #[test]
    fn a_yaml_1_1_boolean_is_not_a_boolean() {
        let file = policy_file("version: \"1\"\ndetection:\n  tier2:\n    enabled: on\n");
        let err = load_policy(file.path()).unwrap_err();
        assert_eq!(err.validation_errors[0].path, "/detection/tier2/enabled");
        assert_eq!(err.file_path.as_deref(), Some(file.path()));
    }

    #[test]
    fn unreadable_file_is_a_policy_error() {
        let err = load_policy("does/not/exist.yaml").unwrap_err();
        assert!(err.message.starts_with("Failed to read policy file: "), "{}", err.message);
    }

    #[test]
    fn malformed_yaml_is_a_policy_error() {
        let file = policy_file("version: \"1\"\ndetection: [unclosed\n");
        let err = load_policy(file.path()).unwrap_err();
        assert!(err.message.starts_with("Failed to parse YAML: "), "{}", err.message);
    }

    #[test]
    fn duplicate_keys_are_rejected() {
        let file = policy_file("version: \"1\"\nversion: \"1\"\n");
        assert!(load_policy(file.path()).is_err());
    }

    #[test]
    fn an_empty_file_is_rejected() {
        assert!(load_policy(policy_file("").path()).is_err());
    }

    #[test]
    fn default_policy_is_the_merge_of_a_bare_version() {
        assert_eq!(merge_policy_with_defaults(&json!({"version": "1"})).unwrap(), default_policy());
    }
}
