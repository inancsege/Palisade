//! Default policy values, ported from `src/policy/defaults.ts`. A policy file overrides them
//! field by field (see [`crate::types`]).

use std::collections::BTreeMap;

use crate::types::{
    CalibrationConfig, CanaryPolicyConfig, CapabilityDefaults, FilesystemAccess, Permission,
    PolicyConfig, Tier1PolicyConfig, Tier2PolicyConfig, Tier3PolicyConfig, UnknownToolAction,
    VerdictAction,
};

/// The policy in force when no policy file is given (TS `defaultPolicy`).
pub fn default_policy() -> PolicyConfig {
    PolicyConfig::default()
}

impl Default for PolicyConfig {
    fn default() -> Self {
        Self {
            version: "1".to_owned(),
            defaults: CapabilityDefaults::default(),
            tools: BTreeMap::new(),
            detection: Default::default(),
        }
    }
}

impl Default for CapabilityDefaults {
    fn default() -> Self {
        Self {
            network_egress: Permission::Deny,
            filesystem: FilesystemAccess::ReadOnly,
            shell_exec: Permission::Deny,
        }
    }
}

impl Default for Tier1PolicyConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            action: VerdictAction::Block,
            block_threshold: 0.7,
            warn_threshold: 0.5,
            max_input_length: 10_000,
        }
    }
}

impl Default for Tier2PolicyConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            threshold: 0.75,
            action: VerdictAction::Warn,
            model_path: None,
            ambiguous_band: [0.0, 0.7],
            calibration: CalibrationConfig::default(),
            max_input_chars: 4000,
        }
    }
}

impl Default for CalibrationConfig {
    fn default() -> Self {
        Self { temperature: 1.0, bias: 0.0 }
    }
}

impl Default for CanaryPolicyConfig {
    fn default() -> Self {
        Self { enabled: false, rotate_interval: 3600.0 }
    }
}

impl Default for Tier3PolicyConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            action: VerdictAction::Block,
            block_response: false,
            unknown_tool: UnknownToolAction::Block,
        }
    }
}
