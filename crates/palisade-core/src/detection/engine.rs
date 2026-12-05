//! `DetectionEngine`: runs Tier 1, gates the Tier 2 cascade and fuses the result (TS
//! `src/detection/engine.ts`).
//!
//! The public signatures are fixed; the body is implemented by the Tier 1 task.

use std::sync::Arc;

use super::Tier2Scan;
use super::tier2::Tier2Engine;
use crate::error::DetectionError;
use crate::types::{DetectionPolicyConfig, DetectionResult, ExtractedText};

/// Orchestrates the detection tiers for one policy.
pub struct DetectionEngine {
    policy: DetectionPolicyConfig,
    tier2: Arc<dyn Tier2Scan>,
}

impl DetectionEngine {
    /// An engine with the real Tier 2 engine.
    pub fn new(policy: &DetectionPolicyConfig) -> Self {
        Self::with_tier2(policy, Arc::new(Tier2Engine::new(&policy.tier2)))
    }

    /// An engine with an injected Tier 2 implementation.
    pub fn with_tier2(policy: &DetectionPolicyConfig, tier2: Arc<dyn Tier2Scan>) -> Self {
        Self { policy: policy.clone(), tier2 }
    }

    /// Load and warm up Tier 2. Called once before the proxy starts listening.
    pub fn initialize(&self) -> Result<(), DetectionError> {
        self.tier2.initialize()
    }

    /// Release Tier 2. Safe before `initialize`.
    pub fn close(&self) {
        self.tier2.close();
    }

    /// Scan `texts`; `request_id` defaults to a fresh UUID v4.
    pub fn detect(&self, texts: &[ExtractedText], request_id: Option<&str>) -> DetectionResult {
        let _ = (&self.policy, texts, request_id);
        todo!("Tier 1 task: port DetectionEngine.detect")
    }
}
