//! Tier 2: the local ML classifier (TS `src/detection/tier2`).
//!
//! This module always compiles; the ONNX Runtime and tokenizer code is gated on the `tier2`
//! cargo feature. Without the feature, or until the model is wired in, every scan returns the
//! zero result.

use super::Tier2Scan;
use crate::error::DetectionError;
use crate::types::{Tier2PolicyConfig, Tier2Result};

/// The Tier 2 engine.
pub struct Tier2Engine {
    #[expect(dead_code, reason = "read by the inference code the Tier 2 task adds")]
    config: Tier2PolicyConfig,
}

impl Tier2Engine {
    /// An engine for `config` (the policy's `detection.tier2`).
    pub fn new(config: &Tier2PolicyConfig) -> Self {
        Self { config: config.clone() }
    }
}

impl Tier2Scan for Tier2Engine {
    fn initialize(&self) -> Result<(), DetectionError> {
        Ok(())
    }

    fn scan(&self, _raw_text: &str) -> Tier2Result {
        Tier2Result::default()
    }

    fn close(&self) {}
}
