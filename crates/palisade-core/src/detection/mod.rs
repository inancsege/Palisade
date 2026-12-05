//! The detection pipeline (TS `src/detection`): Tier 1 patterns, the Tier 2 classifier cascade,
//! fusion and verdicts, plus the Tier 3 behavioural classifier used by the response gate.

pub mod engine;
pub mod fuser;
pub mod tier1;
pub mod tier2;
pub mod tier3;
pub mod verdict;

pub use self::engine::DetectionEngine;
pub use self::tier2::Tier2Engine;

use crate::error::DetectionError;
use crate::types::Tier2Result;

/// What [`DetectionEngine`] needs from Tier 2. [`Tier2Engine`] is the real implementation;
/// tests inject a fake through [`DetectionEngine::with_tier2`].
///
/// The contract is the TS one: `scan` never fails. Disabled, no model, inflight cap reached or
/// any inference error all yield the zero result (`Tier2Result::default()`).
pub trait Tier2Scan: Send + Sync {
    /// Load the model and warm it up. Fails fast with code `tier2_model_missing` when Tier 2
    /// is enabled but its model is not installed; a no-op when Tier 2 is disabled.
    fn initialize(&self) -> Result<(), DetectionError>;
    /// Score raw (un-normalized) text for injection risk.
    fn scan(&self, raw_text: &str) -> Tier2Result;
    /// Release the model. Idempotent and safe before `initialize`.
    fn close(&self);
}

// The proxy shares one engine across request tasks.
const _: () = {
    const fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<DetectionEngine>();
};
