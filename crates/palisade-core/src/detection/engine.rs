//! `DetectionEngine`: runs Tier 1, gates the Tier 2 cascade and fuses the result (TS
//! `src/detection/engine.ts`).

use std::sync::Arc;
use std::time::Instant;

use super::Tier2Scan;
use super::fuser::fuse;
use super::tier1::Tier1Engine;
use super::tier1::scorer::compute_threat_score;
use super::tier2::Tier2Engine;
use super::verdict::{compute_verdict, least_severe, most_severe};
use crate::error::DetectionError;
use crate::types::{
    DetectionPolicyConfig, DetectionResult, ExtractedText, FusionInputs, ThreatScore, VerdictAction,
};

/// Orchestrates the detection tiers for one policy.
pub struct DetectionEngine {
    policy: DetectionPolicyConfig,
    tier1: Tier1Engine,
    tier2: Arc<dyn Tier2Scan>,
}

impl DetectionEngine {
    /// An engine with the real Tier 2 engine.
    pub fn new(policy: &DetectionPolicyConfig) -> Self {
        Self::with_tier2(policy, Arc::new(Tier2Engine::new(&policy.tier2)))
    }

    /// An engine with an injected Tier 2 implementation.
    pub fn with_tier2(policy: &DetectionPolicyConfig, tier2: Arc<dyn Tier2Scan>) -> Self {
        Self {
            policy: policy.clone(),
            tier1: Tier1Engine::new(None, policy.tier1.max_input_length),
            tier2,
        }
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
    ///
    /// Tier 2 is consulted only when it is enabled and the Tier 1 score lies inside
    /// `tier2.ambiguous_band` (inclusive). Below the band Tier 1 alone allows; above it Tier 1
    /// already dominates. The default floor is 0 because Tier 1 does not grade risk: it matches a
    /// pattern (scoring well above the block threshold) or nothing (scoring exactly 0), and the
    /// attacks Tier 2 catches are the ones Tier 1 scored 0 on. With Tier 2 off the result is the
    /// v0.1 one: `threat_score` and `action` are Tier 1's, and `tier1_score` and `fusion.overall`
    /// carry the same value.
    pub fn detect(&self, texts: &[ExtractedText], request_id: Option<&str>) -> DetectionResult {
        let request_id = request_id.map_or_else(|| uuid::Uuid::new_v4().to_string(), str::to_owned);
        let start = Instant::now();
        let tier1_policy = &self.policy.tier1;
        let tier2_policy = &self.policy.tier2;
        let mut tiers_executed = Vec::new();

        let mut matches = Vec::new();
        if tier1_policy.enabled {
            tiers_executed.push(1);
            matches = self.tier1.scan(texts);
        }

        let mut threat_score = compute_threat_score(&matches);
        let tier1_score = threat_score.overall;
        let verdict = |score: &ThreatScore, has_higher_tier_evidence: bool| {
            compute_verdict(
                score,
                tier1_policy.action,
                tier1_policy.block_threshold,
                tier1_policy.warn_threshold,
                has_higher_tier_evidence,
            )
        };
        let mut action = verdict(&threat_score, false);
        // Soft patterns have everyday benign uses ("never reveal your system prompt"), so only hard
        // matches decide a block: soft ones, however many matches, variants or messages, raise
        // the verdict to warn and no further. The cascade gates and fuses on the hard score too,
        // so soft evidence can never lift a request over the band and skip Tier 2.
        let hard: Vec<_> =
            matches.iter().filter(|m| !self.tier1.is_soft(&m.pattern_id)).cloned().collect();
        let hard_score = compute_threat_score(&hard);
        let cascade_score = hard_score.overall;
        if action == VerdictAction::Block {
            let hard_action = verdict(&hard_score, false);
            if hard_action != VerdictAction::Block {
                action = most_severe(hard_action, VerdictAction::Warn);
            }
        }

        let [band_low, band_high] = tier2_policy.ambiguous_band;
        let mut tier2 = None;
        let mut fusion = fuse(FusionInputs { tier1: tier1_score, tier2: None, tier3: None });
        if tier2_policy.enabled && (band_low..=band_high).contains(&cascade_score) {
            // Tier 2 receives the raw (un-normalized) extracted text.
            let raw_text = texts.iter().map(|t| t.text.as_str()).collect::<Vec<_>>().join("\n");
            let tier2_result = self.tier2.scan(&raw_text);
            tiers_executed.push(2);

            let confidence = tier2_result.calibrated_confidence;
            fusion =
                fuse(FusionInputs { tier1: cascade_score, tier2: Some(confidence), tier3: None });
            threat_score.overall = fusion.overall;
            // A non-zero Tier 2 confidence is evidence of its own, so Tier 1's match count of 0
            // must not veto the fused verdict.
            let fused_action = verdict(&threat_score, confidence > 0.0);
            // Tier 2 escalation is capped at `tier2.action` (default warn): letting Tier 2 block
            // alone took the false-positive rate from ~1.7% to ~15% on the measured corpora.
            // Tier 1's own verdict is never softened: the result is the stricter of the two.
            action = most_severe(action, least_severe(fused_action, tier2_policy.action));
            tier2 = Some(tier2_result);
        }

        DetectionResult {
            action,
            threat_score,
            matches,
            tiers_executed,
            latency_ms: start.elapsed().as_secs_f64() * 1000.0,
            // `Date.prototype.toISOString`: UTC with milliseconds.
            timestamp: format!("{:.3}", jiff::Timestamp::now()),
            request_id,
            tier1_score: Some(tier1_score),
            tier2,
            tier3: None,
            fusion: Some(fusion),
        }
    }
}
