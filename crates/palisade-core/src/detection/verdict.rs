//! Verdict computation from a threat score and policy thresholds (TS `src/detection/verdict.ts`).

use crate::types::{ThreatScore, VerdictAction};

/// Default score at or above which a request is blocked.
pub const BLOCK_THRESHOLD: f64 = 0.7;
/// Default score at or above which a request is warned.
pub const WARN_THRESHOLD: f64 = 0.5;

/// The stricter of two actions.
pub fn most_severe(a: VerdictAction, b: VerdictAction) -> VerdictAction {
    a.max(b)
}

/// The more permissive of two actions; used to cap what a tier is allowed to escalate to.
pub fn least_severe(a: VerdictAction, b: VerdictAction) -> VerdictAction {
    a.min(b)
}

/// The action for `score` under `policy_action` and the two thresholds.
///
/// `has_higher_tier_evidence` says whether a tier beyond Tier 1 contributed a score of its own.
/// `match_count` counts Tier 1 pattern hits, so the early return reads "no patterns matched,
/// therefore no evidence". Once Tier 2 has been consulted and returned a non-zero confidence that
/// premise is false, and applying the guard anyway would discard the Tier 2 score entirely: the
/// attacks Tier 2 catches are the ones Tier 1 scored 0 on. Pass `false` on the Tier-2-disabled
/// path so it stays identical to v0.1.
pub fn compute_verdict(
    score: &ThreatScore,
    policy_action: VerdictAction,
    block_threshold: f64,
    warn_threshold: f64,
    has_higher_tier_evidence: bool,
) -> VerdictAction {
    if score.match_count == 0 && !has_higher_tier_evidence {
        return VerdictAction::Allow;
    }
    match policy_action {
        VerdictAction::Block if score.overall >= block_threshold => VerdictAction::Block,
        VerdictAction::Block | VerdictAction::Warn if score.overall >= warn_threshold => {
            VerdictAction::Warn
        }
        // `allow` means detection is logging only.
        _ => VerdictAction::Allow,
    }
}
