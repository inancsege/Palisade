//! Aggregates Tier 1 matches into a threat score (TS `src/detection/tier1/scorer.ts`).

use crate::types::{CategoryScores, PatternMatch, ThreatScore};

/// Aggregate pattern matches into a [`ThreatScore`].
///
/// Formula:
///
/// ```text
/// overall       = min(1.0, weightedSum + categoryBonus)
/// weightedSum   = max(min(1.0, sum(confidence * weight)), maxConfidence * 0.9)
/// categoryBonus = 0.1 * max(0, distinctCategoriesHit - 1)
/// ```
///
/// Each category score is `min(1.0, sum(confidence * 0.5))` over its matches. A strong single hit
/// dominates through the `maxConfidence` floor, and multi-vector attacks (hitting several
/// categories) score higher through the bonus.
pub fn compute_threat_score(matches: &[PatternMatch]) -> ThreatScore {
    if matches.is_empty() {
        return ThreatScore::default();
    }

    let mut category_scores = CategoryScores::default();
    for m in matches {
        let current = category_scores.get(m.category).unwrap_or(0.0);
        category_scores.insert(m.category, (current + m.confidence * 0.5).min(1.0));
    }

    // Each match contributes confidence * weight, accumulatively (no averaging), in match order.
    let weighted_sum = matches.iter().fold(0.0, |sum, m| sum + m.confidence * m.weight).min(1.0);
    let max_confidence = matches.iter().map(|m| m.confidence).fold(f64::NEG_INFINITY, f64::max);
    let weighted_sum = weighted_sum.max(max_confidence * 0.9);

    let category_bonus = 0.1 * category_scores.len().saturating_sub(1) as f64;

    ThreatScore {
        overall: (weighted_sum + category_bonus).min(1.0),
        category_scores,
        match_count: matches.len(),
    }
}
