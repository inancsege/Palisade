//! Fuses per-tier scores into one overall score (TS `src/detection/fuser.ts`).

use crate::types::{FusionInputs, FusionResult, FusionStrategy};

/// Combine per-tier scores: `overall = max(tier1, tier2, tier3)` over the tiers that are present.
///
/// `max()` is chosen over noisy-OR because Tier 2/3 are trained on overlapping corpora, so the
/// independence premise noisy-OR requires is empirically false. `max()` also preserves
/// monotonicity: it can never lower a strong Tier 1 verdict, and a disabled tier (scoring 0)
/// contributes nothing above Tier 1.
///
/// Pure: it receives already-computed tier numbers and never calls a tier engine, reads policy or
/// logs. `inputs` is echoed so the decision is auditable.
pub fn fuse(inputs: FusionInputs) -> FusionResult {
    let overall = [inputs.tier2, inputs.tier3].into_iter().flatten().fold(inputs.tier1, f64::max);
    FusionResult { overall, strategy: FusionStrategy::Max, inputs }
}
