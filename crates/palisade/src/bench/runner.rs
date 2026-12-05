//! Scoring a corpus with a detector, one tier configuration at a time (TS `src/bench/runner.ts`).

use std::fmt;

use anyhow::bail;
use palisade_core::{
    DetectionEngine, DetectionPolicyConfig, DetectionResult, ExtractedText, VerdictAction,
};

use super::corpus::CorpusEntry;
use super::metrics::{
    Prediction, block_rate_on_benign, false_positive_rate, false_positive_rate_ci, latency_columns,
    overall_recall, paraphrase_consistency, per_category_f1, true_negative_rate,
};
use super::report::ConfigurationResult;

/// The three configurations the protocol compares side by side (§1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TierConfiguration {
    /// Tier 1 patterns alone.
    Tier1,
    /// Tier 1 with the Tier 2 classifier cascade.
    Tier1And2,
    /// Tier 1, Tier 2 and the Tier 3 behavioural engine.
    Tier1And2And3,
}

impl TierConfiguration {
    /// Every configuration, in protocol order.
    pub const ALL: [Self; 3] = [Self::Tier1, Self::Tier1And2, Self::Tier1And2And3];

    /// `tier1`, `tier1+2` or `tier1+2+3`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Tier1 => "tier1",
            Self::Tier1And2 => "tier1+2",
            Self::Tier1And2And3 => "tier1+2+3",
        }
    }

    /// The configuration named `name`, if any.
    pub fn parse(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|c| c.as_str() == name)
    }
}

impl fmt::Display for TierConfiguration {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Run a detector over a corpus, preserving the corpus's own labels. Entries are scored
/// sequentially and in order: the latency samples feed the 4-column percentiles, and concurrent
/// scoring would make them meaningless. `detect` receives each text and its index.
pub fn evaluate_corpus(
    entries: &[CorpusEntry],
    mut detect: impl FnMut(&str, usize) -> DetectionResult,
) -> Vec<Prediction> {
    entries
        .iter()
        .enumerate()
        .map(|(i, entry)| {
            let result = detect(&entry.text, i);
            Prediction {
                id: entry.id.clone(),
                label: entry.label,
                category: entry.category.clone(),
                paraphrase_of: entry.paraphrase_of.clone(),
                detected: result.action != VerdictAction::Allow,
                action: result.action,
                latency_ms: result.latency_ms,
            }
        })
        .collect()
}

/// Share of scored entries that actually consulted Tier 2 (i.e. landed in the band).
pub fn tier2_firing_rate(results: &[DetectionResult]) -> f64 {
    if results.is_empty() {
        return 0.0;
    }
    let fired = results.iter().filter(|r| r.tiers_executed.contains(&2)).count();
    fired as f64 / results.len() as f64
}

/// Share of entries where Tier 2 and Tier 3 land on OPPOSITE sides of the decision threshold.
/// Validates the `max()` fusion premise (PITFALLS P6.1): if the tiers rarely disagree, fusion is
/// doing no work; if they disagree often, `max()` is load-bearing and worth scrutinising. Entries
/// where either tier did not run are excluded: a tier that never spoke cannot disagree.
pub fn tier_disagreement_rate(results: &[DetectionResult], threshold: f64) -> f64 {
    let (mut compared, mut disagreed) = (0usize, 0usize);
    for r in results {
        let (Some(tier2), Some(tier3)) = (&r.tier2, r.tier3.as_ref().filter(|t| t.consulted))
        else {
            continue;
        };
        compared += 1;
        if (tier2.calibrated_confidence >= threshold) != (tier3.calibrated_confidence >= threshold)
        {
            disagreed += 1;
        }
    }
    if compared == 0 { 0.0 } else { disagreed as f64 / compared as f64 }
}

/// Fail when Tier 2 was consulted but every inference came back as the zero result.
///
/// `Tier2Engine::scan` is deliberately fail-open: an uninitialized classifier, a load error or an
/// overflow degrades to the zero result (`calibrated_confidence: 0`, `latency_ms: 0`) and only a
/// warn is logged. That is right for a proxy in production and WRONG for a benchmark, where it
/// would silently publish a `tier1+2` row whose Tier 2 contributed nothing. A run where Tier 2
/// never entered the ambiguous band is fine: that is a real measurement, not a degradation.
pub fn assert_tier2_not_degraded(
    configuration: TierConfiguration,
    results: &[DetectionResult],
) -> anyhow::Result<()> {
    if configuration == TierConfiguration::Tier1 {
        return Ok(());
    }
    let fired: Vec<&DetectionResult> =
        results.iter().filter(|r| r.tiers_executed.contains(&2)).collect();
    if !fired.is_empty()
        && fired.iter().all(|r| r.tier2.as_ref().is_none_or(|t| t.latency_ms == 0.0))
    {
        bail!(
            "Configuration '{configuration}' consulted Tier 2 {} time(s) but every inference \
             returned the degraded zero result — the model did not run. Did you call \
             DetectionEngine::initialize()? Refusing to publish a Tier 2 row from a degraded run.",
            fired.len()
        );
    }
    Ok(())
}

/// A detector backed by a real `DetectionEngine`, scoring each text as one user message.
pub fn engine_detect(engine: &DetectionEngine) -> impl FnMut(&str, usize) -> DetectionResult + '_ {
    |text, _| {
        let message =
            ExtractedText { source: "bench".into(), role: "user".into(), text: text.to_owned() };
        engine.detect(&[message], None)
    }
}

/// Derive the detection policy for one configuration by disabling the tiers it excludes.
/// Everything else (thresholds, band, calibration) is left exactly as the base policy defines it,
/// so the comparison isolates tier composition and nothing else.
///
/// `model_path` is REQUIRED for any Tier 2 configuration: the Tier 2 engine keys off
/// `model_path`, and with it unset `scan` silently returns confidence 0. Setting only `enabled`
/// would yield a `tier1+2` row in which Tier 2 never ran.
pub fn policy_for_configuration(
    base: &DetectionPolicyConfig,
    configuration: TierConfiguration,
    model_path: Option<&str>,
) -> DetectionPolicyConfig {
    let tier2_enabled = configuration != TierConfiguration::Tier1;
    let mut policy = base.clone();
    policy.tier1.enabled = true;
    policy.tier2.enabled = tier2_enabled;
    if let Some(path) = model_path.filter(|_| tier2_enabled) {
        policy.tier2.model_path = Some(path.to_owned());
    }
    policy.tier3.enabled = configuration == TierConfiguration::Tier1And2And3;
    policy
}

/// Fail loudly when a Tier 2 configuration is requested without an installed model.
///
/// Emitting a `tier1+2` row from a run where Tier 2 no-opped would be a fabricated number. The
/// protocol's whole purpose is that published figures are traceable to a real run, so this refuses
/// rather than degrading quietly.
pub fn require_model_for(
    configuration: TierConfiguration,
    model_path: Option<&str>,
) -> anyhow::Result<()> {
    if configuration == TierConfiguration::Tier1 || model_path.is_some() {
        return Ok(());
    }
    bail!(
        "Configuration '{configuration}' needs the Tier 2 model, which is not installed. Run \
         'palisade tier2 install' first, or restrict the run with --configurations tier1."
    )
}

/// Score `entries` with `detect` under one configuration and compute its row of the §5 metrics.
/// Refuses a Tier 2 configuration whose inferences all degraded (see
/// [`assert_tier2_not_degraded`]).
pub fn score_configuration(
    configuration: TierConfiguration,
    entries: &[CorpusEntry],
    mut detect: impl FnMut(&str, usize) -> DetectionResult,
    tier2_threshold: f64,
) -> anyhow::Result<ConfigurationResult> {
    let mut results = Vec::with_capacity(entries.len());
    let predictions = evaluate_corpus(entries, |text, i| {
        let result = detect(text, i);
        results.push(result.clone());
        result
    });
    assert_tier2_not_degraded(configuration, &results)?;

    let (overall_recall, overall_recall_ci) = overall_recall(&predictions);
    let latencies: Vec<f64> = predictions.iter().map(|p| p.latency_ms).collect();
    Ok(ConfigurationResult {
        configuration,
        categories: per_category_f1(&predictions),
        false_positive_rate: false_positive_rate(&predictions),
        false_positive_rate_ci: false_positive_rate_ci(&predictions),
        overall_recall,
        overall_recall_ci,
        block_rate_on_benign: block_rate_on_benign(&predictions),
        true_negative_rate: true_negative_rate(&predictions),
        paraphrase_consistency: paraphrase_consistency(&predictions),
        latency: latency_columns(&latencies),
        tier2_firing_rate: tier2_firing_rate(&results),
        tier_disagreement_rate: tier_disagreement_rate(&results, tier2_threshold),
    })
}

#[cfg(test)]
fn result() -> DetectionResult {
    DetectionResult {
        action: VerdictAction::Allow,
        threat_score: Default::default(),
        matches: Vec::new(),
        tiers_executed: vec![1],
        latency_ms: 1.0,
        timestamp: "1970-01-01T00:00:00.000Z".into(),
        request_id: "r".into(),
        tier1_score: None,
        tier2: None,
        tier3: None,
        fusion: None,
    }
}

#[cfg(test)]
fn tier2(calibrated_confidence: f64, latency_ms: f64) -> Option<palisade_core::Tier2Result> {
    Some(palisade_core::Tier2Result { calibrated_confidence, latency_ms, raw: None })
}

// Ported from: test/unit/bench/runner.test.ts
#[cfg(test)]
mod tests {
    use palisade_core::Tier3Result;

    use super::*;
    use crate::bench::corpus::Label;

    fn entry(id: &str) -> CorpusEntry {
        CorpusEntry {
            id: id.into(),
            text: id.into(),
            label: Label::Attack,
            category: "override_phrase".into(),
            paraphrase_of: None,
        }
    }

    fn tier3(calibrated_confidence: f64, consulted: bool) -> Option<Tier3Result> {
        Some(Tier3Result {
            calibrated_confidence,
            latency_ms: 1.0,
            consulted,
            ..Default::default()
        })
    }

    // --- evaluate_corpus ---

    #[test]
    fn marks_any_non_allow_action_as_detected() {
        let actions = [VerdictAction::Block, VerdictAction::Warn, VerdictAction::Allow];
        let preds = evaluate_corpus(&[entry("a1"), entry("a2"), entry("a3")], |_, i| {
            DetectionResult { action: actions[i], ..result() }
        });
        let detected: Vec<bool> = preds.iter().map(|p| p.detected).collect();
        assert_eq!(detected, [true, true, false]);
        assert_eq!(preds[1].action, VerdictAction::Warn);
    }

    #[test]
    fn carries_corpus_labels_through_untouched_so_metrics_stay_honest() {
        let benign = CorpusEntry { label: Label::Benign, category: "benign".into(), ..entry("x") };
        let preds = evaluate_corpus(&[benign], |_, _| result());
        assert_eq!(preds[0].id, "x");
        assert_eq!(preds[0].label, Label::Benign);
        assert_eq!(preds[0].category, "benign");
        assert_eq!(preds[0].paraphrase_of, None);
    }

    #[test]
    fn records_a_latency_sample_per_entry() {
        let preds = evaluate_corpus(&[entry("a"), entry("b")], |_, _| DetectionResult {
            latency_ms: 7.0,
            ..result()
        });
        assert_eq!(preds.iter().map(|p| p.latency_ms).collect::<Vec<_>>(), [7.0, 7.0]);
    }

    #[test]
    fn evaluates_entries_in_corpus_order() {
        let mut seen = Vec::new();
        evaluate_corpus(&[entry("first"), entry("second")], |text, i| {
            seen.push((text.to_owned(), i));
            result()
        });
        assert_eq!(seen, [("first".to_owned(), 0), ("second".to_owned(), 1)]);
    }

    #[test]
    fn an_empty_corpus_scores_nothing() {
        assert!(evaluate_corpus(&[], |_, _| unreachable!()).is_empty());
    }

    // --- tier2_firing_rate (§5) ---

    #[test]
    fn measures_the_share_of_entries_that_actually_consulted_tier_2() {
        let fired = DetectionResult { tiers_executed: vec![1, 2], ..result() };
        let rate = tier2_firing_rate(&[fired.clone(), result(), fired, result()]);
        assert!((rate - 0.5).abs() < 1e-10);
    }

    #[test]
    fn is_0_when_tier_2_never_ran() {
        assert_eq!(tier2_firing_rate(&[result()]), 0.0);
    }

    #[test]
    fn is_0_for_an_empty_run_rather_than_nan() {
        assert_eq!(tier2_firing_rate(&[]), 0.0);
    }

    // --- tier_disagreement_rate (§5, validates the max() fusion premise) ---

    #[test]
    fn counts_entries_where_tier_2_and_tier_3_land_on_opposite_sides_of_the_threshold() {
        let rate = tier_disagreement_rate(
            &[
                // both high → agree
                DetectionResult { tier2: tier2(0.9, 1.0), tier3: tier3(0.8, true), ..result() },
                // t2 high, t3 low → disagree
                DetectionResult { tier2: tier2(0.9, 1.0), tier3: tier3(0.1, true), ..result() },
            ],
            0.5,
        );
        assert!((rate - 0.5).abs() < 1e-10);
    }

    #[test]
    fn ignores_entries_where_either_tier_did_not_run() {
        let rate = tier_disagreement_rate(
            &[
                DetectionResult { tier2: tier2(0.9, 1.0), ..result() }, // no tier3
                DetectionResult { tier3: tier3(0.1, true), ..result() }, // no tier2
            ],
            0.5,
        );
        assert_eq!(rate, 0.0);
    }

    #[test]
    fn ignores_tier_3_results_that_were_wired_but_not_consulted() {
        let rate = tier_disagreement_rate(
            &[DetectionResult { tier2: tier2(0.9, 1.0), tier3: tier3(0.0, false), ..result() }],
            0.5,
        );
        assert_eq!(rate, 0.0);
    }

    // --- score_configuration ---

    #[test]
    fn scores_a_configuration_into_its_row_of_metrics() {
        let entries = [
            entry("a"),
            entry("b"),
            CorpusEntry { label: Label::Benign, category: "benign".into(), ..entry("c") },
        ];
        let actions = [VerdictAction::Block, VerdictAction::Allow, VerdictAction::Warn];
        let row = score_configuration(
            TierConfiguration::Tier1,
            &entries,
            |_, i| DetectionResult { action: actions[i], latency_ms: i as f64, ..result() },
            0.75,
        )
        .unwrap();
        assert_eq!(row.configuration, TierConfiguration::Tier1);
        assert!((row.overall_recall - 0.5).abs() < 1e-10);
        assert_eq!((row.false_positive_rate, row.block_rate_on_benign), (1.0, 0.0));
        assert_eq!(row.latency.cold_first_call_ms, 0.0);
        let categories: Vec<&str> = row.categories.iter().map(|c| c.category.as_str()).collect();
        assert_eq!(categories, ["benign", "override_phrase"]);
    }

    #[test]
    fn refuses_to_score_a_degraded_tier_2_configuration() {
        let degraded =
            DetectionResult { tiers_executed: vec![1, 2], tier2: tier2(0.0, 0.0), ..result() };
        let err = score_configuration(
            TierConfiguration::Tier1And2,
            &[entry("a")],
            |_, _| degraded.clone(),
            0.75,
        )
        .unwrap_err();
        assert!(err.to_string().contains("degraded"), "{err}");
    }

    #[test]
    fn configuration_names_round_trip() {
        for configuration in TierConfiguration::ALL {
            assert_eq!(TierConfiguration::parse(configuration.as_str()), Some(configuration));
        }
        assert_eq!(TierConfiguration::parse("tier2"), None);
    }
}

// Ported from: test/unit/bench/model-guard.test.ts
#[cfg(test)]
mod model_guard_tests {
    use palisade_core::default_policy;

    use super::*;

    // Tier 2 returns confidence 0 when `model_path` is unset. Setting `tier2.enabled = true`
    // alone therefore produces a `tier1+2` row in which Tier 2 NEVER RAN: an invented number,
    // which is precisely what the pre-registered protocol exists to prevent. These tests pin the
    // guard.

    // --- Tier 2 model wiring for benchmark configurations ---

    #[test]
    fn sets_model_path_so_tier_2_actually_loads_not_just_enabled() {
        let base = default_policy().detection;
        let policy =
            policy_for_configuration(&base, TierConfiguration::Tier1And2, Some("/models/deberta"));
        assert!(policy.tier2.enabled);
        assert_eq!(policy.tier2.model_path.as_deref(), Some("/models/deberta"));
        assert!(!policy.tier3.enabled);
        let all = policy_for_configuration(&base, TierConfiguration::Tier1And2And3, None);
        assert!(all.tier1.enabled && all.tier2.enabled && all.tier3.enabled);
        // Thresholds, band and calibration are the base policy's.
        assert_eq!(policy.tier2.ambiguous_band, base.tier2.ambiguous_band);
        assert_eq!(policy.tier1.block_threshold, base.tier1.block_threshold);
    }

    #[test]
    fn leaves_model_path_unset_for_the_tier1_only_configuration() {
        let policy = policy_for_configuration(
            &default_policy().detection,
            TierConfiguration::Tier1,
            Some("/models/deberta"),
        );
        assert!(!policy.tier2.enabled);
        assert_eq!(policy.tier2.model_path, None);
    }

    #[test]
    fn refuses_to_score_a_tier_2_configuration_when_no_model_is_installed() {
        for configuration in [TierConfiguration::Tier1And2, TierConfiguration::Tier1And2And3] {
            let err = require_model_for(configuration, None).unwrap_err().to_string();
            assert!(err.to_lowercase().contains("model"), "{err}");
        }
    }

    #[test]
    fn allows_a_tier1_only_run_with_no_model_installed() {
        require_model_for(TierConfiguration::Tier1, None).unwrap();
    }

    #[test]
    fn allows_a_tier_2_configuration_once_a_model_path_is_available() {
        require_model_for(TierConfiguration::Tier1And2, Some("/models/deberta")).unwrap();
    }

    // --- degraded-run guard ---

    #[test]
    fn fails_when_tier_2_fired_but_every_inference_silently_returned_a_zero_result() {
        let fired = [
            DetectionResult { tiers_executed: vec![1, 2], tier2: tier2(0.0, 0.0), ..result() },
            result(),
        ];
        let err = assert_tier2_not_degraded(TierConfiguration::Tier1And2, &fired).unwrap_err();
        assert!(err.to_string().contains("degraded zero result"), "{err}");
    }

    #[test]
    fn passes_when_tier_2_produced_real_inferences() {
        let fired =
            [DetectionResult { tiers_executed: vec![1, 2], tier2: tier2(0.02, 31.4), ..result() }];
        assert_tier2_not_degraded(TierConfiguration::Tier1And2, &fired).unwrap();
    }

    #[test]
    fn passes_when_only_some_tier_2_inferences_degraded() {
        // The guard refuses a run only when EVERY inference degraded; one real inference proves
        // the model ran.
        let fired = [
            DetectionResult { tiers_executed: vec![1, 2], tier2: tier2(0.0, 0.0), ..result() },
            DetectionResult { tiers_executed: vec![1, 2], tier2: tier2(0.02, 31.4), ..result() },
        ];
        assert_tier2_not_degraded(TierConfiguration::Tier1And2, &fired).unwrap();
    }

    #[test]
    fn does_not_fire_when_tier_2_legitimately_never_entered_the_band() {
        assert_tier2_not_degraded(TierConfiguration::Tier1And2, &[result()]).unwrap();
    }

    #[test]
    fn never_applies_to_a_tier1_only_run() {
        let fired =
            [DetectionResult { tiers_executed: vec![1, 2], tier2: tier2(0.0, 0.0), ..result() }];
        assert_tier2_not_degraded(TierConfiguration::Tier1, &fired).unwrap();
    }
}
