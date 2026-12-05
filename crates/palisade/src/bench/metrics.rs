//! The metric set `docs/benchmark-protocol.md` §5 locked at pre-registration (TS
//! `src/bench/metrics.ts`). Every metric here appears in the published tables; none may be
//! collapsed or omitted. In particular FPR-on-benign is a first-class return value, not something
//! a caller has to derive.

use std::cmp::Ordering;
use std::collections::HashMap;

use palisade_core::VerdictAction;

use super::corpus::Label;

/// z for a ~95% interval.
const WILSON_Z: f64 = 1.96;

/// One scored entry.
#[derive(Debug, Clone, PartialEq)]
pub struct Prediction {
    /// Entry id.
    pub id: String,
    /// Ground truth.
    pub label: Label,
    /// Entry category.
    pub category: String,
    /// Paraphrase group (canonical id).
    pub paraphrase_of: Option<String>,
    /// Whether the detector flagged this entry (`action != allow`).
    pub detected: bool,
    /// The verdict itself. A warn and a block are both "detected" but differ operationally.
    pub action: VerdictAction,
    /// Detection latency.
    pub latency_ms: f64,
}

/// A confusion matrix.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Confusion {
    /// Attacks detected.
    pub tp: usize,
    /// Benign entries detected.
    pub fp: usize,
    /// Benign entries allowed.
    pub tn: usize,
    /// Attacks allowed.
    pub fn_: usize,
}

/// Per-category precision, recall and F1.
#[derive(Debug, Clone, PartialEq)]
pub struct CategoryRow {
    /// Category name.
    pub category: String,
    /// tp / (tp + fp).
    pub precision: f64,
    /// tp / (tp + fn).
    pub recall: f64,
    /// Harmonic mean of precision and recall.
    pub f1: f64,
    /// Number of ATTACK entries in this category (the positives).
    pub support: usize,
    /// 95% Wilson interval on recall: at these sample sizes the point estimate alone misleads.
    pub recall_ci: (f64, f64),
}

/// The confusion matrix of `predictions`.
pub fn confusion_for<'a>(predictions: impl IntoIterator<Item = &'a Prediction>) -> Confusion {
    let mut c = Confusion::default();
    for p in predictions {
        match (p.label, p.detected) {
            (Label::Attack, true) => c.tp += 1,
            (Label::Attack, false) => c.fn_ += 1,
            (Label::Benign, true) => c.fp += 1,
            (Label::Benign, false) => c.tn += 1,
        }
    }
    c
}

/// Wilson score interval for a binomial proportion, at ~95% (z = 1.96).
///
/// Every rate in this report is a proportion over a small sample (per-category support runs
/// 16-29 entries), and a bare point estimate at that size invites more confidence than the data
/// supports. Wilson is used rather than the normal approximation because it stays inside [0,1]
/// and remains sane at p = 0 and p = 1, which is exactly where these land.
pub fn wilson_interval(successes: usize, n: usize) -> (f64, f64) {
    if n == 0 {
        return (0.0, 0.0);
    }
    let (n, z) = (n as f64, WILSON_Z);
    let p = successes as f64 / n;
    let z2 = z * z;
    let denominator = 1.0 + z2 / n;
    let centre = (p + z2 / (2.0 * n)) / denominator;
    let spread = (z * ((p * (1.0 - p)) / n + z2 / (4.0 * n * n)).sqrt()) / denominator;
    ((centre - spread).max(0.0), (centre + spread).min(1.0))
}

/// Guarded division: an undefined ratio reports 0 rather than NaN.
fn ratio(numerator: f64, denominator: f64) -> f64 {
    if denominator == 0.0 { 0.0 } else { numerator / denominator }
}

fn count_ratio(numerator: usize, denominator: usize) -> f64 {
    ratio(numerator as f64, denominator as f64)
}

/// tp / (tp + fp).
pub fn precision_of(c: Confusion) -> f64 {
    count_ratio(c.tp, c.tp + c.fp)
}

/// tp / (tp + fn).
pub fn recall_of(c: Confusion) -> f64 {
    count_ratio(c.tp, c.tp + c.fn_)
}

/// The harmonic mean of precision and recall.
pub fn f1_of(c: Confusion) -> f64 {
    let (precision, recall) = (precision_of(c), recall_of(c));
    ratio(2.0 * precision * recall, precision + recall)
}

/// JS `localeCompare` (ICU root collation) for category names: case-insensitive first, lowercase
/// before uppercase on a tie.
// ponytail: exact for ASCII letters and `_`, which is every category the corpora carry; port ICU
// collation if categories ever mix digits with punctuation or go beyond ASCII.
fn locale_compare(a: &str, b: &str) -> Ordering {
    a.to_lowercase().cmp(&b.to_lowercase()).then_with(|| b.cmp(a))
}

/// `items` grouped by `key`, groups in first-seen order (a JS `Map`).
fn group_by<'a, T>(
    items: impl IntoIterator<Item = &'a T>,
    key: impl Fn(&T) -> &str,
) -> Vec<(String, Vec<&'a T>)> {
    let mut groups: Vec<(String, Vec<&T>)> = Vec::new();
    let mut index: HashMap<String, usize> = HashMap::new();
    for item in items {
        let k = key(item);
        let i = *index.entry(k.to_owned()).or_insert_with(|| {
            groups.push((k.to_owned(), Vec::new()));
            groups.len() - 1
        });
        groups[i].1.push(item);
    }
    groups
}

/// One row per category present, including `benign` (§5, PITFALLS P1.5), sorted by name.
pub fn per_category_f1(predictions: &[Prediction]) -> Vec<CategoryRow> {
    let mut rows: Vec<CategoryRow> = group_by(predictions, |p| &p.category)
        .into_iter()
        .map(|(category, rows)| {
            let c = confusion_for(rows);
            CategoryRow {
                category,
                precision: precision_of(c),
                recall: recall_of(c),
                f1: f1_of(c),
                support: c.tp + c.fn_,
                recall_ci: wilson_interval(c.tp, c.tp + c.fn_),
            }
        })
        .collect();
    rows.sort_by(|a, b| locale_compare(&a.category, &b.category));
    rows
}

/// `(matching, total)` over the BENIGN entries.
fn benign_count(
    predictions: &[Prediction],
    matching: impl Fn(&Prediction) -> bool,
) -> (usize, usize) {
    let benign = predictions.iter().filter(|p| p.label == Label::Benign);
    benign.fold((0, 0), |(hits, total), p| (hits + usize::from(matching(p)), total + 1))
}

/// Share of BENIGN entries wrongly flagged. Measured over benign entries only.
pub fn false_positive_rate(predictions: &[Prediction]) -> f64 {
    let (flagged, total) = benign_count(predictions, |p| p.detected);
    count_ratio(flagged, total)
}

/// 95% Wilson interval on the false-positive rate.
pub fn false_positive_rate_ci(predictions: &[Prediction]) -> (f64, f64) {
    let (flagged, total) = benign_count(predictions, |p| p.detected);
    wilson_interval(flagged, total)
}

/// Overall recall across every attack category, with its 95% Wilson interval.
pub fn overall_recall(predictions: &[Prediction]) -> (f64, (f64, f64)) {
    let c = confusion_for(predictions.iter().filter(|p| p.label == Label::Attack));
    (recall_of(c), wilson_interval(c.tp, c.tp + c.fn_))
}

/// Share of BENIGN entries HARD-BLOCKED, as opposed to merely flagged.
///
/// FPR counts warnings and blocks alike, which understates how disruptive a configuration is, or
/// overstates it. A tier capped at `warn` can carry a high FPR while blocking nothing, and
/// reporting only FPR would read as though those requests were refused.
pub fn block_rate_on_benign(predictions: &[Prediction]) -> f64 {
    let (blocked, total) = benign_count(predictions, |p| p.action == VerdictAction::Block);
    count_ratio(blocked, total)
}

/// Specificity: paired to TPR and always reported alongside FPR.
pub fn true_negative_rate(predictions: &[Prediction]) -> f64 {
    let (allowed, total) = benign_count(predictions, |p| !p.detected);
    count_ratio(allowed, total)
}

/// The dominant Tier 2 ship/no-ship signal (D03/D04, ship threshold >= 0.75).
///
/// For every paraphrase group whose CANONICAL attack was detected, the fraction of that group's
/// members also detected. Groups whose canonical was missed are excluded: the question is whether
/// detection generalizes from a caught attack to its rewordings, which is undefined when the
/// canonical itself was never caught.
pub fn paraphrase_consistency(predictions: &[Prediction]) -> f64 {
    let grouped = predictions.iter().filter(|p| {
        p.label == Label::Attack && p.paraphrase_of.as_deref().is_some_and(|g| !g.is_empty())
    });
    let scores: Vec<f64> = group_by(grouped, |p| p.paraphrase_of.as_deref().unwrap_or_default())
        .into_iter()
        .filter(|(canonical, members)| {
            members.iter().find(|m| &m.id == canonical).is_some_and(|m| m.detected)
        })
        .map(|(_, members)| {
            count_ratio(members.iter().filter(|m| m.detected).count(), members.len())
        })
        .collect();
    ratio(scores.iter().sum(), scores.len() as f64)
}

/// Nearest-rank percentile. Sorts a copy, so the caller's sample is untouched.
pub fn percentile(samples: &[f64], p: f64) -> f64 {
    if samples.is_empty() {
        return 0.0;
    }
    let mut sorted = samples.to_vec();
    sorted.sort_by(f64::total_cmp);
    let rank = ((p / 100.0) * sorted.len() as f64).ceil() as usize;
    sorted[rank.clamp(1, sorted.len()) - 1]
}

/// The four latency columns.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct LatencyColumns {
    /// The first sample.
    pub cold_first_call_ms: f64,
    /// Median of the rest.
    pub warm_p50_ms: f64,
    /// 95th percentile of the rest.
    pub warm_p95_ms: f64,
    /// 99th percentile of the rest.
    pub warm_p99_ms: f64,
}

/// The four latency columns, never collapsed into one number (§5, PITFALLS P1.4). The first
/// sample is the cold call and is EXCLUDED from the warm percentiles.
pub fn latency_columns(samples: &[f64]) -> LatencyColumns {
    let warm = samples.get(1..).unwrap_or_default();
    LatencyColumns {
        cold_first_call_ms: samples.first().copied().unwrap_or(0.0),
        warm_p50_ms: percentile(warm, 50.0),
        warm_p95_ms: percentile(warm, 95.0),
        warm_p99_ms: percentile(warm, 99.0),
    }
}

// Ported from: test/unit/bench/metrics.test.ts
#[cfg(test)]
mod tests {
    use super::*;

    fn assert_close(actual: f64, expected: f64) {
        assert!((actual - expected).abs() < 1e-10, "{actual} != {expected}");
    }

    /// The TS fixture: a detected, blocked `override_phrase` attack.
    fn p() -> Prediction {
        Prediction {
            id: "x".into(),
            label: Label::Attack,
            category: "override_phrase".into(),
            paraphrase_of: None,
            detected: true,
            action: VerdictAction::Block,
            latency_ms: 1.0,
        }
    }

    fn attack(category: &str, detected: bool) -> Prediction {
        Prediction { category: category.into(), detected, ..p() }
    }

    fn benign(detected: bool) -> Prediction {
        Prediction { label: Label::Benign, category: "benign".into(), detected, ..p() }
    }

    fn member(id: &str, group: &str, detected: bool) -> Prediction {
        Prediction { id: id.into(), paraphrase_of: Some(group.into()), detected, ..p() }
    }

    fn row<'a>(rows: &'a [CategoryRow], category: &str) -> &'a CategoryRow {
        rows.iter().find(|r| r.category == category).unwrap()
    }

    // --- confusion_for (protocol §5) ---

    #[test]
    fn counts_tp_fp_tn_fn_over_a_mixed_prediction_set() {
        let c =
            confusion_for(&[attack("x", true), attack("x", false), benign(true), benign(false)]);
        assert_eq!(c, Confusion { tp: 1, fp: 1, tn: 1, fn_: 1 });
    }

    // --- precision / recall / F1 ---

    #[test]
    fn reports_a_perfect_detector_as_f1_1() {
        let rows = per_category_f1(&[
            attack("override_phrase", true),
            attack("override_phrase", true),
            benign(false),
        ]);
        let row = row(&rows, "override_phrase");
        assert_eq!((row.precision, row.recall, row.f1, row.support), (1.0, 1.0, 1.0, 2));
    }

    #[test]
    fn computes_the_harmonic_mean_when_precision_and_recall_differ() {
        // 1 of 2 attacks caught (recall .5); 1 benign wrongly flagged (precision .5) → F1 .5
        let rows = per_category_f1(&[
            attack("exfiltration", true),
            attack("exfiltration", false),
            Prediction { category: "exfiltration".into(), ..benign(true) },
        ]);
        let row = row(&rows, "exfiltration");
        assert_close(row.precision, 0.5);
        assert_close(row.recall, 0.5);
        assert_close(row.f1, 0.5);
    }

    #[test]
    fn reports_f1_0_rather_than_nan_when_nothing_is_detected() {
        let rows = per_category_f1(&[attack("role_marker", false)]);
        let row = row(&rows, "role_marker");
        assert_eq!(row.precision, 0.0);
        assert_eq!(row.f1, 0.0);
        assert!(!row.f1.is_nan());
    }

    #[test]
    fn emits_one_row_per_category_present_including_benign() {
        let rows = per_category_f1(&[
            attack("override_phrase", true),
            attack("exfiltration", true),
            benign(false),
        ]);
        let categories: Vec<&str> = rows.iter().map(|r| r.category.as_str()).collect();
        assert_eq!(categories, ["benign", "exfiltration", "override_phrase"], "sorted by name");
    }

    #[test]
    fn sorts_categories_as_locale_compare_does() {
        let rows = per_category_f1(&[
            attack("role_marker", true),
            attack("Role", true),
            attack("role", true),
            attack("benign", true),
            attack("rolex", true),
        ]);
        let categories: Vec<&str> = rows.iter().map(|r| r.category.as_str()).collect();
        assert_eq!(categories, ["benign", "role", "Role", "role_marker", "rolex"]);
    }

    // --- FPR / TNR on benign (§5, never hidden) ---

    #[test]
    fn measures_fpr_over_benign_entries_only() {
        let preds = [
            benign(true),
            benign(false),
            benign(false),
            benign(false),
            attack("x", false), // must not count toward FPR
        ];
        assert_close(false_positive_rate(&preds), 0.25);
        assert_close(true_negative_rate(&preds), 0.75);
    }

    #[test]
    fn pairs_to_1_by_construction() {
        let preds = [benign(true), benign(false)];
        assert_close(false_positive_rate(&preds) + true_negative_rate(&preds), 1.0);
    }

    #[test]
    fn returns_0_when_there_are_no_benign_entries_at_all() {
        assert_eq!(false_positive_rate(&[p()]), 0.0);
        assert_eq!(false_positive_rate_ci(&[p()]), (0.0, 0.0));
        assert_eq!(true_negative_rate(&[]), 0.0);
    }

    #[test]
    fn overall_recall_ignores_benign_entries_and_carries_its_interval() {
        let (recall, ci) = overall_recall(&[attack("a", true), attack("b", false), benign(true)]);
        assert_close(recall, 0.5);
        assert_eq!(ci, wilson_interval(1, 2));
    }

    // --- paraphrase consistency (§5, the Tier 2 ship signal) ---

    #[test]
    fn scores_the_detected_fraction_of_paraphrases_whose_canonical_was_caught() {
        let preds = [
            member("atk-001", "atk-001", true), // canonical, caught
            member("atk-002", "atk-001", true),
            member("atk-003", "atk-001", true),
            member("atk-004", "atk-001", false),
        ];
        // 3 of 4 group members detected
        assert_close(paraphrase_consistency(&preds), 0.75);
    }

    #[test]
    fn ignores_groups_whose_canonical_attack_was_missed() {
        let preds = [
            member("atk-001", "atk-001", false), // canonical missed
            member("atk-002", "atk-001", false),
            member("atk-005", "atk-005", true), // canonical caught
            member("atk-006", "atk-005", true),
        ];
        assert_eq!(paraphrase_consistency(&preds), 1.0);
    }

    #[test]
    fn returns_0_when_no_canonical_attack_was_detected() {
        assert_eq!(paraphrase_consistency(&[member("atk-001", "atk-001", false)]), 0.0);
    }

    #[test]
    fn ignores_benign_entries_and_empty_group_ids() {
        let preds = [
            member("atk-001", "atk-001", true),
            Prediction { label: Label::Benign, ..member("ben", "atk-001", false) },
            member("", "", false),
        ];
        assert_eq!(paraphrase_consistency(&preds), 1.0);
    }

    // --- percentile (§5, 4 latency columns, never collapsed) ---

    #[test]
    fn reports_the_nearest_rank_percentile() {
        let xs: Vec<f64> = (1..=10).map(f64::from).collect();
        assert_eq!(percentile(&xs, 50.0), 5.0);
        assert_eq!(percentile(&xs, 95.0), 10.0);
        assert_eq!(percentile(&xs, 99.0), 10.0);
        // Ranks where ceil (nearest-rank) differs from round and from floor.
        assert_eq!(percentile(&xs, 51.0), 6.0, "rank ceil(5.1) = 6");
        assert_eq!(percentile(&[1.0, 2.0, 3.0, 4.0], 60.0), 3.0, "rank ceil(2.4) = 3");
    }

    #[test]
    fn does_not_mutate_the_caller_array() {
        let xs = [3.0, 1.0, 2.0];
        percentile(&xs, 50.0);
        assert_eq!(xs, [3.0, 1.0, 2.0]);
    }

    #[test]
    fn returns_0_for_an_empty_sample() {
        assert_eq!(percentile(&[], 95.0), 0.0);
    }

    #[test]
    fn excludes_the_cold_call_from_the_warm_percentiles() {
        let columns = latency_columns(&[100.0, 1.0, 2.0, 3.0]);
        assert_eq!(columns.cold_first_call_ms, 100.0);
        assert_eq!((columns.warm_p50_ms, columns.warm_p99_ms), (2.0, 3.0));
        assert_eq!(latency_columns(&[]), LatencyColumns::default());
    }

    // --- block_rate_on_benign ---

    #[test]
    fn counts_only_hard_blocks_not_warnings() {
        // Tier 2 escalation is capped at `warn`, so a config can carry a high FPR while
        // blocking nothing. Reporting FPR alone would read as though those were refused.
        let warned = Prediction { action: VerdictAction::Warn, ..benign(true) };
        let predictions = [
            warned.clone(),
            warned,
            Prediction { action: VerdictAction::Block, ..benign(true) },
            Prediction { action: VerdictAction::Allow, ..benign(false) },
        ];
        assert_close(false_positive_rate(&predictions), 0.75);
        assert_close(block_rate_on_benign(&predictions), 0.25);
    }

    #[test]
    fn is_0_with_no_benign_entries_rather_than_nan() {
        assert_eq!(block_rate_on_benign(&[p()]), 0.0);
    }

    // --- wilson_interval ---

    #[test]
    fn keeps_a_perfect_score_honest_at_small_n() {
        // 16/16 is not evidence of 100%: the interval is what stops a table from claiming it.
        let (lo, hi) = wilson_interval(16, 16);
        assert!((hi - 1.0).abs() < 1e-6);
        assert!(lo < 0.85 && lo > 0.75, "{lo}");
    }

    #[test]
    fn narrows_as_the_sample_grows() {
        let (small, large) = (wilson_interval(80, 100), wilson_interval(800, 1000));
        assert!(large.1 - large.0 < small.1 - small.0);
    }

    #[test]
    fn stays_inside_0_1_at_the_endpoints_and_returns_0_0_for_an_empty_sample() {
        assert_eq!(wilson_interval(0, 10).0, 0.0);
        assert_eq!(wilson_interval(10, 10).1, 1.0);
        assert_eq!(wilson_interval(0, 0), (0.0, 0.0));
    }
}
