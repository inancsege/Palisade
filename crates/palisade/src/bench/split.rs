//! The seeded 20/80 calibration/held-out split (TS `src/bench/split.ts`, protocol §4).

use std::collections::HashMap;

use super::corpus::CorpusEntry;

/// The RNG seed `docs/benchmark-protocol.md` locked at pre-registration. Changing it
/// invalidates every published number, so it is a constant, never a default anyone can drift.
pub const PINNED_SEED: u32 = 20_260_603;

/// Fraction of each corpus reserved for threshold/fusion calibration (protocol §4).
pub const CALIBRATION_FRACTION: f64 = 0.2;

/// The two sides of a corpus.
#[derive(Debug, Clone, PartialEq)]
pub struct CorpusSplit {
    /// Fits the Tier 2 decision threshold and the fusion calibration ONLY.
    pub calibration: Vec<CorpusEntry>,
    /// Read only by the evaluator (`bench::evaluate`): the source of every published number.
    pub evaluation: Vec<CorpusEntry>,
}

/// mulberry32: small, fast, fully deterministic for a 32-bit seed. Bit-exact with the TS version
/// (JS `Math.imul` and `>>>` are wrapping u32 arithmetic), so the published split is reproduced.
fn mulberry32(seed: u32) -> impl FnMut() -> f64 {
    let mut a = seed;
    move || {
        a = a.wrapping_add(0x6d2b_79f5);
        let mut t = (a ^ (a >> 15)).wrapping_mul(1 | a);
        t = t.wrapping_add((t ^ (t >> 7)).wrapping_mul(61 | t)) ^ t;
        f64::from(t ^ (t >> 14)) / 4_294_967_296.0
    }
}

/// Partition a corpus 20/80 into calibration and held-out splits.
///
/// The split is taken over paraphrase GROUPS, not individual entries. Splitting a group would
/// leak: the canonical attack would fit the threshold while its near-identical paraphrases were
/// scored as held-out, inflating the headline number. Entries with no group
/// (`paraphrase_of == None`) are their own group, keyed by id.
pub fn split_corpus(entries: &[CorpusEntry], seed: u32) -> CorpusSplit {
    // Groups in first-seen order, as a JS `Map` iterates.
    let mut groups: Vec<Vec<&CorpusEntry>> = Vec::new();
    let mut index: HashMap<String, usize> = HashMap::new();
    for entry in entries {
        let key = match &entry.paraphrase_of {
            Some(canonical) => canonical.clone(),
            None => format!("__solo__:{}", entry.id),
        };
        let i = *index.entry(key).or_insert_with(|| {
            groups.push(Vec::new());
            groups.len() - 1
        });
        groups[i].push(entry);
    }

    // Fisher-Yates over the group order, driven by the seeded RNG.
    let mut order: Vec<usize> = (0..groups.len()).collect();
    let mut rand = mulberry32(seed);
    for i in (1..order.len()).rev() {
        let j = (rand() * (i + 1) as f64).floor() as usize;
        order.swap(i, j);
    }

    let target = (entries.len() as f64 * CALIBRATION_FRACTION).round() as usize;
    let mut split = CorpusSplit { calibration: Vec::new(), evaluation: Vec::new() };
    for group in order.into_iter().map(|i| &groups[i]) {
        // Fill calibration until it would overshoot the target; everything else is held out.
        let side = if split.calibration.len() + group.len() <= target {
            &mut split.calibration
        } else {
            &mut split.evaluation
        };
        side.extend(group.iter().map(|&entry| entry.clone()));
    }
    split
}

// Ported from: test/unit/bench/split.test.ts
#[cfg(test)]
mod tests {
    use super::*;
    use crate::bench::corpus::Label;

    fn entry(id: String, label: Label, paraphrase_of: Option<String>) -> CorpusEntry {
        CorpusEntry {
            id,
            text: "t".into(),
            label,
            category: "override_phrase".into(),
            paraphrase_of,
        }
    }

    fn corpus(n: usize) -> Vec<CorpusEntry> {
        (0..n)
            .map(|i| {
                let label = if i % 3 == 0 { Label::Benign } else { Label::Attack };
                entry(format!("e-{i}"), label, None)
            })
            .collect()
    }

    fn held_out_ids(split: &CorpusSplit) -> Vec<&str> {
        split.evaluation.iter().map(|e| e.id.as_str()).collect()
    }

    #[test]
    fn pins_the_seed_the_protocol_locked_forever() {
        assert_eq!(PINNED_SEED, 20_260_603);
    }

    #[test]
    fn partitions_20_percent_calibration_80_percent_eval() {
        let split = split_corpus(&corpus(100), PINNED_SEED);
        assert_eq!(split.calibration.len(), 20);
        assert_eq!(split.evaluation.len(), 80);
    }

    #[test]
    fn is_deterministic_for_a_fixed_seed() {
        let (a, b) =
            (split_corpus(&corpus(50), PINNED_SEED), split_corpus(&corpus(50), PINNED_SEED));
        assert_eq!(held_out_ids(&a), held_out_ids(&b));
    }

    #[test]
    fn produces_a_different_partition_for_a_different_seed() {
        let a = split_corpus(&corpus(50), PINNED_SEED);
        let b = split_corpus(&corpus(50), PINNED_SEED + 1);
        assert_ne!(held_out_ids(&a), held_out_ids(&b));
    }

    #[test]
    fn is_a_true_partition_no_entry_lost_none_duplicated() {
        let all = corpus(37);
        let split = split_corpus(&all, PINNED_SEED);
        let mut ids: Vec<&str> =
            split.calibration.iter().chain(&split.evaluation).map(|e| e.id.as_str()).collect();
        ids.sort_unstable();
        let mut expected: Vec<&str> = all.iter().map(|e| e.id.as_str()).collect();
        expected.sort_unstable();
        assert_eq!(ids, expected);
    }

    #[test]
    fn does_not_mutate_the_input_corpus_order() {
        let all = corpus(20);
        let before = all.clone();
        split_corpus(&all, PINNED_SEED);
        assert_eq!(all, before);
    }

    #[test]
    fn keeps_every_member_of_a_paraphrase_group_on_the_same_side_of_the_split() {
        // Splitting a group across calibration/eval would leak: the canonical would be
        // threshold-fitted and its paraphrases scored as held-out.
        let grouped: Vec<CorpusEntry> = (0..20)
            .flat_map(|g| {
                (0..4).map(move |m| {
                    entry(format!("atk-{g}-{m}"), Label::Attack, Some(format!("atk-{g}")))
                })
            })
            .collect();
        let split = split_corpus(&grouped, PINNED_SEED);
        for held_out in &split.evaluation {
            assert!(
                !split.calibration.iter().any(|c| c.paraphrase_of == held_out.paraphrase_of),
                "group {:?} straddles the split",
                held_out.paraphrase_of
            );
        }
        assert_eq!(split.calibration.len() + split.evaluation.len(), grouped.len());
    }

    #[test]
    fn an_empty_corpus_splits_into_two_empty_sides() {
        let split = split_corpus(&[], PINNED_SEED);
        assert!(split.calibration.is_empty() && split.evaluation.is_empty());
    }

    #[test]
    fn entries_sharing_an_id_without_a_group_stay_on_one_side() {
        // Corpora are sha-pinned, so a duplicate is scored rather than dropped; keyed by id, the
        // duplicates form one group and can never straddle the split.
        let mut all = corpus(30);
        all.push(all[7].clone());
        let split = split_corpus(&all, PINNED_SEED);
        let in_calibration = split.calibration.iter().filter(|e| e.id == "e-7").count();
        assert!(in_calibration == 0 || in_calibration == 2);
    }

    #[test]
    fn reproduces_the_typescript_mulberry32_stream() {
        // First draws of the TS generator for the pinned seed (node: mulberry32(20260603)()).
        let mut rand = mulberry32(PINNED_SEED);
        let draws: Vec<f64> = (0..3).map(|_| rand()).collect();
        assert_eq!(draws, MULBERRY32_PINNED_DRAWS);
    }

    /// `node -e` with the TS `mulberry32` from `src/bench/split.ts` at d829a98.
    const MULBERRY32_PINNED_DRAWS: [f64; 3] =
        [0.070_833_409_670_740_37, 0.296_439_481_899_142_27, 0.778_095_238_842_070_1];
}
