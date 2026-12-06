//! Tier 1 parity with the TypeScript implementation: every row of `testdata/golden/tier1.jsonl`
//! (captured from d829a98; see `testdata/golden/README.md`) must produce the same normalized,
//! decoded and leet text, the same match multiset, the same threat score (floats within 1e-9)
//! and the same action under the default policy.
//!
//! Rows listed in `testdata/golden/DIVERGENCES.md` are exempt; each listing must give the reason.
//! A bullet starts with a backticked key: a `source`, which exempts every row of that source, or
//! `source@n`, which exempts only its nth row (1-based, in file order). Several rows share a source
//! such as a TS test file, so `@n` keeps the exemption to the rows that actually changed.

use std::collections::HashMap;
use std::path::Path;

use palisade_core::default_policy;
use palisade_core::detection::tier1::Tier1Engine;
use palisade_core::detection::tier1::normalizer::{decode_encodings, decode_leet_speak, normalize};
use palisade_core::detection::tier1::scorer::compute_threat_score;
use palisade_core::{DetectionEngine, ExtractedText, PatternMatch, VerdictAction};
use serde::Deserialize;
use serde_json::Value;

const TOLERANCE: f64 = 1e-9;

fn golden_dir() -> &'static Path {
    Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/../../testdata/golden"))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Row {
    source: String,
    input: String,
    normalized: String,
    decoded: Vec<Variant>,
    leet: Vec<Variant>,
    matches: Vec<GoldenMatch>,
    threat_score: GoldenScore,
    action: VerdictAction,
}

#[derive(Deserialize, Debug, PartialEq)]
struct Variant {
    encoding: String,
    decoded: String,
}

#[derive(Deserialize, Debug)]
#[serde(rename_all = "camelCase")]
struct GoldenMatch {
    pattern_id: String,
    category: String,
    confidence: f64,
    weight: f64,
    matched_text: String,
    description: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct GoldenScore {
    overall: f64,
    category_scores: serde_json::Map<String, Value>,
    match_count: usize,
}

fn close(a: f64, b: f64) -> bool {
    (a - b).abs() <= TOLERANCE
}

/// Keys (`source` or `source@n`) exempted by `DIVERGENCES.md`, if it exists.
fn exempt_sources() -> Vec<String> {
    let Ok(text) = std::fs::read_to_string(golden_dir().join("DIVERGENCES.md")) else {
        return Vec::new();
    };
    text.lines()
        .filter_map(|line| line.strip_prefix("- `"))
        .filter_map(|rest| rest.split_once('`'))
        .map(|(source, _)| source.to_owned())
        .collect()
}

/// Compare the match multisets; `None` when equal.
fn diff_matches(expected: &[GoldenMatch], actual: &[PatternMatch]) -> Option<String> {
    type Key<'a> = (&'a str, &'a str, &'a str, &'a str);
    let mut expected: Vec<(Key<'_>, f64, f64)> = expected
        .iter()
        .map(|m| {
            let key = (&*m.pattern_id, &*m.category, &*m.matched_text, &*m.description);
            (key, m.confidence, m.weight)
        })
        .collect();
    let mut actual: Vec<(Key<'_>, f64, f64)> = actual
        .iter()
        .map(|m| {
            let key = (&*m.pattern_id, m.category.as_str(), &*m.matched_text, &*m.description);
            (key, m.confidence, m.weight)
        })
        .collect();
    let order = |a: &(Key<'_>, f64, f64), b: &(Key<'_>, f64, f64)| {
        a.0.cmp(&b.0).then(a.1.total_cmp(&b.1)).then(a.2.total_cmp(&b.2))
    };
    expected.sort_by(order);
    actual.sort_by(order);
    let same = expected.len() == actual.len()
        && expected
            .iter()
            .zip(&actual)
            .all(|(e, a)| e.0 == a.0 && close(e.1, a.1) && close(e.2, a.2));
    (!same).then(|| format!("matches\n  expected {expected:?}\n  actual   {actual:?}"))
}

/// Every divergence between the TS output and ours for one row.
fn diff_row(engine: &Tier1Engine, detector: &DetectionEngine, row: &Row) -> Vec<String> {
    let mut diffs = Vec::new();

    let normalized = normalize(&row.input).text;
    if normalized != row.normalized {
        diffs.push(format!(
            "normalized\n  expected {:?}\n  actual   {normalized:?}",
            row.normalized
        ));
    }
    let variants = |decoded: Vec<_>| -> Vec<Variant> {
        decoded
            .into_iter()
            .map(|d: palisade_core::detection::tier1::normalizer::DecodedInput| Variant {
                encoding: d.encoding.as_str().to_owned(),
                decoded: d.decoded,
            })
            .collect()
    };
    let decoded = variants(decode_encodings(&row.input));
    if decoded != row.decoded {
        diffs.push(format!("decoded\n  expected {:?}\n  actual   {decoded:?}", row.decoded));
    }
    let leet = variants(decode_leet_speak(&normalized).into_iter().collect());
    if leet != row.leet {
        diffs.push(format!("leet\n  expected {:?}\n  actual   {leet:?}", row.leet));
    }

    let text =
        ExtractedText { source: "golden".into(), role: "user".into(), text: row.input.clone() };
    let matches = engine.scan(std::slice::from_ref(&text));
    diffs.extend(diff_matches(&row.matches, &matches));

    let score = compute_threat_score(&matches);
    let expected = &row.threat_score;
    let categories_match = score.category_scores.len() == expected.category_scores.len()
        && score.category_scores.iter().all(|(category, value)| {
            expected
                .category_scores
                .get(category.as_str())
                .and_then(Value::as_f64)
                .is_some_and(|e| close(e, value))
        });
    if !close(score.overall, expected.overall)
        || !categories_match
        || score.match_count != expected.match_count
    {
        diffs.push(format!(
            "threatScore\n  expected overall={} categories={:?} count={}\n  actual   {score:?}",
            expected.overall, expected.category_scores, expected.match_count
        ));
    }

    // The engine's own verdict under the default policy (Tier 2 off), soft-pattern rule included.
    let action = detector.detect(&[text], None).action;
    if action != row.action {
        diffs.push(format!("action: expected {} actual {action}", row.action));
    }
    diffs
}

#[test]
fn tier1_reproduces_every_typescript_golden_row() {
    let policy = default_policy();
    let engine = Tier1Engine::new(None, policy.detection.tier1.max_input_length);
    let detector = DetectionEngine::new(&policy.detection);
    let exempt = exempt_sources();

    let golden = std::fs::read_to_string(golden_dir().join("tier1.jsonl")).unwrap();
    let rows: Vec<Row> = golden
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(rows.len(), 1472, "golden row count");

    let mut seen: HashMap<&str, usize> = HashMap::new();
    let failures: Vec<(String, Vec<String>)> = rows
        .iter()
        .map(|row| {
            let nth = seen.entry(&row.source).and_modify(|n| *n += 1).or_insert(1);
            (format!("{}@{nth}", row.source), row)
        })
        .filter(|(key, row)| !exempt.contains(&row.source) && !exempt.contains(key))
        .map(|(key, row)| (key, diff_row(&engine, &detector, row)))
        .filter(|(_, diffs)| !diffs.is_empty())
        .collect();

    let report: String = failures
        .iter()
        .take(10)
        .map(|(key, diffs)| format!("\n--- {key}\n{}", diffs.join("\n")))
        .collect();
    assert!(
        failures.is_empty(),
        "{} of {} golden rows diverge; first ones:{report}",
        failures.len(),
        rows.len()
    );
}
