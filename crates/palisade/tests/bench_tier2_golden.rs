//! Tier 2 golden parity, fused half (`docs/rust-migration.md` § Parity and tests, item 3): for
//! every row of `testdata/golden/tier2.jsonl`, `DetectionEngine` with Tier 2 on and
//! `ambiguous_band: [0, 1]` (the policy the golden generator used) reproduces `tier1Score` within 1e-9,
//! `fusedOverall` within 1e-3 and the fused `action`. The `Tier2Engine` half (`calibratedConfidence`
//! and `raw`) is `crates/palisade-core/tests/tier2_golden.rs`.
//!
//! Needs the pinned model and ONNX Runtime, so it is ignored by default:
//! `cargo test -p palisade --test bench_tier2_golden -- --ignored`.

use std::path::Path;

use palisade_core::detection::tier2::model_cache::{MODEL_SHA, is_installed, model_dir_for};
use palisade_core::{DetectionEngine, ExtractedText, VerdictAction, default_policy};
use serde::Deserialize;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Row {
    source: String,
    input: String,
    tier1_score: f64,
    fused_overall: f64,
    action: VerdictAction,
}

#[test]
#[ignore = "needs the Tier 2 model and ONNX Runtime (palisade tier2 install, or ORT_DYLIB_PATH)"]
fn every_row_fuses_to_the_typescript_score_and_action() {
    assert!(is_installed(MODEL_SHA), "the Tier 2 model is not installed: palisade tier2 install");
    let golden = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata/golden/tier2.jsonl");
    let rows: Vec<Row> = std::fs::read_to_string(golden)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(rows.len(), 641);

    let mut policy = default_policy().detection;
    policy.tier2.enabled = true;
    policy.tier2.ambiguous_band = [0.0, 1.0];
    policy.tier2.model_path = Some(model_dir_for(MODEL_SHA).to_string_lossy().into_owned());
    let engine = DetectionEngine::new(&policy);
    engine.initialize().unwrap();

    let mut failures = Vec::new();
    for row in &rows {
        let text =
            ExtractedText { source: "golden".into(), role: "user".into(), text: row.input.clone() };
        let result = engine.detect(&[text], None);
        let tier1 = result.tier1_score.unwrap_or(f64::NAN);
        let fused = result.fusion.as_ref().map_or(f64::NAN, |f| f.overall);
        if !((tier1 - row.tier1_score).abs() <= 1e-9
            && (fused - row.fused_overall).abs() <= 1e-3
            && result.action == row.action
            && result.tiers_executed == [1, 2])
        {
            failures.push(format!(
                "{}: tier1 {tier1} vs {}, fused {fused} vs {}, action {} vs {}",
                row.source, row.tier1_score, row.fused_overall, result.action, row.action
            ));
        }
    }
    engine.close();
    assert!(failures.is_empty(), "{} rows differ:\n{}", failures.len(), failures.join("\n"));
}
