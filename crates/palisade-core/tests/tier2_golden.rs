#![cfg_attr(not(feature = "tier2"), allow(missing_docs))]
#![cfg(feature = "tier2")]
//! Tier 2 golden parity (`docs/rust-migration.md` § Parity and tests, item 3): for every row of
//! `testdata/golden/tier2.jsonl` (real-model scores from the TypeScript build: ONNX Runtime 1.21
//! via transformers.js, fp32), `Tier2Engine` reproduces `calibratedConfidence` and `raw` within
//! 1e-3. The fused action is checked by the benchmark task through `DetectionEngine`.
//!
//! Needs the pinned model and ONNX Runtime, so it is ignored by default:
//! `cargo test -p palisade-core --features tier2 --test tier2_golden -- --ignored`.

use std::path::Path;

use palisade_core::detection::tier2::model_cache::{
    MODEL_SHA, is_installed, model_dir_for, ort_dylib_path, resolve_cache_root,
};
use palisade_core::{Tier2Engine, Tier2PolicyConfig, Tier2Scan};
use serde::Deserialize;

const TOLERANCE: f64 = 1e-3;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Row {
    source: String,
    input: String,
    calibrated_confidence: f64,
    raw: f64,
}

#[test]
#[ignore = "needs the Tier 2 model and ONNX Runtime (palisade tier2 install, or ORT_DYLIB_PATH)"]
fn every_row_matches_the_typescript_scores_within_1e_3() {
    assert!(is_installed(MODEL_SHA), "the Tier 2 model is not installed: palisade tier2 install");
    assert!(
        ort_dylib_path(&resolve_cache_root()).is_some(),
        "ONNX Runtime not found: palisade tier2 install, or set ORT_DYLIB_PATH"
    );

    let golden = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata/golden/tier2.jsonl");
    let rows: Vec<Row> = std::fs::read_to_string(golden)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(rows.len(), 641);

    let config = Tier2PolicyConfig {
        enabled: true,
        ambiguous_band: [0.0, 1.0],
        model_path: Some(model_dir_for(MODEL_SHA).to_string_lossy().into_owned()),
        ..Tier2PolicyConfig::default()
    };
    let engine = Tier2Engine::new(&config);
    engine.initialize().unwrap();

    let mut failures = Vec::new();
    let mut max_delta: f64 = 0.0;
    for row in &rows {
        let result = engine.scan(&row.input);
        let raw = result.raw.unwrap_or(f64::NAN);
        let delta = (result.calibrated_confidence - row.calibrated_confidence).abs();
        let raw_delta = (raw - row.raw).abs();
        max_delta = max_delta.max(delta).max(raw_delta);
        if !(delta <= TOLERANCE && raw_delta <= TOLERANCE) {
            failures.push(format!(
                "{}: calibrated {} vs {} (raw {raw} vs {})",
                row.source, result.calibrated_confidence, row.calibrated_confidence, row.raw
            ));
        }
    }
    engine.close();

    eprintln!("tier2 golden: {} rows, max |delta| {max_delta:e}", rows.len());
    assert!(failures.is_empty(), "{} rows differ:\n{}", failures.len(), failures.join("\n"));
}
