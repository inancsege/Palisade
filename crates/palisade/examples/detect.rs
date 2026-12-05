//! Run `DetectionEngine` over many texts with one engine: each stdin line is a JSON string, and
//! each stdout line is that text's `DetectionResult` as JSON, in input order. Unlike
//! `palisade scan`, it reports texts with no Tier 1 match, which are exactly the ones Tier 2
//! decides. Built for scripted red-teaming; the default policy, plus Tier 2 with `--tier2`:
//!
//! `cargo run --release -p palisade --example detect -- [--tier2] < texts.jsonl > results.jsonl`

use std::io::{BufRead, Write};

use palisade_core::detection::tier2::model_cache::{MODEL_SHA, model_dir_for};
use palisade_core::{DetectionEngine, ExtractedText, default_policy};

fn main() -> anyhow::Result<()> {
    let mut policy = default_policy().detection;
    if std::env::args().any(|arg| arg == "--tier2") {
        policy.tier2.enabled = true;
        policy.tier2.model_path = Some(model_dir_for(MODEL_SHA).to_string_lossy().into_owned());
    }
    let engine = DetectionEngine::new(&policy);
    // Fails when Tier 2 is on but not installed (`palisade tier2 install`), instead of scoring 0.
    engine.initialize()?;

    let mut out = std::io::BufWriter::new(std::io::stdout().lock());
    for line in std::io::stdin().lock().lines() {
        let text: String = serde_json::from_str(&line?)?;
        let text = ExtractedText { source: "detect".into(), role: "user".into(), text };
        serde_json::to_writer(&mut out, &engine.detect(&[text], None))?;
        writeln!(out)?;
    }
    out.flush()?;
    engine.close();
    Ok(())
}
