//! The evaluator named by `docs/benchmark-protocol.md` §4 (TS `bench/evaluate.ts`):
//!
//! > The eval split is read ONLY by the evaluator. A unit test asserts no other benchmark source
//! > reads from the eval partition (prevents train-on-test leakage).
//!
//! [`evaluate`] is that evaluator: it splits a corpus and scores the held-out side, and only
//! metrics leave it. The leakage guard below enforces that no other benchmark source touches the
//! partition; `split.rs`, which defines it, is the one other file allowed to name it.

use std::io::Write;
use std::path::Path;

use anstyle::{AnsiColor, Style};
use palisade_core::{DetectionEngine, DetectionPolicyConfig};

use super::corpora::{CorpusDescriptor, load_registered_corpus};
use super::report::{CorpusInfo, CorpusResult};
use super::runner::{
    TierConfiguration, engine_detect, policy_for_configuration, score_configuration,
};
use super::split::split_corpus;
use crate::cli::output::paint;

const DIM: Style = Style::new().dimmed();
const GREEN: Style = AnsiColor::Green.on_default();

/// What to score each corpus with.
#[derive(Debug, Clone, Copy)]
pub struct RunPlan<'a> {
    /// RNG seed of the split (the protocol pins [`super::split::PINNED_SEED`]).
    pub seed: u32,
    /// Tier configurations, in report order.
    pub configurations: &'a [TierConfiguration],
    /// The detection policy each configuration is derived from.
    pub policy: &'a DetectionPolicyConfig,
    /// The installed Tier 2 model directory; required by the Tier 2 configurations.
    pub model_path: Option<&'a str>,
}

/// Load one registered corpus (pin verified), score its held-out split under every configuration
/// of `plan`, and return the metrics. Progress lines go to `out`.
///
/// §4: only the held-out split is ever scored. The calibration split exists to fit the Tier 2
/// threshold and is deliberately never read here.
pub fn evaluate(
    descriptor: &CorpusDescriptor,
    cwd: &Path,
    plan: &RunPlan<'_>,
    out: &mut dyn Write,
) -> anyhow::Result<CorpusResult> {
    let corpus = load_registered_corpus(descriptor, cwd)?;
    let held_out = split_corpus(&corpus.entries, plan.seed).evaluation;
    writeln!(
        out,
        "{}",
        paint(
            DIM,
            format!(
                "corpus {} · {} entries · eval split {} · train_overlap {}",
                corpus.id,
                corpus.entries.len(),
                held_out.len(),
                corpus.train_overlap.as_str()
            )
        )
    )?;

    let mut results = Vec::with_capacity(plan.configurations.len());
    for &configuration in plan.configurations {
        write!(out, "{}", paint(DIM, format!("  {} {configuration} ... ", corpus.id)))?;
        out.flush()?;
        let policy = policy_for_configuration(plan.policy, configuration, plan.model_path);
        let engine = DetectionEngine::new(&policy);
        // Loads and warms the Tier 2 pipeline. Without it every scan degrades to the zero result.
        engine.initialize()?;
        let scored = score_configuration(
            configuration,
            &held_out,
            engine_detect(&engine),
            plan.policy.tier2.threshold,
        );
        engine.close();
        results.push(scored?);
        writeln!(out, "{}", paint(GREEN, "done"))?;
    }

    Ok(CorpusResult {
        corpus: CorpusInfo {
            has_paraphrase_groups: corpus.has_paraphrase_groups(),
            id: corpus.id,
            name: corpus.name,
            train_overlap: corpus.train_overlap,
            sha256: corpus.sha256,
            entries: corpus.entries.len(),
            control_set: descriptor.control_set,
        },
        evaluated: held_out.len(),
        results,
    })
}

// Ported from: test/unit/bench/leakage.test.ts
//
// Protocol §4: "The eval split is read ONLY by the evaluator. A unit test asserts no other
// benchmark source reads from the eval partition (prevents train-on-test leakage)."
//
// This is the assertion. If a benchmark source other than the evaluator starts reading the eval
// partition, its numbers would be train-on-test and this fails.
#[cfg(test)]
mod leakage_tests {
    use std::path::PathBuf;

    use regex::Regex;

    use crate::bench::repo_root;

    /// The evaluator: the only reader of the eval partition.
    const PERMITTED_EVALUATOR: &str = "crates/palisade/src/bench/evaluate.rs";
    /// Where the partition is defined (and its own tests check it).
    const PARTITION_DEFINITION: &str = "crates/palisade/src/bench/split.rs";

    /// Anything that reaches the held-out partition.
    fn eval_access() -> [Regex; 3] {
        [
            Regex::new(r"\bevaluation\b").unwrap(),
            Regex::new(r"\bsplit_corpus\s*\(").unwrap(),
            Regex::new(r"(?i)\beval[_-]?split\b").unwrap(),
        ]
    }

    /// Every benchmark source, repo-relative with `/` separators: the `bench` module, the
    /// `benchmark` command, and the `bench*` integration tests.
    fn bench_sources() -> Vec<String> {
        let root = repo_root();
        let crate_dir = root.join("crates/palisade");
        let mut files: Vec<PathBuf> = vec![crate_dir.join("src/cli/benchmark.rs")];
        let mut dirs = vec![crate_dir.join("src/bench")];
        while let Some(dir) = dirs.pop() {
            for entry in std::fs::read_dir(dir).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    dirs.push(path);
                } else if path.extension().is_some_and(|e| e == "rs") {
                    files.push(path);
                }
            }
        }
        for entry in std::fs::read_dir(crate_dir.join("tests")).unwrap() {
            let path = entry.unwrap().path();
            let name = path.file_name().unwrap().to_string_lossy().into_owned();
            if name.starts_with("bench") && name.ends_with(".rs") {
                files.push(path);
            }
        }
        files
            .iter()
            .map(|p| p.strip_prefix(&root).unwrap().to_string_lossy().replace('\\', "/"))
            .collect()
    }

    #[test]
    fn finds_the_bench_sources_it_is_meant_to_police() {
        let sources = bench_sources();
        assert!(sources.len() > 2, "{sources:?}");
        assert!(sources.iter().any(|s| s == PERMITTED_EVALUATOR));
        assert!(sources.iter().any(|s| s == "crates/palisade/src/cli/benchmark.rs"));
    }

    #[test]
    fn permits_only_the_evaluator_to_read_the_eval_partition() {
        let patterns = eval_access();
        let offenders: Vec<String> = bench_sources()
            .into_iter()
            .filter(|rel| rel != PERMITTED_EVALUATOR && rel != PARTITION_DEFINITION)
            .filter(|rel| {
                let source = std::fs::read_to_string(repo_root().join(rel)).unwrap();
                patterns.iter().any(|re| re.is_match(&source))
            })
            .collect();
        assert!(offenders.is_empty(), "read the eval partition: {offenders:?}");
    }

    #[test]
    fn still_names_the_evaluator_as_the_permitted_reader() {
        // Guards against the allowlist silently drifting away from the protocol.
        assert_eq!(PERMITTED_EVALUATOR, "crates/palisade/src/bench/evaluate.rs");
        let source = std::fs::read_to_string(repo_root().join(PERMITTED_EVALUATOR)).unwrap();
        assert!(source.contains("pub fn evaluate("));
        let protocol =
            std::fs::read_to_string(repo_root().join("docs/benchmark-protocol.md")).unwrap();
        assert!(protocol.contains("`crates/palisade/src/bench/evaluate.rs`"));
    }
}

/// `palisade benchmark` reproduces the committed `BENCHMARK.md` (Story 14): every Tier 1 row
/// exactly, here; the Tier 2 rows in the ignored test, which needs the model and ONNX Runtime.
#[cfg(test)]
mod reproduction_tests {
    use palisade_core::default_policy;
    use palisade_core::detection::tier2::model_cache::{MODEL_SHA, is_installed, model_dir_for};

    use super::*;
    use crate::bench::corpora::CORPORA;
    use crate::bench::repo_root;
    use crate::bench::report::{BenchmarkEnvironment, ReportInput, SoakSummary, render_report};
    use crate::bench::soak::from_csv;
    use crate::bench::split::PINNED_SEED;

    const SOAK_CSV: &str = "bench/results/soak/2026-09-07T23-17-11-830Z.csv";

    fn committed() -> String {
        std::fs::read_to_string(repo_root().join("BENCHMARK.md")).unwrap().replace("\r\n", "\n")
    }

    /// Render the report the CLI would write for `configurations` over every registered corpus.
    fn run(configurations: &[TierConfiguration], model_path: Option<&str>) -> String {
        let policy = default_policy().detection;
        let plan = RunPlan { seed: PINNED_SEED, configurations, policy: &policy, model_path };
        let corpora = CORPORA
            .iter()
            .map(|d| evaluate(d, &repo_root(), &plan, &mut std::io::sink()).unwrap())
            .collect();
        let soak = from_csv(&std::fs::read_to_string(repo_root().join(SOAK_CSV)).unwrap()).unwrap();
        let environment = BenchmarkEnvironment {
            palisade: "0.1.0".into(),
            platform: "test".into(),
            arch: "test".into(),
            cpu_model: "test".into(),
            cpus: 1,
            total_memory_bytes: 0,
            onnxruntime: None,
            tier2_model: None,
        };
        render_report(&ReportInput {
            corpora,
            seed: PINNED_SEED,
            environment,
            soak: Some(SoakSummary::new(&soak, SOAK_CSV.to_owned())),
        })
    }

    /// The `## \`<id>\`` section of every corpus, in document order.
    fn sections(report: &str) -> Vec<(String, String)> {
        let mut sections: Vec<(String, String)> = Vec::new();
        for line in report.lines() {
            if let Some(rest) = line.strip_prefix("## `") {
                let id = rest.split('`').next().unwrap().to_owned();
                sections.push((id, String::new()));
            } else if line.starts_with("## ") {
                sections.push((String::new(), String::new()));
            }
            if let Some((_, body)) = sections.last_mut() {
                body.push_str(line);
                body.push('\n');
            }
        }
        sections.retain(|(id, _)| !id.is_empty());
        sections
    }

    /// Every line of a corpus section that reports `configuration`, except the timing-dependent
    /// latency row: its headline row, and its per-category table.
    fn rows(section: &str, configuration: &str) -> Vec<String> {
        let headline_row = format!("| `{configuration}` | ");
        let headline = section
            .lines()
            .skip_while(|l| !l.starts_with("### Headline"))
            .take_while(|l| !l.starts_with("### Latency"))
            .filter(|l| l.starts_with(&headline_row));
        let heading = format!("#### `{configuration}`");
        // The heading, a blank line, then the table up to the next blank line.
        let table =
            section.lines().skip_while(|l| *l != heading).skip(2).take_while(|l| !l.is_empty());
        headline.chain(table).map(str::to_owned).collect()
    }

    /// Assert that `configuration`'s rows in every corpus section match the committed report.
    fn assert_rows_match(ours: &str, committed: &str, configuration: &str) {
        let (ours, committed) = (sections(ours), sections(committed));
        let ids = |s: &[(String, String)]| s.iter().map(|(id, _)| id.clone()).collect::<Vec<_>>();
        assert_eq!(ids(&ours), ids(&committed));
        for ((id, ours), (_, committed)) in ours.iter().zip(&committed) {
            let (ours, committed) = (rows(ours, configuration), rows(committed, configuration));
            assert!(committed.len() > 2, "{id} has no `{configuration}` rows in BENCHMARK.md");
            assert_eq!(ours, committed, "{id} `{configuration}`");
        }
    }

    /// The text from the line `start` up to the next `## ` heading.
    fn block<'a>(report: &'a str, start: &str) -> &'a str {
        let rest = &report[report.find(start).unwrap()..];
        let end = rest.match_indices("\n## ").next().map_or(rest.len(), |(i, _)| i);
        &rest[..end]
    }

    /// The provenance rows of every corpus: entries, held-out size and sha256 pin.
    fn provenance(report: &str) -> Vec<&str> {
        block(report, "## Run provenance").lines().filter(|l| l.starts_with("| `")).collect()
    }

    #[test]
    fn reproduces_the_tier1_rows_and_the_soak_row_of_benchmark_md_exactly() {
        let ours = run(&[TierConfiguration::Tier1], None);
        let committed = committed();
        assert_eq!(provenance(&ours), provenance(&committed));
        assert_eq!(provenance(&ours).len(), CORPORA.len());
        assert_rows_match(&ours, &committed, "tier1");
        let headline = |report: &str| {
            report.lines().find(|l| l.starts_with("Only `train_overlap")).map(str::to_owned)
        };
        assert_eq!(headline(&ours), headline(&committed));
        let soak = "## Soak test — RSS slope (§5)";
        assert_eq!(block(&ours, soak), block(&committed, soak));
    }

    #[test]
    #[ignore = "needs the Tier 2 model and ONNX Runtime (palisade tier2 install, or ORT_DYLIB_PATH)"]
    fn reproduces_the_tier_2_rows_of_benchmark_md() {
        assert!(
            is_installed(MODEL_SHA),
            "the Tier 2 model is not installed: palisade tier2 install"
        );
        let model = model_dir_for(MODEL_SHA).to_string_lossy().into_owned();
        let ours = run(&TierConfiguration::ALL, Some(&model));
        let committed = committed();
        // Every per-entry verdict matches the TS run (the Tier 2 golden holds to 1e-3), so the
        // published rows, which are counts over those verdicts, must come out identical.
        for configuration in TierConfiguration::ALL {
            assert_rows_match(&ours, &committed, configuration.as_str());
        }
        let reading = "## Reading the paraphrase-consistency column";
        assert_eq!(block(&ours, reading), block(&committed, reading));
    }
}
