//! `palisade benchmark` end to end, through the built binary, from the repository root.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const SOAK_CSV: &str = "bench/results/soak/2026-09-07T23-17-11-830Z.csv";

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn benchmark(args: &[&str], configure: impl FnOnce(&mut Command)) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_palisade"));
    command.arg("benchmark").args(args).current_dir(repo_root()).env("NO_COLOR", "1");
    configure(&mut command);
    command.output().unwrap()
}

/// The line of the committed `BENCHMARK.md` that starts with `prefix` after `heading`.
fn committed_line(heading: &str, prefix: &str) -> String {
    let report = std::fs::read_to_string(repo_root().join("BENCHMARK.md")).unwrap();
    let after = &report[report.find(heading).unwrap()..];
    after.lines().find(|l| l.starts_with(prefix)).unwrap().trim_end().to_owned()
}

#[test]
fn writes_the_report_and_the_environment_for_a_tier1_run() {
    let out = tempfile::tempdir().unwrap();
    let (report, env) = (out.path().join("B.md"), out.path().join("env.json"));
    let output = benchmark(
        &[
            "--corpora",
            "c4",
            "--configurations",
            "tier1",
            "--out",
            report.to_str().unwrap(),
            "--emit-env",
            "--env-out",
            env.to_str().unwrap(),
            "--soak-csv",
            SOAK_CSV,
        ],
        |_| {},
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(output.status.success(), "{stdout}{}", String::from_utf8_lossy(&output.stderr));
    assert!(stdout.contains("corpus C4 · 210 entries · eval split 168 · train_overlap none"));
    assert!(stdout.contains("inconclusive"));

    let report = std::fs::read_to_string(report).unwrap();
    for (heading, prefix) in [("## `C4`", "| `tier1` |"), ("## Soak test", "| 60.0 min |")] {
        let line = committed_line(heading, prefix);
        assert!(report.lines().any(|l| l == line), "{line}");
    }
    assert!(!report.contains("## `C1`"), "only the selected corpus is run");

    let env: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(env).unwrap()).unwrap();
    assert_eq!(env["palisade"], env!("CARGO_PKG_VERSION"));
    assert!(env["cpus"].as_u64().unwrap() >= 1);
}

#[test]
fn refuses_a_tier_2_configuration_when_the_model_is_not_installed() {
    let models = tempfile::tempdir().unwrap();
    let report = models.path().join("B.md");
    let output = benchmark(
        &[
            "--corpora",
            "C4",
            "--configurations",
            "tier1,tier1+2",
            "--out",
            report.to_str().unwrap(),
        ],
        |c| {
            c.env("PALISADE_MODELS_DIR", models.path());
        },
    );
    assert_eq!(output.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("'tier1+2' needs the Tier 2 model"), "{stderr}");
    assert!(!report.exists(), "no report is published from a run that could not happen");
}

#[test]
fn rejects_an_unregistered_corpus() {
    let report = tempfile::tempdir().unwrap().path().join("B.md");
    let args = ["--corpora", "C9", "--configurations", "tier1", "--out", report.to_str().unwrap()];
    let output = benchmark(&args, |_| {});
    assert_eq!(output.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("Unknown corpus id(s): C9"), "{stderr}");
}
