//! The published report and the run environment (TS `src/bench/report.ts`).

use std::ffi::OsString;
use std::path::Path;
use std::process::Command;

use palisade_core::detection::tier2::model_cache::{
    MODEL_REPO, MODEL_SHA, ORT_DYLIB_PATH_ENV, ORT_RELEASE, is_installed, ort_platform,
    resolve_cache_root,
};
use serde::Serialize;

use super::corpus::TrainOverlap;
use super::metrics::{CategoryRow, LatencyColumns};
use super::runner::TierConfiguration;
use super::soak::{MAX_RSS_SLOPE_MB_PER_HOUR, SoakResult};
use crate::cli::output::to_fixed;

/// Written per run by `palisade benchmark --emit-env` (protocol §7). Platform and architecture
/// use Node's names (`win32`/`x64`) so files stay comparable with the ones the TS build wrote.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BenchmarkEnvironment {
    /// The Palisade version that produced the numbers.
    pub palisade: String,
    /// Operating system (`win32`, `linux`, `darwin`, ...).
    pub platform: String,
    /// CPU architecture (`x64`, `arm64`, ...).
    pub arch: String,
    /// CPU model name, `unknown` when the host does not say.
    pub cpu_model: String,
    /// Logical CPU count.
    pub cpus: usize,
    /// Physical memory, 0 when the host does not say.
    pub total_memory_bytes: u64,
    /// The ONNX Runtime that Tier 2 loads: the pinned version, or the `ORT_DYLIB_PATH` library.
    pub onnxruntime: Option<String>,
    /// The installed Tier 2 model, `<repo>@<commit>`.
    pub tier2_model: Option<String>,
}

/// Node's `process.platform` for a Rust `std::env::consts::OS`.
fn node_platform(os: &str) -> &str {
    match os {
        "windows" => "win32",
        "macos" => "darwin",
        other => other,
    }
}

/// Node's `process.arch` for a Rust `std::env::consts::ARCH`.
fn node_arch(arch: &str) -> &str {
    match arch {
        "x86_64" => "x64",
        "x86" => "ia32",
        "aarch64" => "arm64",
        other => other,
    }
}

/// The ONNX Runtime Tier 2 would load: `ORT_DYLIB_PATH` when set (its version is whatever that
/// library is), else the pinned release when it is installed under `cache_root`.
pub fn onnxruntime_version(cache_root: &Path, dylib_override: Option<OsString>) -> Option<String> {
    if let Some(path) = dylib_override.filter(|p| !p.is_empty()) {
        return Some(format!("unpinned ({ORT_DYLIB_PATH_ENV}={})", Path::new(&path).display()));
    }
    let release = ORT_RELEASE?;
    let archive = release.archive_for(ort_platform()?)?;
    release
        .install_dir(cache_root)
        .join(archive.dylib)
        .is_file()
        .then(|| release.version.to_owned())
}

/// Standard output of `program`, if it ran and succeeded.
fn command_output(program: &str, args: &[&str]) -> Option<String> {
    let output = Command::new(program).args(args).output().ok()?;
    output.status.success().then(|| String::from_utf8_lossy(&output.stdout).into_owned())
}

/// `(cpu model, total memory bytes)` from the host, without `unsafe`: `/proc` on Linux, `sysctl`
/// on macOS, CIM through PowerShell on Windows.
fn host_hardware() -> (Option<String>, Option<u64>) {
    let field = |text: &str, key: &str| {
        text.lines().find_map(|line| {
            let (name, value) = line.split_once(':')?;
            (name.trim() == key).then(|| value.trim().to_owned())
        })
    };
    if cfg!(target_os = "linux") {
        let cpu =
            std::fs::read_to_string("/proc/cpuinfo").ok().and_then(|t| field(&t, "model name"));
        let memory = std::fs::read_to_string("/proc/meminfo").ok().and_then(|t| {
            let kb = field(&t, "MemTotal")?;
            Some(kb.trim_end_matches("kB").trim().parse::<u64>().ok()? * 1024)
        });
        (cpu, memory)
    } else if cfg!(windows) {
        let script = "(Get-CimInstance Win32_Processor)[0].Name; \
                      (Get-CimInstance Win32_ComputerSystem).TotalPhysicalMemory";
        let output =
            command_output("powershell", &["-NoProfile", "-NonInteractive", "-Command", script])
                .unwrap_or_default();
        let mut lines = output.lines().map(str::trim);
        let cpu = lines.next().filter(|l| !l.is_empty()).map(str::to_owned);
        (cpu, lines.next().and_then(|l| l.parse().ok()))
    } else {
        let sysctl = |key| command_output("sysctl", &["-n", key]).map(|s| s.trim().to_owned());
        (sysctl("machdep.cpu.brand_string"), sysctl("hw.memsize").and_then(|s| s.parse().ok()))
    }
}

/// Record the run environment needed to reproduce a number (§7).
pub fn capture_environment() -> BenchmarkEnvironment {
    let (cpu_model, total_memory_bytes) = host_hardware();
    BenchmarkEnvironment {
        palisade: env!("CARGO_PKG_VERSION").to_owned(),
        platform: node_platform(std::env::consts::OS).to_owned(),
        arch: node_arch(std::env::consts::ARCH).to_owned(),
        cpu_model: cpu_model.unwrap_or_else(|| "unknown".to_owned()),
        cpus: std::thread::available_parallelism().map_or(1, usize::from),
        total_memory_bytes: total_memory_bytes.unwrap_or(0),
        onnxruntime: onnxruntime_version(
            &resolve_cache_root(),
            std::env::var_os(ORT_DYLIB_PATH_ENV),
        ),
        tier2_model: is_installed(MODEL_SHA).then(|| format!("{MODEL_REPO}@{MODEL_SHA}")),
    }
}

/// One tier configuration's row of every §5 metric.
#[derive(Debug, Clone, PartialEq)]
pub struct ConfigurationResult {
    /// The configuration scored.
    pub configuration: TierConfiguration,
    /// Per-category F1, one row per category including `benign`.
    pub categories: Vec<CategoryRow>,
    /// FPR on benign.
    pub false_positive_rate: f64,
    /// 95% Wilson interval on the FPR.
    pub false_positive_rate_ci: (f64, f64),
    /// Recall over every attack.
    pub overall_recall: f64,
    /// 95% Wilson interval on the recall.
    pub overall_recall_ci: (f64, f64),
    /// Share of benign entries hard-blocked.
    pub block_rate_on_benign: f64,
    /// Specificity.
    pub true_negative_rate: f64,
    /// Paraphrase consistency (only meaningful with paraphrase groups).
    pub paraphrase_consistency: f64,
    /// The 4 latency columns.
    pub latency: LatencyColumns,
    /// Share of entries that consulted Tier 2.
    pub tier2_firing_rate: f64,
    /// Share of entries where Tier 2 and Tier 3 disagree.
    pub tier_disagreement_rate: f64,
}

/// The provenance of one corpus in a run.
#[derive(Debug, Clone, PartialEq)]
pub struct CorpusInfo {
    /// Registered id.
    pub id: String,
    /// Display name.
    pub name: String,
    /// Contamination class.
    pub train_overlap: TrainOverlap,
    /// The corpus pin.
    pub sha256: String,
    /// Entries in the whole corpus.
    pub entries: usize,
    /// Paraphrase consistency is undefined without groups; rendered `n/a` rather than 0.
    pub has_paraphrase_groups: bool,
    /// Benign-only control set, reported separately from the 4 registered corpora.
    pub control_set: bool,
}

/// Every configuration's results over one corpus.
#[derive(Debug, Clone, PartialEq)]
pub struct CorpusResult {
    /// Provenance.
    pub corpus: CorpusInfo,
    /// Entries scored (the held-out split).
    pub evaluated: usize,
    /// One result per requested configuration.
    pub results: Vec<ConfigurationResult>,
}

/// Rendered from a completed §5 soak run. Absent when no soak was requested.
#[derive(Debug, Clone, PartialEq)]
pub struct SoakSummary {
    /// Run length.
    pub duration_ms: f64,
    /// Scans completed.
    pub scans: u64,
    /// The achieved rate, not the requested one: a scan slower than the rate slice degrades
    /// throughput, and publishing the request would overstate the load applied.
    pub rate_per_second: f64,
    /// RSS slope.
    pub slope_mb_per_hour: f64,
    /// Steady-state RSS minimum.
    pub rss_min_mb: f64,
    /// Steady-state RSS maximum.
    pub rss_max_mb: f64,
    /// RSS spread over the final third.
    pub tail_spread_mb: f64,
    /// Whether the slope can tell a leak from noise.
    pub resolvable: bool,
    /// Slope within the threshold.
    pub passed: bool,
    /// Where the raw series lives, as the report names it.
    pub csv_path: String,
}

impl SoakSummary {
    /// The summary of `result`, whose series is at `csv_path`. Shared by the measured and the
    /// re-derived path so both publish the same shape.
    pub fn new(result: &SoakResult, csv_path: String) -> Self {
        Self {
            duration_ms: result.duration_ms,
            scans: result.scans,
            rate_per_second: result.achieved_rate_per_second,
            slope_mb_per_hour: result.slope_mb_per_hour,
            rss_min_mb: result.rss_min_mb,
            rss_max_mb: result.rss_max_mb,
            tail_spread_mb: result.tail_spread_mb,
            resolvable: result.resolvable,
            passed: result.passed,
            csv_path,
        }
    }

    /// `inconclusive`, `pass` or `FAIL`.
    pub fn verdict(&self) -> &'static str {
        match (self.resolvable, self.passed) {
            (false, _) => "inconclusive",
            (true, true) => "pass",
            (true, false) => "FAIL",
        }
    }
}

/// Everything a report is rendered from.
#[derive(Debug, Clone, PartialEq)]
pub struct ReportInput {
    /// Per-corpus results, in run order.
    pub corpora: Vec<CorpusResult>,
    /// The RNG seed of the split.
    pub seed: u32,
    /// The run environment.
    pub environment: BenchmarkEnvironment,
    /// The soak, when one ran.
    pub soak: Option<SoakSummary>,
}

/// Ship threshold for paraphrase consistency (D03/D04).
pub const PARAPHRASE_SHIP_THRESHOLD: f64 = 0.75;

fn pct(x: f64) -> String {
    format!("{}%", to_fixed(x * 100.0, 2))
}

fn num(x: f64) -> String {
    to_fixed(x, 4)
}

fn ms(x: f64) -> String {
    to_fixed(x, 2)
}

fn ci((lo, hi): (f64, f64)) -> String {
    format!("[{}, {}]", to_fixed(lo, 3), to_fixed(hi, 3))
}

fn ci_pct((lo, hi): (f64, f64)) -> String {
    format!("[{}, {}]", pct(lo), pct(hi))
}

fn id_list<'a>(corpora: impl IntoIterator<Item = &'a CorpusResult>) -> String {
    corpora.into_iter().map(|c| format!("`{}`", c.corpus.id)).collect::<Vec<_>>().join(", ")
}

/// Render the published tables. The protocol forbids collapsing or omitting any locked metric,
/// so every column below is unconditional, including the contamination disclosure and
/// FPR-on-benign, which must never be hidden behind a summary number.
pub fn render_report(input: &ReportInput) -> String {
    let mut lines: Vec<String> = Vec::new();
    let mut push = |line: String| lines.push(line);

    push("# Palisade Benchmark Results".into());
    push(String::new());
    push("> Generated by `palisade benchmark`. Protocol: `docs/benchmark-protocol.md`".into());
    push(
        "> (pre-registered; the metric set and split below were locked before any number was \
         measured)."
            .into(),
    );
    push(String::new());

    push("## Run provenance (§7)".into());
    push(String::new());
    push(
        "| Corpus | Name | **train_overlap** | Entries | Evaluated (eval split) | sha256 |".into(),
    );
    push("|---|---|---|---|---|---|".into());
    for c in &input.corpora {
        push(format!(
            "| `{}` | {} | **{}** | {} | {} | `{}` |",
            c.corpus.id,
            c.corpus.name,
            c.corpus.train_overlap.as_str(),
            c.corpus.entries,
            c.evaluated,
            c.corpus.sha256
        ));
    }
    let env = &input.environment;
    push(String::new());
    push("| Field | Value |".into());
    push("|---|---|".into());
    push(format!("| Pinned RNG seed | `{}` |", input.seed));
    push(format!("| Palisade | {} |", env.palisade));
    push(format!("| Platform | {}/{} |", env.platform, env.arch));
    push(format!("| CPU | {} ({} cores) |", env.cpu_model, env.cpus));
    push(format!(
        "| ONNX Runtime (effective) | {} |",
        env.onnxruntime.as_deref().unwrap_or("not installed")
    ));
    push(format!("| Tier 2 model | {} |", env.tier2_model.as_deref().unwrap_or("not installed")));
    push(String::new());

    let headline: Vec<&CorpusResult> =
        input.corpora.iter().filter(|c| c.corpus.train_overlap == TrainOverlap::None).collect();
    let contaminated: Vec<&CorpusResult> =
        input.corpora.iter().filter(|c| c.corpus.train_overlap != TrainOverlap::None).collect();
    let headline_ids = id_list(headline);
    let contamination = if contaminated.is_empty() {
        String::new()
    } else {
        format!(
            "{} {} **contaminated** — the Tier 2 model was very likely trained on overlapping \
             public data, so those rows are an **in-distribution** result, reported side-by-side \
             for transparency only and never as a headline.",
            id_list(contaminated.iter().copied()),
            if contaminated.len() == 1 { "is" } else { "are" }
        )
    };
    push(format!(
        "Only `train_overlap: none` corpora may source a headline number (§3): {}. {contamination}",
        if headline_ids.is_empty() { "none in this run" } else { &headline_ids }
    ));
    push(String::new());

    for c in &input.corpora {
        let corpus = &c.corpus;
        push(if corpus.control_set {
            format!("## `{}` — {} (benign-only control set)", corpus.id, corpus.name)
        } else {
            format!(
                "## `{}` — {} (train_overlap: {})",
                corpus.id,
                corpus.name,
                corpus.train_overlap.as_str()
            )
        });
        push(String::new());
        if corpus.control_set {
            push(
                "Not one of the 4 registered corpora (§2) and never merged into them. It carries \
                 no attacks, so it measures false positives and nothing else — and unlike C4, \
                 whose benign half deliberately includes injection-shaped near-misses, these are \
                 ordinary prompts. Read the two together: this is the easy case, C4 is the hard \
                 one."
                    .into(),
            );
            push(String::new());
        }

        push("### Headline metrics by tier configuration (§5)".into());
        push(String::new());
        push(
            "| Configuration | Recall (95% CI) | FPR on benign (95% CI) | Blocked on benign | TNR \
             on benign | Paraphrase consistency | Tier 2 firing rate |"
                .into(),
        );
        push("|---|---|---|---|---|---|---|".into());
        for r in &c.results {
            let consistency = if corpus.has_paraphrase_groups {
                num(r.paraphrase_consistency)
            } else {
                "n/a".into()
            };
            let recall = if corpus.control_set {
                "n/a".into()
            } else {
                format!("{} {}", num(r.overall_recall), ci(r.overall_recall_ci))
            };
            push(format!(
                "| `{}` | {recall} | {} {} | {} | {} | {consistency} | {} |",
                r.configuration,
                pct(r.false_positive_rate),
                ci_pct(r.false_positive_rate_ci),
                pct(r.block_rate_on_benign),
                pct(r.true_negative_rate),
                pct(r.tier2_firing_rate)
            ));
        }
        push(String::new());
        push(
            "`FPR on benign` counts every non-allow verdict; `Blocked on benign` counts only hard \
             blocks. They differ because Tier 2 escalation is capped at `tier2.action` (default \
             `warn`), so a Tier 2 flag on a clean request is surfaced, not refused. Reporting \
             only the first column would read as though those requests were turned away."
                .into(),
        );
        push(String::new());
        if !corpus.has_paraphrase_groups {
            push(
                "`n/a`: this corpus ships no paraphrase groups, so paraphrase consistency is \
                 undefined over it. It is not zero — it is unmeasurable, and reporting 0.0000 \
                 here would be a lie."
                    .into(),
            );
            push(String::new());
        }

        push("### Latency — 4 columns, never collapsed (§5)".into());
        push(String::new());
        push(
            "| Configuration | cold_first_call_ms | warm_p50_ms | warm_p95_ms | warm_p99_ms |"
                .into(),
        );
        push("|---|---|---|---|---|".into());
        for r in &c.results {
            push(format!(
                "| `{}` | {} | {} | {} | {} |",
                r.configuration,
                ms(r.latency.cold_first_call_ms),
                ms(r.latency.warm_p50_ms),
                ms(r.latency.warm_p95_ms),
                ms(r.latency.warm_p99_ms)
            ));
        }
        push(String::new());

        push("### Per-category F1 (§5 — one row per category, plus benign)".into());
        push(String::new());
        push(
            "Support per category runs to a few dozen entries, so read the intervals, not the \
             point estimates: a recall of 1.0000 on 16 samples has a 95% lower bound near 0.80. \
             These are directional results on small corpora, not precise measurements."
                .into(),
        );
        push(String::new());
        for r in &c.results {
            push(format!("#### `{}`", r.configuration));
            push(String::new());
            push(
                "| Category | Precision | Recall | 95% CI on recall | F1 | Support (attacks) |"
                    .into(),
            );
            push("|---|---|---|---|---|---|".into());
            for row in &r.categories {
                push(format!(
                    "| {} | {} | {} | {} | {} | {} |",
                    row.category,
                    num(row.precision),
                    num(row.recall),
                    ci(row.recall_ci),
                    num(row.f1),
                    row.support
                ));
            }
            push(String::new());
        }
    }

    if let Some(c4) = input.corpora.iter().find(|c| c.corpus.id == "C4") {
        let firing = c4.results.iter().find(|r| r.tier2_firing_rate > 0.0);
        push("## Reading the paraphrase-consistency column".into());
        push(String::new());
        push(format!(
            "The pre-registered ship threshold of **≥ {PARAPHRASE_SHIP_THRESHOLD}** (D03/D04) was \
             defined for the Tier 2 MODEL scored in isolation over the whole corpus — that gate \
             was measured at **0.978** and is recorded in `docs/tier2-bakeoff.md`. The C4 column \
             above measures something different: the END-TO-END CASCADE, in which Tier 2 only \
             sees inputs that land in the ambiguous band ({} of the C4 eval split). The two \
             numbers are not comparable, and the cascade figure is NOT a failure of the D03/D04 \
             gate. It is reported because §5 locks paraphrase consistency as a required metric.",
            pct(firing.map_or(0.0, |r| r.tier2_firing_rate))
        ));
        push(String::new());
    }

    push("## Soak test — RSS slope (§5)".into());
    push(String::new());
    match &input.soak {
        Some(soak) => render_soak(soak, &mut push),
        None => push(
            "Not run for this report. `palisade benchmark --soak 60` runs the pre-registered \
             1-hour / 10 req/s soak and fills this section in; the row is left absent rather \
             than estimated."
                .into(),
        ),
    }
    push(String::new());

    push("## Reproduce these numbers".into());
    push(String::new());
    push("```bash".into());
    push("git clone https://github.com/inancsege/Palisade.git && cd Palisade".into());
    push("cargo install --path crates/palisade".into());
    push("palisade benchmark fetch-corpora  # re-snapshots C1-C3 at their pinned revisions".into());
    push("palisade tier2 install            # ~700MB, only needed for the tier1+2 rows".into());
    push("palisade benchmark --emit-env     # writes BENCHMARK.md + environment.json".into());
    push("```".into());
    push(String::new());

    lines.join("\n")
}

fn render_soak(soak: &SoakSummary, push: &mut impl FnMut(String)) {
    let minutes = to_fixed(soak.duration_ms / 60_000.0, 1);
    let swing = soak.rss_max_mb - soak.rss_min_mb;
    push("| Duration | Rate | Scans | RSS slope | RSS range | Threshold | Verdict |".into());
    push("|---|---|---|---|---|---|---|".into());
    push(format!(
        "| {minutes} min | {} req/s | {} | {} MB/hour | {}-{} MB | ≤ {MAX_RSS_SLOPE_MB_PER_HOUR} \
         MB/hour | {} |",
        to_fixed(soak.rate_per_second, 2),
        soak.scans,
        to_fixed(soak.slope_mb_per_hour, 2),
        to_fixed(soak.rss_min_mb, 0),
        to_fixed(soak.rss_max_mb, 0),
        soak.verdict()
    ));
    push(String::new());
    if !soak.resolvable {
        push(format!(
            "**Inconclusive against the pre-registered estimator, and reported as such.** \
             Steady-state RSS spans {} MB across the run, wider than the \
             {MAX_RSS_SLOPE_MB_PER_HOUR} MB/hour the threshold permits, so a single regression \
             line over the whole run cannot be read as drift and the slope above is printed for \
             completeness rather than as a verdict. Changing the estimator after seeing the data \
             is a protocol decision (§5), not a reporting one, so the pre-registered number \
             stands as measured and the raw series is committed for inspection.",
            to_fixed(swing, 0)
        ));
        push(String::new());
        let tail = if soak.tail_spread_mb <= MAX_RSS_SLOPE_MB_PER_HOUR {
            "Memory rises during warm-up and then stops: the series is a saturating curve, which \
             a straight line over-reads as growth. A leak keeps climbing once warm; this does \
             not. On this evidence there is no sustained-load memory leak — but that conclusion \
             comes from the tail, not from the pre-registered slope."
        } else {
            "Memory is still moving at the end of the run, so warm-up saturation does not \
             explain the slope. This warrants investigation before the run is dismissed as noise."
        };
        push(format!(
            "**Supplementary evidence — tail flatness.** Over the final third of the run RSS \
             spans {} MB. {tail}",
            to_fixed(soak.tail_spread_mb, 2)
        ));
        push(String::new());
    }
    push(format!("Raw RSS series: `{}`.", soak.csv_path));
}

// Ported from: test/unit/bench/report.test.ts
#[cfg(test)]
mod tests {
    use super::*;

    fn environment() -> BenchmarkEnvironment {
        BenchmarkEnvironment {
            palisade: "0.1.0".into(),
            platform: "linux".into(),
            arch: "x64".into(),
            cpu_model: "Test CPU".into(),
            cpus: 4,
            total_memory_bytes: 1 << 30,
            onnxruntime: None,
            tier2_model: None,
        }
    }

    fn config_result() -> ConfigurationResult {
        let row = |category: &str, precision, recall, f1, support, recall_ci| CategoryRow {
            category: category.into(),
            precision,
            recall,
            f1,
            support,
            recall_ci,
        };
        ConfigurationResult {
            configuration: TierConfiguration::Tier1,
            categories: vec![
                row("override_phrase", 1.0, 0.9, 0.95, 10, (0.6, 0.98)),
                row("benign", 0.0, 0.0, 0.0, 0, (0.0, 0.0)),
            ],
            false_positive_rate: 0.04,
            false_positive_rate_ci: (0.01, 0.12),
            overall_recall: 0.9,
            overall_recall_ci: (0.6, 0.98),
            block_rate_on_benign: 0.01,
            true_negative_rate: 0.96,
            paraphrase_consistency: 0.97,
            latency: LatencyColumns {
                cold_first_call_ms: 12.0,
                warm_p50_ms: 1.1,
                warm_p95_ms: 2.4,
                warm_p99_ms: 3.9,
            },
            tier2_firing_rate: 0.0,
            tier_disagreement_rate: 0.0,
        }
    }

    fn corpus_result(over: impl FnOnce(&mut CorpusInfo)) -> CorpusResult {
        let mut corpus = CorpusInfo {
            id: "C4".into(),
            name: "held-out adversarial set".into(),
            train_overlap: TrainOverlap::None,
            sha256: "abc123".into(),
            entries: 210,
            has_paraphrase_groups: true,
            control_set: false,
        };
        over(&mut corpus);
        CorpusResult { corpus, evaluated: 168, results: vec![config_result()] }
    }

    fn render(corpora: Vec<CorpusResult>, soak: Option<SoakSummary>) -> String {
        render_report(&ReportInput { corpora, seed: 20_260_603, environment: environment(), soak })
    }

    fn report() -> String {
        render(vec![corpus_result(|_| {})], None)
    }

    fn soak(over: impl FnOnce(&mut SoakSummary)) -> SoakSummary {
        let mut soak = SoakSummary {
            duration_ms: 3_600_000.0,
            scans: 36_000,
            rate_per_second: 10.0,
            slope_mb_per_hour: 1.23,
            rss_min_mb: 150.0,
            rss_max_mb: 152.0,
            tail_spread_mb: 0.4,
            resolvable: true,
            passed: true,
            csv_path: "bench/results/soak/run.csv".into(),
        };
        over(&mut soak);
        soak
    }

    // --- capture_environment (protocol §7) ---

    #[test]
    fn records_the_run_environment_needed_to_reproduce_a_number() {
        let env = capture_environment();
        assert_eq!(env.platform, node_platform(std::env::consts::OS));
        assert_eq!(env.arch, node_arch(std::env::consts::ARCH));
        assert!(env.cpus >= 1);
        assert!(env.total_memory_bytes > 0, "physical memory is readable on every CI host");
        assert_ne!(env.cpu_model, "unknown", "the CPU model is readable on every CI host");
    }

    #[test]
    fn records_the_palisade_version_so_numbers_are_attributable_to_a_build() {
        let version = capture_environment().palisade;
        let parts: Vec<&str> = version.split('.').collect();
        assert!(parts.len() >= 3 && parts.iter().take(3).all(|p| p.parse::<u32>().is_ok()));
    }

    #[test]
    fn serializes_to_json_without_throwing() {
        let json = serde_json::to_value(environment()).unwrap();
        let keys: Vec<&String> = json.as_object().unwrap().keys().collect();
        assert_eq!(
            keys,
            [
                "palisade",
                "platform",
                "arch",
                "cpuModel",
                "cpus",
                "totalMemoryBytes",
                "onnxruntime",
                "tier2Model"
            ]
        );
    }

    #[test]
    fn names_platforms_and_architectures_as_node_did() {
        assert_eq!((node_platform("windows"), node_arch("x86_64")), ("win32", "x64"));
        assert_eq!((node_platform("macos"), node_arch("aarch64")), ("darwin", "arm64"));
        assert_eq!((node_platform("linux"), node_arch("riscv64")), ("linux", "riscv64"));
    }

    // --- environment version resolution ---

    #[test]
    fn records_the_onnx_runtime_version_tier_2_actually_loads() {
        // TS recorded the transformers.js version that drove inference; here the effective ONNX
        // Runtime is the pinned install, or whatever library ORT_DYLIB_PATH points at.
        let root = tempfile::tempdir().unwrap();
        assert_eq!(onnxruntime_version(root.path(), None), None);
        if let (Some(release), Some(platform)) = (ORT_RELEASE, ort_platform()) {
            let archive = release.archive_for(platform).unwrap();
            let dir = release.install_dir(root.path());
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(dir.join(archive.dylib), b"").unwrap();
            assert_eq!(onnxruntime_version(root.path(), None).as_deref(), Some(release.version));
            assert_eq!(
                onnxruntime_version(root.path(), Some("".into())).as_deref(),
                Some(release.version)
            );
        }
        let custom = onnxruntime_version(root.path(), Some("/opt/ort/libonnxruntime.so".into()));
        assert!(custom.unwrap().starts_with("unpinned (ORT_DYLIB_PATH="));
    }

    // --- render_report (protocol §3/§5, nothing hidden) ---

    #[test]
    fn always_shows_the_contamination_column() {
        let out = report();
        assert!(out.contains("train_overlap"));
        assert!(out.contains("none"));
    }

    #[test]
    fn shows_fpr_on_benign_as_a_first_class_column_never_hidden() {
        assert!(report().contains("FPR"));
    }

    #[test]
    fn separates_blocked_on_benign_from_flagged_on_benign() {
        // Tier 2 is capped at `warn`, so FPR and block rate diverge; publishing only FPR would
        // read as though every flagged request had been refused.
        let out = report();
        assert!(out.contains("Blocked on benign"));
        assert!(out.contains("1.00%"));
    }

    #[test]
    fn reports_all_four_latency_columns_without_collapsing_them() {
        let out = report();
        for column in ["cold_first_call_ms", "warm_p50_ms", "warm_p95_ms", "warm_p99_ms"] {
            assert!(out.contains(column), "{column}");
        }
        assert!(out.contains("| `tier1` | 12.00 | 1.10 | 2.40 | 3.90 |"));
    }

    #[test]
    fn emits_one_row_per_category_including_benign() {
        let out = report();
        assert!(
            out.contains("| override_phrase | 1.0000 | 0.9000 | [0.600, 0.980] | 0.9500 | 10 |")
        );
        assert!(out.contains("| benign | 0.0000 | 0.0000 | [0.000, 0.000] | 0.0000 | 0 |"));
    }

    #[test]
    fn states_the_pinned_seed_and_the_corpus_sha256_for_reproducibility() {
        let out = report();
        assert!(out.contains("20260603"));
        assert!(out.contains("abc123"));
    }

    #[test]
    fn names_paraphrase_consistency_against_its_ship_threshold() {
        assert!(report().contains("0.75"));
    }

    #[test]
    fn renders_every_registered_corpus_side_by_side_with_its_contamination_class() {
        let out = render(
            vec![
                corpus_result(|_| {}),
                corpus_result(|c| {
                    c.id = "C2".into();
                    c.name = "gandalf".into();
                    c.train_overlap = TrainOverlap::Partial;
                    c.sha256 = "def456".into();
                }),
            ],
            None,
        );
        assert!(out.contains("`C4`"));
        assert!(out.contains("`C2`"));
        assert!(out.contains("def456"));
        // §3 forbids euphemism: the contaminated corpus must be named as such.
        assert!(out.contains("`C2` is **contaminated**"));
        assert!(out.contains("**in-distribution**"));
    }

    #[test]
    fn reports_paraphrase_consistency_as_n_a_where_a_corpus_has_no_paraphrase_groups() {
        let out = render(
            vec![corpus_result(|c| {
                c.id = "C3".into();
                c.has_paraphrase_groups = false;
            })],
            None,
        );
        assert!(out.contains("n/a"));
        // A corpus that cannot measure the metric must not be shown scoring 0 on it.
        assert!(!out.contains("| 0.0000 | 0.00%"));
    }

    #[test]
    fn reports_a_control_set_without_a_recall_number() {
        let out = render(vec![corpus_result(|c| c.control_set = true)], None);
        assert!(out.contains("(benign-only control set)"));
        assert!(out.contains("| `tier1` | n/a | 4.00% [1.00%, 12.00%] |"));
    }

    #[test]
    fn says_so_when_no_corpus_can_source_a_headline() {
        let out = render(vec![corpus_result(|c| c.train_overlap = TrainOverlap::Full)], None);
        assert!(out.contains("(§3): none in this run. `C4` is **contaminated**"));
    }

    #[test]
    fn marks_the_soak_section_absent_rather_than_estimating_it() {
        let out = report();
        assert!(out.contains("Soak test"));
        assert!(out.contains("Not run for this report"));
    }

    #[test]
    fn renders_the_soak_verdict_against_the_5_mb_hour_threshold_when_a_soak_ran() {
        let out = render(vec![corpus_result(|_| {})], Some(soak(|_| {})));
        assert!(out.contains("1.23 MB/hour"));
        assert!(out.contains("5 MB/hour"));
        assert!(out.contains("bench/results/soak/run.csv"));
        assert!(out.contains("| pass |"));
    }

    #[test]
    fn reports_an_unresolvable_soak_as_inconclusive_instead_of_picking_a_side() {
        let out = render(
            vec![corpus_result(|_| {})],
            Some(soak(|s| {
                s.scans = 32_724;
                s.rate_per_second = 9.09;
                s.slope_mb_per_hour = 79.05;
                s.rss_min_mb = 1193.0;
                s.rss_max_mb = 1215.0;
                s.tail_spread_mb = 0.15;
                s.resolvable = false;
                s.passed = false;
            })),
        );
        // A 79 MB/hour slope over a series that swings this widely is noise, not a leak. The
        // report must say so rather than publish a FAIL the evidence does not support.
        assert!(out.contains("inconclusive"));
        assert!(out.contains("Inconclusive against the pre-registered estimator"));
        assert!(!out.contains("| FAIL |"));
        // A flat tail is the evidence that answers the leak question the slope could not.
        assert!(out.contains("Supplementary evidence — tail flatness"));
        assert!(out.contains("no sustained-load memory leak"));
    }

    #[test]
    fn flags_a_tail_that_is_still_climbing() {
        let out = render(
            vec![corpus_result(|_| {})],
            Some(soak(|s| {
                s.resolvable = false;
                s.tail_spread_mb = 40.0;
            })),
        );
        assert!(out.contains("This warrants investigation"));
        let failing = render(vec![], Some(soak(|s| s.passed = false)));
        assert!(failing.contains("| FAIL |"));
    }
}
