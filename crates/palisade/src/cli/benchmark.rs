//! `palisade benchmark`: the pre-registered benchmark, its soak test and the pinned corpus
//! fetcher (TS `src/cli/commands/benchmark.ts`, `bench/fetch-corpora.mjs`).

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use anstyle::{AnsiColor, Style};
use anyhow::{Context as _, bail};
use palisade_core::detection::tier2::model_cache::{MODEL_SHA, is_installed, model_dir_for};
use palisade_core::{DetectionEngine, DetectionPolicyConfig, default_policy};

use crate::bench::corpora::select_corpora;
use crate::bench::evaluate::{RunPlan, evaluate};
use crate::bench::fetch::fetch_corpora;
use crate::bench::report::{ReportInput, SoakSummary, capture_environment, render_report};
use crate::bench::runner::{
    TierConfiguration, engine_detect, policy_for_configuration, require_model_for,
};
use crate::bench::soak::{SoakOptions, SoakResult, from_csv, run_soak_wall_clock, to_csv};
use crate::cli::output::{paint, print_banner, to_fixed};
use crate::config::{LogLevel, init_tracing};

const DIM: Style = Style::new().dimmed();
const GREEN: Style = AnsiColor::Green.on_default();
const YELLOW: Style = AnsiColor::Yellow.on_default();
const RED: Style = AnsiColor::Red.on_default();

/// Flags of `palisade benchmark`.
#[derive(Debug, clap::Args)]
pub struct Args {
    /// Optional subcommand; without one the benchmark runs.
    #[command(subcommand)]
    pub command: Option<BenchmarkCommand>,

    /// Comma-separated subset of the registered corpora (C1,C2,C3,C4)
    #[arg(long, value_name = "ids")]
    pub corpora: Option<String>,

    /// Write the rendered report here
    #[arg(long, value_name = "path", default_value = "BENCHMARK.md")]
    pub out: PathBuf,

    /// Also write environment.json for the run (§7)
    #[arg(long)]
    pub emit_env: bool,

    /// Path for the environment file
    #[arg(long, value_name = "path", default_value = "environment.json")]
    pub env_out: PathBuf,

    /// Comma-separated subset of tier1,tier1+2,tier1+2+3
    #[arg(long, value_name = "list", default_value = "tier1,tier1+2,tier1+2+3")]
    pub configurations: String,

    /// Also run the §5 soak test for N minutes (protocol: 60)
    #[arg(long, value_name = "minutes", default_value = "0")]
    pub soak: f64,

    /// Re-derive the soak row from a committed RSS series instead of measuring a new one
    #[arg(long, value_name = "path")]
    pub soak_csv: Option<PathBuf>,

    /// Soak request rate per second (protocol: 10)
    #[arg(long, value_name = "n", default_value = "10")]
    pub soak_rate: f64,

    /// Directory for the soak RSS series
    #[arg(long, value_name = "dir", default_value = "bench/results/soak")]
    pub soak_out: String,

    /// Override the pinned RNG seed (invalidates published numbers)
    #[arg(long, value_name = "n", default_value = "20260603")]
    pub seed: u32,
}

/// `palisade benchmark` subcommands.
#[derive(Debug, clap::Subcommand)]
pub enum BenchmarkCommand {
    /// Fetch and sha-pin the third-party corpora (docs/benchmark-protocol.md §2)
    FetchCorpora,
}

/// Run `palisade benchmark`.
pub fn run(args: Args) -> anyhow::Result<ExitCode> {
    init_tracing(LogLevel::from_env());
    let mut out = anstream::stdout();
    let cwd = std::env::current_dir().context("Could not read the working directory")?;
    if let Some(BenchmarkCommand::FetchCorpora) = args.command {
        fetch_corpora_command(&cwd, &mut out)?;
        return Ok(ExitCode::SUCCESS);
    }

    print_banner(&mut out)?;
    let descriptors = select_corpora(args.corpora.as_deref())?;
    let requested = parse_configurations(&args.configurations, &mut anstream::stderr())?;

    // Resolve the installed Tier 2 model up front and refuse any Tier 2 configuration without
    // it: a silently no-opping Tier 2 would publish an invented row.
    let model_path =
        is_installed(MODEL_SHA).then(|| model_dir_for(MODEL_SHA).to_string_lossy().into_owned());
    for &configuration in &requested {
        require_model_for(configuration, model_path.as_deref())?;
    }
    let model = model_path.as_deref().unwrap_or("not installed (tier1-only run)");
    writeln!(out, "{}", paint(DIM, format!("tier 2 model: {model}")))?;

    let policy = default_policy().detection;
    let plan = RunPlan {
        seed: args.seed,
        configurations: &requested,
        policy: &policy,
        model_path: model_path.as_deref(),
    };
    let corpora = descriptors
        .iter()
        .map(|descriptor| evaluate(descriptor, &cwd, &plan, &mut out))
        .collect::<anyhow::Result<Vec<_>>>()?;

    let soak = maybe_soak(&args, &requested, &plan, &cwd, &mut out)?;
    let environment = capture_environment();
    let report = render_report(&ReportInput {
        corpora,
        seed: args.seed,
        environment: environment.clone(),
        soak,
    });

    write_file(&cwd.join(&args.out), &report)?;
    writeln!(out, "{}", paint(GREEN, format!("\n✓ wrote {}", args.out.display())))?;
    if args.emit_env {
        let json = serde_json::to_string_pretty(&environment)?;
        write_file(&cwd.join(&args.env_out), &format!("{json}\n"))?;
        writeln!(out, "{}", paint(GREEN, format!("✓ wrote {}", args.env_out.display())))?;
    }
    Ok(ExitCode::SUCCESS)
}

fn write_file(path: &Path, content: &str) -> anyhow::Result<()> {
    fs::write(path, content).with_context(|| format!("Could not write {}", path.display()))
}

/// The requested configurations, in the order given. Unknown names are skipped, as the TS
/// command did, but named on `err` so a typo cannot silently drop a row.
fn parse_configurations(
    list: &str,
    err: &mut impl Write,
) -> anyhow::Result<Vec<TierConfiguration>> {
    let mut requested = Vec::new();
    for name in list.split(',').map(str::trim) {
        match TierConfiguration::parse(name) {
            Some(configuration) => requested.push(configuration),
            None => writeln!(
                err,
                "{}",
                paint(
                    YELLOW,
                    format!(
                        "Ignoring unknown configuration {name:?} (known: tier1, tier1+2, tier1+2+3)"
                    )
                )
            )?,
        }
    }
    Ok(requested)
}

/// `palisade benchmark fetch-corpora`: re-snapshot C1-C3 and the FP control set under
/// `bench/corpora`, dated today (UTC).
fn fetch_corpora_command(cwd: &Path, out: &mut impl Write) -> anyhow::Result<()> {
    let client = reqwest::Client::builder().build().context("Could not create an HTTP client")?;
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
    let today = jiff::Timestamp::now().strftime("%Y-%m-%d").to_string();
    runtime.block_on(fetch_corpora(&client, &cwd.join("bench").join("corpora"), &today, out))
}

/// Run the §5 soak when `--soak <minutes>` is positive, or re-derive it from `--soak-csv`.
///
/// The soak runs on the heaviest configuration the run actually requested: a leak, if there is
/// one, lives in the ONNX session, so soaking tier1-only would prove nothing about the component
/// under suspicion.
fn maybe_soak(
    args: &Args,
    requested: &[TierConfiguration],
    plan: &RunPlan<'_>,
    cwd: &Path,
    out: &mut impl Write,
) -> anyhow::Result<Option<SoakSummary>> {
    // Re-deriving from a committed series reproduces a published row exactly and costs nothing;
    // re-running costs an hour and produces a different one.
    if let Some(path) = &args.soak_csv {
        let csv = fs::read_to_string(cwd.join(path))
            .with_context(|| format!("Could not read {}", path.display()))?;
        let result =
            from_csv(&csv).with_context(|| format!("Invalid soak series {}", path.display()))?;
        writeln!(out, "{}", paint(DIM, format!("\nsoak: re-derived from {}", path.display())))?;
        return summarise(&result, path.display().to_string(), out).map(Some);
    }

    let minutes = args.soak;
    if !minutes.is_finite() || minutes <= 0.0 {
        return Ok(None);
    }
    let rate = args.soak_rate;
    if !rate.is_finite() || rate <= 0.0 {
        bail!("--soak-rate must be a positive number of requests per second, got {rate}");
    }
    let configuration = requested.last().copied().unwrap_or(TierConfiguration::Tier1);
    writeln!(
        out,
        "{}",
        paint(DIM, format!("\nsoak: {minutes} min at {rate} req/s on {configuration} (§5) ..."))
    )?;

    let result = soak_engine(plan.policy, configuration, plan.model_path, minutes, rate)?;
    let stamp = format!("{:.3}", jiff::Timestamp::now()).replace([':', '.'], "-");
    let dir = cwd.join(&args.soak_out);
    fs::create_dir_all(&dir).with_context(|| format!("Could not create {}", dir.display()))?;
    write_file(&dir.join(format!("{stamp}.csv")), &to_csv(&result))?;
    summarise(&result, format!("{}/{stamp}.csv", args.soak_out), out).map(Some)
}

/// Soak a real engine for `minutes` at `rate` requests per second.
fn soak_engine(
    base: &DetectionPolicyConfig,
    configuration: TierConfiguration,
    model_path: Option<&str>,
    minutes: f64,
    rate: f64,
) -> anyhow::Result<SoakResult> {
    let engine = DetectionEngine::new(&policy_for_configuration(base, configuration, model_path));
    engine.initialize()?;
    let mut detect = engine_detect(&engine);
    let options = SoakOptions {
        duration_ms: minutes * 60_000.0,
        rate_per_second: rate,
        ..SoakOptions::new(0.0)
    };
    let result = run_soak_wall_clock(&options, |text| {
        detect(text, 0);
    });
    engine.close();
    result
}

/// Print the soak line and build its report row. Shared by the measured and the re-derived path
/// so both publish the same shape.
fn summarise(
    result: &SoakResult,
    csv_path: String,
    out: &mut impl Write,
) -> anyhow::Result<SoakSummary> {
    let summary = SoakSummary::new(result, csv_path);
    let style = match summary.verdict() {
        "pass" => GREEN,
        "FAIL" => RED,
        _ => YELLOW,
    };
    writeln!(
        out,
        "soak: {} scans, slope {} MB/hour, RSS {}-{} MB, tail spread {} MB — {}",
        result.scans,
        to_fixed(result.slope_mb_per_hour, 2),
        to_fixed(result.rss_min_mb, 0),
        to_fixed(result.rss_max_mb, 0),
        to_fixed(result.tail_spread_mb, 2),
        paint(style, summary.verdict())
    )?;
    Ok(summary)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keeps_known_configurations_in_order_and_names_the_unknown_ones() {
        let mut err = Vec::new();
        let parsed = parse_configurations("tier1+2+3, tier1,tier2", &mut err).unwrap();
        assert_eq!(parsed, [TierConfiguration::Tier1And2And3, TierConfiguration::Tier1]);
        assert!(String::from_utf8(err).unwrap().contains("\"tier2\""));
    }
}
