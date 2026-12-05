//! `palisade benchmark`: the pre-registered benchmark, its soak test and the pinned corpus
//! fetcher (TS `src/cli/commands/benchmark.ts`, `bench/fetch-corpora.mjs`). Implemented by the
//! benchmark task.

use std::path::PathBuf;
use std::process::ExitCode;

use crate::config::{LogLevel, init_tracing};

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
    let _ = args;
    anyhow::bail!("`palisade benchmark` is not implemented yet")
}
