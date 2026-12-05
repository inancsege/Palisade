//! `palisade report`: a security report from the event log (TS
//! `src/cli/commands/report.ts`). Implemented by the store task.

use std::path::PathBuf;
use std::process::ExitCode;

use super::OutputFormat;
use crate::config::{LogLevel, init_tracing};

/// Flags of `palisade report`.
#[derive(Debug, clap::Args)]
pub struct Args {
    /// Time range
    #[arg(long, value_name = "duration", default_value = "7d")]
    pub since: String,

    /// Output format (text|json)
    #[arg(long, value_name = "format", value_enum, default_value_t, hide_possible_values = true)]
    pub format: OutputFormat,

    /// Write report to file
    #[arg(long, value_name = "path")]
    pub output: Option<PathBuf>,

    /// Path to SQLite database
    #[arg(long, value_name = "path", default_value = "./palisade.db")]
    pub db: PathBuf,
}

/// Run `palisade report`.
pub fn run(args: Args) -> anyhow::Result<ExitCode> {
    init_tracing(LogLevel::from_env());
    let _ = args;
    anyhow::bail!("`palisade report` is not implemented yet")
}
