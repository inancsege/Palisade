//! `palisade audit`: summarise the event log (TS `src/cli/commands/audit.ts`). Implemented by
//! the store task.

use std::path::PathBuf;
use std::process::ExitCode;

use super::OutputFormat;
use crate::config::{LogLevel, init_tracing};

/// Flags of `palisade audit`.
#[derive(Debug, clap::Args)]
pub struct Args {
    /// Time range (e.g., 24h, 7d)
    #[arg(long, value_name = "duration", default_value = "24h")]
    pub since: String,

    /// Output format (text|json)
    #[arg(long, value_name = "format", value_enum, default_value_t, hide_possible_values = true)]
    pub format: OutputFormat,

    /// Path to SQLite database
    #[arg(long, value_name = "path", default_value = "./palisade.db")]
    pub db: PathBuf,
}

/// Run `palisade audit`.
pub fn run(args: Args) -> anyhow::Result<ExitCode> {
    init_tracing(LogLevel::from_env());
    let _ = args;
    anyhow::bail!("`palisade audit` is not implemented yet")
}
