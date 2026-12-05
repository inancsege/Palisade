//! `palisade scan`: scan a directory for prompt injection patterns (TS
//! `src/cli/commands/scan.ts`). Implemented by the remaining-CLI task.

use std::path::PathBuf;
use std::process::ExitCode;

use super::OutputFormat;
use crate::config::{LogLevel, init_tracing};

/// Flags of `palisade scan`.
#[derive(Debug, clap::Args)]
pub struct Args {
    /// Directory to scan
    #[arg(value_name = "dir")]
    pub dir: PathBuf,

    /// Path to policy.yaml file
    #[arg(long, value_name = "path")]
    pub policy: Option<PathBuf>,

    /// Output format (text|json)
    #[arg(long, value_name = "format", value_enum, default_value_t, hide_possible_values = true)]
    pub format: OutputFormat,
}

/// Run `palisade scan`.
pub fn run(args: Args) -> anyhow::Result<ExitCode> {
    init_tracing(LogLevel::from_env());
    let _ = args;
    anyhow::bail!("`palisade scan` is not implemented yet")
}
