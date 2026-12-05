//! `palisade claude`: launch Claude Code behind a private proxy (TS
//! `src/cli/commands/claude.ts`). Implemented by the remaining-CLI task.

use std::path::PathBuf;
use std::process::ExitCode;

use crate::config::{LogLevel, init_tracing};

/// Flags of `palisade claude`. Anything after them is passed to Claude Code unchanged.
#[derive(Debug, clap::Args)]
pub struct Args {
    /// Path to policy.yaml file
    #[arg(long, value_name = "path")]
    pub policy: Option<PathBuf>,

    /// Palisade log level (debug|info|warn|error)
    #[arg(
        long,
        value_name = "level",
        env = "PALISADE_LOG_LEVEL",
        default_value = "warn",
        value_enum,
        hide_possible_values = true
    )]
    pub log_level: LogLevel,

    /// SQLite database path
    #[arg(long, value_name = "path", default_value = "./palisade.db")]
    pub db: PathBuf,

    /// Path to claude binary
    #[arg(long, value_name = "path")]
    pub claude_path: Option<PathBuf>,

    /// Arguments passed through to Claude Code
    #[arg(trailing_var_arg = true, allow_hyphen_values = true, value_name = "claude args")]
    pub claude_args: Vec<String>,
}

/// Run `palisade claude`.
pub fn run(args: Args) -> anyhow::Result<ExitCode> {
    init_tracing(args.log_level);
    anyhow::bail!("`palisade claude` is not implemented yet")
}
