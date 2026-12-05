//! `palisade tier2 install`: download, sha256-verify and cache the Tier 2 model and ONNX
//! Runtime (TS `src/cli/commands/tier2.ts`). Implemented by the Tier 2 task.

use std::path::PathBuf;
use std::process::ExitCode;

use crate::config::{LogLevel, init_tracing};

/// `palisade tier2 <command>`.
#[derive(Debug, clap::Args)]
pub struct Args {
    /// The Tier 2 command.
    #[command(subcommand)]
    pub command: Tier2Command,
}

/// Tier 2 commands.
#[derive(Debug, clap::Subcommand)]
pub enum Tier2Command {
    /// Download + sha256-verify + cache the Tier 2 model into the local cache dir
    Install(InstallArgs),
}

/// Flags of `palisade tier2 install`.
#[derive(Debug, clap::Args)]
pub struct InstallArgs {
    /// Re-download even if the model is already installed
    #[arg(long)]
    pub force: bool,

    /// Override the cache root (sets PALISADE_MODELS_DIR for this run)
    #[arg(long, value_name = "path")]
    pub models_dir: Option<PathBuf>,
}

/// Run `palisade tier2 <command>`.
pub fn run(args: Args) -> anyhow::Result<ExitCode> {
    init_tracing(LogLevel::from_env());
    let _ = args;
    anyhow::bail!("`palisade tier2 install` is not implemented yet")
}
