//! `palisade serve`: run the proxy (TS `src/cli/commands/serve.ts`). Implemented by the proxy
//! core task.

use std::process::ExitCode;

use crate::config::{ProxyConfig, init_tracing};

/// Flags of `palisade serve`.
#[derive(Debug, clap::Args)]
pub struct Args {
    /// Proxy settings.
    #[command(flatten)]
    pub config: ProxyConfig,
}

/// Run `palisade serve`.
pub fn run(args: Args) -> anyhow::Result<ExitCode> {
    init_tracing(args.config.log_level);
    anyhow::bail!("`palisade serve` is not implemented yet")
}
