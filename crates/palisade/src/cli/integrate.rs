//! `palisade integrate crewai|openclaw`: print the settings that route an agent framework
//! through the proxy (the useful part of TS `src/adapters/{crewai,openclaw}.ts`). Implemented
//! by the remaining-CLI task.

use std::process::ExitCode;

use crate::config::{LogLevel, init_tracing};

/// `palisade integrate <framework>`.
#[derive(Debug, clap::Args)]
pub struct Args {
    /// The framework to integrate.
    #[command(subcommand)]
    pub framework: Framework,
}

/// Supported frameworks.
#[derive(Debug, clap::Subcommand)]
pub enum Framework {
    /// Print the environment and Python LLM(...) snippet that route CrewAI through Palisade
    Crewai(RoutingArgs),
    /// Print (or --write) the OpenClaw provider config that routes OpenClaw through Palisade
    Openclaw(OpenClawArgs),
}

/// Which wire protocol the proxy forwards to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum Upstream {
    /// OpenAI-compatible (`/v1` suffix).
    Openai,
    /// Anthropic Messages API (bare origin).
    Anthropic,
}

/// Where the proxy is and what to ask it for.
#[derive(Debug, clap::Args)]
pub struct RoutingArgs {
    /// Upstream wire protocol behind the proxy (openai|anthropic)
    #[arg(
        long,
        value_name = "protocol",
        value_enum,
        default_value = "anthropic",
        hide_possible_values = true
    )]
    pub upstream: Upstream,

    /// Palisade proxy host
    #[arg(short = 'H', long, value_name = "host", default_value = "127.0.0.1")]
    pub host: String,

    /// Palisade proxy port
    #[arg(short = 'p', long, value_name = "number", default_value_t = 8340)]
    pub port: u16,

    /// Full proxy origin, e.g. http://localhost:8340 (overrides --host/--port)
    #[arg(long, value_name = "url")]
    pub base_url: Option<String>,

    /// Model id to request
    #[arg(long, value_name = "id")]
    pub model: Option<String>,

    /// Pass-through API key for the upstream provider
    #[arg(long, value_name = "key")]
    pub api_key: Option<String>,
}

/// Flags of `palisade integrate openclaw`.
#[derive(Debug, clap::Args)]
pub struct OpenClawArgs {
    /// Proxy location and model.
    #[command(flatten)]
    pub routing: RoutingArgs,

    /// Display name for the model entry (defaults to the model id)
    #[arg(long, value_name = "name")]
    pub model_name: Option<String>,

    /// Write the config to ~/.openclaw/openclaw.json (or $OPENCLAW_CONFIG_PATH) instead of printing it
    #[arg(long)]
    pub write: bool,
}

/// Run `palisade integrate`.
pub fn run(args: Args) -> anyhow::Result<ExitCode> {
    init_tracing(LogLevel::from_env());
    let _ = args;
    anyhow::bail!("`palisade integrate` is not implemented yet")
}
