//! The `palisade` command line (TS `src/cli/index.ts`). Each command's flags and `run` live in
//! its own module; `main.rs` dispatches.

pub mod audit;
pub mod benchmark;
pub mod claude;
pub mod integrate;
pub mod output;
pub mod report;
pub mod scan;
pub mod serve;
pub mod tier2;

use clap::{Parser, Subcommand, ValueEnum};

/// Runtime prompt injection detection and behavioral sandboxing for AI agents
#[derive(Debug, Parser)]
#[command(name = "palisade", version, subcommand_required = true, arg_required_else_help = true)]
pub struct Cli {
    /// The command to run.
    #[command(subcommand)]
    pub command: Command,
}

/// Every `palisade` command.
#[derive(Debug, Subcommand)]
pub enum Command {
    /// Start the Palisade proxy server
    Serve(serve::Args),
    /// Scan a directory for prompt injection patterns
    Scan(scan::Args),
    /// Audit the event log for security incidents
    Audit(audit::Args),
    /// Generate a security report from the event log
    Report(report::Args),
    /// Launch Claude Code CLI with Palisade injection protection
    Claude(claude::Args),
    /// Manage the Tier 2 (local ML classifier) model
    Tier2(tier2::Args),
    /// Run the pre-registered benchmark (docs/benchmark-protocol.md) over the corpora
    Benchmark(benchmark::Args),
    /// Print the settings that route an agent framework through the Palisade proxy
    Integrate(integrate::Args),
}

/// `--format` of `scan`, `audit` and `report`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, ValueEnum)]
pub enum OutputFormat {
    /// Coloured human-readable output.
    #[default]
    Text,
    /// Pretty-printed JSON on stdout.
    Json,
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    #[test]
    fn cli_definition_is_consistent() {
        Cli::command().debug_assert();
    }

    #[test]
    fn root_help_lists_every_command() {
        let names: Vec<String> =
            Cli::command().get_subcommands().map(|c| c.get_name().to_owned()).collect();
        assert_eq!(
            names,
            ["serve", "scan", "audit", "report", "claude", "tier2", "benchmark", "integrate"]
        );
    }

    #[test]
    fn serve_flags_match_the_typescript_command() {
        let mut cli = Cli::command();
        let serve = cli.find_subcommand_mut("serve").unwrap();
        let flag = |long: &str| {
            let arg = serve.get_arguments().find(|a| a.get_long() == Some(long));
            let arg = arg.unwrap_or_else(|| panic!("serve has no --{long}"));
            let default =
                arg.get_default_values().first().map(|v| v.to_string_lossy().into_owned());
            (arg.get_short(), default, arg.is_hide_set())
        };
        assert_eq!(flag("port"), (Some('p'), Some("8340".into()), false));
        assert_eq!(flag("upstream"), (Some('u'), Some("https://api.anthropic.com".into()), false));
        assert_eq!(flag("host"), (Some('H'), Some("127.0.0.1".into()), false));
        assert_eq!(flag("policy"), (None, None, false));
        assert_eq!(flag("log-level"), (None, Some("info".into()), false));
        assert_eq!(flag("db"), (None, Some("./palisade.db".into()), false));
        assert_eq!(flag("timeout"), (None, Some("300".into()), false));
        assert_eq!(flag("dashboard").0, None);
        assert!(!flag("dashboard").2);
    }

    #[test]
    fn subcommand_flags_parse_as_in_typescript() {
        let parse = |args: &[&str]| {
            Cli::try_parse_from(std::iter::once("palisade").chain(args.iter().copied()))
        };
        assert!(parse(&["scan", "dir", "--policy", "p.yaml", "--format", "json"]).is_ok());
        assert!(parse(&["audit", "--since", "7d", "--format", "json", "--db", "x.db"]).is_ok());
        assert!(parse(&["report", "--since", "30m", "--output", "r.json", "--db", "x.db"]).is_ok());
        assert!(
            parse(&["claude", "--policy", "p.yaml", "--claude-path", "c", "--resume", "-p", "hi"])
                .is_ok()
        );
        assert!(parse(&["tier2", "install", "--force", "--models-dir", "m"]).is_ok());
        assert!(parse(&["benchmark", "--corpora", "C1", "--emit-env", "--soak", "60"]).is_ok());
        assert!(parse(&["benchmark", "fetch-corpora"]).is_ok());
        assert!(parse(&["integrate", "crewai"]).is_ok());
        assert!(parse(&["integrate", "openclaw", "--write"]).is_ok());
        assert!(parse(&["scan"]).is_err(), "scan requires <dir>");
        assert!(parse(&[]).is_err(), "a command is required");
    }
}
