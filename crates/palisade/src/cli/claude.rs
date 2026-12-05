//! `palisade claude`: launch Claude Code behind a private proxy (TS
//! `src/cli/commands/claude.ts`). The proxy listens on a free local port and Claude Code reaches
//! Anthropic through it via `ANTHROPIC_BASE_URL`.

use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use anstyle::AnsiColor;
use palisade_core::{default_policy, load_policy};

use super::output::{paint, print_claude_banner};
use crate::config::{LogLevel, ProxyConfig, init_tracing};
use crate::proxy::server;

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

const RED: anstyle::Style = AnsiColor::Red.on_default();
const GRAY: anstyle::Style = AnsiColor::BrightBlack.on_default();

/// Run `palisade claude`; exits with Claude Code's exit code.
pub fn run(args: Args) -> anyhow::Result<ExitCode> {
    init_tracing(args.log_level);
    let Some(claude) = find_claude(args.claude_path.as_deref()) else {
        anstream::eprintln!("{}", paint(RED, "\n  Claude Code CLI not found."));
        anstream::eprintln!("{}", paint(GRAY, "  Install it from https://claude.ai/download"));
        anstream::eprintln!(
            "{}",
            paint(GRAY, "  Or specify the path: palisade claude --claude-path /path/to/claude\n")
        );
        return Ok(ExitCode::FAILURE);
    };

    let policy = match &args.policy {
        None => default_policy(),
        Some(path) => match load_policy(path) {
            Ok(policy) => {
                tracing::info!(path = %path.display(), "Policy loaded");
                policy
            }
            Err(err) => {
                anstream::eprintln!("{}", paint(RED, format!("  Failed to load policy: {err}")));
                return Ok(ExitCode::FAILURE);
            }
        },
    };

    let config = ProxyConfig {
        // Port 0: the OS picks a free port, without the TS probe-then-bind race.
        port: 0,
        upstream: "https://api.anthropic.com".into(),
        host: "127.0.0.1".into(),
        policy_path: args.policy.clone(),
        log_level: args.log_level,
        db_path: args.db.clone(),
        max_body_size: 10 * 1024 * 1024,
        timeout: Duration::from_secs(300),
        dashboard: false,
    };

    tokio::runtime::Runtime::new()?.block_on(async move {
        let proxy = match server::start(config, policy).await {
            Ok(proxy) => proxy,
            Err(err) => {
                anstream::eprintln!(
                    "{}",
                    paint(RED, format!("  Failed to start Palisade proxy: {err}"))
                );
                return Ok(ExitCode::FAILURE);
            }
        };
        let port = proxy.local_addr().port();
        print_claude_banner(&mut anstream::stdout(), port)?;

        let spawned = tokio::process::Command::new(&claude)
            .args(&args.claude_args)
            .env("ANTHROPIC_BASE_URL", format!("http://127.0.0.1:{port}"))
            .spawn();
        let code = match spawned {
            Ok(child) => wait_for(child).await,
            Err(err) => {
                anstream::eprintln!(
                    "{}",
                    paint(RED, format!("\n  Failed to launch Claude: {err}"))
                );
                1
            }
        };
        proxy.stop().await;
        Ok(ExitCode::from(u8::try_from(code).unwrap_or(1)))
    })
}

/// Wait for Claude Code to exit and return its exit code. Ctrl-C reaches it directly from the
/// terminal, so Palisade keeps running (and proxying) until it exits; SIGTERM is passed on as a
/// kill.
async fn wait_for(mut child: tokio::process::Child) -> i32 {
    loop {
        tokio::select! {
            status = child.wait() => {
                return match status {
                    Ok(status) => status.code().unwrap_or(1),
                    Err(err) => {
                        anstream::eprintln!("{}", paint(RED, format!("\n  Failed to wait for Claude: {err}")));
                        1
                    }
                };
            }
            _ = tokio::signal::ctrl_c() => {}
            () = terminate() => {
                let _ = child.start_kill();
            }
        }
    }
}

#[cfg(unix)]
async fn terminate() {
    match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
        Ok(mut signal) => {
            signal.recv().await;
        }
        Err(_) => std::future::pending().await,
    }
}

#[cfg(not(unix))]
async fn terminate() {
    std::future::pending().await
}

/// `--claude-path`, else the first `claude` that `which` (`where` on Windows) finds. On Windows
/// a launchable match (`.exe`, `.cmd`, ...) is preferred over npm's extension-less shell script.
fn find_claude(custom: Option<&Path>) -> Option<PathBuf> {
    if let Some(path) = custom {
        return Some(path.to_owned());
    }
    let finder = if cfg!(windows) { "where" } else { "which" };
    let output = std::process::Command::new(finder).arg("claude").output().ok()?;
    let found = String::from_utf8_lossy(&output.stdout);
    let mut paths = found.lines().map(str::trim).filter(|l| !l.is_empty()).map(PathBuf::from);
    if cfg!(windows) {
        let paths: Vec<PathBuf> = paths.collect();
        let launchable = paths.iter().find(|p| {
            p.extension().is_some_and(|e| {
                ["exe", "cmd", "bat", "com"].iter().any(|x| e.eq_ignore_ascii_case(x))
            })
        });
        return launchable.or(paths.first()).cloned();
    }
    paths.next()
}
