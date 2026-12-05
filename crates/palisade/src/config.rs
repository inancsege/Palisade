//! Proxy configuration (TS `src/utils/config.ts`) and logging setup (TS `src/utils/logger.ts`).
//!
//! clap resolves every setting as CLI flag > `PALISADE_*` environment variable > default, with
//! the ranges the TS zod schema enforced. Unlike TS, `serve` honours the environment variables
//! for flags that have a default: commander filled the default in first, so TS never read them.

use std::io::IsTerminal;
use std::path::PathBuf;
use std::time::Duration;

use clap::{ArgAction, ValueEnum};

/// Settings for the proxy server, as `palisade serve` takes them.
#[derive(Debug, Clone, PartialEq, clap::Args)]
pub struct ProxyConfig {
    /// Port to listen on
    #[arg(
        short = 'p',
        long,
        value_name = "number",
        env = "PALISADE_PORT",
        default_value_t = 8340,
        value_parser = clap::value_parser!(u16).range(1..)
    )]
    pub port: u16,

    /// Upstream LLM API URL
    #[arg(
        short = 'u',
        long,
        value_name = "url",
        env = "PALISADE_UPSTREAM",
        default_value = "https://api.anthropic.com",
        value_parser = parse_upstream
    )]
    pub upstream: String,

    /// Host to bind to
    #[arg(
        short = 'H',
        long,
        value_name = "host",
        env = "PALISADE_HOST",
        default_value = "127.0.0.1"
    )]
    pub host: String,

    /// Path to policy.yaml file
    #[arg(long = "policy", value_name = "path", env = "PALISADE_POLICY")]
    pub policy_path: Option<PathBuf>,

    /// Log level (debug|info|warn|error)
    #[arg(
        long,
        value_name = "level",
        env = "PALISADE_LOG_LEVEL",
        default_value = "info",
        value_enum,
        hide_possible_values = true
    )]
    pub log_level: LogLevel,

    /// Path to SQLite database file
    #[arg(long = "db", value_name = "path", env = "PALISADE_DB", default_value = "./palisade.db")]
    pub db_path: PathBuf,

    /// Maximum request body size in bytes
    #[arg(
        long,
        value_name = "bytes",
        env = "PALISADE_MAX_BODY_SIZE",
        default_value_t = 10 * 1024 * 1024,
        value_parser = parse_max_body_size,
        hide = true
    )]
    pub max_body_size: usize,

    /// Upstream request timeout in seconds
    #[arg(
        long,
        value_name = "seconds",
        env = "PALISADE_TIMEOUT",
        default_value = "300",
        value_parser = parse_timeout
    )]
    pub timeout: Duration,

    /// Serve the read-only security dashboard at /_palisade/*
    #[arg(long, env = "PALISADE_DASHBOARD", action = ArgAction::SetTrue, value_parser = parse_dashboard)]
    pub dashboard: bool,
}

/// Log verbosity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum LogLevel {
    /// Request lifecycle detail.
    Debug,
    /// Normal operation.
    Info,
    /// Recoverable problems.
    Warn,
    /// Failures.
    Error,
}

impl LogLevel {
    /// The level name (`debug`, `info`, `warn`, `error`).
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Debug => "debug",
            Self::Info => "info",
            Self::Warn => "warn",
            Self::Error => "error",
        }
    }

    /// `PALISADE_LOG_LEVEL`, or `info` when it is unset or not a level. For commands without a
    /// `--log-level` flag (TS used this for its module-level logger).
    pub fn from_env() -> Self {
        std::env::var("PALISADE_LOG_LEVEL")
            .ok()
            .and_then(|level| Self::from_str(&level, false).ok())
            .unwrap_or(Self::Info)
    }
}

/// Install the global log subscriber. Logs go to stdout, as pino's did: JSON lines when
/// `NODE_ENV` is `production`, human-readable otherwise. Palisade's own events are filtered at
/// `level`; dependencies only report warnings and errors. Never log scanned text.
///
/// Each command calls this first. A second call is a no-op.
pub fn init_tracing(level: LogLevel) {
    let dependencies = if level == LogLevel::Error { "error" } else { "warn" };
    let filter = tracing_subscriber::EnvFilter::new(format!(
        "{dependencies},palisade={0},palisade_core={0}",
        level.as_str()
    ));
    let builder = tracing_subscriber::fmt().with_env_filter(filter).with_writer(std::io::stdout);
    // `try_init` fails only when a subscriber is already installed, which is fine.
    let _ = if std::env::var("NODE_ENV").as_deref() == Ok("production") {
        builder.json().flatten_event(true).try_init()
    } else {
        builder.with_ansi(std::io::stdout().is_terminal()).try_init()
    };
}

fn parse_upstream(value: &str) -> Result<String, String> {
    reqwest::Url::parse(value)
        .map(|_| value.to_owned())
        .map_err(|err| format!("invalid URL: {err}"))
}

fn parse_timeout(value: &str) -> Result<Duration, String> {
    match value.parse::<f64>() {
        Ok(seconds) if (1.0..=3600.0).contains(&seconds) => Ok(Duration::from_secs_f64(seconds)),
        _ => Err("must be a number of seconds from 1 to 3600".to_owned()),
    }
}

fn parse_max_body_size(value: &str) -> Result<usize, String> {
    match value.parse::<usize>() {
        Ok(bytes) if bytes >= 1024 => Ok(bytes),
        _ => Err("must be an integer of at least 1024".to_owned()),
    }
}

/// `--dashboard` sends `true`; `PALISADE_DASHBOARD` may be `1`, `true`, `0` or `false`.
fn parse_dashboard(value: &str) -> Result<bool, String> {
    match value {
        "1" | "true" => Ok(true),
        "0" | "false" => Ok(false),
        _ => Err("must be 1, true, 0 or false".to_owned()),
    }
}

#[cfg(test)]
mod tests {
    // Ported from: test/unit/proxy/timeout.test.ts (plus the other ProxyConfig rules).
    use super::*;
    use clap::Parser;
    use std::process::Command;

    #[derive(Parser)]
    struct Cli {
        #[command(flatten)]
        config: ProxyConfig,
    }

    fn parse(args: &[&str]) -> Result<ProxyConfig, clap::Error> {
        Cli::try_parse_from(std::iter::once("serve").chain(args.iter().copied())).map(|c| c.config)
    }

    const CHILD_MARKER: &str = "CONFIG_TEST_CHILD";

    /// Run `check` in a copy of this test binary whose only `PALISADE_*` variables are `vars`.
    /// `std::env::set_var` is unsafe in edition 2024 and unsafe code is forbidden, so the test
    /// re-runs itself (`test` is its own name) in a child process with that environment.
    fn with_env(test: &str, vars: &[(&str, &str)], check: impl FnOnce()) {
        if std::env::var_os(CHILD_MARKER).is_some() {
            return check();
        }
        let mut child = Command::new(std::env::current_exe().unwrap());
        child.args(["--exact", &format!("config::tests::{test}"), "--test-threads=1"]);
        for (key, _) in std::env::vars_os() {
            if key.to_string_lossy().to_ascii_uppercase().starts_with("PALISADE_") {
                child.env_remove(key);
            }
        }
        let output = child.envs(vars.iter().copied()).env(CHILD_MARKER, "1").output().unwrap();
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            output.status.success() && stdout.contains("1 passed"),
            "child run of {test} failed:\n{stdout}\n{}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    #[test]
    fn should_default_to_300_seconds() {
        with_env("should_default_to_300_seconds", &[], || {
            assert_eq!(parse(&[]).unwrap().timeout, Duration::from_secs(300));
        });
    }

    #[test]
    fn should_accept_cli_timeout_option() {
        assert_eq!(parse(&["--timeout", "60"]).unwrap().timeout, Duration::from_secs(60));
    }

    #[test]
    fn should_accept_palisade_timeout_env_var() {
        with_env("should_accept_palisade_timeout_env_var", &[("PALISADE_TIMEOUT", "120")], || {
            assert_eq!(parse(&[]).unwrap().timeout, Duration::from_secs(120));
        });
    }

    #[test]
    fn should_prioritize_cli_option_over_env_var() {
        with_env(
            "should_prioritize_cli_option_over_env_var",
            &[("PALISADE_TIMEOUT", "120")],
            || {
                assert_eq!(parse(&["--timeout", "60"]).unwrap().timeout, Duration::from_secs(60));
            },
        );
    }

    #[test]
    fn palisade_port_is_used_when_port_is_absent() {
        with_env("palisade_port_is_used_when_port_is_absent", &[("PALISADE_PORT", "9001")], || {
            assert_eq!(parse(&[]).unwrap().port, 9001);
        });
    }

    #[test]
    fn port_flag_overrides_palisade_port() {
        with_env("port_flag_overrides_palisade_port", &[("PALISADE_PORT", "9001")], || {
            assert_eq!(parse(&["--port", "9002"]).unwrap().port, 9002);
            assert_eq!(parse(&["-p", "9003"]).unwrap().port, 9003);
        });
    }

    #[test]
    fn defaults_match_the_typescript_schema() {
        with_env("defaults_match_the_typescript_schema", &[], || {
            assert_eq!(
                parse(&[]).unwrap(),
                ProxyConfig {
                    port: 8340,
                    upstream: "https://api.anthropic.com".into(),
                    host: "127.0.0.1".into(),
                    policy_path: None,
                    log_level: LogLevel::Info,
                    db_path: "./palisade.db".into(),
                    max_body_size: 10 * 1024 * 1024,
                    timeout: Duration::from_secs(300),
                    dashboard: false,
                }
            );
        });
    }

    #[test]
    fn every_palisade_env_var_is_honoured() {
        let vars = [
            ("PALISADE_PORT", "9100"),
            ("PALISADE_UPSTREAM", "https://api.openai.com"),
            ("PALISADE_HOST", "0.0.0.0"),
            ("PALISADE_POLICY", "policy.yaml"),
            ("PALISADE_LOG_LEVEL", "debug"),
            ("PALISADE_DB", ":memory:"),
            ("PALISADE_MAX_BODY_SIZE", "2048"),
            ("PALISADE_TIMEOUT", "1.5"),
            ("PALISADE_DASHBOARD", "1"),
        ];
        with_env("every_palisade_env_var_is_honoured", &vars, || {
            assert_eq!(
                parse(&[]).unwrap(),
                ProxyConfig {
                    port: 9100,
                    upstream: "https://api.openai.com".into(),
                    host: "0.0.0.0".into(),
                    policy_path: Some("policy.yaml".into()),
                    log_level: LogLevel::Debug,
                    db_path: ":memory:".into(),
                    max_body_size: 2048,
                    timeout: Duration::from_millis(1500),
                    dashboard: true,
                }
            );
        });
    }

    #[test]
    fn dashboard_env_true_enables_the_dashboard() {
        with_env(
            "dashboard_env_true_enables_the_dashboard",
            &[("PALISADE_DASHBOARD", "true")],
            || {
                assert!(parse(&[]).unwrap().dashboard);
            },
        );
    }

    #[test]
    fn dashboard_env_0_disables_the_dashboard() {
        with_env("dashboard_env_0_disables_the_dashboard", &[("PALISADE_DASHBOARD", "0")], || {
            assert!(!parse(&[]).unwrap().dashboard);
            assert!(parse(&["--dashboard"]).unwrap().dashboard);
        });
    }

    #[test]
    fn dashboard_env_rejects_other_values() {
        with_env("dashboard_env_rejects_other_values", &[("PALISADE_DASHBOARD", "yes")], || {
            assert!(parse(&[]).is_err());
        });
    }

    #[test]
    fn out_of_range_values_are_rejected() {
        for args in [
            ["--port", "0"],
            ["--port", "65536"],
            ["--timeout", "0.5"],
            ["--timeout", "3601"],
            ["--max-body-size", "1023"],
            ["--upstream", "not a url"],
            ["--log-level", "verbose"],
        ] {
            assert!(parse(&args).is_err(), "{args:?} should be rejected");
        }
    }

    #[test]
    fn short_flags_match_the_typescript_cli() {
        let config =
            parse(&["-p", "1234", "-u", "http://localhost:9999", "-H", "0.0.0.0", "--dashboard"])
                .unwrap();
        assert_eq!((config.port, config.host.as_str()), (1234, "0.0.0.0"));
        assert_eq!(config.upstream, "http://localhost:9999");
        assert!(config.dashboard);
    }
}
