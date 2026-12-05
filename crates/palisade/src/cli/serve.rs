//! `palisade serve`: run the proxy until Ctrl-C or SIGTERM (TS `src/cli/commands/serve.ts`).

use std::process::ExitCode;

use palisade_core::{DetectionError, default_policy, load_policy};

use super::output::{paint, print_banner, print_startup};
use crate::config::{ProxyConfig, init_tracing};
use crate::proxy::server;

/// Flags of `palisade serve`.
#[derive(Debug, clap::Args)]
pub struct Args {
    /// Proxy settings.
    #[command(flatten)]
    pub config: ProxyConfig,
}

/// A startup failure with a tailored, operator-facing remediation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StartupError {
    /// Machine-readable error type.
    pub kind: &'static str,
    /// One-line remediation.
    pub message: &'static str,
}

/// The tailored remediation for a startup error that has one (TS `mapStartupError`): today only
/// `tier2_model_missing`, raised before any socket opens when Tier 2 is enabled without its
/// model. Anything else returns `None` and is logged as it is.
pub fn map_startup_error(err: &(dyn std::error::Error + 'static)) -> Option<StartupError> {
    let mut source = Some(err);
    while let Some(err) = source {
        if err.downcast_ref::<DetectionError>().is_some_and(|e| e.code() == "tier2_model_missing") {
            return Some(StartupError {
                kind: "tier2_model_missing",
                message: "Tier 2 is enabled but no model is installed. Run: palisade tier2 install",
            });
        }
        source = err.source();
    }
    None
}

/// Run `palisade serve`.
pub fn run(args: Args) -> anyhow::Result<ExitCode> {
    let config = args.config;
    print_banner(&mut anstream::stdout())?;
    init_tracing(config.log_level);

    let policy = match &config.policy_path {
        None => default_policy(),
        Some(path) => match load_policy(path) {
            Ok(policy) => {
                tracing::info!(path = %path.display(), "Policy loaded");
                policy
            }
            Err(err) => {
                tracing::error!(err = %err, "Failed to load policy file");
                return Ok(ExitCode::FAILURE);
            }
        },
    };

    tokio::runtime::Runtime::new()?.block_on(async move {
        let proxy = match server::start(config.clone(), policy).await {
            Ok(proxy) => proxy,
            Err(err) => {
                match map_startup_error(&err) {
                    Some(mapped) => {
                        let red = anstyle::AnsiColor::Red.on_default();
                        let bold = anstyle::Style::new().bold();
                        let yellow = anstyle::AnsiColor::Yellow.on_default();
                        anstream::eprintln!(
                            "{}{}",
                            paint(red, "\n  Failed to start proxy: "),
                            paint(bold, mapped.kind)
                        );
                        anstream::eprintln!("{}", paint(yellow, format!("  {}\n", mapped.message)));
                    }
                    None => tracing::error!(err = %err, "Failed to start proxy"),
                }
                return Ok(ExitCode::FAILURE);
            }
        };
        print_startup(
            &mut anstream::stdout(),
            proxy.local_addr().port(),
            &config.host,
            &config.upstream,
            config.policy_path.as_deref(),
            config.dashboard,
        )?;

        shutdown_signal().await;
        tracing::info!("Shutting down...");
        proxy.stop().await;
        Ok(ExitCode::SUCCESS)
    })
}

/// Ctrl-C, or SIGTERM on Unix.
async fn shutdown_signal() {
    let ctrl_c = async {
        if let Err(err) = tokio::signal::ctrl_c().await {
            tracing::error!(err = %err, "Failed to listen for Ctrl-C");
            std::future::pending::<()>().await;
        }
    };
    #[cfg(unix)]
    {
        let terminate = async {
            match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
                Ok(mut signal) => {
                    signal.recv().await;
                }
                Err(err) => {
                    tracing::error!(err = %err, "Failed to listen for SIGTERM");
                    std::future::pending::<()>().await;
                }
            }
        };
        tokio::select! {
            () = ctrl_c => {}
            () = terminate => {}
        }
    }
    #[cfg(not(unix))]
    ctrl_c.await;
}

#[cfg(test)]
mod tests {
    // Ported from: test/unit/cli/serve-fastfail.test.ts (the `serve mapStartupError() mapping`
    // describe; the Tier2Engine half lives with Tier 2's tests).
    use super::*;
    use palisade_core::DatabaseError;

    #[test]
    fn maps_a_tier2_model_missing_error_to_error_type_and_a_palisade_tier2_install_remediation() {
        let err = DetectionError::with_code(
            "Tier 2 is enabled but no model is installed. Run: palisade tier2 install",
            "tier2_model_missing",
        );
        let mapped = map_startup_error(&err).unwrap();
        assert_eq!(mapped.kind, "tier2_model_missing");
        assert!(mapped.message.contains("palisade tier2 install"));
        // Also when it is wrapped, as `server::start` returns it.
        let wrapped = server::StartError::from(err);
        assert_eq!(map_startup_error(&wrapped), Some(mapped));
    }

    #[test]
    fn returns_null_for_a_generic_error() {
        assert_eq!(map_startup_error(&std::io::Error::other("something else")), None);
        assert_eq!(map_startup_error(&DetectionError::new("generic detection failure")), None);
        assert_eq!(map_startup_error(&DatabaseError::new("db")), None);
    }
}
