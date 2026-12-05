//! The `palisade` entry point: command list, `serve` flags and commander's exit codes.

use std::process::{Command, Output};

fn palisade(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_palisade")).args(args).env("NO_COLOR", "1").output().unwrap()
}

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

#[test]
fn help_lists_every_command_and_exits_0() {
    let output = palisade(&["--help"]);
    assert_eq!(output.status.code(), Some(0));
    let help = stdout(&output);
    for command in ["serve", "scan", "audit", "report", "claude", "tier2", "benchmark", "integrate"]
    {
        assert!(help.lines().any(|l| l.trim_start().starts_with(command)), "{command}:\n{help}");
    }
}

#[test]
fn serve_help_shows_the_typescript_flags_and_defaults() {
    let output = palisade(&["serve", "--help"]);
    assert_eq!(output.status.code(), Some(0));
    let help = stdout(&output);
    for expected in [
        "-p, --port <number>",
        "[default: 8340]",
        "-u, --upstream <url>",
        "[default: https://api.anthropic.com]",
        "-H, --host <host>",
        "[default: 127.0.0.1]",
        "--policy <path>",
        "--log-level <level>",
        "[default: info]",
        "--db <path>",
        "[default: ./palisade.db]",
        "--timeout <seconds>",
        "[default: 300]",
        "--dashboard",
    ] {
        assert!(help.contains(expected), "missing {expected:?} in:\n{help}");
    }
}

#[test]
fn usage_errors_exit_1_like_commander() {
    assert_eq!(palisade(&["--bogus"]).status.code(), Some(1));
    assert_eq!(palisade(&["serve", "--port", "0"]).status.code(), Some(1));
    assert_eq!(palisade(&[]).status.code(), Some(1));
}

#[test]
fn version_prints_the_package_version_and_exits_0() {
    let output = palisade(&["--version"]);
    assert_eq!(output.status.code(), Some(0));
    assert!(stdout(&output).contains(env!("CARGO_PKG_VERSION")));
}
