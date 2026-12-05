//! The `palisade` command.

use std::process::ExitCode;

use clap::Parser;
use palisade::cli::{
    Cli, Command, audit, benchmark, claude, integrate, report, scan, serve, tier2,
};

fn main() -> ExitCode {
    let cli = match Cli::try_parse() {
        Ok(cli) => cli,
        Err(err) => {
            // Help and version exit 0; usage errors exit 1, as commander did (clap uses 2).
            let _ = err.print();
            return if err.use_stderr() { ExitCode::FAILURE } else { ExitCode::SUCCESS };
        }
    };

    let result = match cli.command {
        Command::Serve(args) => serve::run(args),
        Command::Scan(args) => scan::run(args),
        Command::Audit(args) => audit::run(args),
        Command::Report(args) => report::run(args),
        Command::Claude(args) => claude::run(args),
        Command::Tier2(args) => tier2::run(args),
        Command::Benchmark(args) => benchmark::run(args),
        Command::Integrate(args) => integrate::run(args),
    };

    result.unwrap_or_else(|err| {
        anstream::eprintln!("Error: {err:#}");
        ExitCode::FAILURE
    })
}
