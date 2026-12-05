//! `palisade report`: a security report from the event log (TS
//! `src/cli/commands/report.ts`).

use std::io::{self, Write};
use std::path::PathBuf;
use std::process::ExitCode;

use anstyle::{AnsiColor, Style};
use anyhow::Context;
use jiff::Timestamp;
use palisade_core::{EventQueryFilters, EventStats, VerdictAction};
use serde::Serialize;

use super::OutputFormat;
use super::audit::parse_duration;
use super::output::{paint, print_banner, to_fixed};
use crate::config::{LogLevel, init_tracing};
use crate::store::{EventRow, Store, to_iso_string, to_js_json};

/// Flags of `palisade report`.
#[derive(Debug, clap::Args)]
pub struct Args {
    /// Time range
    #[arg(long, value_name = "duration", default_value = "7d")]
    pub since: String,

    /// Output format (text|json)
    #[arg(long, value_name = "format", value_enum, default_value_t, hide_possible_values = true)]
    pub format: OutputFormat,

    /// Write report to file
    #[arg(long, value_name = "path")]
    pub output: Option<PathBuf>,

    /// Path to SQLite database
    #[arg(long, value_name = "path", default_value = "./palisade.db")]
    pub db: PathBuf,
}

/// Events listed in a report (JSON), of which the text form shows the first ten.
const RECENT_EVENTS: u32 = 50;

/// The `--format json` report.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Report<'a> {
    generated: String,
    period: Period,
    summary: &'a EventStats,
    recent_events: &'a [EventRow],
}

#[derive(Serialize)]
struct Period {
    since: String,
    until: String,
}

/// Run `palisade report`.
pub fn run(args: Args) -> anyhow::Result<ExitCode> {
    init_tracing(LogLevel::from_env());
    let since = parse_duration(&args.since, Timestamp::now())?;
    let store = Store::open(&args.db)?;
    let stats = store.stats(since)?;
    let filters =
        EventQueryFilters { since: Some(since), limit: Some(RECENT_EVENTS), ..Default::default() };
    let events = store.query_events(&filters)?;

    match args.format {
        OutputFormat::Json => {
            let now = to_iso_string(Timestamp::now());
            let report = Report {
                generated: now.clone(),
                period: Period { since: to_iso_string(since), until: now },
                summary: &stats,
                recent_events: &events,
            };
            let json = serde_json::to_string_pretty(&to_js_json(&report)?)?;
            match &args.output {
                // Only the JSON form is ever written to a file; text always goes to stdout.
                Some(path) => {
                    std::fs::write(path, &json)
                        .with_context(|| format!("Failed to write report to {}", path.display()))?;
                    let written = format!("Report written to {}", path.display());
                    writeln!(anstream::stdout(), "{}", paint(GREEN, written))?;
                }
                None => writeln!(io::stdout(), "{json}")?,
            }
        }
        OutputFormat::Text => print_report(&mut anstream::stdout(), since, &stats, &events)?,
    }
    Ok(ExitCode::SUCCESS)
}

const BOLD: Style = Style::new().bold();
const GRAY: Style = AnsiColor::BrightBlack.on_default();
const GREEN: Style = AnsiColor::Green.on_default();
const YELLOW: Style = AnsiColor::Yellow.on_default();
const RED: Style = AnsiColor::Red.on_default();

/// The text report: banner, totals, top patterns and the ten most recent events.
fn print_report(
    out: &mut impl Write,
    since: Timestamp,
    stats: &EventStats,
    events: &[EventRow],
) -> io::Result<()> {
    print_banner(out)?;
    writeln!(out, "{}", paint(BOLD, "  Security Report"))?;
    writeln!(out, "{}", paint(GRAY, format!("  Period: {} to now\n", to_iso_string(since))))?;
    writeln!(out, "  Total requests:  {}", paint(BOLD, stats.total_requests))?;
    writeln!(out, "  Blocked:         {}", paint(RED.bold(), stats.blocked_count))?;
    writeln!(out, "  Warned:          {}", paint(YELLOW.bold(), stats.warned_count))?;
    writeln!(out, "  Allowed:         {}", paint(GREEN.bold(), stats.allowed_count))?;

    if !stats.top_patterns.is_empty() {
        writeln!(out, "{}", paint(BOLD, "\n  Top Triggered Patterns:\n"))?;
        for p in stats.top_patterns.iter().take(10) {
            writeln!(out, "    {:>5}x  {}", p.count, p.pattern_id)?;
        }
    }

    if !events.is_empty() {
        writeln!(out, "{}", paint(BOLD, format!("\n  Recent Events ({}):\n", events.len())))?;
        for event in events.iter().take(10) {
            let event = &event.record;
            let color = match event.action_taken {
                VerdictAction::Block => RED,
                VerdictAction::Warn => YELLOW,
                VerdictAction::Allow => GREEN,
            };
            let action = format!("{:<5}", event.action_taken.as_str().to_uppercase());
            writeln!(
                out,
                "    {}  {}  score={}  {}",
                paint(GRAY, &event.timestamp),
                paint(color, action),
                to_fixed(event.threat_score, 2),
                event.event_type
            )?;
        }
    }
    writeln!(out)
}
