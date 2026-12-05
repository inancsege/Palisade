//! `palisade audit`: summarise the event log (TS `src/cli/commands/audit.ts`).

use std::io::Write;
use std::path::PathBuf;
use std::process::ExitCode;

use jiff::Timestamp;

use super::OutputFormat;
use super::output::{print_audit_stats, print_banner};
use crate::config::{LogLevel, init_tracing};
use crate::store::{Store, to_js_json};

/// Flags of `palisade audit`.
#[derive(Debug, clap::Args)]
pub struct Args {
    /// Time range (e.g., 24h, 7d)
    #[arg(long, value_name = "duration", default_value = "24h")]
    pub since: String,

    /// Output format (text|json)
    #[arg(long, value_name = "format", value_enum, default_value_t, hide_possible_values = true)]
    pub format: OutputFormat,

    /// Path to SQLite database
    #[arg(long, value_name = "path", default_value = "./palisade.db")]
    pub db: PathBuf,
}

/// Run `palisade audit`.
pub fn run(args: Args) -> anyhow::Result<ExitCode> {
    init_tracing(LogLevel::from_env());
    let since = parse_duration(&args.since, Timestamp::now())?;
    let stats = Store::open(&args.db)?.stats(since)?;
    match args.format {
        OutputFormat::Json => {
            writeln!(std::io::stdout(), "{}", serde_json::to_string_pretty(&to_js_json(&stats)?)?)?
        }
        OutputFormat::Text => {
            let mut out = anstream::stdout();
            print_banner(&mut out)?;
            print_audit_stats(&mut out, &stats)?;
        }
    }
    Ok(ExitCode::SUCCESS)
}

/// The instant `duration` before `now`. A duration is a whole number of minutes, hours, days
/// or weeks: `30m`, `24h`, `7d`, `1w` (TS `parseDuration`, regex `^(\d+)(h|d|m|w)$`).
pub fn parse_duration(duration: &str, now: Timestamp) -> anyhow::Result<Timestamp> {
    let invalid =
        || anyhow::anyhow!("Invalid duration: {duration}. Use format like 24h, 7d, 30m, 1w");
    let mut chars = duration.chars();
    let unit_ms: i64 = match chars.next_back() {
        Some('m') => 60 * 1000,
        Some('h') => 60 * 60 * 1000,
        Some('d') => 24 * 60 * 60 * 1000,
        Some('w') => 7 * 24 * 60 * 60 * 1000,
        _ => return Err(invalid()),
    };
    let digits = chars.as_str();
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return Err(invalid());
    }
    // An instant before year -9999 is out of range. TS only failed (an invalid Date) beyond
    // ±8.64e15 ms; no event log reaches back that far either way.
    digits
        .parse::<i64>()
        .ok()
        .and_then(|value| value.checked_mul(unit_ms))
        .and_then(|ms| now.as_millisecond().checked_sub(ms))
        .and_then(|ms| Timestamp::from_millisecond(ms).ok())
        .ok_or_else(invalid)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_duration_subtracts_whole_units_from_now() {
        let now: Timestamp = "2026-12-05T10:00:00.123Z".parse().unwrap();
        let since = |d: &str| parse_duration(d, now).unwrap().to_string();
        assert_eq!(since("30m"), "2026-12-05T09:30:00.123Z");
        assert_eq!(since("24h"), "2026-12-04T10:00:00.123Z");
        assert_eq!(since("7d"), "2026-11-28T10:00:00.123Z");
        assert_eq!(since("1w"), "2026-11-28T10:00:00.123Z");
        assert_eq!(since("0h"), "2026-12-05T10:00:00.123Z");
        assert_eq!(since("007d"), "2026-11-28T10:00:00.123Z");
    }

    #[test]
    fn parse_duration_rejects_what_the_typescript_regex_rejected() {
        let now = Timestamp::UNIX_EPOCH;
        for bad in ["", "h", "24", "24H", "1.5h", "+5h", "-5h", " 5h", "5h ", "5h\n", "5s", "５h"]
        {
            let err = parse_duration(bad, now).unwrap_err().to_string();
            assert_eq!(err, format!("Invalid duration: {bad}. Use format like 24h, 7d, 30m, 1w"));
        }
        // Valid syntax, but before the earliest representable instant.
        assert!(parse_duration("99999999999999999999d", now).is_err());
        assert!(parse_duration("9999999d", now).is_err());
    }
}
