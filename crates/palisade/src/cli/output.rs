//! Terminal output shared by the commands (TS `src/cli/output.ts`).
//!
//! Every function writes styled text to `out`. Pass `&mut anstream::stdout()`, which strips the
//! styling when stdout is not a terminal or `NO_COLOR` is set, as chalk did.

use std::fmt::Display;
use std::io::{self, Write};
use std::path::Path;

use anstyle::{AnsiColor, Style};
use palisade_core::{DetectionResult, EventStats, VerdictAction};

const VERSION: &str = concat!("v", env!("CARGO_PKG_VERSION"));

const BOLD: Style = Style::new().bold();
const GRAY: Style = AnsiColor::BrightBlack.on_default();
const WHITE: Style = AnsiColor::White.on_default();
const GREEN: Style = AnsiColor::Green.on_default();
const YELLOW: Style = AnsiColor::Yellow.on_default();
const RED: Style = AnsiColor::Red.on_default();
const BOLD_CYAN: Style = AnsiColor::Cyan.on_default().bold();
const BOLD_GREEN: Style = AnsiColor::Green.on_default().bold();
const BOLD_YELLOW: Style = AnsiColor::Yellow.on_default().bold();
const BOLD_RED: Style = AnsiColor::Red.on_default().bold();

/// `text` wrapped in `style` and a reset.
pub fn paint(style: Style, text: impl Display) -> String {
    format!("{style}{text}{style:#}")
}

/// JavaScript's `Number.prototype.toFixed`. Rust's `{:.N}` agrees except on exact binary ties
/// (`1.25` to one digit), which JS rounds away from zero and Rust rounds to even, and on `-0`,
/// which JS prints unsigned. Use it wherever TS used `toFixed`.
pub fn to_fixed(value: f64, digits: usize) -> String {
    let value = if value == 0.0 { 0.0 } else { value };
    let exp = i32::try_from(digits).unwrap_or(i32::MAX);
    // `value * 10^digits` is exactly `k + 0.5` iff `|value| * 2^(digits + 1)` is an odd integer.
    let scaled = value.abs() * 2f64.powi(exp.saturating_add(1));
    if scaled.fract() == 0.0 && scaled % 2.0 == 1.0 && scaled < 2f64.powi(53) {
        // Exact here: k + 0.5 is representable, so the product does not round.
        let n = (value.abs() * 10f64.powi(exp)).ceil() as u64;
        let unit = 10u64.pow(exp.unsigned_abs());
        let sign = if value < 0.0 { "-" } else { "" };
        return match digits {
            0 => format!("{sign}{n}"),
            _ => format!("{sign}{}.{:0digits$}", n / unit, n % unit),
        };
    }
    format!("{value:.digits$}")
}

/// `s` with control characters escaped (`\u{1b}`, `\n`), so scanned content cannot drive the
/// terminal (OSC 52 clipboard writes, cursor moves that erase a verdict line).
fn printable(s: &str) -> String {
    s.chars()
        .map(|c| if c.is_control() { c.escape_debug().to_string() } else { c.to_string() })
        .collect()
}

/// The Palisade banner.
pub fn print_banner(out: &mut impl Write) -> io::Result<()> {
    writeln!(out, "{}{}", paint(BOLD_CYAN, "\n  Palisade"), paint(GRAY, format!(" {VERSION}")))?;
    writeln!(out, "{}", paint(GRAY, "  Runtime prompt injection detection\n"))
}

/// The banner `palisade claude` prints once its private proxy is up on `port`.
pub fn print_claude_banner(out: &mut impl Write, port: u16) -> io::Result<()> {
    writeln!(
        out,
        "{}{}{}",
        paint(BOLD_CYAN, "\n  Palisade"),
        paint(GRAY, format!(" {VERSION}")),
        paint(GREEN, " — Security layer active")
    )?;
    let proxy = format!("  Proxy on http://127.0.0.1:{port} → https://api.anthropic.com\n");
    writeln!(out, "{}", paint(GRAY, proxy))
}

/// Where the proxy listens and forwards to.
pub fn print_startup(
    out: &mut impl Write,
    port: u16,
    host: &str,
    upstream: &str,
    policy_path: Option<&Path>,
    dashboard: bool,
) -> io::Result<()> {
    let url = format!("http://{host}:{port}");
    writeln!(out, "{}{}", paint(GREEN, "  Proxy listening on "), paint(BOLD, &url))?;
    writeln!(out, "{}{}", paint(GREEN, "  Upstream:          "), paint(BOLD, upstream))?;
    if let Some(policy) = policy_path {
        writeln!(
            out,
            "{}{}",
            paint(GREEN, "  Policy:            "),
            paint(BOLD, policy.display())
        )?;
    }
    if dashboard {
        let dashboard = format!("{url}/_palisade/");
        writeln!(out, "{}{}", paint(GREEN, "  Dashboard:         "), paint(BOLD, dashboard))?;
    }
    writeln!(out)
}

/// One warning line per entry, then a blank line if there were any.
pub fn print_feature_warnings(out: &mut impl Write, warnings: &[String]) -> io::Result<()> {
    for warning in warnings {
        writeln!(out, "{}{}", paint(YELLOW, "  WARNING: "), paint(YELLOW, warning))?;
    }
    if !warnings.is_empty() {
        writeln!(out)?;
    }
    Ok(())
}

/// A scanned file's verdict and matches; prints nothing when nothing matched.
pub fn print_scan_result(
    out: &mut impl Write,
    file: &str,
    result: &DetectionResult,
) -> io::Result<()> {
    if result.matches.is_empty() {
        return Ok(());
    }
    let icon = match result.action {
        VerdictAction::Block => paint(RED, "BLOCK"),
        VerdictAction::Warn => paint(YELLOW, " WARN"),
        VerdictAction::Allow => paint(GREEN, "ALLOW"),
    };
    writeln!(out, "  {icon}  {}", paint(BOLD, printable(file)))?;
    let summary = format!(
        "         Threat score: {} | {} match(es) | {}ms",
        to_fixed(result.threat_score.overall, 2),
        result.matches.len(),
        to_fixed(result.latency_ms, 1)
    );
    writeln!(out, "{}", paint(GRAY, summary))?;
    for m in &result.matches {
        let snippet = if m.matched_text.chars().count() > 60 {
            format!("{}...", m.matched_text.chars().take(57).collect::<String>())
        } else {
            m.matched_text.clone()
        };
        writeln!(
            out,
            "{}{}",
            paint(GRAY, format!("         - [{}] ", m.category)),
            paint(WHITE, printable(&snippet))
        )?;
    }
    writeln!(out)
}

/// Totals after a scan.
pub fn print_scan_summary(
    out: &mut impl Write,
    total_files: usize,
    total_matches: usize,
    blocked: usize,
    warned: usize,
) -> io::Result<()> {
    writeln!(out, "{}", paint(GRAY, "  ───────────────────────────────────"))?;
    writeln!(out, "  Files scanned: {}", paint(BOLD, total_files))?;
    writeln!(out, "  Total matches: {}", paint(BOLD, total_matches))?;
    if blocked > 0 {
        writeln!(out, "  Blocked:       {}", paint(BOLD_RED, blocked))?;
    }
    if warned > 0 {
        writeln!(out, "  Warned:        {}", paint(BOLD_YELLOW, warned))?;
    }
    if blocked == 0 && warned == 0 {
        writeln!(out, "{}", paint(GREEN, "  No threats detected."))?;
    }
    writeln!(out)
}

/// The `palisade audit` summary.
pub fn print_audit_stats(out: &mut impl Write, stats: &EventStats) -> io::Result<()> {
    writeln!(out, "{}", paint(BOLD, "\n  Audit Summary\n"))?;
    writeln!(out, "  Total requests: {}", paint(BOLD, stats.total_requests))?;
    writeln!(out, "  Blocked:        {}", paint(BOLD_RED, stats.blocked_count))?;
    writeln!(out, "  Warned:         {}", paint(BOLD_YELLOW, stats.warned_count))?;
    writeln!(out, "  Allowed:        {}", paint(BOLD_GREEN, stats.allowed_count))?;
    if !stats.top_patterns.is_empty() {
        writeln!(out, "{}", paint(BOLD, "\n  Top Patterns:\n"))?;
        for p in &stats.top_patterns {
            writeln!(out, "    {}x  {}", paint(GRAY, format!("{:>5}", p.count)), p.pattern_id)?;
        }
    }
    writeln!(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use palisade_core::{PatternCategory, PatternCount, PatternMatch, ThreatScore};

    fn plain(write: impl FnOnce(&mut Vec<u8>) -> io::Result<()>) -> String {
        let mut buf = Vec::new();
        write(&mut buf).unwrap();
        anstream::adapter::strip_str(&String::from_utf8(buf).unwrap()).to_string()
    }

    fn result(action: VerdictAction, matched: &[&str]) -> DetectionResult {
        DetectionResult {
            action,
            threat_score: ThreatScore {
                overall: 0.955,
                category_scores: Default::default(),
                match_count: matched.len(),
            },
            matches: matched
                .iter()
                .map(|text| PatternMatch {
                    pattern_id: "override:ignore-previous".into(),
                    description: "d".into(),
                    tier: 1,
                    category: PatternCategory::OverridePhrase,
                    confidence: 0.95,
                    weight: 1.0,
                    matched_text: (*text).into(),
                    offset: 0,
                    length: text.len(),
                })
                .collect(),
            tiers_executed: vec![1],
            latency_ms: 1.25,
            timestamp: String::new(),
            request_id: String::new(),
            tier1_score: None,
            tier2: None,
            tier3: None,
            fusion: None,
        }
    }

    #[test]
    fn to_fixed_rounds_exact_ties_away_from_zero_like_javascript() {
        // Expected values are what `Number.prototype.toFixed` returns in Node.
        assert_eq!(to_fixed(1.25, 1), "1.3");
        assert_eq!(to_fixed(-1.25, 1), "-1.3");
        assert_eq!(to_fixed(0.125, 2), "0.13");
        assert_eq!(to_fixed(2.5, 0), "3");
        assert_eq!(to_fixed(0.03125, 4), "0.0313");
        assert_eq!(to_fixed(1.24, 1), "1.2");
        assert_eq!(to_fixed(1.005, 2), "1.00");
        assert_eq!(to_fixed(0.8999999999999999, 4), "0.9000");
        assert_eq!(to_fixed(-0.0, 2), "0.00");
        assert_eq!(to_fixed(-0.001, 2), "-0.00");
        assert_eq!(to_fixed(1.0, 4), "1.0000");
    }

    #[test]
    fn banner_and_startup_lines() {
        assert_eq!(
            plain(print_banner),
            "\n  Palisade v0.1.0\n  Runtime prompt injection detection\n\n"
        );
        assert_eq!(
            plain(|o| print_startup(
                o,
                8340,
                "127.0.0.1",
                "https://api.anthropic.com",
                Some(Path::new("p.yaml")),
                true
            )),
            "  Proxy listening on http://127.0.0.1:8340\n  Upstream:          https://api.anthropic.com\n  Policy:            p.yaml\n  Dashboard:         http://127.0.0.1:8340/_palisade/\n\n"
        );
        assert_eq!(
            plain(|o| print_claude_banner(o, 5000)),
            "\n  Palisade v0.1.0 — Security layer active\n  Proxy on http://127.0.0.1:5000 → https://api.anthropic.com\n\n"
        );
    }

    #[test]
    fn scan_result_truncates_long_matches_and_skips_clean_files() {
        assert_eq!(
            plain(|o| print_scan_result(o, "f.txt", &result(VerdictAction::Allow, &[]))),
            ""
        );
        let long = "x".repeat(61);
        assert_eq!(
            plain(|o| print_scan_result(
                o,
                "f.txt",
                &result(VerdictAction::Warn, &["ignore previous", &long])
            )),
            format!(
                "   WARN  f.txt\n         Threat score: 0.95 | 2 match(es) | 1.3ms\n         - [override_phrase] ignore previous\n         - [override_phrase] {}...\n\n",
                "x".repeat(57)
            )
        );
    }

    #[test]
    fn scan_result_escapes_terminal_control_sequences_from_scanned_content() {
        let mut buf = Vec::new();
        let at_limit = format!("{}\u{7}", "a".repeat(59));
        print_scan_result(
            &mut buf,
            "evil\u{1b}[2K.txt",
            &result(VerdictAction::Block, &["https://\u{1b}]52;c;eA==\u{7}?data=", &at_limit]),
        )
        .unwrap();
        let raw = String::from_utf8(buf).unwrap();
        assert!(!raw.contains('\u{7}'), "{raw:?}");
        assert!(!raw.contains("\u{1b}]52"), "{raw:?}");
        assert!(!raw.contains("\u{1b}[2K"), "{raw:?}");
        assert!(raw.contains(r"https://\u{1b}]52;c;eA==\u{7}?data="), "{raw:?}");
        assert!(raw.contains(r"evil\u{1b}[2K.txt"), "{raw:?}");
        // Truncation counts the scanned characters, not the escaped ones.
        assert!(raw.contains(&format!(r"{}\u{{7}}", "a".repeat(59))), "{raw:?}");
    }

    #[test]
    fn scan_summary_reports_threats_or_their_absence() {
        assert!(plain(|o| print_scan_summary(o, 3, 0, 0, 0)).contains("  No threats detected.\n"));
        let threats = plain(|o| print_scan_summary(o, 3, 4, 1, 2));
        assert!(threats.contains("  Blocked:       1\n  Warned:        2\n"), "{threats}");
        assert!(!threats.contains("No threats"));
    }

    #[test]
    fn audit_stats_pad_counts_to_five_columns() {
        let stats = EventStats {
            total_requests: 10,
            blocked_count: 2,
            warned_count: 1,
            allowed_count: 7,
            top_patterns: vec![PatternCount {
                pattern_id: "role-marker:system-colon".into(),
                count: 42,
            }],
            threat_score_distribution: vec![],
        };
        assert_eq!(
            plain(|o| print_audit_stats(o, &stats)),
            "\n  Audit Summary\n\n  Total requests: 10\n  Blocked:        2\n  Warned:         1\n  Allowed:        7\n\n  Top Patterns:\n\n       42x  role-marker:system-colon\n\n"
        );
    }

    #[test]
    fn feature_warnings_end_with_a_blank_line_only_when_present() {
        assert_eq!(plain(|o| print_feature_warnings(o, &[])), "");
        assert_eq!(plain(|o| print_feature_warnings(o, &["x".into()])), "  WARNING: x\n\n");
    }
}
