//! `palisade audit` and `palisade report`, run as the built binary against seeded databases and
//! against the database the TypeScript version wrote.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use palisade::store::{NewEvent, Store};
use palisade_core::{EventType, PatternCategory, PatternMatch, VerdictAction};
use serde_json::Value;

fn command(args: &[&str]) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_palisade"));
    command.args(args).env("NO_COLOR", "1").env_remove("PALISADE_LOG_LEVEL");
    command
}

fn palisade(args: &[&str]) -> Output {
    command(args).output().unwrap()
}

/// Run a command that must succeed in `dir` with no `PALISADE_DB` set, and parse its JSON.
fn run_json_in(dir: &Path, args: &[&str]) -> Value {
    let output = command(args).current_dir(dir).env_remove("PALISADE_DB").output().unwrap();
    assert_eq!(output.status.code(), Some(0), "{args:?} failed: {}", stderr(&output));
    json(&stdout(&output))
}

fn stdout(output: &Output) -> String {
    String::from_utf8(output.stdout.clone()).unwrap()
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

/// Run a command that must succeed (TS: the action returned without `process.exit`).
fn run_ok(args: &[&str]) -> String {
    let output = palisade(args);
    assert_eq!(output.status.code(), Some(0), "{args:?} failed: {}", stderr(&output));
    stdout(&output)
}

fn json(text: &str) -> Value {
    serde_json::from_str(text).unwrap_or_else(|err| panic!("{err}: {text}"))
}

/// One seeded event: request id, action, threat score and an optional pattern hit.
type Seed<'a> = (&'a str, VerdictAction, f64, Option<&'a str>);

/// A database file seeded through the store, as the TS tests seeded through `EventLogger`.
fn seed_file_db(dir: &Path, events: &[Seed<'_>]) -> PathBuf {
    seed_db(dir.join("seeded.db"), events)
}

/// [`seed_file_db`] at `path`.
fn seed_db(path: PathBuf, events: &[Seed<'_>]) -> PathBuf {
    let store = Store::open(&path).unwrap();
    for &(request_id, action, threat_score, pattern_id) in events {
        let event_type = match action {
            VerdictAction::Block => EventType::RequestBlocked,
            VerdictAction::Warn => EventType::RequestWarned,
            VerdictAction::Allow => EventType::RequestScanned,
        };
        let matches = pattern_id.map(|pattern_id| {
            vec![PatternMatch {
                pattern_id: pattern_id.into(),
                description: "fixture".into(),
                tier: 1,
                category: PatternCategory::OverridePhrase,
                confidence: 0.9,
                weight: 1.0,
                matched_text: "x".into(),
                offset: 0,
                length: 1,
            }]
        });
        store
            .log_event(&NewEvent {
                matches,
                ..NewEvent::new(request_id, event_type, action, threat_score)
            })
            .unwrap();
    }
    path
}

fn arg(path: &Path) -> &str {
    path.to_str().unwrap()
}

mod audit {
    // Ported from: test/unit/cli/audit.test.ts

    use super::*;
    use VerdictAction::{Allow, Block, Warn};

    #[test]
    fn parse_duration_accepts_24h_via_since_24h() {
        let dir = tempfile::tempdir().unwrap();
        let db = seed_file_db(dir.path(), &[]);
        let parsed =
            json(&run_ok(&["audit", "--db", arg(&db), "--since", "24h", "--format", "json"]));
        assert_eq!(parsed["totalRequests"], 0);
        assert_eq!(parsed["blockedCount"], 0);
        assert_eq!(parsed["warnedCount"], 0);
        assert_eq!(parsed["allowedCount"], 0);
    }

    #[test]
    fn parse_duration_accepts_7d_30m_1w() {
        let dir = tempfile::tempdir().unwrap();
        let db = seed_file_db(dir.path(), &[]);
        for since in ["7d", "30m", "1w"] {
            let parsed =
                json(&run_ok(&["audit", "--db", arg(&db), "--since", since, "--format", "json"]));
            assert_eq!(parsed["totalRequests"], 0);
        }
    }

    #[test]
    fn throws_an_error_when_since_uses_an_invalid_format() {
        let output = palisade(&["audit", "--db", ":memory:", "--since", "forever"]);
        assert_eq!(output.status.code(), Some(1));
        assert!(stderr(&output).contains("Invalid duration"), "{}", stderr(&output));
    }

    #[test]
    fn returns_aggregated_stats_for_a_seeded_database_in_json_format() {
        let dir = tempfile::tempdir().unwrap();
        let db = seed_file_db(
            dir.path(),
            &[
                ("r-1", Block, 0.85, Some("override:ignore")),
                ("r-2", Block, 0.92, Some("override:ignore")),
                ("r-3", Warn, 0.55, Some("role-marker:system-colon")),
                ("r-4", Allow, 0.10, None),
            ],
        );
        let parsed =
            json(&run_ok(&["audit", "--db", arg(&db), "--since", "24h", "--format", "json"]));
        assert_eq!(parsed["totalRequests"], 4);
        assert_eq!(parsed["blockedCount"], 2);
        assert_eq!(parsed["warnedCount"], 1);
        assert_eq!(parsed["allowedCount"], 1);
        assert!(parsed["topPatterns"].is_array());
    }

    #[test]
    fn returns_top_patterns_sorted_by_hit_count() {
        let dir = tempfile::tempdir().unwrap();
        let db = seed_file_db(
            dir.path(),
            &[
                ("r-1", Block, 0.85, Some("override:ignore")),
                ("r-2", Block, 0.92, Some("override:ignore")),
                ("r-3", Block, 0.88, Some("override:ignore")),
                ("r-4", Warn, 0.55, Some("role-marker:system-colon")),
            ],
        );
        let parsed =
            json(&run_ok(&["audit", "--db", arg(&db), "--since", "24h", "--format", "json"]));
        assert_eq!(parsed["topPatterns"][0]["patternId"], "override:ignore");
        assert_eq!(parsed["topPatterns"][0]["count"], 3);
    }

    #[test]
    fn renders_text_format_with_banner_and_audit_summary() {
        let dir = tempfile::tempdir().unwrap();
        let db = seed_file_db(dir.path(), &[]);
        let plain = run_ok(&["audit", "--db", arg(&db), "--since", "24h"]);
        for expected in
            ["Palisade", "Audit Summary", "Total requests:", "Blocked:", "Warned:", "Allowed:"]
        {
            assert!(plain.contains(expected), "missing {expected:?} in:\n{plain}");
        }
    }

    #[test]
    fn uses_default_since_24h_when_flag_is_omitted() {
        let dir = tempfile::tempdir().unwrap();
        let db = seed_file_db(dir.path(), &[("r-a", Block, 0.85, None), ("r-b", Allow, 0.1, None)]);
        let parsed = json(&run_ok(&["audit", "--db", arg(&db), "--format", "json"]));
        assert_eq!(parsed["totalRequests"], 2);
    }

    #[test]
    fn uses_default_db_palisade_db_in_the_working_directory_when_flag_is_omitted() {
        let dir = tempfile::tempdir().unwrap();
        seed_db(dir.path().join("palisade.db"), &[("r-a", Block, 0.85, None)]);
        let parsed = run_json_in(dir.path(), &["audit", "--format", "json"]);
        assert_eq!(parsed["totalRequests"], 1);
        assert_eq!(parsed["blockedCount"], 1);
    }
}

mod report {
    // Ported from: test/unit/cli/report.test.ts

    use super::*;
    use VerdictAction::{Allow, Block, Warn};

    #[test]
    fn parse_duration_accepts_7d_via_since_7d() {
        let dir = tempfile::tempdir().unwrap();
        let db = seed_file_db(dir.path(), &[]);
        let parsed =
            json(&run_ok(&["report", "--db", arg(&db), "--since", "7d", "--format", "json"]));
        assert!(parsed["generated"].is_string());
        assert!(parsed["period"].get("since").is_some());
        assert!(parsed["period"].get("until").is_some());
        assert_eq!(parsed["summary"]["totalRequests"], 0);
        assert_eq!(parsed["recentEvents"], serde_json::json!([]));
    }

    #[test]
    fn parse_duration_accepts_24h_30m_1w_against_report_since() {
        let dir = tempfile::tempdir().unwrap();
        let db = seed_file_db(dir.path(), &[]);
        for since in ["24h", "30m", "1w"] {
            let parsed =
                json(&run_ok(&["report", "--db", arg(&db), "--since", since, "--format", "json"]));
            assert_eq!(parsed["summary"]["totalRequests"], 0);
        }
    }

    #[test]
    fn throws_an_error_when_since_uses_an_invalid_format() {
        let output = palisade(&["report", "--db", ":memory:", "--since", "invalid"]);
        assert_eq!(output.status.code(), Some(1));
        assert!(stderr(&output).contains("Invalid duration"), "{}", stderr(&output));
    }

    #[test]
    fn aggregates_stats_and_includes_recent_events_for_a_seeded_database() {
        let dir = tempfile::tempdir().unwrap();
        let db = seed_file_db(
            dir.path(),
            &[
                ("r-1", Block, 0.85, Some("override:ignore")),
                ("r-2", Warn, 0.55, Some("role-marker:system-colon")),
                ("r-3", Allow, 0.10, None),
                ("r-4", Allow, 0.05, None),
            ],
        );
        let parsed =
            json(&run_ok(&["report", "--db", arg(&db), "--since", "24h", "--format", "json"]));
        assert_eq!(parsed["summary"]["totalRequests"], 4);
        assert_eq!(parsed["summary"]["blockedCount"], 1);
        assert_eq!(parsed["summary"]["warnedCount"], 1);
        assert_eq!(parsed["summary"]["allowedCount"], 2);
        let recent = parsed["recentEvents"].as_array().unwrap();
        assert!((1..=50).contains(&recent.len()), "{}", recent.len());
    }

    #[test]
    fn writes_json_report_to_output_path_and_prints_a_confirmation_to_stdout() {
        let dir = tempfile::tempdir().unwrap();
        let db = seed_file_db(dir.path(), &[("r-1", Block, 0.85, Some("override:ignore"))]);
        let out = dir.path().join("report-out.json");
        let printed = run_ok(&[
            "report",
            "--db",
            arg(&db),
            "--format",
            "json",
            "--output",
            arg(&out),
            "--since",
            "24h",
        ]);
        assert!(out.exists());
        assert!(printed.contains("Report written to"), "{printed}");
        assert!(printed.contains(arg(&out)), "{printed}");
        let content = json(&std::fs::read_to_string(&out).unwrap());
        assert!(content.get("summary").is_some());
        assert!(content.get("recentEvents").is_some());
        assert_eq!(content["summary"]["totalRequests"], 1);
    }

    #[test]
    fn renders_text_format_with_security_report_summary_and_event_lines() {
        let dir = tempfile::tempdir().unwrap();
        let db = seed_file_db(
            dir.path(),
            &[
                ("r-1", Block, 0.85, Some("override:ignore")),
                ("r-2", Warn, 0.55, Some("role-marker:system-colon")),
                ("r-3", Allow, 0.10, None),
            ],
        );
        let plain = run_ok(&["report", "--db", arg(&db), "--since", "24h"]);
        for expected in [
            "Palisade",
            "Security Report",
            "Total requests:",
            "Blocked:",
            "Warned:",
            "Allowed:",
            "Recent Events",
            // one per action colour
            "BLOCK",
            "WARN",
            "ALLOW",
        ] {
            assert!(plain.contains(expected), "missing {expected:?} in:\n{plain}");
        }
    }

    #[test]
    fn renders_text_format_with_top_patterns_when_patterns_are_present() {
        let dir = tempfile::tempdir().unwrap();
        let db = seed_file_db(
            dir.path(),
            &[
                ("r-1", Block, 0.85, Some("override:ignore")),
                ("r-2", Block, 0.88, Some("override:ignore")),
                ("r-3", Block, 0.91, Some("override:ignore")),
            ],
        );
        let plain = run_ok(&["report", "--db", arg(&db), "--since", "24h"]);
        assert!(plain.contains("Top Triggered Patterns:"), "{plain}");
        // The count line is "    3x  override:ignore" (count padded to 5, then "x  " and the id).
        assert!(plain.contains("\n        3x  override:ignore\n"), "{plain}");
    }

    #[test]
    fn uses_default_db_palisade_db_in_the_working_directory_when_flag_is_omitted() {
        let dir = tempfile::tempdir().unwrap();
        seed_db(dir.path().join("palisade.db"), &[("r-a", Warn, 0.55, None)]);
        let parsed = run_json_in(dir.path(), &["report", "--format", "json"]);
        assert_eq!(parsed["summary"]["totalRequests"], 1);
        assert_eq!(parsed["recentEvents"][0]["request_id"], "r-a");
    }
}

/// The TS commands' output for `testdata/store/ts-written.db` (see its README), reproduced.
mod ts_written {
    use super::*;

    fn testdata(name: &str) -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata/store").join(name)
    }

    /// What the TS command printed. Checkouts may turn LF into CRLF; the command printed LF.
    fn ts_output(name: &str) -> String {
        std::fs::read_to_string(testdata(name)).unwrap().replace("\r\n", "\n")
    }

    fn fixture_copy(dir: &Path) -> PathBuf {
        let path = dir.join("ts-written.db");
        std::fs::copy(testdata("ts-written.db"), &path).unwrap();
        path
    }

    fn keys(value: &Value) -> Vec<&String> {
        value.as_object().unwrap().keys().collect()
    }

    fn assert_iso_millis(value: &Value) {
        let text = value.as_str().unwrap();
        assert!(text.parse::<jiff::Timestamp>().is_ok(), "{text}");
        assert_eq!(text.len(), "2026-12-05T10:00:00.000Z".len(), "{text}");
        assert!(text.ends_with('Z') && text.as_bytes()[19] == b'.', "{text}");
    }

    #[test]
    fn audit_json_matches_what_the_ts_command_printed() {
        let dir = tempfile::tempdir().unwrap();
        let db = fixture_copy(dir.path());
        let printed =
            run_ok(&["audit", "--db", arg(&db), "--since", "100000d", "--format", "json"]);
        assert_eq!(printed, ts_output("ts-written.audit.json"));
    }

    #[test]
    fn audit_text_matches_what_the_ts_command_printed() {
        let dir = tempfile::tempdir().unwrap();
        let db = fixture_copy(dir.path());
        let printed = run_ok(&["audit", "--db", arg(&db), "--since", "100000d"]);
        assert_eq!(printed, ts_output("ts-written.audit.txt"));
    }

    #[test]
    fn report_json_matches_what_the_ts_command_printed() {
        let dir = tempfile::tempdir().unwrap();
        let db = fixture_copy(dir.path());
        let printed =
            run_ok(&["report", "--db", arg(&db), "--since", "100000d", "--format", "json"]);
        let mut actual = json(&printed);
        let mut expected = json(&ts_output("ts-written.report.json"));

        // Same keys in the same order, at the top, in the period and in every event.
        assert_eq!(keys(&actual), keys(&expected));
        assert_eq!(keys(&actual["period"]), keys(&expected["period"]));
        for (a, e) in actual["recentEvents"]
            .as_array()
            .unwrap()
            .iter()
            .zip(expected["recentEvents"].as_array().unwrap())
        {
            assert_eq!(keys(a), keys(e));
        }
        // The run's own times: JS `toISOString` format, `since` 100000 days before `until`.
        for value in [&actual["generated"], &actual["period"]["since"], &actual["period"]["until"]]
        {
            assert_iso_millis(value);
        }
        let since: jiff::Timestamp = actual["period"]["since"].as_str().unwrap().parse().unwrap();
        let until: jiff::Timestamp = actual["period"]["until"].as_str().unwrap().parse().unwrap();
        let days = (until.as_millisecond() - since.as_millisecond()) / 86_400_000;
        assert_eq!(days, 100_000);
        for report in [&mut actual, &mut expected] {
            let report = report.as_object_mut().unwrap();
            report.remove("generated");
            report.remove("period");
        }
        // Everything else, value for value.
        assert_eq!(actual, expected);
        // And byte for byte once the times are equal (number formatting, escaping, indent).
        let mut ts_text = ts_output("ts-written.report.json");
        let ts_report = json(&ts_text);
        let rust_report = json(&printed);
        for pointer in ["/generated", "/period/since", "/period/until"] {
            let from = ts_report.pointer(pointer).unwrap().as_str().unwrap();
            let to = rust_report.pointer(pointer).unwrap().as_str().unwrap();
            ts_text = ts_text.replacen(from, to, 1);
        }
        assert_eq!(printed, ts_text);
    }

    #[test]
    fn report_text_matches_what_the_ts_command_printed_apart_from_the_period() {
        let dir = tempfile::tempdir().unwrap();
        let db = fixture_copy(dir.path());
        let printed = run_ok(&["report", "--db", arg(&db), "--since", "100000d"]);
        let mask = |text: &str| -> String {
            text.lines()
                .map(
                    |line| if line.starts_with("  Period: ") { "  Period: <masked>" } else { line },
                )
                .collect::<Vec<_>>()
                .join("\n")
        };
        let period = printed.lines().find(|l| l.starts_with("  Period: ")).unwrap();
        let since = period.trim_start_matches("  Period: ").trim_end_matches(" to now");
        assert_iso_millis(&Value::String(since.into()));
        assert_eq!(mask(&printed), mask(&ts_output("ts-written.report.txt")));
    }
}

/// Beyond the TS files: `--since` against events of known age, and the report's event limit.
mod time_window {
    use super::*;
    use jiff::{SignedDuration, Timestamp};
    use palisade::store::to_iso_string;
    use rusqlite::{Connection, params};

    /// Move seeded events to the given instants (the store stamps every event "now").
    fn set_timestamps(db: &Path, timestamps: &[(&str, Timestamp)]) {
        let mut conn = Connection::open(db).unwrap();
        let tx = conn.transaction().unwrap();
        for (request_id, at) in timestamps {
            let updated = tx
                .execute(
                    "UPDATE events SET timestamp = ?1 WHERE request_id = ?2",
                    params![to_iso_string(*at), request_id],
                )
                .unwrap();
            assert_eq!(updated, 1, "{request_id}");
        }
        tx.commit().unwrap();
    }

    fn request_ids(report: &Value) -> Vec<&str> {
        let events = report["recentEvents"].as_array().unwrap();
        events.iter().map(|e| e["request_id"].as_str().unwrap()).collect()
    }

    #[test]
    fn since_leaves_out_events_older_than_the_window() {
        let dir = tempfile::tempdir().unwrap();
        let db = seed_file_db(
            dir.path(),
            &[("old", VerdictAction::Block, 0.9, None), ("new", VerdictAction::Allow, 0.1, None)],
        );
        set_timestamps(&db, &[("old", Timestamp::now() - SignedDuration::from_hours(240))]);

        let audit = |since| {
            json(&run_ok(&["audit", "--db", arg(&db), "--since", since, "--format", "json"]))
        };
        let day = audit("24h");
        assert_eq!(day["totalRequests"], 1);
        assert_eq!(day["blockedCount"], 0);
        assert_eq!(day["allowedCount"], 1);
        let month = audit("30d");
        assert_eq!(month["totalRequests"], 2);
        assert_eq!(month["blockedCount"], 1);

        let report = |since| {
            json(&run_ok(&["report", "--db", arg(&db), "--since", since, "--format", "json"]))
        };
        let day = report("24h");
        assert_eq!(day["summary"]["totalRequests"], 1);
        assert_eq!(request_ids(&day), ["new"]);
        let month = report("30d");
        assert_eq!(month["summary"]["totalRequests"], 2);
        assert_eq!(request_ids(&month), ["new", "old"]);
    }

    /// Events 20 hours, 26 hours, 6 days and 8 days old: either side of 24h and of 7d.
    fn seed_either_side_of_24h_and_7d(dir: &Path) -> PathBuf {
        let ages = [("20h", 20), ("26h", 26), ("6d", 6 * 24), ("8d", 8 * 24)];
        let seeds: Vec<Seed<'_>> =
            ages.iter().map(|&(id, _)| (id, VerdictAction::Allow, 0.1, None)).collect();
        let db = seed_file_db(dir, &seeds);
        let now = Timestamp::now();
        let times: Vec<_> =
            ages.iter().map(|&(id, h)| (id, now - SignedDuration::from_hours(h))).collect();
        set_timestamps(&db, &times);
        db
    }

    #[test]
    fn audit_without_since_covers_the_last_24h() {
        let dir = tempfile::tempdir().unwrap();
        let db = seed_either_side_of_24h_and_7d(dir.path());
        let parsed = json(&run_ok(&["audit", "--db", arg(&db), "--format", "json"]));
        assert_eq!(parsed["totalRequests"], 1);
    }

    #[test]
    fn report_without_since_covers_the_last_7d() {
        let dir = tempfile::tempdir().unwrap();
        let db = seed_either_side_of_24h_and_7d(dir.path());
        let parsed = json(&run_ok(&["report", "--db", arg(&db), "--format", "json"]));
        assert_eq!(parsed["summary"]["totalRequests"], 3);
        assert_eq!(request_ids(&parsed), ["20h", "26h", "6d"]);
    }

    #[test]
    fn report_lists_the_50_newest_events_and_prints_the_first_10() {
        let dir = tempfile::tempdir().unwrap();
        let ids: Vec<String> = (0..60).map(|i| format!("r-{i:02}")).collect();
        let actions = [VerdictAction::Block, VerdictAction::Warn, VerdictAction::Allow];
        let seeds: Vec<Seed<'_>> = ids
            .iter()
            .zip(actions.iter().cycle())
            .map(|(id, &action)| (id.as_str(), action, 0.5, None))
            .collect();
        let db = seed_file_db(dir.path(), &seeds);
        // One second apart in id order, all within the last hour.
        let start = Timestamp::now() - SignedDuration::from_hours(1);
        let times: Vec<(&str, Timestamp)> = ids
            .iter()
            .zip(0..)
            .map(|(id, i)| (id.as_str(), start + SignedDuration::from_secs(i)))
            .collect();
        set_timestamps(&db, &times);

        let parsed = json(&run_ok(&["report", "--db", arg(&db), "--format", "json"]));
        assert_eq!(parsed["summary"]["totalRequests"], 60);
        let newest: Vec<&str> = ids.iter().rev().take(50).map(String::as_str).collect();
        assert_eq!(request_ids(&parsed), newest);

        let plain = run_ok(&["report", "--db", arg(&db)]);
        assert!(plain.contains("\n  Recent Events (50):\n"), "{plain}");
        let event_lines: Vec<&str> = plain.lines().filter(|l| l.contains("  score=")).collect();
        assert_eq!(event_lines.len(), 10, "{plain}");
        for (line, (_, at)) in event_lines.iter().zip(times.iter().rev()) {
            assert!(line.starts_with(&format!("    {}  ", to_iso_string(*at))), "{line}");
        }
    }
}
