//! The additive, idempotent v0.2+ schema migration of v0.1 event databases.

// Ported from: test/unit/logging/migration.test.ts

use std::path::{Path, PathBuf};

use palisade::store::{NewEvent, Store};
use palisade_core::{EventQueryFilters, EventType, VerdictAction};
use rusqlite::types::Value;
use rusqlite::{Connection, params};

// v0.1 SCHEMA, copied verbatim from the TS test (itself copied from the FOUND-07 smoke): the
// migration must open this legacy shape with every audit query identical.
const V01_SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS events (
  id            INTEGER PRIMARY KEY AUTOINCREMENT,
  request_id    TEXT NOT NULL,
  timestamp     TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
  event_type    TEXT NOT NULL,
  provider      TEXT,
  action_taken  TEXT NOT NULL,
  threat_score  REAL NOT NULL DEFAULT 0.0,
  matches_json  TEXT,
  request_path  TEXT,
  source_ip     TEXT,
  policy_file   TEXT,
  metadata_json TEXT
);
CREATE INDEX IF NOT EXISTS idx_events_timestamp ON events(timestamp);
CREATE INDEX IF NOT EXISTS idx_events_type ON events(event_type);
CREATE INDEX IF NOT EXISTS idx_events_request_id ON events(request_id);
CREATE INDEX IF NOT EXISTS idx_events_action ON events(action_taken);
CREATE TABLE IF NOT EXISTS skill_trust (
  skill_id      TEXT PRIMARY KEY,
  trust_score   REAL NOT NULL DEFAULT 1.0,
  total_requests INTEGER NOT NULL DEFAULT 0,
  blocked_count INTEGER NOT NULL DEFAULT 0,
  warned_count  INTEGER NOT NULL DEFAULT 0,
  last_seen     TEXT NOT NULL,
  first_seen    TEXT NOT NULL,
  metadata_json TEXT
);
CREATE TABLE IF NOT EXISTS pattern_stats (
  pattern_id    TEXT PRIMARY KEY,
  hit_count     INTEGER NOT NULL DEFAULT 0,
  last_hit      TEXT,
  false_positive_count INTEGER NOT NULL DEFAULT 0
);
";

// v0.1 audit queries, reproduced verbatim from src/logging/events.ts.
const Q_EVENTS: &str = "SELECT * FROM events ORDER BY timestamp DESC LIMIT 100";
const Q_STATS_TOTALS: &str = "SELECT
    COUNT(*) as total,
    SUM(CASE WHEN action_taken = 'block' THEN 1 ELSE 0 END) as blocked,
    SUM(CASE WHEN action_taken = 'warn' THEN 1 ELSE 0 END) as warned,
    SUM(CASE WHEN action_taken = 'allow' THEN 1 ELSE 0 END) as allowed
   FROM events WHERE timestamp >= ?";
const Q_TOP_PATTERNS: &str =
    "SELECT pattern_id, hit_count FROM pattern_stats ORDER BY hit_count DESC LIMIT 10";
const Q_SCHEMA_VERSION: &str = "SELECT value FROM meta WHERE key = 'schema_version'";

const SINCE: &str = "2026-01-01T00:00:00.000Z";

type Row = Vec<(String, Value)>;

/// Every row of `sql`, each as `(column, value)` pairs in column order (sql.js `getAsObject`).
fn rows_of(conn: &Connection, sql: &str, params: &[&str]) -> Vec<Row> {
    let mut stmt = conn.prepare(sql).unwrap();
    let columns: Vec<String> = stmt.column_names().map(String::from).collect();
    stmt.query_map(rusqlite::params_from_iter(params), |row| {
        (0..columns.len()).map(|i| Ok((columns[i].clone(), row.get::<_, Value>(i)?))).collect()
    })
    .unwrap()
    .collect::<Result<_, _>>()
    .unwrap()
}

fn get<'a>(row: &'a Row, column: &str) -> Option<&'a Value> {
    row.iter().find(|(name, _)| name == column).map(|(_, value)| value)
}

fn project(row: &Row, columns: &[String]) -> Row {
    columns.iter().map(|c| (c.clone(), get(row, c).cloned().unwrap_or(Value::Null))).collect()
}

/// A v0.1-era palisade.db on disk (legacy shape only, no v0.2 columns), seeded with
/// representative events and pattern_stats rows.
fn build_legacy_v01_db(dir: &Path) -> PathBuf {
    let path = dir.join("legacy-v01.db");
    let conn = Connection::open(&path).unwrap();
    conn.execute_batch(V01_SCHEMA).unwrap();

    let actions = ["allow", "warn", "block"];
    for i in 0..12usize {
        let action = actions[i % 3];
        let ts = format!("2026-0{}-1{}T1{}:30:00.000Z", (i % 5) + 1, i % 9, i % 9);
        let matches = (action != "allow").then(|| {
            serde_json::json!([{ "patternId": format!("pat-{}", i % 4), "weight": 0.4 + (i % 3) as f64 * 0.2 }])
                .to_string()
        });
        let score = match action {
            "block" => 0.82,
            "warn" => 0.55,
            _ => 0.1,
        };
        conn.execute(
            "INSERT INTO events (request_id, timestamp, event_type, provider, action_taken, threat_score, matches_json, request_path, source_ip, policy_file, metadata_json)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            params![
                format!("req-{i}"),
                ts,
                "request_scanned",
                if i % 2 == 1 { "anthropic" } else { "openai" },
                action,
                score,
                matches,
                "/v1/messages",
                None::<String>,
                "policy.example.yaml",
                None::<String>,
            ],
        )
        .unwrap();
    }
    for (pattern, hits) in [("pat-0", 9), ("pat-1", 5), ("pat-2", 3), ("pat-3", 1)] {
        conn.execute(
            "INSERT INTO pattern_stats (pattern_id, hit_count, last_hit) VALUES (?, ?, ?)",
            params![pattern, hits, SINCE],
        )
        .unwrap();
    }
    path
}

#[test]
fn opens_a_v01_db_with_every_v01_audit_query_byte_identical() {
    let dir = tempfile::tempdir().unwrap();
    let path = build_legacy_v01_db(dir.path());

    // The v0.1 audit-query results from the legacy db BEFORE migration.
    let legacy = Connection::open(&path).unwrap();
    let pre_events = rows_of(&legacy, Q_EVENTS, &[]);
    let pre_totals = rows_of(&legacy, Q_STATS_TOTALS, &[SINCE]);
    let pre_top = rows_of(&legacy, Q_TOP_PATTERNS, &[]);
    let v01_columns: Vec<String> = pre_events[0].iter().map(|(name, _)| name.clone()).collect();
    drop(legacy);

    // Open the SAME v0.1 db through the store, which runs the migration.
    drop(Store::open(&path).unwrap());
    let db = Connection::open(&path).unwrap();
    let post_events = rows_of(&db, Q_EVENTS, &[]);

    // v0.1 columns identical (post rows projected to the v0.1 column set).
    assert_eq!(post_events.len(), pre_events.len());
    for (post, pre) in post_events.iter().zip(&pre_events) {
        assert_eq!(&project(post, &v01_columns), pre);
    }
    // The stats queries (explicit columns) are identical.
    assert_eq!(rows_of(&db, Q_STATS_TOTALS, &[SINCE]), pre_totals);
    assert_eq!(rows_of(&db, Q_TOP_PATTERNS, &[]), pre_top);
}

#[test]
fn adds_nullable_tier2_confidence_tier3_confidence_columns_that_read_null_on_legacy_rows() {
    let dir = tempfile::tempdir().unwrap();
    let path = build_legacy_v01_db(dir.path());
    drop(Store::open(&path).unwrap());
    let db = Connection::open(&path).unwrap();

    let rows = rows_of(&db, Q_EVENTS, &[]);
    assert!(get(&rows[0], "tier2_confidence").is_some());
    assert!(get(&rows[0], "skill_id").is_some());
    assert!(get(&rows[0], "tier3_confidence").is_some());
    for row in &rows {
        assert_eq!(get(row, "tier2_confidence"), Some(&Value::Null));
        assert_eq!(get(row, "tier3_confidence"), Some(&Value::Null));
    }
}

#[test]
fn sets_meta_schema_version_to_3() {
    let dir = tempfile::tempdir().unwrap();
    let path = build_legacy_v01_db(dir.path());
    drop(Store::open(&path).unwrap());
    let db = Connection::open(&path).unwrap();

    let version = rows_of(&db, Q_SCHEMA_VERSION, &[]);
    assert_eq!(get(&version[0], "value"), Some(&Value::Text("3".into())));
}

#[test]
fn creates_the_tier3_cost_ledger_table() {
    let dir = tempfile::tempdir().unwrap();
    let path = build_legacy_v01_db(dir.path());
    drop(Store::open(&path).unwrap());
    let db = Connection::open(&path).unwrap();

    let ledger = rows_of(
        &db,
        "SELECT name FROM sqlite_master WHERE type='table' AND name='tier3_cost_ledger'",
        &[],
    );
    assert_eq!(ledger.len(), 1);
}

#[test]
fn is_idempotent_initialize_twice_on_the_same_db_does_not_throw() {
    let dir = tempfile::tempdir().unwrap();
    let path = build_legacy_v01_db(dir.path());

    drop(Store::open(&path).unwrap());
    // Re-open the already-migrated db; the ADD COLUMN guard must make this a no-op.
    drop(Store::open(&path).expect("second open migrates as a no-op"));
    let db = Connection::open(&path).unwrap();

    // Still exactly one of each added column, version still '3'.
    let rows = rows_of(&db, Q_EVENTS, &[]);
    for column in ["tier2_confidence", "tier3_confidence", "skill_id"] {
        assert_eq!(rows[0].iter().filter(|(name, _)| name == column).count(), 1, "{column}");
    }
    let version = rows_of(&db, Q_SCHEMA_VERSION, &[]);
    assert_eq!(version.len(), 1);
    assert_eq!(get(&version[0], "value"), Some(&Value::Text("3".into())));
}

#[test]
fn runs_the_migration_on_a_brand_new_no_prior_file_db() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("brand-new.db");
    assert!(!path.exists());

    let store = Store::open(&path).unwrap();
    store
        .log_event(&NewEvent::new("req-new", EventType::RequestScanned, VerdictAction::Allow, 0.1))
        .unwrap();
    drop(store);

    let db = Connection::open(&path).unwrap();
    let rows = rows_of(&db, Q_EVENTS, &[]);
    assert!(get(&rows[0], "tier2_confidence").is_some());
    assert!(get(&rows[0], "skill_id").is_some());
    assert_eq!(get(&rows[0], "tier2_confidence"), Some(&Value::Null));
    let version = rows_of(&db, Q_SCHEMA_VERSION, &[]);
    assert_eq!(get(&version[0], "value"), Some(&Value::Text("3".into())));
}

// Beyond the TS file: the typed queries read a migrated v0.1 db, whose `skill_id` column was
// appended after the tier columns, rather than declared in `CREATE TABLE`.

#[test]
fn typed_queries_read_a_migrated_v01_db() {
    let dir = tempfile::tempdir().unwrap();
    let path = build_legacy_v01_db(dir.path());
    let store = Store::open(&path).unwrap();

    let events = store.query_events(&EventQueryFilters::default()).unwrap();
    assert_eq!(events.len(), 12);
    // Newest first: i = 4 has the latest timestamp (2026-05-14T14:30).
    assert_eq!(events[0].record.request_id, "req-4");
    assert_eq!(events[0].record.provider, Some(palisade_core::ProviderType::Openai));
    assert_eq!(events[0].record.action_taken, VerdictAction::Warn);
    assert_eq!(events[0].record.skill_id, None);
    assert_eq!(events[0].tier2_confidence, None);

    let since = SINCE.parse().unwrap();
    let stats = store.stats(since).unwrap();
    assert_eq!(
        (stats.total_requests, stats.blocked_count, stats.warned_count, stats.allowed_count),
        (12, 4, 4, 4)
    );
    let top: Vec<(&str, u64)> =
        stats.top_patterns.iter().map(|p| (p.pattern_id.as_str(), p.count)).collect();
    assert_eq!(top, [("pat-0", 9), ("pat-1", 5), ("pat-2", 3), ("pat-3", 1)]);
}

// Beyond the TS file: sql.js held the whole file in memory, but a SQLite file is shared, so
// several processes (`serve`, `audit`, `report`) may open and migrate one at the same moment.

/// Opens `path` from 8 threads released together and returns each result.
fn open_concurrently(path: &Path) -> Vec<Result<Store, palisade_core::DatabaseError>> {
    const THREADS: usize = 8;
    let barrier = std::sync::Barrier::new(THREADS);
    std::thread::scope(|scope| {
        let opens: Vec<_> = (0..THREADS)
            .map(|_| {
                scope.spawn(|| {
                    barrier.wait();
                    Store::open(path)
                })
            })
            .collect();
        opens.into_iter().map(|open| open.join().unwrap()).collect()
    })
}

fn event_columns(path: &Path) -> Vec<String> {
    let db = Connection::open(path).unwrap();
    let mut stmt = db.prepare("PRAGMA table_info(events)").unwrap();
    stmt.query_map([], |row| row.get("name")).unwrap().collect::<Result<_, _>>().unwrap()
}

#[test]
fn migration_runs_in_an_immediate_transaction_so_concurrent_opens_all_succeed() {
    // Each round is a fresh race; a deferred transaction loses at least one of them.
    for round in 0..5 {
        let dir = tempfile::tempdir().unwrap();
        let legacy = build_legacy_v01_db(dir.path());
        let brand_new = dir.path().join("brand-new.db");
        for path in [&brand_new, &legacy] {
            for (i, open) in open_concurrently(path).into_iter().enumerate() {
                if let Err(err) = open {
                    panic!("round {round}: open {i} of {} failed: {err}", path.display());
                }
            }
            let columns = event_columns(path);
            for column in ["tier2_confidence", "tier3_confidence", "skill_id"] {
                let n = columns.iter().filter(|c| *c == column).count();
                assert_eq!(n, 1, "round {round}: {column} in {}", path.display());
            }
        }
    }
}
