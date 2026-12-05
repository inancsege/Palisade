//! A database written by the TypeScript version (sql.js, `testdata/store/ts-written.db`) opens,
//! migrates idempotently and reads back exactly what the TS writer stored; a fresh Rust
//! database has the TS schema; and Rust writes event rows the way TS did.
//!
//! Replaces the sql.js-specific checks of the TS suite (see `testdata/store/README.md`).

use std::path::{Path, PathBuf};

use palisade::store::{NewEvent, Store, to_js_json};
use palisade_core::{EventQueryFilters, EventType, PatternMatch, ProviderType, VerdictAction};
use rusqlite::Connection;
use serde_json::{Map, Value, json};

fn testdata(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata/store").join(name)
}

/// A private copy of the fixture: opening a database migrates it in place.
fn fixture_copy(dir: &Path) -> PathBuf {
    let path = dir.join("ts-written.db");
    std::fs::copy(testdata("ts-written.db"), &path).unwrap();
    path
}

/// Every row the TS writer stored, as sql.js read it back (`ts-written.rows.json`).
fn ts_rows(table: &str) -> Vec<Map<String, Value>> {
    let text = std::fs::read_to_string(testdata("ts-written.rows.json")).unwrap();
    let all: Value = serde_json::from_str(&text).unwrap();
    let rows = all[table].as_array().unwrap_or_else(|| panic!("no {table} rows"));
    rows.iter().map(|row| row.as_object().unwrap().clone()).collect()
}

/// `SELECT * FROM <table> ORDER BY rowid` through a raw connection, as JSON objects.
fn raw_rows(conn: &Connection, sql: &str) -> Vec<Map<String, Value>> {
    let mut stmt = conn.prepare(sql).unwrap();
    let columns: Vec<String> = stmt.column_names().map(String::from).collect();
    stmt.query_map([], |row| {
        let mut object = Map::new();
        for (i, column) in columns.iter().enumerate() {
            let value = match row.get::<_, rusqlite::types::Value>(i)? {
                rusqlite::types::Value::Null => Value::Null,
                rusqlite::types::Value::Integer(n) => json!(n),
                rusqlite::types::Value::Real(f) => json!(f),
                rusqlite::types::Value::Text(s) => json!(s),
                rusqlite::types::Value::Blob(b) => json!(b),
            };
            object.insert(column.clone(), value);
        }
        Ok(object)
    })
    .unwrap()
    .collect::<Result<_, _>>()
    .unwrap()
}

fn js(value: impl serde::Serialize) -> Value {
    to_js_json(&value).unwrap()
}

#[test]
fn ts_written_db_migrates_idempotently_and_reads_back_every_row() {
    let dir = tempfile::tempdir().unwrap();
    let path = fixture_copy(dir.path());
    drop(Store::open(&path).unwrap());
    let store = Store::open(&path).expect("re-opening a migrated TS db is a no-op");

    // Events: every column, including the v0.2 tier columns `SELECT *` returned in TS.
    let mut events =
        store.query_events(&EventQueryFilters { limit: Some(1000), ..Default::default() }).unwrap();
    events.sort_by_key(|e| e.record.id);
    let expected = ts_rows("events");
    assert_eq!(events.len(), expected.len());
    assert!(expected.len() >= 9, "fixture holds blocked, warned and allowed events");
    for (event, ts) in events.iter().zip(&expected) {
        let actual = js(event);
        assert_eq!(actual.as_object().unwrap(), ts, "event {}", event.record.id);
        // The key order is the table's column order, as sql.js `getAsObject` produced it.
        let keys: Vec<&String> = actual.as_object().unwrap().keys().collect();
        assert_eq!(keys, ts.keys().collect::<Vec<_>>());
    }

    // Skill trust, riskiest first.
    let skills = store.skills().unwrap();
    let mut expected = ts_rows("skill_trust");
    expected.sort_by(|a, b| {
        let key = |r: &Map<String, Value>| {
            (r["trust_score"].as_f64().unwrap(), r["skill_id"].as_str().unwrap().to_owned())
        };
        key(a).partial_cmp(&key(b)).unwrap()
    });
    assert_eq!(skills.len(), expected.len());
    for (skill, ts) in skills.iter().zip(&expected) {
        assert_eq!(
            js(skill),
            json!({
                "skillId": ts["skill_id"],
                "trustScore": ts["trust_score"],
                "totalRequests": ts["total_requests"],
                "blockedCount": ts["blocked_count"],
                "warnedCount": ts["warned_count"],
                "firstSeen": ts["first_seen"],
                "lastSeen": ts["last_seen"],
            })
        );
        assert_eq!(store.skill(&skill.skill_id).unwrap().as_ref(), Some(skill));
    }
    drop(store);

    // Pattern stats and meta, untouched by the migration.
    let conn = Connection::open(&path).unwrap();
    assert_eq!(
        raw_rows(&conn, "SELECT * FROM pattern_stats ORDER BY rowid"),
        ts_rows("pattern_stats")
    );
    assert_eq!(raw_rows(&conn, "SELECT * FROM meta ORDER BY rowid"), ts_rows("meta"));
    assert_eq!(
        ts_rows("meta"),
        [json!({"key": "schema_version", "value": "3"}).as_object().unwrap().clone()]
    );
    assert_eq!(
        raw_rows(&conn, "SELECT * FROM sqlite_sequence ORDER BY rowid"),
        ts_rows("sqlite_sequence")
    );
}

#[test]
fn fresh_db_schema_matches_the_ts_written_sqlite_master() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("fresh.db");
    drop(Store::open(&path).unwrap());
    let conn = Connection::open(&path).unwrap();

    // Same tables, columns, types, defaults, constraints and indexes, down to the DDL text
    // SQLite keeps for each object (including the columns the migration appends).
    let master = "SELECT type, name, tbl_name, sql FROM sqlite_master ORDER BY name";
    assert_eq!(raw_rows(&conn, master), ts_rows("sqlite_master"));

    let indexes: Vec<String> = conn
        .prepare(
            "SELECT name FROM sqlite_master WHERE type = 'index' AND sql IS NOT NULL ORDER BY name",
        )
        .unwrap()
        .query_map([], |row| row.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    assert_eq!(
        indexes,
        ["idx_events_action", "idx_events_request_id", "idx_events_timestamp", "idx_events_type"]
    );
    assert_eq!(
        conn.query_row("PRAGMA journal_mode", [], |r| r.get::<_, String>(0)).unwrap(),
        "delete"
    );
}

#[test]
fn rust_writes_event_rows_byte_identical_to_the_ts_writer() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path().join("replay.db")).unwrap();
    let parse = |column: &Value| column.as_str().map(|s| serde_json::from_str::<Value>(s).unwrap());

    // Replay every TS event whose matches `PatternMatch` can hold. TS logged canary hits with
    // `offset: -1`, which the Rust type (byte offsets, `usize`) cannot represent.
    let mut replayed = Vec::new();
    let mut skipped_hits = Vec::new();
    for ts in ts_rows("events") {
        let matches = match parse(&ts["matches_json"])
            .map(serde_json::from_value::<Vec<PatternMatch>>)
        {
            None => None,
            Some(Ok(matches)) => Some(matches),
            Some(Err(_)) => {
                assert!(ts["matches_json"].as_str().unwrap().contains("\"offset\":-1"), "{ts:?}");
                let matches = parse(&ts["matches_json"]).unwrap();
                for m in matches.as_array().unwrap() {
                    skipped_hits.push(m["patternId"].as_str().unwrap().to_owned());
                }
                continue;
            }
        };
        let text = |column: &str| ts[column].as_str().map(String::from);
        let provider: Option<ProviderType> =
            serde_json::from_value(ts["provider"].clone()).unwrap();
        let event_type: EventType = serde_json::from_value(ts["event_type"].clone()).unwrap();
        let action: VerdictAction = serde_json::from_value(ts["action_taken"].clone()).unwrap();
        store
            .log_event(&NewEvent {
                provider,
                matches,
                request_path: text("request_path"),
                source_ip: text("source_ip"),
                policy_file: text("policy_file"),
                metadata: parse(&ts["metadata_json"]).map(|m| m.as_object().unwrap().clone()),
                skill_id: text("skill_id"),
                ..NewEvent::new(
                    text("request_id").unwrap(),
                    event_type,
                    action,
                    ts["threat_score"].as_f64().unwrap(),
                )
            })
            .unwrap();
        replayed.push(ts);
    }
    assert!(replayed.len() >= 8, "only {} rows replayed", replayed.len());

    let mut events = store.query_events(&EventQueryFilters::default()).unwrap();
    events.sort_by_key(|e| e.record.id);
    for (event, ts) in events.iter().zip(&replayed) {
        let mut actual = js(event);
        let actual = actual.as_object_mut().unwrap();
        // Ids and timestamps are the writer's own; the timestamp keeps the TS format.
        let timestamp = actual["timestamp"].as_str().unwrap().to_owned();
        assert_eq!(timestamp.len(), ts["timestamp"].as_str().unwrap().len(), "{timestamp}");
        assert!(timestamp.ends_with('Z') && timestamp.as_bytes()[10] == b'T', "{timestamp}");
        let mut ts = ts.clone();
        for column in ["id", "timestamp"] {
            actual.remove(column);
            ts.remove(column);
        }
        // The JSON columns compare as text: Rust must write the bytes JSON.stringify wrote.
        assert_eq!(actual, &ts);
    }

    // Pattern stats: one hit per match, so a pattern matched twice in one event counts twice,
    // as the TS writer counted them, less the hits of the events not replayed.
    let mut expected: Vec<(String, i64)> = ts_rows("pattern_stats")
        .iter()
        .map(|r| (r["pattern_id"].as_str().unwrap().to_owned(), r["hit_count"].as_i64().unwrap()))
        .collect();
    for pattern_id in &skipped_hits {
        expected.iter_mut().find(|(id, _)| id == pattern_id).unwrap().1 -= 1;
    }
    expected.retain(|&(_, hits)| hits > 0);
    let conn = Connection::open(dir.path().join("replay.db")).unwrap();
    let actual: Vec<(String, i64)> = conn
        .prepare("SELECT pattern_id, hit_count FROM pattern_stats ORDER BY rowid")
        .unwrap()
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    assert_eq!(actual, expected);
}
