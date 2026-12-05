//! The SQLite event store (TS `src/logging/{database,events,skill-trust}.ts`): the same tables,
//! columns, indexes and `meta` migration as the files sql.js wrote, so either version opens the
//! other's `palisade.db`.
//!
//! One connection behind a mutex makes [`Store`] `Send + Sync`; the proxy calls it from
//! `spawn_blocking`. Every write is its own transaction and durable when the call returns, so
//! the TS 5-second flush timer is gone. The journal stays SQLite's default rollback journal (no
//! WAL), like the files sql.js wrote.

pub mod events;
pub mod skill_trust;

use std::collections::HashSet;
use std::path::Path;
use std::sync::{Mutex, MutexGuard, PoisonError};

use jiff::Timestamp;
use jiff::tz::TimeZone;
use palisade_core::DatabaseError;
use rusqlite::{Connection, OpenFlags, Row, TransactionBehavior};
use serde::Serialize;
use serde_json::Value;

pub use events::{EventRow, NewEvent};
pub use skill_trust::SkillTrustRecord;

/// The v0.1 schema, verbatim from TS (SQLite keeps this text in `sqlite_master`).
const SCHEMA: &str = "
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
  metadata_json TEXT,
  skill_id      TEXT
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

/// Columns added to `events` after v0.1, each with the `ALTER TABLE` that adds it.
const ADDED_EVENT_COLUMNS: [(&str, &str); 3] = [
    ("tier2_confidence", "ALTER TABLE events ADD COLUMN tier2_confidence REAL"),
    ("tier3_confidence", "ALTER TABLE events ADD COLUMN tier3_confidence REAL"),
    ("skill_id", "ALTER TABLE events ADD COLUMN skill_id TEXT"),
];

/// The rest of the migration, verbatim from TS. Each statement is idempotent.
const MIGRATION: &str = "
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT);
INSERT OR REPLACE INTO meta (key, value) VALUES ('schema_version', '3');

CREATE TABLE IF NOT EXISTS tier3_cost_ledger (
  id           INTEGER PRIMARY KEY AUTOINCREMENT,
  window_start TEXT NOT NULL,
  window_type  TEXT NOT NULL,
  call_count   INTEGER NOT NULL DEFAULT 0,
  cost_units   REAL NOT NULL DEFAULT 0.0
);
";

/// The event database.
#[derive(Debug)]
pub struct Store {
    conn: Mutex<Connection>,
}

impl Store {
    /// Open the database at `path` (created when missing; `:memory:` for an in-memory one) and
    /// bring its schema up to date.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, DatabaseError> {
        // No `SQLITE_OPEN_URI`: a path is a file name, as it was for sql.js.
        let flags = OpenFlags::SQLITE_OPEN_READ_WRITE
            | OpenFlags::SQLITE_OPEN_CREATE
            | OpenFlags::SQLITE_OPEN_NO_MUTEX;
        let mut conn = Connection::open_with_flags(path, flags)
            .map_err(|err| db_error("Failed to initialize database", err))?;
        migrate(&mut conn).map_err(|err| db_error("Failed to initialize database", err))?;
        Ok(Self { conn: Mutex::new(conn) })
    }

    /// The connection. A panic while it was held cannot leave SQLite mid-transaction (an
    /// unfinished transaction rolls back when dropped), so a poisoned lock is still usable.
    fn conn(&self) -> MutexGuard<'_, Connection> {
        self.conn.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// The additive, idempotent schema migration (TS `EventDatabase.migrate`): nullable
/// `tier2_confidence`/`tier3_confidence`/`skill_id` columns on a v0.1 `events` table, a `meta`
/// table with `schema_version = '3'` and a counts-only `tier3_cost_ledger`. Opening a v0.1 file
/// leaves every v0.1 audit query identical. SQLite has no `ADD COLUMN IF NOT EXISTS`, so each
/// column is checked first; the immediate transaction stops two processes racing to add it.
fn migrate(conn: &mut Connection) -> rusqlite::Result<()> {
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    tx.execute_batch(SCHEMA)?;
    let existing: HashSet<String> = tx
        .prepare("PRAGMA table_info(events)")?
        .query_map([], |row| row.get("name"))?
        .collect::<rusqlite::Result<_>>()?;
    for (column, alter) in ADDED_EVENT_COLUMNS {
        if !existing.contains(column) {
            tx.execute_batch(alter)?;
        }
    }
    tx.execute_batch(MIGRATION)?;
    tx.commit()
}

/// Column `i`, a non-negative INTEGER, or `NULL` as 0 (rusqlite reads `u64` only with a feature
/// this workspace does not enable).
fn count(row: &Row<'_>, i: usize) -> rusqlite::Result<u64> {
    let n: Option<i64> = row.get(i)?;
    let n = n.unwrap_or(0);
    u64::try_from(n).map_err(|_| rusqlite::Error::IntegralValueOutOfRange(i, n))
}

fn db_error(context: &str, err: rusqlite::Error) -> DatabaseError {
    DatabaseError::new(format!("{context}: {err}")).with_cause(err)
}

/// JavaScript's `Date.prototype.toISOString`: UTC, millisecond precision
/// (`2026-12-05T10:00:00.000Z`), years outside 0..=9999 as `±YYYYYY`. Event timestamps are
/// stored in this format and compared as text, so every instant bound into SQL goes through it.
pub fn to_iso_string(ts: Timestamp) -> String {
    let dt = TimeZone::UTC.to_datetime(ts);
    let year = i32::from(dt.year());
    let year = if (0..=9999).contains(&year) {
        format!("{year:04}")
    } else {
        format!("{}{:06}", if year < 0 { '-' } else { '+' }, year.unsigned_abs())
    };
    format!(
        "{year}-{:02}-{:02}T{:02}:{:02}:{:02}.{:03}Z",
        dt.month(),
        dt.day(),
        dt.hour(),
        dt.minute(),
        dt.second(),
        dt.millisecond()
    )
}

/// `value` as JSON the way JavaScript's `JSON.stringify` writes it: an integral float below
/// 2^53 (`1.0`, `-0.0`) becomes an integer (`1`, `0`). Stored JSON columns and `--format json` output then
/// match what the TS version wrote byte for byte.
pub fn to_js_json<T: Serialize + ?Sized>(value: &T) -> serde_json::Result<Value> {
    fn js_numbers(value: &mut Value) {
        match value {
            Value::Number(n) if n.is_f64() => {
                // Every integer below 2^53 is exact in an f64, so the conversion is lossless.
                if let Some(f) = n.as_f64().filter(|f| f.fract() == 0.0 && f.abs() < 2f64.powi(53))
                {
                    *n = (f as i64).into();
                }
            }
            Value::Array(items) => items.iter_mut().for_each(js_numbers),
            Value::Object(map) => map.values_mut().for_each(js_numbers),
            _ => {}
        }
    }
    let mut value = serde_json::to_value(value)?;
    js_numbers(&mut value);
    Ok(value)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn to_iso_string_matches_javascript_to_iso_string() {
        // Expected values are what `new Date(ms).toISOString()` returns in Node.
        let iso = |ms: i64| to_iso_string(Timestamp::from_millisecond(ms).unwrap());
        assert_eq!(iso(0), "1970-01-01T00:00:00.000Z");
        assert_eq!(iso(1_796_469_632_796), "2026-12-05T11:20:32.796Z");
        assert_eq!(iso(-5_853_580_800_001), "1784-07-04T05:19:59.999Z");
        assert_eq!(iso(-62_198_755_200_000), "-000001-01-01T00:00:00.000Z");
        // Sub-millisecond precision is truncated, as a JS Date cannot hold it.
        let fine = Timestamp::new(1, 999_999_999).unwrap();
        assert_eq!(to_iso_string(fine), "1970-01-01T00:00:01.999Z");
    }

    #[test]
    fn to_js_json_writes_integral_floats_as_integers() {
        // Expected text is what `JSON.stringify` returns in Node.
        let value = to_js_json(&json!({"a": 1.0, "b": [0.5, -0.0, 0.1 + 0.2], "c": 3, "d": "1.0"}))
            .unwrap();
        assert_eq!(value.to_string(), r#"{"a":1,"b":[0.5,0,0.30000000000000004],"c":3,"d":"1.0"}"#);
    }
}
