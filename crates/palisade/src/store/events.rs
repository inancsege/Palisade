//! Event logging, pattern hit stats and event queries (TS `src/logging/events.ts`).

use jiff::Timestamp;
use palisade_core::{
    DatabaseError, EventQueryFilters, EventRecord, EventStats, EventType, PatternCount,
    PatternMatch, ProviderType, VerdictAction,
};
use rusqlite::types::{Type, Value as SqlValue};
use rusqlite::{Row, TransactionBehavior, params, params_from_iter};
use serde::Serialize;
use serde::de::{DeserializeOwned, IntoDeserializer};
use serde_json::{Map, Value};

use super::{Store, count, db_error, skill_trust, to_iso_string, to_js_json};

/// An event to record (the argument of TS `EventLogger.logEvent`).
#[derive(Debug, Clone, PartialEq)]
pub struct NewEvent {
    /// Request id.
    pub request_id: String,
    /// Event kind.
    pub event_type: EventType,
    /// Provider, when known.
    pub provider: Option<ProviderType>,
    /// Action taken.
    pub action_taken: VerdictAction,
    /// Threat score.
    pub threat_score: f64,
    /// Pattern hits; stored as a JSON array (`[]` when empty, `NULL` when `None`), and each
    /// counts towards its pattern's hit stats.
    pub matches: Option<Vec<PatternMatch>>,
    /// Request path.
    pub request_path: Option<String>,
    /// Client IP.
    pub source_ip: Option<String>,
    /// Policy file in force.
    pub policy_file: Option<String>,
    /// Extra JSON metadata.
    pub metadata: Option<Map<String, Value>>,
    /// Skill the request is attributed to; a non-empty one also updates its trust record.
    pub skill_id: Option<String>,
}

impl NewEvent {
    /// An event with only the required fields set.
    pub fn new(
        request_id: impl Into<String>,
        event_type: EventType,
        action_taken: VerdictAction,
        threat_score: f64,
    ) -> Self {
        Self {
            request_id: request_id.into(),
            event_type,
            provider: None,
            action_taken,
            threat_score,
            matches: None,
            request_path: None,
            source_ip: None,
            policy_file: None,
            metadata: None,
            skill_id: None,
        }
    }
}

/// One `events` row as queried: the TS `EventRecord` plus the Tier 2/3 confidence columns, which
/// TS's `SELECT *` returned (and `report` and the dashboard printed) too. Serialises with the
/// column names in the order of a table created by this version.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct EventRow {
    /// The v0.1 columns plus `skill_id`.
    #[serde(flatten)]
    pub record: EventRecord,
    /// Tier 2 confidence (never written yet).
    pub tier2_confidence: Option<f64>,
    /// Tier 3 confidence (never written yet).
    pub tier3_confidence: Option<f64>,
}

const INSERT_EVENT: &str = "INSERT INTO events (request_id, event_type, provider, action_taken, threat_score, matches_json, request_path, source_ip, policy_file, metadata_json, skill_id)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)";

const COUNT_PATTERN_HIT: &str = "INSERT INTO pattern_stats (pattern_id, hit_count, last_hit)
           VALUES (?, 1, datetime('now'))
           ON CONFLICT(pattern_id) DO UPDATE SET
             hit_count = hit_count + 1,
             last_hit = datetime('now')";

const SELECT_EVENTS: &str = "SELECT id, request_id, timestamp, event_type, provider, action_taken, threat_score, matches_json, request_path, source_ip, policy_file, metadata_json, skill_id, tier2_confidence, tier3_confidence FROM events";

const STATS_TOTALS: &str = "SELECT
        COUNT(*) as total,
        SUM(CASE WHEN action_taken = 'block' THEN 1 ELSE 0 END) as blocked,
        SUM(CASE WHEN action_taken = 'warn' THEN 1 ELSE 0 END) as warned,
        SUM(CASE WHEN action_taken = 'allow' THEN 1 ELSE 0 END) as allowed
       FROM events WHERE timestamp >= ?";

const TOP_PATTERNS: &str =
    "SELECT pattern_id, hit_count FROM pattern_stats ORDER BY hit_count DESC LIMIT 10";

impl Store {
    /// Record an event, count its pattern hits and update its skill's trust, atomically.
    pub fn log_event(&self, event: &NewEvent) -> Result<(), DatabaseError> {
        let matches_json = event.matches.as_ref().map(js_string).transpose()?;
        let metadata_json = event.metadata.as_ref().map(js_string).transpose()?;

        let mut conn = self.conn();
        let mut write = || -> rusqlite::Result<()> {
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            tx.execute(
                INSERT_EVENT,
                params![
                    event.request_id,
                    event.event_type.as_str(),
                    event.provider.map(ProviderType::as_str),
                    event.action_taken.as_str(),
                    event.threat_score,
                    matches_json,
                    event.request_path,
                    event.source_ip,
                    event.policy_file,
                    metadata_json,
                    event.skill_id,
                ],
            )?;
            if let Some(matches) = &event.matches {
                let mut count_hit = tx.prepare_cached(COUNT_PATTERN_HIT)?;
                for m in matches {
                    count_hit.execute([&m.pattern_id])?;
                }
            }
            // TS attributed the verdict only to a truthy (non-empty) skill id.
            if let Some(skill_id) = event.skill_id.as_deref().filter(|id| !id.is_empty()) {
                let now = to_iso_string(Timestamp::now());
                skill_trust::record(&tx, skill_id, event.action_taken, &now)?;
            }
            tx.commit()
        };
        write().map_err(|err| db_error("Failed to log event", err))
    }

    /// Events matching `filters`, newest first; at most `limit` (default 100) after `offset`.
    pub fn query_events(
        &self,
        filters: &EventQueryFilters,
    ) -> Result<Vec<EventRow>, DatabaseError> {
        // The WHERE clause is assembled from constant fragments; every value is bound.
        let mut conditions = Vec::new();
        let mut values: Vec<SqlValue> = Vec::new();
        if let Some(since) = filters.since {
            conditions.push("timestamp >= ?");
            values.push(SqlValue::Text(to_iso_string(since)));
        }
        if let Some(until) = filters.until {
            conditions.push("timestamp <= ?");
            values.push(SqlValue::Text(to_iso_string(until)));
        }
        if let Some(event_type) = filters.event_type {
            conditions.push("event_type = ?");
            values.push(SqlValue::Text(event_type.as_str().into()));
        }
        if let Some(action) = filters.action {
            conditions.push("action_taken = ?");
            values.push(SqlValue::Text(action.as_str().into()));
        }
        let mut sql = String::from(SELECT_EVENTS);
        if !conditions.is_empty() {
            sql.push_str(" WHERE ");
            sql.push_str(&conditions.join(" AND "));
        }
        sql.push_str(" ORDER BY timestamp DESC LIMIT ? OFFSET ?");
        values.push(SqlValue::Integer(filters.limit.unwrap_or(100).into()));
        values.push(SqlValue::Integer(filters.offset.unwrap_or(0).into()));

        let conn = self.conn();
        let read = || -> rusqlite::Result<Vec<EventRow>> {
            let mut stmt = conn.prepare_cached(&sql)?;
            let rows = stmt.query_map(params_from_iter(values), event_row)?;
            rows.collect()
        };
        read().map_err(|err| db_error("Failed to query events", err))
    }

    /// Totals by action for events at or after `since`, and the ten most-hit patterns of all
    /// time (TS `getStats`; the pattern counts were never time-filtered).
    pub fn stats(&self, since: Timestamp) -> Result<EventStats, DatabaseError> {
        let conn = self.conn();
        let read = || -> rusqlite::Result<EventStats> {
            // SUM over no rows is NULL; TS reported 0.
            let mut stats = conn.query_row(STATS_TOTALS, [to_iso_string(since)], |row| {
                Ok(EventStats {
                    total_requests: count(row, 0)?,
                    blocked_count: count(row, 1)?,
                    warned_count: count(row, 2)?,
                    allowed_count: count(row, 3)?,
                    ..EventStats::default()
                })
            })?;
            let mut top = conn.prepare_cached(TOP_PATTERNS)?;
            stats.top_patterns = top
                .query_map([], |row| {
                    Ok(PatternCount { pattern_id: row.get(0)?, count: count(row, 1)? })
                })?
                .collect::<rusqlite::Result<_>>()?;
            Ok(stats)
        };
        read().map_err(|err| db_error("Failed to read event stats", err))
    }
}

fn event_row(row: &Row<'_>) -> rusqlite::Result<EventRow> {
    Ok(EventRow {
        record: EventRecord {
            id: row.get(0)?,
            request_id: row.get(1)?,
            timestamp: row.get(2)?,
            event_type: wire_enum(3, &row.get::<_, String>(3)?)?,
            provider: row.get::<_, Option<String>>(4)?.map(|p| wire_enum(4, &p)).transpose()?,
            action_taken: wire_enum(5, &row.get::<_, String>(5)?)?,
            threat_score: row.get(6)?,
            matches_json: row.get(7)?,
            request_path: row.get(8)?,
            source_ip: row.get(9)?,
            policy_file: row.get(10)?,
            metadata_json: row.get(11)?,
            skill_id: row.get(12)?,
        },
        tier2_confidence: row.get(13)?,
        tier3_confidence: row.get(14)?,
    })
}

/// Column `i`'s text as a wire enum (`block`, `request_scanned`, ...).
fn wire_enum<T: DeserializeOwned>(i: usize, text: &str) -> rusqlite::Result<T> {
    T::deserialize(text.into_deserializer()).map_err(|err: serde::de::value::Error| {
        rusqlite::Error::FromSqlConversionFailure(i, Type::Text, Box::new(err))
    })
}

/// A JSON column's text, as `JSON.stringify` wrote it.
fn js_string<T: Serialize>(value: &T) -> Result<String, DatabaseError> {
    to_js_json(value).map(|json| json.to_string()).map_err(|err| {
        DatabaseError::new(format!("Failed to serialise event: {err}")).with_cause(err)
    })
}
