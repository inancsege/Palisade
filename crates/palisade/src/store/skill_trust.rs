//! Per-skill trust scores (TS `src/logging/skill-trust.ts`).

use jiff::Timestamp;
use palisade_core::{DatabaseError, VerdictAction};
use rusqlite::{Connection, OptionalExtension, Row, TransactionBehavior, params};
use serde::Serialize;

use super::{Store, count, db_error, to_iso_string};

/// A per-skill trust fact derived from the runtime event stream. `trust_score` starts at 1.0 for
/// a brand-new skill and decays per adverse verdict: every block drops it by 0.8, every warn by
/// 0.15, and clean allows recover 0.1 (capped at 1.0). Counters are kept for introspection.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SkillTrustRecord {
    /// Skill id (the `x-palisade-skill` header).
    pub skill_id: String,
    /// Trust in `[0, 1]`, rounded to two decimals.
    pub trust_score: f64,
    /// Verdicts recorded.
    pub total_requests: u64,
    /// Of which blocks.
    pub blocked_count: u64,
    /// Of which warnings.
    pub warned_count: u64,
    /// First verdict, `toISOString` format.
    pub first_seen: String,
    /// Latest verdict, `toISOString` format.
    pub last_seen: String,
}

const RECOVERY_STEP: f64 = 0.1;
const WARN_STEP: f64 = -0.15;
const BLOCK_STEP: f64 = -0.8;

/// `previous` moved one step for `action`, clamped to `[0, 1]` and rounded to two decimals
/// (`Math.round(x * 100) / 100`; equal to `f64::round` for the non-negative values here).
fn next_score(previous: f64, action: VerdictAction) -> f64 {
    let step = match action {
        VerdictAction::Block => BLOCK_STEP,
        VerdictAction::Warn => WARN_STEP,
        VerdictAction::Allow => RECOVERY_STEP,
    };
    ((previous + step).clamp(0.0, 1.0) * 100.0).round() / 100.0
}

const UPSERT: &str = "INSERT INTO skill_trust (skill_id, trust_score, total_requests, blocked_count, warned_count, first_seen, last_seen)
       VALUES (?, ?, ?, ?, ?, ?, ?)
       ON CONFLICT(skill_id) DO UPDATE SET
         trust_score = excluded.trust_score,
         total_requests = excluded.total_requests,
         blocked_count = excluded.blocked_count,
         warned_count = excluded.warned_count,
         last_seen = excluded.last_seen";

const SELECT_ONE: &str = "SELECT skill_id, trust_score, total_requests, blocked_count, warned_count, first_seen, last_seen FROM skill_trust WHERE skill_id = ?";

const SELECT_ALL: &str = "SELECT skill_id, trust_score, total_requests, blocked_count, warned_count, first_seen, last_seen FROM skill_trust ORDER BY trust_score ASC, skill_id ASC";

impl Store {
    /// Attribute one verdict to `skill_id`, creating its record on first sight.
    pub fn record_skill(&self, skill_id: &str, action: VerdictAction) -> Result<(), DatabaseError> {
        let mut conn = self.conn();
        let mut write = || -> rusqlite::Result<()> {
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            record(&tx, skill_id, action, &to_iso_string(Timestamp::now()))?;
            tx.commit()
        };
        write().map_err(|err| db_error("Failed to record skill trust", err))
    }

    /// The trust record of `skill_id`, if it has one.
    pub fn skill(&self, skill_id: &str) -> Result<Option<SkillTrustRecord>, DatabaseError> {
        get(&self.conn(), skill_id).map_err(|err| db_error("Failed to read skill trust", err))
    }

    /// Every tracked skill, riskiest (lowest trust) first, then by id.
    pub fn skills(&self) -> Result<Vec<SkillTrustRecord>, DatabaseError> {
        let conn = self.conn();
        let read = || -> rusqlite::Result<Vec<SkillTrustRecord>> {
            let mut stmt = conn.prepare_cached(SELECT_ALL)?;
            let rows = stmt.query_map([], to_record)?;
            rows.collect()
        };
        read().map_err(|err| db_error("Failed to list skill trust", err))
    }
}

/// Read-modify-write of one skill's record. The caller holds an immediate transaction, so no
/// other writer can interleave between the read and the upsert.
pub(super) fn record(
    conn: &Connection,
    skill_id: &str,
    action: VerdictAction,
    when: &str,
) -> rusqlite::Result<()> {
    let existing = get(conn, skill_id)?;
    let existing = existing.as_ref();
    let tally = |n: Option<u64>, hit: bool| {
        i64::try_from(n.unwrap_or(0)).unwrap_or(i64::MAX).saturating_add(i64::from(hit))
    };
    conn.prepare_cached(UPSERT)?.execute(params![
        skill_id,
        next_score(existing.map_or(1.0, |s| s.trust_score), action),
        tally(existing.map(|s| s.total_requests), true),
        tally(existing.map(|s| s.blocked_count), action == VerdictAction::Block),
        tally(existing.map(|s| s.warned_count), action == VerdictAction::Warn),
        existing.map_or(when, |s| s.first_seen.as_str()),
        when,
    ])?;
    Ok(())
}

fn get(conn: &Connection, skill_id: &str) -> rusqlite::Result<Option<SkillTrustRecord>> {
    conn.prepare_cached(SELECT_ONE)?.query_row([skill_id], to_record).optional()
}

fn to_record(row: &Row<'_>) -> rusqlite::Result<SkillTrustRecord> {
    Ok(SkillTrustRecord {
        skill_id: row.get(0)?,
        trust_score: row.get(1)?,
        total_requests: count(row, 2)?,
        blocked_count: count(row, 3)?,
        warned_count: count(row, 4)?,
        first_seen: row.get(5)?,
        last_seen: row.get(6)?,
    })
}
