//! Event queries and stats against events of known age: the `since`/`until`, event-type, action,
//! limit and offset filters, one pattern hit per match, and the ten-pattern cap of the stats.
//!
//! Beyond the TS files: test/unit/logging never exercised these filters, which `audit`, `report`
//! and the dashboard rely on. The store stamps every event "now", so the tests rewrite
//! `timestamp` through a raw connection.

use std::path::Path;

use jiff::Timestamp;
use palisade::store::{EventRow, NewEvent, Store};
use palisade_core::{
    EventQueryFilters, EventType, PatternCategory, PatternCount, PatternMatch, VerdictAction,
};
use rusqlite::{Connection, params};

use EventType::{InjectionDetected, RequestBlocked, RequestScanned, RequestWarned};
use VerdictAction::{Allow, Block, Warn};

/// Request id, event type, action and the timestamp the row ends up with.
type Seed = (&'static str, EventType, VerdictAction, &'static str);

/// Mixed types and actions, a month or more apart. `jun` is a `request_blocked` event whose
/// action is `warn` and `dec` a `block` of another type, so type and action filters disagree.
const SEEDS: [Seed; 6] = [
    ("jan", RequestBlocked, Block, "2026-01-01T00:00:00.000Z"),
    ("mar", RequestScanned, Allow, "2026-03-01T00:00:00.000Z"),
    ("may", RequestWarned, Warn, "2026-05-01T00:00:00.000Z"),
    ("jun", RequestBlocked, Warn, "2026-06-01T00:00:00.000Z"),
    ("sep", RequestScanned, Allow, "2026-09-01T00:00:00.000Z"),
    ("dec", InjectionDetected, Block, "2026-12-01T00:00:00.000Z"),
];

/// A file store holding `seeds`, logged through the store and then backdated.
fn seeded_store(dir: &Path, seeds: &[Seed]) -> Store {
    let path = dir.join("queries.db");
    let store = Store::open(&path).unwrap();
    for &(request_id, event_type, action, _) in seeds {
        store.log_event(&NewEvent::new(request_id, event_type, action, 0.5)).unwrap();
    }
    let conn = Connection::open(&path).unwrap();
    for &(request_id, _, _, timestamp) in seeds {
        let updated = conn
            .execute(
                "UPDATE events SET timestamp = ?1 WHERE request_id = ?2",
                params![timestamp, request_id],
            )
            .unwrap();
        assert_eq!(updated, 1, "{request_id}");
    }
    store
}

fn at(iso: &str) -> Timestamp {
    iso.parse().unwrap()
}

/// The request ids `filters` selects, in query order.
fn ids(store: &Store, filters: EventQueryFilters) -> Vec<String> {
    let rows: Vec<EventRow> = store.query_events(&filters).unwrap();
    rows.into_iter().map(|row| row.record.request_id).collect()
}

#[test]
fn since_counts_and_lists_only_events_at_or_after_the_bound() {
    let dir = tempfile::tempdir().unwrap();
    let store = seeded_store(dir.path(), &SEEDS);
    // `may` sits exactly on the bound and is included.
    let since = at("2026-05-01T00:00:00Z");

    let stats = store.stats(since).unwrap();
    let counts = (stats.total_requests, stats.blocked_count, stats.warned_count);
    assert_eq!((counts, stats.allowed_count), ((4, 1, 2), 1));

    let listed = ids(&store, EventQueryFilters { since: Some(since), ..Default::default() });
    assert_eq!(listed, ["dec", "sep", "jun", "may"]);

    // A bound past every event selects nothing.
    let later = at("2026-12-01T00:00:00.001Z");
    assert_eq!(store.stats(later).unwrap().total_requests, 0);
    assert!(ids(&store, EventQueryFilters { since: Some(later), ..Default::default() }).is_empty());
}

#[test]
fn until_excludes_later_events_and_includes_one_exactly_at_the_bound() {
    let dir = tempfile::tempdir().unwrap();
    let store = seeded_store(dir.path(), &SEEDS);
    let until = Some(at("2026-06-01T00:00:00Z"));

    assert_eq!(
        ids(&store, EventQueryFilters { until, ..Default::default() }),
        ["jun", "may", "mar", "jan"]
    );
    let since = Some(at("2026-05-01T00:00:00Z"));
    assert_eq!(
        ids(&store, EventQueryFilters { since, until, ..Default::default() }),
        ["jun", "may"]
    );
}

#[test]
fn event_type_and_action_filters_select_matching_rows_alone_and_combined() {
    let dir = tempfile::tempdir().unwrap();
    let store = seeded_store(dir.path(), &SEEDS);
    let blocked_type = Some(RequestBlocked);
    let warn = Some(Warn);

    assert_eq!(
        ids(&store, EventQueryFilters { event_type: blocked_type, ..Default::default() }),
        ["jun", "jan"]
    );
    assert_eq!(
        ids(&store, EventQueryFilters { action: warn, ..Default::default() }),
        ["jun", "may"]
    );
    let both = EventQueryFilters { event_type: blocked_type, action: warn, ..Default::default() };
    assert_eq!(ids(&store, both), ["jun"]);
    let none =
        EventQueryFilters { event_type: blocked_type, action: Some(Allow), ..Default::default() };
    assert!(ids(&store, none).is_empty());
}

#[test]
fn limit_keeps_the_newest_and_offset_skips_them() {
    let dir = tempfile::tempdir().unwrap();
    let store = seeded_store(dir.path(), &SEEDS);

    assert_eq!(
        ids(&store, EventQueryFilters { limit: Some(2), ..Default::default() }),
        ["dec", "sep"]
    );
    assert_eq!(
        ids(&store, EventQueryFilters { offset: Some(1), ..Default::default() }),
        ["sep", "jun", "may", "mar", "jan"]
    );
    let page = EventQueryFilters { limit: Some(2), offset: Some(1), ..Default::default() };
    assert_eq!(ids(&store, page), ["sep", "jun"]);
}

#[test]
fn query_without_a_limit_returns_the_100_newest() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("many.db");
    let store = Store::open(&path).unwrap();
    for i in 1..=105 {
        store.log_event(&NewEvent::new(format!("r-{i}"), RequestScanned, Allow, 0.0)).unwrap();
    }
    // One second apart, in logging order (`id` is 1..=105).
    Connection::open(&path)
        .unwrap()
        .execute(
            "UPDATE events SET timestamp = strftime('%Y-%m-%dT%H:%M:%fZ', '2026-01-01', '+' || id || ' seconds')",
            [],
        )
        .unwrap();

    let listed = ids(&store, EventQueryFilters::default());
    let newest: Vec<String> = (6..=105).rev().map(|i| format!("r-{i}")).collect();
    assert_eq!(listed, newest);
    // The 100 is a default, not a cap.
    assert_eq!(
        ids(&store, EventQueryFilters { limit: Some(1000), ..Default::default() }).len(),
        105
    );
}

#[test]
fn every_match_counts_as_a_pattern_hit_even_when_a_pattern_repeats() {
    let hit = |pattern_id: &str| PatternMatch {
        pattern_id: pattern_id.into(),
        description: "d".into(),
        tier: 1,
        category: PatternCategory::OverridePhrase,
        confidence: 0.9,
        weight: 1.0,
        matched_text: "x".into(),
        offset: 0,
        length: 1,
    };
    let store = Store::open(":memory:").unwrap();
    let matches = vec![
        hit("override:ignore-previous"),
        hit("role-marker:system-colon"),
        hit("override:ignore-previous"),
    ];
    store
        .log_event(&NewEvent {
            matches: Some(matches),
            ..NewEvent::new("r-1", RequestBlocked, Block, 0.9)
        })
        .unwrap();

    let top = store.stats(Timestamp::UNIX_EPOCH).unwrap().top_patterns;
    let count = |pattern_id: &str, count| PatternCount { pattern_id: pattern_id.into(), count };
    assert_eq!(top, [count("override:ignore-previous", 2), count("role-marker:system-colon", 1)]);
}

#[test]
fn stats_list_only_the_ten_most_hit_patterns() {
    let hit = |pattern_id: String| PatternMatch {
        pattern_id,
        description: "d".into(),
        tier: 1,
        category: PatternCategory::OverridePhrase,
        confidence: 0.9,
        weight: 1.0,
        matched_text: "x".into(),
        offset: 0,
        length: 1,
    };
    let store = Store::open(":memory:").unwrap();
    // `p-00` hit once, `p-01` twice, ... `p-11` twelve times: 12 patterns, distinct counts.
    for n in 0..12u64 {
        let matches = (0..=n).map(|_| hit(format!("p-{n:02}"))).collect();
        store
            .log_event(&NewEvent {
                matches: Some(matches),
                ..NewEvent::new(format!("r-{n}"), RequestBlocked, Block, 0.9)
            })
            .unwrap();
    }

    let top = store.stats(Timestamp::UNIX_EPOCH).unwrap().top_patterns;
    let expected: Vec<PatternCount> = (2..12u64)
        .rev()
        .map(|n| PatternCount { pattern_id: format!("p-{n:02}"), count: n + 1 })
        .collect();
    assert_eq!(top, expected);
}
