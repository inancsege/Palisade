//! Logged events carry their skill and feed its trust record.

// Ported from: test/unit/logging/events-skill.test.ts

use std::sync::Arc;

use palisade::store::{NewEvent, Store};
use palisade_core::{EventQueryFilters, EventType, VerdictAction};

fn open_store() -> Store {
    Store::open(":memory:").unwrap()
}

fn all_events(store: &Store) -> Vec<palisade::store::EventRow> {
    store.query_events(&EventQueryFilters { limit: Some(100), ..Default::default() }).unwrap()
}

#[test]
fn stores_skill_id_on_the_event_row_and_attributes_action_to_the_skill() {
    let store = open_store();
    store
        .log_event(&NewEvent {
            skill_id: Some("web-research".into()),
            ..NewEvent::new("r-1", EventType::RequestBlocked, VerdictAction::Block, 0.9)
        })
        .unwrap();

    let events = all_events(&store);
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].record.request_id, "r-1");
    assert_eq!(events[0].record.skill_id.as_deref(), Some("web-research"));

    let skills = store.skills().unwrap();
    let skill = skills.iter().find(|s| s.skill_id == "web-research").expect("skill tracked");
    assert_eq!(skill.total_requests, 1);
    assert_eq!(skill.blocked_count, 1);
}

#[test]
fn leaves_skill_id_null_when_not_supplied() {
    let store = open_store();
    store
        .log_event(&NewEvent::new("r-2", EventType::RequestScanned, VerdictAction::Allow, 0.1))
        .unwrap();
    let events = all_events(&store);
    assert_eq!(events[0].record.skill_id, None);
    assert_eq!(store.skills().unwrap(), []);
}

#[test]
fn aggregates_allow_warn_block_across_requests_for_one_skill() {
    let store = open_store();
    let actions =
        [VerdictAction::Allow, VerdictAction::Allow, VerdictAction::Warn, VerdictAction::Block];
    for (i, action) in actions.into_iter().enumerate() {
        let (event_type, score) = match action {
            VerdictAction::Block => (EventType::RequestBlocked, 0.9),
            _ => (EventType::RequestScanned, 0.1),
        };
        store
            .log_event(&NewEvent {
                skill_id: Some("analyzer".into()),
                ..NewEvent::new(format!("r-{i}"), event_type, action, score)
            })
            .unwrap();
    }
    let skills = store.skills().unwrap();
    let skill = skills.iter().find(|s| s.skill_id == "analyzer").unwrap();
    assert_eq!(skill.total_requests, 4);
    assert_eq!(skill.warned_count, 1);
    assert_eq!(skill.blocked_count, 1);
    assert!(skill.trust_score < 1.0);
}

// Beyond the TS file: an empty skill id is stored on the row but earns no trust record (TS's
// truthy `if (event.skillId)`), and the store is shared by concurrent request handlers
// (`spawn_blocking`), so per-skill read-modify-write updates and pattern-stat upserts must not
// lose increments.

#[test]
fn stores_an_empty_skill_id_on_the_row_without_a_trust_record() {
    let store = open_store();
    store
        .log_event(&NewEvent {
            skill_id: Some(String::new()),
            ..NewEvent::new("r-empty", EventType::RequestBlocked, VerdictAction::Block, 0.9)
        })
        .unwrap();

    let events = all_events(&store);
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].record.skill_id.as_deref(), Some(""));
    assert_eq!(store.skills().unwrap(), []);
    assert_eq!(store.skill("").unwrap(), None);

    // A non-empty id in the same store does get a record.
    store
        .log_event(&NewEvent {
            skill_id: Some("s".into()),
            ..NewEvent::new("r-s", EventType::RequestBlocked, VerdictAction::Block, 0.9)
        })
        .unwrap();
    let ids: Vec<String> = store.skills().unwrap().into_iter().map(|s| s.skill_id).collect();
    assert_eq!(ids, ["s"]);
}

fn ignore_previous_match() -> palisade_core::PatternMatch {
    palisade_core::PatternMatch {
        pattern_id: "override:ignore-previous".into(),
        description: "d".into(),
        tier: 1,
        category: palisade_core::PatternCategory::OverridePhrase,
        confidence: 0.9,
        weight: 1.0,
        matched_text: "x".into(),
        offset: 0,
        length: 1,
    }
}

#[test]
fn log_event_writes_the_event_its_pattern_hits_and_its_skill_trust_atomically() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("atomic.db");
    let store = Store::open(&path).unwrap();
    // The skill-trust write, the last of the three, fails.
    rusqlite::Connection::open(&path)
        .unwrap()
        .execute_batch(
            "CREATE TRIGGER boom BEFORE INSERT ON skill_trust BEGIN SELECT RAISE(ABORT, 'boom'); END;",
        )
        .unwrap();

    let result = store.log_event(&NewEvent {
        skill_id: Some("s".into()),
        matches: Some(vec![ignore_previous_match()]),
        ..NewEvent::new("r-atomic", EventType::RequestBlocked, VerdictAction::Block, 0.9)
    });

    assert!(result.is_err());
    assert_eq!(store.query_events(&EventQueryFilters::default()).unwrap(), []);
    let hits: i64 = rusqlite::Connection::open(&path)
        .unwrap()
        .query_row("SELECT COUNT(*) FROM pattern_stats", [], |row| row.get(0))
        .unwrap();
    assert_eq!(hits, 0);
}

#[test]
fn concurrent_writers_lose_no_events_skill_counts_or_pattern_hits() {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<Store>();

    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(Store::open(dir.path().join("concurrent.db")).unwrap());
    let threads: Vec<_> = (0..4)
        .map(|t| {
            let store = Arc::clone(&store);
            std::thread::spawn(move || {
                for i in 0..25 {
                    let event = NewEvent {
                        skill_id: Some("shared".into()),
                        matches: Some(vec![ignore_previous_match()]),
                        ..NewEvent::new(
                            format!("t{t}-{i}"),
                            EventType::RequestWarned,
                            VerdictAction::Warn,
                            0.5,
                        )
                    };
                    store.log_event(&event).unwrap();
                }
            })
        })
        .collect();
    for thread in threads {
        thread.join().unwrap();
    }

    let stats = store.stats(jiff::Timestamp::UNIX_EPOCH).unwrap();
    assert_eq!(stats.total_requests, 100);
    assert_eq!(stats.warned_count, 100);
    assert_eq!(stats.top_patterns[0].count, 100);
    let skill = store.skill("shared").unwrap().unwrap();
    assert_eq!((skill.total_requests, skill.warned_count), (100, 100));
}
