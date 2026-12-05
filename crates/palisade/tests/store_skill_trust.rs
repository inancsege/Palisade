//! Per-skill trust scores kept in the event store.

// Ported from: test/unit/logging/skill-trust.test.ts

use palisade::store::Store;
use palisade_core::VerdictAction::{Allow, Block, Warn};

fn open_store() -> Store {
    Store::open(":memory:").unwrap()
}

#[test]
fn creates_a_new_skill_at_full_trust_on_first_allow() {
    let store = open_store();
    store.record_skill("web-research", Allow).unwrap();
    let skill = store.skill("web-research").unwrap().expect("skill was recorded");
    assert_eq!(skill.total_requests, 1);
    assert_eq!(skill.blocked_count, 0);
    assert_eq!(skill.warned_count, 0);
    assert_eq!(skill.trust_score, 1.0);
}

#[test]
fn accumulates_request_history_across_actions() {
    let store = open_store();
    store.record_skill("web-research", Allow).unwrap();
    store.record_skill("web-research", Block).unwrap();
    store.record_skill("web-research", Warn).unwrap();
    let skill = store.skill("web-research").unwrap().unwrap();
    assert_eq!(skill.total_requests, 3);
    assert_eq!(skill.blocked_count, 1);
    assert_eq!(skill.warned_count, 1);
}

#[test]
fn lowers_trust_with_each_block_and_recovers_on_clean_activity() {
    let store = open_store();
    store.record_skill("risky-skill", Block).unwrap();
    let after_block = store.skill("risky-skill").unwrap().unwrap();
    assert!(after_block.trust_score < 1.0);
    assert_eq!(after_block.trust_score, 0.2);

    for _ in 0..3 {
        store.record_skill("risky-skill", Allow).unwrap();
    }
    let recovered = store.skill("risky-skill").unwrap().unwrap();
    assert!(recovered.trust_score > after_block.trust_score);
}

#[test]
fn decays_trust_less_severely_for_warnings_than_blocks() {
    let store = open_store();
    store.record_skill("warny", Warn).unwrap();
    let warn_only = store.skill("warny").unwrap().unwrap().trust_score;

    store.record_skill("blocky", Block).unwrap();
    let block_only = store.skill("blocky").unwrap().unwrap().trust_score;

    assert!(warn_only > block_only);
}

#[test]
fn lists_skills_ordered_riskiest_first_with_their_live_scores() {
    let store = open_store();
    store.record_skill("clean", Allow).unwrap();
    store.record_skill("dirty", Block).unwrap();
    store.record_skill("dirty", Block).unwrap();
    store.record_skill("mid", Warn).unwrap();

    let skills = store.skills().unwrap();
    let mut ids: Vec<&str> = skills.iter().map(|s| s.skill_id.as_str()).collect();
    ids.sort_unstable();
    assert_eq!(ids, ["clean", "dirty", "mid"]);
    assert_eq!(skills[0].skill_id, "dirty");
    assert_eq!(skills[0].trust_score, 0.0);
}

#[test]
fn returns_null_for_an_unknown_skill() {
    let store = open_store();
    assert_eq!(store.skill("nope").unwrap(), None);
    assert_eq!(store.skills().unwrap(), []);
}

// Beyond the TS file: the exact decay steps, the id tiebreak of the riskiest-first list,
// first/last-seen bookkeeping and the camelCase JSON the dashboard serves.

#[test]
fn applies_the_typescript_decay_steps_rounded_to_two_decimals() {
    let store = open_store();
    let mut scores = Vec::new();
    for action in [Warn, Warn, Allow, Block, Allow, Allow, Allow, Allow, Allow, Allow, Allow] {
        store.record_skill("s", action).unwrap();
        scores.push(store.skill("s").unwrap().unwrap().trust_score);
    }
    // 1 - .15 = .85, - .15 = .7, + .1 = .8, - .8 = 0 (clamped), then +.1 steps capped at 1.
    assert_eq!(scores, [0.85, 0.7, 0.8, 0.0, 0.1, 0.2, 0.3, 0.4, 0.5, 0.6, 0.7]);
}

#[test]
fn lists_skills_with_equal_trust_by_ascending_id() {
    let store = open_store();
    for id in ["zeta", "alpha", "mid"] {
        store.record_skill(id, Allow).unwrap();
    }
    store.record_skill("risky", Block).unwrap();

    let ids: Vec<String> = store.skills().unwrap().into_iter().map(|s| s.skill_id).collect();
    assert_eq!(ids, ["risky", "alpha", "mid", "zeta"]);
}

#[test]
fn keeps_first_seen_and_advances_last_seen() {
    let store = open_store();
    store.record_skill("s", Allow).unwrap();
    let first = store.skill("s").unwrap().unwrap();
    assert_eq!(first.first_seen, first.last_seen);
    assert_eq!(first.first_seen.len(), "2026-12-05T10:00:00.000Z".len());
    std::thread::sleep(std::time::Duration::from_millis(5));
    store.record_skill("s", Allow).unwrap();
    let second = store.skill("s").unwrap().unwrap();
    assert_eq!(second.first_seen, first.first_seen);
    assert!(second.last_seen > first.last_seen, "{second:?}");
}

#[test]
fn serialises_records_with_the_typescript_field_names() {
    let store = open_store();
    store.record_skill("s", Warn).unwrap();
    let value = serde_json::to_value(store.skill("s").unwrap().unwrap()).unwrap();
    let keys: Vec<&str> = value.as_object().unwrap().keys().map(String::as_str).collect();
    assert_eq!(
        keys,
        [
            "skillId",
            "trustScore",
            "totalRequests",
            "blockedCount",
            "warnedCount",
            "firstSeen",
            "lastSeen"
        ]
    );
}
