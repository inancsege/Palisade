// Ported from: test/unit/policy/v01-regression.test.ts
//! Backward-compatibility regression suite: every v0.1 policy fixture under
//! `testdata/policy/v01/` must load under the current schema. Fixtures are enumerated from the
//! directory, so dropping a new one in extends coverage and none can be skipped silently.
//!
//! On top of the TS assertions, each fixture must load to exactly the effective policy the TS
//! `loadPolicy` produced at d829a98, recorded in `testdata/policy/v01/effective/<stem>.json`.

use std::path::{Path, PathBuf};

use palisade_core::load_policy;
use serde_json::Value;

fn fixture_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata/policy/v01")
}

fn v01_fixtures() -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(fixture_dir())
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|name| name.ends_with(".yaml") || name.ends_with(".yml"))
        .collect();
    names.sort();
    names
}

#[test]
fn discovers_the_v0_1_fixture_corpus_including_the_example_mirror() {
    let fixtures = v01_fixtures();
    assert!(fixtures.len() >= 3, "{fixtures:?}");
    for expected in ["example-mirror.yaml", "baseline.yaml", "full.yaml"] {
        assert!(fixtures.iter().any(|f| f == expected), "missing {expected}");
    }
}

#[test]
fn validates_and_merges_every_v0_1_fixture_under_the_current_schema() {
    for fixture in v01_fixtures() {
        let merged = load_policy(fixture_dir().join(&fixture))
            .unwrap_or_else(|err| panic!("{fixture}: {err}"));
        // Additive v0.2 tier2 and v0.3 tier3 defaults are populated even for a v0.1 file.
        assert_eq!(merged.detection.tier2.ambiguous_band, [0.0, 0.7], "{fixture}");
        assert!(!merged.detection.tier3.enabled, "{fixture}");
        assert_eq!(merged.version, "1", "{fixture}");
    }
}

#[test]
fn every_v0_1_fixture_loads_to_the_typescript_effective_policy() {
    for fixture in v01_fixtures() {
        let stem = fixture.trim_end_matches(".yaml").trim_end_matches(".yml");
        let expected_path = fixture_dir().join("effective").join(format!("{stem}.json"));
        let expected: Value = serde_json::from_str(
            &std::fs::read_to_string(&expected_path)
                .unwrap_or_else(|err| panic!("{}: {err}", expected_path.display())),
        )
        .unwrap();
        let actual =
            serde_json::to_value(load_policy(fixture_dir().join(&fixture)).unwrap()).unwrap();
        assert_eq!(numbers_as_f64(actual), numbers_as_f64(expected), "{fixture}");
    }
}

/// JS has one number type, so TS wrote `1` where Rust writes `1.0`; compare numerically.
fn numbers_as_f64(value: Value) -> Value {
    match value {
        Value::Number(n) => n.as_f64().map_or(Value::Null, |f| serde_json::json!(f)),
        Value::Array(items) => Value::Array(items.into_iter().map(numbers_as_f64).collect()),
        Value::Object(map) => {
            Value::Object(map.into_iter().map(|(k, v)| (k, numbers_as_f64(v))).collect())
        }
        other => other,
    }
}
