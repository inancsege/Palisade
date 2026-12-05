// Ported from: test/unit/detection/tier2/model-cache.test.ts
//! The Tier 2 model cache: cache-root resolution, install presence, the sha256 tamper gate and
//! the pins.
//!
//! TS set and restored `PALISADE_MODELS_DIR` / `XDG_CACHE_HOME`; Rust tests share one process
//! and may not mutate the environment, so precedence is tested on `cache_root_from`, the pure
//! function `resolve_cache_root` applies to the real environment.

use std::ffi::OsString;
use std::path::{Path, PathBuf};

use palisade_core::DetectionError;
use palisade_core::detection::tier2::model_cache::{
    MODEL_FILES, MODEL_REPO, MODEL_SHA, ORT_RELEASE, cache_root_from, is_installed, model_dir_for,
    model_files_present, ort_platform, resolve_cache_root, sha256_file, sha256_hex, verify_hash,
};
use regex::Regex;

/// An environment holding only `vars`.
fn env(vars: &[(&str, &str)]) -> impl Fn(&str) -> Option<OsString> {
    let vars: Vec<(String, OsString)> =
        vars.iter().map(|(k, v)| ((*k).to_owned(), OsString::from(v))).collect();
    move |key| vars.iter().find(|(k, _)| k == key).map(|(_, v)| v.clone())
}

fn hex64() -> Regex {
    Regex::new("^[0-9a-f]{64}$").unwrap()
}

mod resolve_cache_root_precedence {
    use super::*;

    #[test]
    fn returns_palisade_models_dir_verbatim_when_set() {
        let vars = env(&[("PALISADE_MODELS_DIR", "/tmp/models"), ("XDG_CACHE_HOME", "/ignored")]);
        assert_eq!(cache_root_from(vars, Some("/home/u".into())), Path::new("/tmp/models"));
    }

    #[test]
    fn falls_back_to_xdg_cache_home_palisade_models_when_palisade_models_dir_unset() {
        let root = cache_root_from(env(&[("XDG_CACHE_HOME", "/xdg")]), Some("/home/u".into()));
        assert_eq!(root, Path::new("/xdg").join("palisade").join("models"));
    }

    #[test]
    fn falls_back_to_home_cache_palisade_models_when_both_unset() {
        let root = cache_root_from(env(&[]), Some("/home/u".into()));
        assert_eq!(root, Path::new("/home/u").join(".cache").join("palisade").join("models"));
    }

    #[test]
    fn treats_empty_values_as_unset() {
        let vars = env(&[("PALISADE_MODELS_DIR", ""), ("XDG_CACHE_HOME", "")]);
        let root = cache_root_from(vars, Some("/home/u".into()));
        assert_eq!(root, Path::new("/home/u").join(".cache").join("palisade").join("models"));
    }

    #[test]
    fn resolve_cache_root_applies_the_precedence_to_the_process_environment() {
        let expected = cache_root_from(|k| std::env::var_os(k), std::env::home_dir());
        assert_eq!(resolve_cache_root(), expected);
    }
}

mod model_dir_for_joins {
    use super::*;

    #[test]
    fn joins_the_cache_root_with_the_sha_subdir() {
        assert_eq!(model_dir_for("abc123"), resolve_cache_root().join("abc123"));
    }
}

mod is_installed_presence {
    use super::*;

    #[test]
    fn is_false_for_a_non_existent_model_dir() {
        let tmp = tempfile::tempdir().unwrap();
        assert!(!model_files_present(&tmp.path().join("nope")));
        assert!(!is_installed("nope-not-a-commit-sha"));
    }

    #[test]
    fn is_true_only_when_both_onnx_model_onnx_and_config_json_exist() {
        let tmp = tempfile::tempdir().unwrap();
        let dir: PathBuf = tmp.path().join("sha-x");
        std::fs::create_dir_all(dir.join("onnx")).unwrap();

        // Only config.json present → false.
        std::fs::write(dir.join("config.json"), "{}").unwrap();
        assert!(!model_files_present(&dir));

        // Only onnx/model.onnx present → false.
        std::fs::remove_file(dir.join("config.json")).unwrap();
        std::fs::write(dir.join("onnx").join("model.onnx"), "x").unwrap();
        assert!(!model_files_present(&dir));

        // Both present → true.
        std::fs::write(dir.join("config.json"), "{}").unwrap();
        assert!(model_files_present(&dir));
    }
}

mod verify_hash_tamper_gate {
    use super::*;

    /// sha256("palisade").
    const PALISADE_SHA: &str = "31bcf00e541432c9fa66278f0606407d5114079c8ecb5908d9397df51a64438c";

    #[test]
    fn returns_true_when_the_sha256_matches_case_insensitively() {
        assert!(verify_hash(b"palisade", PALISADE_SHA));
        assert!(verify_hash(b"palisade", &PALISADE_SHA.to_uppercase()));
    }

    #[test]
    fn returns_false_on_any_mismatch() {
        assert!(!verify_hash(b"palisade", &"a".repeat(64)));
        // sha256("tamper"): a different, valid-format digest.
        let tamper = "8a452d1573b7d0ebad5cb04928387a4bf5495027d956d6992f51e966afb50123";
        assert!(!verify_hash(b"palisade", tamper));
    }

    #[test]
    fn sha256_file_hashes_the_file_contents() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("f");
        std::fs::write(&path, b"palisade").unwrap();
        assert_eq!(sha256_file(&path).unwrap(), PALISADE_SHA);
        assert_eq!(sha256_hex(b"palisade"), PALISADE_SHA);
    }
}

mod detection_error_code_discriminant {
    use super::*;

    #[test]
    fn a_given_code_becomes_the_code() {
        let e = DetectionError::with_code("x", "tier2_model_missing");
        assert_eq!(e.code(), "tier2_model_missing");
    }

    #[test]
    fn no_code_gives_the_default_code_and_no_cause() {
        let e = DetectionError::new("x");
        assert_eq!(e.code(), "DETECTION_ERROR");
        assert!(e.cause.is_none());
    }

    #[test]
    fn a_cause_keeps_the_default_code() {
        let e = DetectionError::new("x").with_cause(std::io::Error::other("e"));
        assert_eq!(e.code(), "DETECTION_ERROR");
        assert_eq!(e.cause.map(|c| c.to_string()).as_deref(), Some("e"));
    }

    #[test]
    fn a_code_and_a_cause_together() {
        let e = DetectionError::with_code("x", "tier2_model_missing")
            .with_cause(std::io::Error::other("boom"));
        assert_eq!(e.code(), "tier2_model_missing");
        assert_eq!(e.cause.map(|c| c.to_string()).as_deref(), Some("boom"));
    }
}

mod pinned_model_identity {
    use super::*;

    #[test]
    fn model_sha_is_a_concrete_40_char_lowercase_hex_commit_not_main() {
        assert!(Regex::new("^[0-9a-f]{40}$").unwrap().is_match(MODEL_SHA));
        assert_ne!(MODEL_SHA, "main");
    }

    #[test]
    fn model_repo_is_the_chosen_base_model() {
        assert_eq!(MODEL_REPO, "protectai/deberta-v3-base-prompt-injection-v2");
    }

    #[test]
    fn model_files_pins_each_required_file_with_a_64_char_sha256() {
        assert!(!MODEL_FILES.is_empty());
        for f in MODEL_FILES {
            assert!(!f.path.is_empty());
            assert!(hex64().is_match(f.sha256), "{f:?}");
        }
        let paths: Vec<&str> = MODEL_FILES.iter().map(|f| f.path).collect();
        assert!(paths.contains(&"config.json"));
        assert!(paths.contains(&"onnx/model.onnx"));
    }
}

mod pinned_onnx_runtime {
    use super::*;

    #[test]
    fn this_host_has_an_onnx_runtime_platform_key() {
        if cfg!(any(
            all(windows, target_arch = "x86_64"),
            all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64")),
            target_os = "macos"
        )) {
            assert!(ort_platform().is_some());
        }
    }

    #[test]
    fn onnx_runtime_is_pinned_for_every_supported_platform() {
        let release = ORT_RELEASE.expect("an ONNX Runtime release is pinned");
        let mut platforms: Vec<&str> = release.archives.iter().map(|a| a.platform).collect();
        platforms.sort_unstable();
        assert_eq!(platforms, ["linux-aarch64", "linux-x64", "osx-arm64", "osx-x86_64", "win-x64"]);
        if let Some(host) = ort_platform() {
            assert!(release.archive_for(host).is_some(), "{host}");
        }
    }

    #[test]
    fn every_pinned_archive_is_complete() {
        let release = ORT_RELEASE.expect("an ONNX Runtime release is pinned");
        assert!(Regex::new(r"^1\.\d+\.\d+$").unwrap().is_match(release.version));
        for archive in release.archives {
            assert!(hex64().is_match(archive.sha256), "{archive:?}");
            assert!(archive.url.starts_with("https://"), "{archive:?}");
            assert!(archive.url.contains(release.version), "{archive:?}");
            assert!(!archive.libraries.is_empty(), "{archive:?}");
        }
    }

    #[test]
    fn every_pinned_archives_dylib_is_the_file_name_of_one_of_its_libraries() {
        let release = ORT_RELEASE.expect("an ONNX Runtime release is pinned");
        for archive in release.archives {
            let file_names: Vec<&str> =
                archive.libraries.iter().map(|l| l.rsplit('/').next().unwrap()).collect();
            assert!(file_names.contains(&archive.dylib), "{archive:?}");
        }
    }
}
