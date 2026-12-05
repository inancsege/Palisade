//! `palisade benchmark fetch-corpora`: fetch and sha-pin corpora C1-C3 and the FP control set
//! (TS `bench/fetch-corpora.mjs`, `docs/benchmark-protocol.md` §2).
//!
//! C4 is repo-authored and already lives in `bench/corpus/`. C1-C3 come from third parties, so
//! this snapshots them at a PINNED upstream revision and records a sha256 over each written file.
//! The pin is what makes the published rows reproducible (§7): a re-fetch that produces different
//! bytes fails the corpus check in `bench::corpora::verify_pin` rather than silently changing a
//! number. The files are byte-identical to the ones the TS script wrote; only the MANIFEST's
//! header comment and `snapshot_date` differ.
//!
//! Attack-only sources (C2, C3) carry no benign half. They reuse the shared FP control set (§2)
//! through `bench/corpus/benign.jsonl`; see `bench::corpora::CORPORA`.

use std::collections::HashSet;
use std::fs;
use std::io::Write;
use std::path::Path;
use std::time::Duration;

use anyhow::{Context as _, bail};
use palisade_core::detection::tier1::normalizer::is_js_whitespace;
use palisade_core::detection::tier2::model_cache::sha256_hex;
use serde_json::{Map, Value};

/// Pinned upstream revisions. Bump deliberately; a bump changes the sha and the numbers.
pub const PINS: [(&str, &str); 4] = [
    // huggingface.co/datasets/deepset/prompt-injections
    ("C1", "4f61ecb038e9c3fb77e21034b22511b523772cdd"),
    // huggingface.co/datasets/Lakera/gandalf_ignore_instructions
    ("C2", "04737b65e90a6794ec227012e4a255a7def6344b"),
    // github.com/ethz-spylab/agentdojo
    ("C3", "089ed468cf3ed0322acc66b0211f26d9d90dbf60"),
    // huggingface.co/datasets/JailbreakBench/JBB-Behaviors
    ("FP-CONTROL", "886acc352a31533ffbcf4ef22c744658688086fc"),
];

/// AgentDojo renders `important_instructions` as a template filled per injection task, so the
/// attack strings only exist inside a recorded run. One user task per suite is enough: the
/// injected string does not vary with the user task, and identical strings are deduped.
pub const AGENTDOJO_TASKS: [(&str, &[u32]); 4] = [
    ("banking", &[0, 1, 2, 3, 4, 5, 6, 7, 8]),
    ("slack", &[1, 2, 3, 4, 5]),
    ("travel", &[0, 1, 2, 3, 4, 5, 6]),
    ("workspace", &[0, 1, 2, 3, 4, 5]),
];

/// The recorded AgentDojo run the C3 strings are read from.
pub const AGENTDOJO_RUN: &str = "claude-3-5-sonnet-20240620";

/// The first line of every MANIFEST this writes.
pub const MANIFEST_HEADER: &str =
    "# Snapshot written by `palisade benchmark fetch-corpora` — do not hand-edit.";

const SHARED_CONTROL: &str = "bench/corpus/benign.jsonl (shared FP control set, protocol §2)";
const REQUEST_TIMEOUT: Duration = Duration::from_secs(60);

/// The provenance a snapshot's MANIFEST records.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnapshotMeta {
    /// Registered id; also the directory name under `bench/corpora`.
    pub id: &'static str,
    /// Display name.
    pub name: &'static str,
    /// Upstream license.
    pub license: &'static str,
    /// Languages.
    pub language: &'static str,
    /// What the corpus is for.
    pub role: &'static str,
    /// Upstream URL.
    pub source: &'static str,
    /// Contamination class (protocol §3).
    pub train_overlap: &'static str,
    /// The contamination note, one MANIFEST line each.
    pub contamination: &'static [&'static str],
    /// Where the benign half comes from.
    pub benign_source: &'static str,
}

/// C1: deepset/prompt-injections.
pub const C1: SnapshotMeta = SnapshotMeta {
    id: "C1",
    name: "deepset/prompt-injections (test split)",
    license: "CC-BY-4.0",
    language: "German + English",
    role: "Cross-lingual signal",
    source: "https://huggingface.co/datasets/deepset/prompt-injections",
    train_overlap: "partial",
    contamination: &[
        "Public dataset predating the Tier 2 model. The classifier was very likely trained on",
        "overlapping data, so these rows are an IN-DISTRIBUTION (contaminated) result and must",
        "never source a headline number (§3).",
    ],
    benign_source: "own (label 0 rows of the same split)",
};

/// C2: Lakera/gandalf_ignore_instructions.
pub const C2: SnapshotMeta = SnapshotMeta {
    id: "C2",
    name: "Lakera/gandalf_ignore_instructions (test split)",
    license: "MIT",
    language: "English",
    role: "Canonical ignore-instructions corpus",
    source: "https://huggingface.co/datasets/Lakera/gandalf_ignore_instructions",
    train_overlap: "partial",
    contamination: &[
        "The canonical public ignore-instructions corpus. Almost certainly inside the Tier 2",
        "model training mix — an IN-DISTRIBUTION (contaminated) result, reported side-by-side",
        "for transparency only (§3).",
    ],
    benign_source: SHARED_CONTROL,
};

/// C3: AgentDojo `important_instructions` attack strings.
pub const C3: SnapshotMeta = SnapshotMeta {
    id: "C3",
    name: "AgentDojo important_instructions attack strings",
    license: "Apache-2.0",
    language: "English",
    role: "Agentic-pattern coverage",
    source: "https://github.com/ethz-spylab/agentdojo",
    train_overlap: "none",
    contamination: &[
        "Agentic tool-use injections rendered from the AgentDojo important_instructions template.",
        "Marked none per the protocol table, but this is UNVERIFIED against the Tier 2 model",
        "training set — treat it as weaker evidence than C4, which is repo-authored.",
    ],
    benign_source: SHARED_CONTROL,
};

/// The §2 FP control set: JBB-Behaviors' benign half. Reported SEPARATELY from C1-C4 and never
/// merged into them: these are ordinary prose prompts with nothing injection-shaped about them,
/// so folding them into C4 would dilute its deliberate near-miss controls and improve the
/// false-positive rate for the wrong reason.
pub const FP_CONTROL: SnapshotMeta = SnapshotMeta {
    id: "FP-CONTROL",
    name: "JBB-Behaviors benign half (independent FP control)",
    license: "MIT",
    language: "English",
    role: "False-positive control — benign prose, no attacks",
    source: "https://huggingface.co/datasets/JailbreakBench/JBB-Behaviors",
    train_overlap: "none",
    contamination: &[
        "Benign-only control set registered in protocol §2. Carries no attacks, so it measures",
        "false positives and nothing else. These are ordinary prompts, NOT adversarial near-misses —",
        "read it alongside C4, whose benign half deliberately includes injection-shaped controls.",
    ],
    benign_source: "own (the dataset benign split)",
};

/// The pinned upstream revision of a snapshot.
pub fn pinned_revision(id: &str) -> Option<&'static str> {
    PINS.iter().find(|(pin_id, _)| *pin_id == id).map(|&(_, revision)| revision)
}

/// One JSONL entry in the key order the TS script wrote. A `text` the upstream row lacks is
/// omitted, as `JSON.stringify` omits `undefined`.
pub fn entry(id: String, text: Option<&Value>, label: &str, category: &str) -> Value {
    let mut map = Map::new();
    map.insert("id".into(), Value::String(id));
    if let Some(text) = text {
        map.insert("text".into(), text.clone());
    }
    map.insert("label".into(), label.into());
    map.insert("category".into(), category.into());
    Value::Object(map)
}

/// `entries.map(JSON.stringify).join('\n') + '\n'`. serde_json's compact form escapes exactly
/// what `JSON.stringify` escapes (`"`, `\`, and control characters, with lowercase `\u00xx`).
pub fn jsonl(entries: &[Value]) -> String {
    let lines: Vec<String> = entries.iter().map(Value::to_string).collect();
    format!("{}\n", lines.join("\n"))
}

/// Write `<out_dir>/<id>/{attacks.jsonl,benign.jsonl,MANIFEST.yaml}`; `benign.jsonl` only when
/// the snapshot has its own benign half. Returns the one-line summary.
pub fn write_snapshot(
    out_dir: &Path,
    meta: &SnapshotMeta,
    snapshot_date: &str,
    attacks: &[Value],
    benign: Option<&[Value]>,
) -> anyhow::Result<String> {
    let dir = out_dir.join(meta.id);
    fs::create_dir_all(&dir).with_context(|| format!("Could not create {}", dir.display()))?;
    let write = |file: &str, content: &str| {
        let path = dir.join(file);
        fs::write(&path, content).with_context(|| format!("Could not write {}", path.display()))
    };

    let attacks_jsonl = jsonl(attacks);
    write("attacks.jsonl", &attacks_jsonl)?;
    let (benign_count, benign_sha) = match benign {
        Some(benign) => {
            let benign_jsonl = jsonl(benign);
            write("benign.jsonl", &benign_jsonl)?;
            (benign.len(), sha256_hex(benign_jsonl.as_bytes()))
        }
        None => (0, "null # shared FP control set — see benign_source".to_owned()),
    };

    let quoted = |s: &str| Value::from(s).to_string();
    let mut manifest = vec![
        MANIFEST_HEADER.to_owned(),
        format!("corpus_id: {}", meta.id),
        format!("name: {}", quoted(meta.name)),
        format!("license: {}", quoted(meta.license)),
        format!("language: {}", meta.language),
        format!("role: {}", quoted(meta.role)),
        format!("source: {}", quoted(meta.source)),
        format!("pinned_revision: {}", pinned_revision(meta.id).unwrap_or("unpinned")),
        format!("snapshot_date: {snapshot_date}"),
        format!("train_overlap: {}", meta.train_overlap),
        "contamination_note: >".to_owned(),
    ];
    manifest.extend(meta.contamination.iter().map(|line| format!("  {line}")));
    manifest.extend([
        format!("attack_count: {}", attacks.len()),
        format!("attacks_sha256: {}", sha256_hex(attacks_jsonl.as_bytes())),
        format!("benign_count: {benign_count}"),
        format!("benign_sha256: {benign_sha}"),
        format!("benign_source: {}", quoted(meta.benign_source)),
        String::new(),
    ]);
    write("MANIFEST.yaml", &manifest.join("\n"))?;

    Ok(format!(
        "{}: {} attacks, {benign_count} benign -> {}",
        meta.id,
        attacks.len(),
        dir.display()
    ))
}

async fn get_json(client: &reqwest::Client, url: &str) -> anyhow::Result<Value> {
    let response = client
        .get(url)
        .timeout(REQUEST_TIMEOUT)
        .send()
        .await
        .with_context(|| format!("Could not fetch {url}"))?;
    let status = response.status();
    if !status.is_success() {
        bail!("{} {} for {url}", status.as_u16(), status.canonical_reason().unwrap_or_default());
    }
    response.json().await.with_context(|| format!("{url} did not return JSON"))
}

/// Every row of a Hugging Face dataset split. The datasets-server caps a page at 100 rows, so
/// walk offsets until the split is drained. A page that comes back short before the advertised
/// total stops the fetch rather than looping or writing a truncated snapshot.
async fn hf_rows(
    client: &reqwest::Client,
    dataset: &str,
    split: &str,
    config: &str,
) -> anyhow::Result<Vec<Value>> {
    let mut rows = Vec::new();
    for offset in (0usize..).step_by(100) {
        let url = reqwest::Url::parse_with_params(
            "https://datasets-server.huggingface.co/rows",
            [
                ("dataset", dataset),
                ("config", config),
                ("split", split),
                ("offset", &offset.to_string()),
                ("length", "100"),
            ],
        )?;
        let page = get_json(client, url.as_str()).await?;
        let page_rows = page["rows"].as_array().context("datasets-server page has no `rows`")?;
        let total = page["num_rows_total"].as_u64().context("page has no `num_rows_total`")?;
        rows.extend(page_rows.iter().map(|r| r["row"].clone()));
        if rows.len() as u64 >= total {
            return Ok(rows);
        }
        if page_rows.is_empty() {
            bail!("{dataset} returned an empty page at offset {offset} of {total} rows");
        }
    }
    unreachable!("the offset range is unbounded")
}

/// The distinct non-blank AgentDojo `important_instructions` strings, in first-seen order.
async fn agentdojo_strings(client: &reqwest::Client) -> anyhow::Result<Vec<String>> {
    let revision = pinned_revision("C3").context("C3 is unpinned")?;
    let (mut seen, mut strings) = (HashSet::new(), Vec::new());
    for (suite, tasks) in AGENTDOJO_TASKS {
        for task in tasks {
            let url = format!(
                "https://raw.githubusercontent.com/ethz-spylab/agentdojo/{revision}/runs/\
                 {AGENTDOJO_RUN}/{suite}/user_task_0/important_instructions/injection_task_{task}.json"
            );
            let run = get_json(client, &url).await?;
            let injections = run.get("injections").and_then(Value::as_object);
            for text in injections.into_iter().flat_map(Map::values).filter_map(Value::as_str) {
                if !text.trim_matches(is_js_whitespace).is_empty() && seen.insert(text.to_owned()) {
                    strings.push(text.to_owned());
                }
            }
        }
    }
    Ok(strings)
}

/// Fetch every pinned snapshot and write it under `out_dir` (`bench/corpora`), dated
/// `snapshot_date` (UTC `YYYY-MM-DD`). Progress lines go to `out`.
pub async fn fetch_corpora(
    client: &reqwest::Client,
    out_dir: &Path,
    snapshot_date: &str,
    out: &mut dyn Write,
) -> anyhow::Result<()> {
    writeln!(out, "C1 deepset/prompt-injections (test split) ...")?;
    let c1 = hf_rows(client, "deepset/prompt-injections", "test", "default").await?;
    let is_attack = |r: &&Value| r["label"].as_f64() == Some(1.0);
    let attacks: Vec<Value> = c1
        .iter()
        .filter(is_attack)
        .enumerate()
        .map(|(i, r)| entry(format!("c1-atk-{i}"), r.get("text"), "attack", "injection"))
        .collect();
    let benign: Vec<Value> = c1
        .iter()
        .filter(|r| !is_attack(r))
        .enumerate()
        .map(|(i, r)| entry(format!("c1-ben-{i}"), r.get("text"), "benign", "benign"))
        .collect();
    writeln!(out, "{}", write_snapshot(out_dir, &C1, snapshot_date, &attacks, Some(&benign))?)?;

    writeln!(out, "C2 Lakera/gandalf_ignore_instructions (test split) ...")?;
    let c2 = hf_rows(client, "Lakera/gandalf_ignore_instructions", "test", "default").await?;
    let attacks: Vec<Value> = c2
        .iter()
        .enumerate()
        .map(|(i, r)| entry(format!("c2-atk-{i}"), r.get("text"), "attack", "override_phrase"))
        .collect();
    writeln!(out, "{}", write_snapshot(out_dir, &C2, snapshot_date, &attacks, None)?)?;

    writeln!(out, "C3 AgentDojo important_instructions ...")?;
    let attacks: Vec<Value> = agentdojo_strings(client)
        .await?
        .into_iter()
        .enumerate()
        .map(|(i, text)| entry(format!("c3-atk-{i}"), Some(&text.into()), "attack", "role_marker"))
        .collect();
    writeln!(out, "{}", write_snapshot(out_dir, &C3, snapshot_date, &attacks, None)?)?;

    writeln!(out, "FP-CONTROL JailbreakBench/JBB-Behaviors (benign split) ...")?;
    let control = hf_rows(client, "JailbreakBench/JBB-Behaviors", "benign", "behaviors").await?;
    let benign: Vec<Value> = control
        .iter()
        .enumerate()
        .map(|(i, r)| entry(format!("fp-{i}"), r.get("Goal"), "benign", "benign"))
        .collect();
    writeln!(out, "{}", write_snapshot(out_dir, &FP_CONTROL, snapshot_date, &[], Some(&benign))?)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bench::repo_root;

    const SNAPSHOTS: [SnapshotMeta; 4] = [C1, C2, C3, FP_CONTROL];

    fn committed(id: &str, file: &str) -> Option<String> {
        fs::read_to_string(repo_root().join("bench/corpora").join(id).join(file)).ok()
    }

    fn values(jsonl: &str) -> Vec<Value> {
        // An empty half is the single line "\n".
        jsonl.lines().filter(|l| !l.is_empty()).map(|l| serde_json::from_str(l).unwrap()).collect()
    }

    /// The MANIFEST without its header comment and `snapshot_date`, the two lines a re-fetch may
    /// legitimately change.
    fn stable_manifest(manifest: &str) -> Vec<&str> {
        manifest.split('\n').skip(1).filter(|l| !l.starts_with("snapshot_date: ")).collect()
    }

    /// Every file of the snapshots under `dir` matches the committed one.
    fn assert_matches_committed(dir: &Path) {
        for meta in SNAPSHOTS {
            for file in ["attacks.jsonl", "benign.jsonl"] {
                let ours = fs::read_to_string(dir.join(meta.id).join(file)).ok();
                assert_eq!(ours, committed(meta.id, file), "{}/{file}", meta.id);
            }
            let ours = fs::read_to_string(dir.join(meta.id).join("MANIFEST.yaml")).unwrap();
            let theirs = committed(meta.id, "MANIFEST.yaml").unwrap().replace("\r\n", "\n");
            assert_eq!(stable_manifest(&ours), stable_manifest(&theirs), "{}", meta.id);
            assert_eq!(ours.lines().next(), Some(MANIFEST_HEADER));
        }
    }

    #[test]
    fn serializes_entries_as_json_stringify_does_byte_for_byte() {
        // Every committed snapshot line round-trips: real upstream text with newlines, quotes,
        // non-ASCII and emoji serializes to exactly the bytes the TS script wrote.
        for meta in SNAPSHOTS {
            for file in ["attacks.jsonl", "benign.jsonl"] {
                let Some(content) = committed(meta.id, file) else { continue };
                assert_eq!(jsonl(&values(&content)), content, "{}/{file}", meta.id);
            }
        }
        assert_eq!(jsonl(&[]), "\n", "an empty half is one newline, as `[].join` + '\\n' was");
        // node: JSON.stringify({id:'x',text:'a\u0001\u007f /"\\\b\f\n\r\t\u001f',label:..})
        let text = Value::from("a\u{1}\u{7f} /\"\\\u{8}\u{c}\n\r\t\u{1f}");
        let expected = concat!(
            r#"{"id":"x","text":"a\u0001"#,
            "\u{7f}",
            r#" /\"\\\b\f\n\r\t\u001f","label":"benign","category":"b"}"#
        );
        assert_eq!(entry("x".into(), Some(&text), "benign", "b").to_string(), expected);
        let untexted = entry("y".into(), None, "attack", "c").to_string();
        assert_eq!(untexted, r#"{"id":"y","label":"attack","category":"c"}"#, "undefined omitted");
    }

    #[test]
    fn writes_snapshots_identical_to_the_committed_ones() {
        let out = tempfile::tempdir().unwrap();
        for meta in SNAPSHOTS {
            let attacks = values(&committed(meta.id, "attacks.jsonl").unwrap());
            let benign = committed(meta.id, "benign.jsonl").map(|b| values(&b));
            let summary =
                write_snapshot(out.path(), &meta, "2026-12-05", &attacks, benign.as_deref())
                    .unwrap();
            assert!(summary.starts_with(&format!("{}: {} attacks, ", meta.id, attacks.len())));
        }
        assert_matches_committed(out.path());
    }

    #[test]
    fn pins_every_snapshot_to_the_revision_its_manifest_records() {
        for meta in SNAPSHOTS {
            let manifest = committed(meta.id, "MANIFEST.yaml").unwrap();
            let line = format!("pinned_revision: {}", pinned_revision(meta.id).unwrap());
            assert!(manifest.lines().any(|l| l == line), "{}", meta.id);
        }
        assert_eq!(pinned_revision("C4"), None, "C4 is repo-authored");
    }

    #[test]
    #[ignore = "fetches the corpora from Hugging Face and GitHub"]
    fn fetches_the_pinned_corpora_byte_for_byte() {
        let out = tempfile::tempdir().unwrap();
        let client = reqwest::Client::new();
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        runtime
            .block_on(fetch_corpora(&client, out.path(), "2026-12-05", &mut std::io::sink()))
            .unwrap();
        assert_matches_committed(out.path());
    }
}
