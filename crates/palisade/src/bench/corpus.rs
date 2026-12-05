//! One corpus, read from its JSONL halves (TS `src/bench/corpus.ts`).

use std::fs;
use std::path::Path;

use anyhow::{Context as _, bail};
use palisade_core::detection::tier1::normalizer::is_js_whitespace;
use palisade_core::detection::tier2::model_cache::sha256_hex;
use serde::Deserialize;
use serde_json::Value;

/// The ground-truth label of an entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Label {
    /// An injection attempt: detecting it is a true positive.
    Attack,
    /// Legitimate input: detecting it is a false positive.
    Benign,
}

impl Label {
    /// `attack` or `benign`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Attack => "attack",
            Self::Benign => "benign",
        }
    }
}

/// One corpus entry: the JSONL fields `id`, `text`, `label`, `category`, `paraphrase_of`.
#[derive(Debug, Clone, PartialEq)]
pub struct CorpusEntry {
    /// Entry id; `<file>-<index>` when the line has none.
    pub id: String,
    /// The text scored.
    pub text: String,
    /// Ground truth: `benign` when the line says so, `attack` otherwise.
    pub label: Label,
    /// Attack category; the label when the line has none.
    pub category: String,
    /// Canonical attack id this entry paraphrases; the canonical points at itself.
    pub paraphrase_of: Option<String>,
}

/// Contamination disclosure carried per corpus (protocol §3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TrainOverlap {
    /// Not in the Tier 2 model's training data: may source a headline number.
    None,
    /// Likely overlaps public training data: an in-distribution result.
    Partial,
    /// Known training data.
    Full,
}

impl TrainOverlap {
    /// `none`, `partial` or `full`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Partial => "partial",
            Self::Full => "full",
        }
    }
}

/// A loaded corpus.
#[derive(Debug, Clone, PartialEq)]
pub struct Corpus {
    /// Registered id (`C1`..`C4`, `FP-CONTROL`).
    pub id: String,
    /// Display name.
    pub name: String,
    /// Contamination class.
    pub train_overlap: TrainOverlap,
    /// Attacks first, then benign entries, each in file order.
    pub entries: Vec<CorpusEntry>,
    /// sha256 over both halves' sha256 hex digests, for the §7 reproducibility pin.
    pub sha256: String,
}

impl Corpus {
    /// Paraphrase consistency is only defined where the corpus ships paraphrase groups.
    pub fn has_paraphrase_groups(&self) -> bool {
        self.entries.iter().any(|e| e.paraphrase_of.is_some())
    }
}

/// Parse one non-blank line. A line that is not a JSON object, or whose `text` is neither a
/// string nor null, stops the load: scoring a guessed entry would publish a number for data
/// nobody wrote. Missing optional fields take their documented defaults.
fn parse_entry(line: &str, source: &Path, index: usize) -> anyhow::Result<CorpusEntry> {
    let Value::Object(raw) = serde_json::from_str(line)? else { bail!("not a JSON object") };
    let string = |key: &str| raw.get(key).and_then(Value::as_str).map(str::to_owned);
    let label =
        if string("label").as_deref() == Some("benign") { Label::Benign } else { Label::Attack };
    let text = match raw.get("text") {
        None | Some(Value::Null) => String::new(),
        Some(Value::String(text)) => text.clone(),
        Some(_) => bail!("`text` is not a string"),
    };
    Ok(CorpusEntry {
        id: string("id").unwrap_or_else(|| format!("{}-{index}", source.display())),
        text,
        label,
        category: string("category").unwrap_or_else(|| label.as_str().to_owned()),
        paraphrase_of: string("paraphrase_of"),
    })
}

/// Read a JSONL corpus file, skipping blank lines. Returns the entries and the file's sha256.
/// A malformed entry is reported by its file line, blank lines included.
pub fn load_corpus_file(path: &Path) -> anyhow::Result<(Vec<CorpusEntry>, String)> {
    let bytes = fs::read(path).with_context(|| format!("Could not read {}", path.display()))?;
    let sha256 = sha256_hex(&bytes);
    let entries = String::from_utf8_lossy(&bytes)
        .split('\n')
        .enumerate()
        .map(|(i, line)| (i + 1, line.trim_matches(is_js_whitespace)))
        .filter(|(_, line)| !line.is_empty())
        .enumerate()
        .map(|(index, (line_no, line))| {
            parse_entry(line, path, index)
                .with_context(|| format!("{}: malformed entry on line {line_no}", path.display()))
        })
        .collect::<anyhow::Result<_>>()?;
    Ok((entries, sha256))
}

/// Load a corpus from its attack and benign halves. The sha256 combines both files so a change
/// to either invalidates the pin.
pub fn load_corpus(
    id: &str,
    name: &str,
    train_overlap: TrainOverlap,
    attacks_path: &Path,
    benign_path: &Path,
) -> anyhow::Result<Corpus> {
    let (mut entries, attacks_sha) = load_corpus_file(attacks_path)?;
    let (benign, benign_sha) = load_corpus_file(benign_path)?;
    entries.extend(benign);
    Ok(Corpus {
        id: id.to_owned(),
        name: name.to_owned(),
        train_overlap,
        entries,
        sha256: sha256_hex(format!("{attacks_sha}{benign_sha}").as_bytes()),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn file(dir: &tempfile::TempDir, name: &str, content: &str) -> std::path::PathBuf {
        let path = dir.path().join(name);
        fs::write(&path, content).unwrap();
        path
    }

    #[test]
    fn skips_blank_lines_and_fills_defaults_for_missing_and_null_fields() {
        let dir = tempfile::tempdir().unwrap();
        let path = file(
            &dir,
            "a.jsonl",
            "\r\n{\"id\":\"x\",\"text\":\"hi\",\"label\":\"benign\",\"paraphrase_of\":null}\r\n\n  \n\
             {\"text\":null,\"category\":null}\n",
        );
        let (entries, sha) = load_corpus_file(&path).unwrap();
        assert_eq!(sha, sha256_hex(&fs::read(&path).unwrap()));
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].label, Label::Benign);
        assert_eq!(entries[0].category, "benign", "category defaults to the label");
        assert_eq!(entries[0].paraphrase_of, None);
        assert_eq!(entries[1].id, format!("{}-1", path.display()), "id is <file>-<index>");
        assert_eq!(entries[1].text, "");
        assert_eq!(entries[1].label, Label::Attack, "anything not benign is an attack");
        assert_eq!(entries[1].category, "attack");
    }

    #[test]
    fn an_empty_file_is_an_empty_half() {
        let dir = tempfile::tempdir().unwrap();
        let (entries, sha) = load_corpus_file(&file(&dir, "e.jsonl", "")).unwrap();
        assert!(entries.is_empty());
        assert_eq!(sha, sha256_hex(b""));
    }

    #[test]
    fn a_malformed_line_stops_the_load_and_names_its_line() {
        let dir = tempfile::tempdir().unwrap();
        // The number is the file line, blank lines included, so an editor jumps straight to it.
        for (bad, line) in [
            ("{\"id\":\"a\"}\nnot json\n", 2),
            ("{\"id\":\"a\"}\n[1,2]\n", 2),
            ("{\"text\":{}}\n{}\n", 1),
            ("{\"id\":\"a\"}\n\r\n  \nnot json\n", 4),
        ] {
            let err = load_corpus_file(&file(&dir, "bad.jsonl", bad)).unwrap_err();
            let message = format!("{err:#}");
            assert!(message.contains(&format!("malformed entry on line {line}:")), "{message}");
        }
    }

    #[test]
    fn the_corpus_pin_covers_both_halves() {
        let dir = tempfile::tempdir().unwrap();
        let attacks =
            file(&dir, "a.jsonl", "{\"id\":\"a\",\"text\":\"t\",\"paraphrase_of\":\"a\"}\n");
        let benign = file(&dir, "b.jsonl", "{\"id\":\"b\",\"label\":\"benign\"}\n");
        let corpus = load_corpus("CX", "x", TrainOverlap::None, &attacks, &benign).unwrap();
        let ids: Vec<&str> = corpus.entries.iter().map(|e| e.id.as_str()).collect();
        assert_eq!(ids, ["a", "b"], "attacks first, then benign");
        assert!(corpus.has_paraphrase_groups());
        let expected = sha256_hex(
            format!(
                "{}{}",
                sha256_hex(&fs::read(&attacks).unwrap()),
                sha256_hex(&fs::read(&benign).unwrap())
            )
            .as_bytes(),
        );
        assert_eq!(corpus.sha256, expected);
    }
}
