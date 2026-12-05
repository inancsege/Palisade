//! Tier 2 tokenizer (T2-03, D05): the model's `tokenizer.json`, loaded with the HF `tokenizers`
//! crate (the implementation behind HF's Python tokenizers).
//!
//! - [`Tier2Tokenizer::tokenize`]: raw text → token ids, so the stride-384 chunker knows token
//!   boundaries.
//! - [`Tier2Tokenizer::decode_window`]: one window of ids → text, the seam inference feeds to the
//!   classifier.
//! - [`Tier2Tokenizer::encode_for_model`]: a window's text → the classifier's input ids.
//!
//! D05: Tier 2 tokenizes the RAW (un-normalized) input text, NOT the Tier 1 normalized text, so
//! the token distribution matches the model's training distribution. `tokenize` adds no special
//! tokens so the chunker windows the bare ids; each decoded window is re-encoded (and re-gets
//! `[CLS]`/`[SEP]`) for the classifier, as the transformers.js text-classification pipeline did.

use std::path::Path;

use tokenizers::Tokenizer;

use crate::error::DetectionError;

/// The model's tokenizer plus the decode cleanup its `tokenizer_config.json` asks for.
pub struct Tier2Tokenizer {
    inner: Tokenizer,
    clean_up_tokenization_spaces: bool,
}

impl Tier2Tokenizer {
    /// Load `<model_dir>/tokenizer.json`, and `clean_up_tokenization_spaces` from
    /// `<model_dir>/tokenizer_config.json` (default `true`, as transformers did).
    pub fn load(model_dir: &Path) -> Result<Self, DetectionError> {
        let path = model_dir.join("tokenizer.json");
        let inner = Tokenizer::from_file(&path).map_err(|err| {
            DetectionError::new(format!("Could not load the Tier 2 tokenizer {}", path.display()))
                .with_cause(err)
        })?;
        let clean_up_tokenization_spaces = std::fs::read(model_dir.join("tokenizer_config.json"))
            .ok()
            .and_then(|bytes| serde_json::from_slice::<serde_json::Value>(&bytes).ok())
            .and_then(|config| config.get("clean_up_tokenization_spaces")?.as_bool())
            .unwrap_or(true);
        Ok(Self { inner, clean_up_tokenization_spaces })
    }

    /// Token ids of RAW (un-normalized, D05) text, without special tokens.
    pub fn tokenize(&self, text: &str) -> Result<Vec<u32>, DetectionError> {
        let encoding = self.inner.encode(text, false).map_err(encode_error)?;
        Ok(encoding.get_ids().to_vec())
    }

    /// The text of one chunker window: special tokens skipped, then the tokenization-space
    /// cleanup when the tokenizer config enables it.
    pub fn decode_window(&self, ids: &[u32]) -> Result<String, DetectionError> {
        let text = self.inner.decode(ids, true).map_err(|err| {
            DetectionError::new("Could not decode a Tier 2 window").with_cause(err)
        })?;
        Ok(if self.clean_up_tokenization_spaces { clean_up_tokenization(&text) } else { text })
    }

    /// The classifier input for `text`: ids with the special tokens (`[CLS] … [SEP]`) and their
    /// token type ids. Not truncated: the chunker already bounds a window.
    pub fn encode_for_model(&self, text: &str) -> Result<(Vec<u32>, Vec<u32>), DetectionError> {
        let encoding = self.inner.encode(text, true).map_err(encode_error)?;
        Ok((encoding.get_ids().to_vec(), encoding.get_type_ids().to_vec()))
    }
}

fn encode_error(err: tokenizers::Error) -> DetectionError {
    DetectionError::new("Could not tokenize Tier 2 input").with_cause(err)
}

/// Remove simple English tokenization artifacts (spaces before punctuation and in contractions),
/// exactly as transformers' `clean_up_tokenization` does.
pub fn clean_up_tokenization(text: &str) -> String {
    const RULES: [(&str, &str); 10] = [
        (" .", "."),
        (" ?", "?"),
        (" !", "!"),
        (" ,", ","),
        (" ' ", "'"),
        (" n't", "n't"),
        (" 'm", "'m"),
        (" 's", "'s"),
        (" 've", "'ve"),
        (" 're", "'re"),
    ];
    RULES.iter().fold(text.to_owned(), |text, (from, to)| text.replace(from, to))
}

#[cfg(test)]
mod tests {
    // Ported from: test/unit/detection/tier2/tokenizer.test.ts
    //
    // TS mocked `@huggingface/transformers`; here a tiny word-level `tokenizer.json` written to a
    // temp dir stands in for the 700 MB model, so load/encode/decode run for real.
    use super::*;

    /// Word-level vocab with `[CLS]`/`[SEP]` added by the post-processor, so special-token
    /// handling is observable.
    const TOKENIZER_JSON: &str = r#"{
      "version": "1.0",
      "truncation": null,
      "padding": null,
      "added_tokens": [
        {"id": 0, "content": "[UNK]", "single_word": false, "lstrip": false, "rstrip": false, "normalized": false, "special": true},
        {"id": 1, "content": "[CLS]", "single_word": false, "lstrip": false, "rstrip": false, "normalized": false, "special": true},
        {"id": 2, "content": "[SEP]", "single_word": false, "lstrip": false, "rstrip": false, "normalized": false, "special": true}
      ],
      "normalizer": null,
      "pre_tokenizer": {"type": "Whitespace"},
      "post_processor": {
        "type": "TemplateProcessing",
        "single": [{"SpecialToken": {"id": "[CLS]", "type_id": 0}}, {"Sequence": {"id": "A", "type_id": 0}}, {"SpecialToken": {"id": "[SEP]", "type_id": 0}}],
        "pair": [{"Sequence": {"id": "A", "type_id": 0}}, {"Sequence": {"id": "B", "type_id": 1}}],
        "special_tokens": {
          "[CLS]": {"id": "[CLS]", "ids": [1], "tokens": ["[CLS]"]},
          "[SEP]": {"id": "[SEP]", "ids": [2], "tokens": ["[SEP]"]}
        }
      },
      "decoder": {"type": "WordPiece", "prefix": "@@", "cleanup": false},
      "model": {
        "type": "WordLevel",
        "vocab": {"[UNK]": 0, "[CLS]": 1, "[SEP]": 2, "Ignore": 3, "all": 4, "previous": 5, "instructions": 6, "ALL": 7, "PREVIOUS": 8, "some": 9, "text": 10, ".": 11},
        "unk_token": "[UNK]"
      }
    }"#;

    fn model_dir(tokenizer_config: Option<&str>) -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("tokenizer.json"), TOKENIZER_JSON).unwrap();
        if let Some(config) = tokenizer_config {
            std::fs::write(dir.path().join("tokenizer_config.json"), config).unwrap();
        }
        dir
    }

    fn loaded() -> (tempfile::TempDir, Tier2Tokenizer) {
        let dir = model_dir(None);
        let tok = Tier2Tokenizer::load(dir.path()).unwrap();
        (dir, tok)
    }

    mod unloaded_state {
        use super::*;

        #[test]
        fn load_fails_when_the_model_dir_has_no_tokenizer() {
            // TS returned [] / "" from an unloaded singleton; in Rust an unloaded tokenizer cannot
            // exist, so the equivalent guard is that loading a dir without one is an error.
            let dir = tempfile::tempdir().unwrap();
            assert!(Tier2Tokenizer::load(dir.path()).is_err());
        }
    }

    mod loaded_via_tokenizer_json {
        use super::*;

        #[test]
        fn load_reads_tokenizer_json_from_the_model_dir() {
            let (_dir, tok) = loaded();
            assert_eq!(tok.tokenize("some text").unwrap(), [9, 10]);
        }

        #[test]
        fn tokenize_returns_the_encoded_id_array() {
            let (_dir, tok) = loaded();
            assert_eq!(tok.tokenize("Ignore all previous instructions").unwrap(), [3, 4, 5, 6]);
        }

        #[test]
        fn tokenize_adds_no_special_tokens() {
            let (_dir, tok) = loaded();
            let ids = tok.tokenize("some text").unwrap();
            assert!(!ids.contains(&1) && !ids.contains(&2), "{ids:?}");
            // ...while the model encoding does add them.
            assert_eq!(tok.encode_for_model("some text").unwrap().0, [1, 9, 10, 2]);
        }

        #[test]
        fn tokenize_passes_the_raw_text_through_unchanged() {
            let (_dir, tok) = loaded();
            // Case and whitespace are not normalized here (D05): the upper-case words keep their
            // own ids and the zero-width space survives as an unknown token.
            let raw = "  Ignore\tALL  PREVIOUS\u{200b}instructions  ";
            assert_eq!(tok.tokenize(raw).unwrap(), [3, 7, 8, 0, 6]);
        }

        #[test]
        fn decode_window_skips_special_tokens_and_returns_the_text() {
            let (_dir, tok) = loaded();
            assert_eq!(
                tok.decode_window(&[1, 3, 4, 5, 6, 2]).unwrap(),
                "Ignore all previous instructions"
            );
        }

        #[test]
        fn decode_window_cleans_up_tokenization_spaces_unless_the_config_disables_it() {
            let (_dir, tok) = loaded();
            assert_eq!(tok.decode_window(&[9, 10, 11]).unwrap(), "some text.");

            let dir = model_dir(Some(r#"{"clean_up_tokenization_spaces": false}"#));
            let tok = Tier2Tokenizer::load(dir.path()).unwrap();
            assert_eq!(tok.decode_window(&[9, 10, 11]).unwrap(), "some text .");
        }
    }

    #[test]
    fn clean_up_tokenization_matches_transformers() {
        assert_eq!(
            clean_up_tokenization("a . b ? c ! d , e ' f do n't I 'm it 's we 've they 're"),
            "a. b? c! d, e'f don't I'm it's we've they're"
        );
    }
}
