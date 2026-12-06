//! Tier 1: regex pattern matching over normalized and decoded text (TS
//! `src/detection/tier1/index.ts`).

pub mod normalizer;
pub mod patterns;
pub mod scorer;

use std::collections::HashSet;

use self::normalizer::{
    DecodedInput, Utf16Offsets, decode_encodings, decode_leet_speak, fold_obfuscations, normalize,
};
use self::patterns::{PatternRegistry, SOFT_TAG};
use crate::types::{ExtractedText, PatternCategory, PatternMatch};

/// Characters scanned per text when no limit is given (TS default).
pub const DEFAULT_MAX_INPUT_LENGTH: usize = 10_000;
/// Confidence added to a match found in a base64/URL/`\u`-decoded variant.
const DECODED_BOOST: f64 = 0.15;
/// Confidence added to a match found in the leet-decoded variant.
const LEET_BOOST: f64 = 0.1;
/// Confidence added to a match found in the folded variant.
const FOLDED_BOOST: f64 = 0.1;

/// Runs every registry pattern over each text's normalized form and its decoded variants.
#[derive(Debug)]
pub struct Tier1Engine {
    registry: PatternRegistry,
    max_input_length: usize,
}

impl Default for Tier1Engine {
    fn default() -> Self {
        Self::new(None, DEFAULT_MAX_INPUT_LENGTH)
    }
}

impl Tier1Engine {
    /// An engine over `registry` (the builtin patterns when `None`) that scans at most
    /// `max_input_length` characters of each text.
    pub fn new(registry: Option<PatternRegistry>, max_input_length: usize) -> Self {
        Self { registry: registry.unwrap_or_default(), max_input_length }
    }

    /// Number of patterns this engine runs.
    pub fn pattern_count(&self) -> usize {
        self.registry.len()
    }

    /// Whether `pattern_id` is a pattern tagged [`SOFT_TAG`]: one whose matches never decide a
    /// block.
    pub fn is_soft(&self, pattern_id: &str) -> bool {
        self.registry
            .patterns()
            .iter()
            .any(|p| p.definition.id == pattern_id && p.definition.tags.contains(&SOFT_TAG))
    }

    /// All pattern matches over `texts`, deduplicated on `(pattern id, offset, length)` keeping
    /// the first. Offsets and lengths are UTF-16 code units, as in TS, so the same matches
    /// collide.
    pub fn scan(&self, texts: &[ExtractedText]) -> Vec<PatternMatch> {
        let mut matches = Vec::new();
        for text in texts {
            self.scan_text(&text.text, &mut matches);
        }
        let mut seen = HashSet::new();
        matches.retain(|m| seen.insert((m.pattern_id.clone(), m.offset, m.length)));
        matches
    }

    fn scan_text(&self, text: &str, matches: &mut Vec<PatternMatch>) {
        let first = matches.len();
        let text = match text.char_indices().nth(self.max_input_length) {
            Some((end, _)) => {
                tracing::debug!(
                    original_length = text.chars().count(),
                    limit = self.max_input_length,
                    "Input text truncated to length limit before scanning"
                );
                &text[..end]
            }
            None => text,
        };
        let normalized = normalize(text).text;
        self.run_patterns(&normalized, matches);

        // Decoded variants are decoded from the raw text, not the normalized one.
        for decoded in decode_encodings(text) {
            let label = format!("[{} decoded]", decoded.encoding.as_str());
            self.run_variant(&decoded, DECODED_BOOST, &label, matches);
        }
        if let Some(leet) = decode_leet_speak(&normalized) {
            self.run_variant(&leet, LEET_BOOST, "[leet decoded]", matches);
        }

        // The folded variant counts only for what folding revealed: patterns this text did not
        // already match. Encoding and script patterns judge the text as sent, so folded letter
        // runs (`a b c d ...` → `abcd...`) cannot pass for base64.
        if let Some(folded) = fold_obfuscations(text, &normalized) {
            let found: HashSet<&str> =
                matches[first..].iter().map(|m| m.pattern_id.as_str()).collect();
            let mut revealed = Vec::new();
            self.run_variant(&folded, FOLDED_BOOST, "[folded]", &mut revealed);
            revealed.retain(|m| {
                !found.contains(m.pattern_id.as_str())
                    && !matches!(
                        m.category,
                        PatternCategory::EncodedPayload | PatternCategory::UnicodeHomoglyph
                    )
            });
            matches.extend(revealed);
        }
    }

    /// Scan a decoded variant; its matches point at the encoded run and get a confidence boost.
    fn run_variant(
        &self,
        variant: &DecodedInput,
        boost: f64,
        label: &str,
        matches: &mut Vec<PatternMatch>,
    ) {
        let start = matches.len();
        self.run_patterns(&variant.decoded, matches);
        for m in &mut matches[start..] {
            m.confidence = (m.confidence + boost).min(1.0);
            m.offset = variant.original_offset;
            m.length = variant.original_length;
            m.description = format!("{label} {}", m.description);
        }
    }

    fn run_patterns(&self, text: &str, matches: &mut Vec<PatternMatch>) {
        let mut offsets = Utf16Offsets::new(text);
        for pattern in self.registry.patterns() {
            let definition = &pattern.definition;
            matches.extend(pattern.find_matches(text).into_iter().map(|range| {
                let matched_text = &text[range.clone()];
                PatternMatch {
                    pattern_id: definition.id.to_owned(),
                    description: definition.description.to_owned(),
                    tier: 1,
                    category: definition.category,
                    confidence: definition.base_confidence,
                    weight: definition.weight,
                    matched_text: matched_text.to_owned(),
                    offset: offsets.at(range.start),
                    length: matched_text.encode_utf16().count(),
                }
            }));
        }
    }
}
