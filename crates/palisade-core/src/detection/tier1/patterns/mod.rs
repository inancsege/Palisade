//! The Tier 1 pattern registry (TS `src/detection/tier1/patterns/index.ts`).
//!
//! Patterns are hand-ported from the TS JavaScript regexes (non-Unicode mode) into `regex`
//! syntax: `\d` is `[0-9]`, `.` is spelled as JavaScript's (no line terminators), a JS `m` flag
//! compiles as `(?mR)` so `^` also matches after `\r`, and the one lookahead pattern is a
//! `regex` plus a filter. `regex` is linear-time, so no pattern can backtrack catastrophically.
//!
//! Decoded variants are scanned without normalizing, so whitespace is spelled per pattern:
//! - JS `\s` is `[\s\u{FEFF}]`, the union of both sets (JS has U+FEFF, Rust has U+0085), so
//!   Rust is never weaker than TS.
//! - JS `\S` and `[^\s]` are spelled out as JavaScript's exact non-space class.
//! - A JS multi-line `^` also starts a line after U+2028/U+2029, which `regex` cannot do, so
//!   `(?:^|\n)` is `(?:^|[\n\u{2028}\u{2029}])`. Such a match includes the separator, as it
//!   already includes a `\n`; TS starts it just after.

pub mod delimiter_escapes;
pub mod encoded_payloads;
pub mod exfiltration;
pub mod override_phrases;
pub mod role_markers;

use std::ops::Range;
use std::sync::LazyLock;

use regex::Regex;

use self::delimiter_escapes::DELIMITER_ESCAPE_PATTERNS;
use self::encoded_payloads::ENCODED_PAYLOAD_PATTERNS;
use self::exfiltration::EXFILTRATION_PATTERNS;
use self::override_phrases::OVERRIDE_PHRASE_PATTERNS;
use self::role_markers::ROLE_MARKER_PATTERNS;
use crate::error::DetectionError;
use crate::types::{PatternCategory, PatternDefinition};

/// Id of the one pattern whose TS regex used lookahead; it is a `regex` plus a filter.
pub const MIXED_SCRIPT_ID: &str = "encoded:mixed-script-suspicious";

/// Tag of a soft pattern: one with everyday benign uses. Soft evidence alone, however much of it,
/// never blocks; a block needs at least one match of a pattern without this tag.
pub const SOFT_TAG: &str = "soft";

/// Every builtin pattern definition, in registry order.
pub fn builtin_patterns() -> impl Iterator<Item = &'static PatternDefinition> {
    [
        ROLE_MARKER_PATTERNS,
        DELIMITER_ESCAPE_PATTERNS,
        OVERRIDE_PHRASE_PATTERNS,
        ENCODED_PAYLOAD_PATTERNS,
        EXFILTRATION_PATTERNS,
    ]
    .into_iter()
    .flatten()
}

/// An enabled builtin definition without tags. Arguments follow the TS field order.
#[expect(clippy::too_many_arguments, reason = "one argument per PatternDefinition field")]
const fn builtin(
    id: &'static str,
    name: &'static str,
    category: PatternCategory,
    regex: &'static str,
    flags: &'static str,
    base_confidence: f64,
    weight: f64,
    description: &'static str,
) -> PatternDefinition {
    PatternDefinition {
        id,
        name,
        category,
        regex,
        flags: Some(flags),
        base_confidence,
        weight,
        description,
        tags: &[],
        enabled: true,
    }
}

/// `definition` tagged [`SOFT_TAG`]. Soft builtins also keep confidence 0.65, weight 0.45 and no
/// `g` flag, so their score stays low when they do appear beside a hard match.
const fn soft(definition: PatternDefinition) -> PatternDefinition {
    PatternDefinition { tags: &[SOFT_TAG], ..definition }
}

/// TS `encoded:mixed-script-suspicious` was `(?=\S*[A-Za-z])(?=\S*[\u0400-\u04FF])\S{4,}`:
/// a maximal non-space run of 4+ UTF-16 units holding both a Latin and a Cyrillic letter. Its
/// `regex` matches the whole non-space run around a Cyrillic letter; this checks the length and
/// the Latin letter.
fn has_latin_and_cyrillic(run: &str) -> bool {
    run.chars().map(char::len_utf16).sum::<usize>() >= 4
        && run.bytes().any(|b| b.is_ascii_alphabetic())
}

/// A pattern definition compiled into a matcher.
#[derive(Debug, Clone)]
pub struct CompiledPattern {
    /// The definition.
    pub definition: PatternDefinition,
    regex: Regex,
    /// The TS `g` flag: report every match rather than the first.
    global: bool,
    /// Keeps only the regex matches it accepts (the lookahead pattern).
    filter: Option<fn(&str) -> bool>,
}

impl CompiledPattern {
    /// Compile `definition`, applying its TS flags (`gi` when none are given).
    pub fn new(definition: PatternDefinition) -> Result<Self, DetectionError> {
        let flags = definition.flags.unwrap_or("gi");
        let inline: String = [('i', "i"), ('m', "mR"), ('s', "s")]
            .into_iter()
            .filter(|(flag, _)| flags.contains(*flag))
            .map(|(_, inline)| inline)
            .collect();
        let source = if inline.is_empty() {
            definition.regex.to_owned()
        } else {
            format!("(?{inline}){}", definition.regex)
        };
        let regex = Regex::new(&source).map_err(|e| {
            DetectionError::new(format!("invalid pattern {}", definition.id)).with_cause(e)
        })?;
        Ok(Self {
            definition,
            regex,
            global: flags.contains('g'),
            filter: (definition.id == MIXED_SCRIPT_ID)
                .then_some(has_latin_and_cyrillic as fn(&str) -> bool),
        })
    }

    /// Byte ranges of the matches in `text`: every match for a `g` pattern, otherwise the first.
    pub fn find_matches(&self, text: &str) -> Vec<Range<usize>> {
        let matches = self
            .regex
            .find_iter(text)
            .filter(|m| self.filter.is_none_or(|accept| accept(m.as_str())))
            .map(|m| m.range());
        if self.global { matches.collect() } else { matches.take(1).collect() }
    }
}

/// Builtin patterns compiled once per process; registries clone them.
static BUILTIN_COMPILED: LazyLock<Vec<CompiledPattern>> = LazyLock::new(|| {
    builtin_patterns()
        .filter(|definition| definition.enabled)
        .map(|definition| {
            CompiledPattern::new(*definition)
                .unwrap_or_else(|e| panic!("builtin pattern does not compile: {e:?}"))
        })
        .collect()
});

/// The compiled patterns Tier 1 runs, builtins first.
#[derive(Debug, Clone)]
pub struct PatternRegistry {
    patterns: Vec<CompiledPattern>,
}

impl Default for PatternRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl PatternRegistry {
    /// A registry holding every enabled builtin pattern.
    pub fn new() -> Self {
        Self { patterns: BUILTIN_COMPILED.clone() }
    }

    /// Compile and add a pattern (enabled or not, as in TS).
    pub fn add_pattern(&mut self, definition: PatternDefinition) -> Result<(), DetectionError> {
        self.patterns.push(CompiledPattern::new(definition)?);
        Ok(())
    }

    /// All patterns, in order.
    pub fn patterns(&self) -> &[CompiledPattern] {
        &self.patterns
    }

    /// The patterns of one category.
    pub fn patterns_in(&self, category: PatternCategory) -> impl Iterator<Item = &CompiledPattern> {
        self.patterns.iter().filter(move |p| p.definition.category == category)
    }

    /// Number of patterns.
    pub fn len(&self) -> usize {
        self.patterns.len()
    }

    /// Whether the registry has no patterns.
    pub fn is_empty(&self) -> bool {
        self.patterns.is_empty()
    }
}
