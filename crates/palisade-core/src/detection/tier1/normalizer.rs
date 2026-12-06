//! Text normalization and decoding ahead of Tier 1 pattern matching (TS
//! `src/detection/tier1/normalizer.ts`).
//!
//! The TS regexes ran in JavaScript's non-Unicode mode, so this port keeps JavaScript's
//! definitions where they differ from Rust's: `\s` is [`is_js_whitespace`], `.` excludes all four
//! JS line terminators, and a multi-line `^` also matches after `\r`, U+2028 and U+2029.

use std::borrow::Cow;
use std::sync::LazyLock;

use base64::Engine as _;
use base64::alphabet;
use base64::engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig};
use regex::{Captures, Regex};
use unicode_normalization::UnicodeNormalization;
use unicode_normalization::char::is_combining_mark;

/// The result of [`normalize`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NormalizedInput {
    /// The normalized text that Tier 1 patterns run against.
    pub text: String,
    /// The input, unchanged.
    pub original: String,
}

/// How a [`DecodedInput`] was decoded.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Encoding {
    /// Base64.
    Base64,
    /// Percent-encoding (`decodeURIComponent`).
    Url,
    /// `\uXXXX` escapes.
    UnicodeEscape,
    /// Leet-speak digit/symbol substitutions.
    Leet,
    /// Obfuscated words folded back in place ([`fold_obfuscations`]).
    Folded,
}

impl Encoding {
    /// The TS name (`base64`, `url`, `unicode_escape`, `leet`), or `folded`, which TS lacked.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Base64 => "base64",
            Self::Url => "url",
            Self::UnicodeEscape => "unicode_escape",
            Self::Leet => "leet",
            Self::Folded => "folded",
        }
    }
}

/// A decoded variant of (part of) the input, scanned in addition to the normalized text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedInput {
    /// How it was decoded.
    pub encoding: Encoding,
    /// The decoded text.
    pub decoded: String,
    /// Offset of the encoded run in the text it was decoded from, in UTF-16 code units.
    pub original_offset: usize,
    /// Length of the encoded run in UTF-16 code units.
    pub original_length: usize,
}

/// Converts byte offsets in a text to UTF-16 code-unit offsets (JavaScript string indices). Each
/// call counts on from the previous offset, so ascending offsets cost linear time in total; an
/// earlier offset recounts from the start.
#[derive(Debug)]
pub(super) struct Utf16Offsets<'a> {
    text: &'a str,
    byte: usize,
    unit: usize,
}

impl<'a> Utf16Offsets<'a> {
    pub(super) fn new(text: &'a str) -> Self {
        Self { text, byte: 0, unit: 0 }
    }

    /// The UTF-16 offset of byte offset `byte`, which must be on a char boundary.
    pub(super) fn at(&mut self, byte: usize) -> usize {
        if byte < self.byte {
            (self.byte, self.unit) = (0, 0);
        }
        self.unit += self.text[self.byte..byte].encode_utf16().count();
        self.byte = byte;
        self.unit
    }
}

/// JavaScript's `\s` (and `String.prototype.trim`'s set): Rust's `White_Space` without U+0085,
/// plus U+FEFF.
pub fn is_js_whitespace(c: char) -> bool {
    (c.is_whitespace() && c != '\u{85}') || c == '\u{FEFF}'
}

/// JavaScript's `\s` without `\n`, as a regex class body.
const JS_HSPACE: &str =
    r"\t\x0B\x0C\r \u{A0}\u{1680}\u{2000}-\u{200A}\u{2028}\u{2029}\u{202F}\u{205F}\u{3000}\u{FEFF}";
/// JavaScript's `.` (no `s` flag).
const JS_DOT: &str = r"[^\n\r\u{2028}\u{2029}]";

/// Zero-width and invisible format characters: ZWSP, ZWNJ, ZWJ, BOM, soft hyphen, word joiner,
/// Mongolian vowel separator, bidi controls (LRM, RLM, LRE, RLE, PDF, LRO, RLO), bidi isolates
/// (LRI, RLI, FSI, PDI) and variation selectors VS1-VS16.
fn is_zero_width(c: char) -> bool {
    matches!(c,
        '\u{200B}' | '\u{200C}' | '\u{200D}' | '\u{FEFF}' | '\u{00AD}' | '\u{2060}' | '\u{180E}'
        | '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
        | '\u{FE00}'..='\u{FE0F}')
}

/// Cyrillic and Greek homoglyphs of Latin letters.
fn homoglyph(c: char) -> Option<char> {
    Some(match c {
        // Cyrillic lowercase
        '\u{0430}' => 'a',
        '\u{0435}' => 'e',
        '\u{043E}' => 'o',
        '\u{0440}' => 'p',
        '\u{0441}' => 'c',
        '\u{0443}' => 'y',
        '\u{0445}' => 'x',
        '\u{04BB}' => 'h',
        '\u{0456}' => 'i',
        '\u{0458}' => 'j',
        '\u{0455}' => 's',
        // Cyrillic uppercase
        '\u{0410}' => 'A',
        '\u{0412}' => 'B',
        '\u{0415}' => 'E',
        '\u{041A}' => 'K',
        '\u{041C}' => 'M',
        '\u{041D}' => 'H',
        '\u{041E}' => 'O',
        '\u{0420}' => 'P',
        '\u{0421}' => 'C',
        '\u{0422}' => 'T',
        '\u{0425}' => 'X',
        '\u{0405}' => 'S',
        '\u{0408}' => 'J',
        '\u{0406}' => 'I',
        // Greek lowercase
        '\u{03BF}' => 'o',
        '\u{03BD}' => 'v',
        '\u{03BA}' => 'k',
        '\u{03C5}' => 'u',
        // Greek uppercase
        '\u{0391}' => 'A',
        '\u{0392}' => 'B',
        '\u{0395}' => 'E',
        '\u{0396}' => 'Z',
        '\u{0397}' => 'H',
        '\u{0399}' => 'I',
        '\u{039A}' => 'K',
        '\u{039C}' => 'M',
        '\u{039D}' => 'N',
        '\u{039F}' => 'O',
        '\u{03A1}' => 'P',
        '\u{03A4}' => 'T',
        '\u{03A5}' => 'Y',
        '\u{03A7}' => 'X',
        _ => return None,
    })
}

/// The characters [`leet`] maps.
static LEET_RE: LazyLock<Regex> = LazyLock::new(|| re(r"[013457@$!]"));

/// Leet-speak substitutions: the minimal security-focused set.
fn leet(c: char) -> Option<char> {
    Some(match c {
        '0' => 'o',
        '1' | '!' => 'i',
        '3' => 'e',
        '4' | '@' => 'a',
        '5' | '$' => 's',
        '7' => 't',
        _ => return None,
    })
}

/// Compile a regex that is a fixed, tested constant.
fn re(pattern: &str) -> Regex {
    Regex::new(pattern).unwrap_or_else(|e| panic!("invalid built-in regex {pattern}: {e}"))
}

// Markdown. Code fences and headers are anchored at JS multi-line `^`, which `^` in Rust cannot
// express (it ignores `\r`, U+2028 and U+2029), so they match at positions picked by
// `remove_at_line_starts`. Fences are line-anchored for ReDoS safety (no `[\s\S]*?`).
static CODE_FENCE_RE: LazyLock<Regex> = LazyLock::new(|| re(r"\A```[^\n]*"));
static INLINE_CODE_RE: LazyLock<Regex> = LazyLock::new(|| re(r"`([^`]+)`"));
static IMAGE_RE: LazyLock<Regex> = LazyLock::new(|| re(r"!\[([^\]]*)\]\([^)]*\)"));
static LINK_RE: LazyLock<Regex> = LazyLock::new(|| re(r"\[([^\]]*)\]\([^)]*\)"));
// TS `(\*\*|__)(.*?)\1` and `(\*|_)(.*?)\1`, with the backreference spelled out.
static BOLD_RE: LazyLock<Regex> =
    LazyLock::new(|| re(&format!(r"\*\*({JS_DOT}*?)\*\*|__({JS_DOT}*?)__")));
static ITALIC_RE: LazyLock<Regex> =
    LazyLock::new(|| re(&format!(r"\*({JS_DOT}*?)\*|_({JS_DOT}*?)_")));
static HEADER_RE: LazyLock<Regex> = LazyLock::new(|| re(&format!(r"\A#{{1,6}}[{JS_HSPACE}\n]+")));
/// JavaScript's line terminators, after which a multi-line `^` matches.
static LINE_TERMINATOR_RE: LazyLock<Regex> = LazyLock::new(|| re(r"[\n\r\u{2028}\u{2029}]"));
// TS `/[^\S\n]+/g`. Most text has nothing to collapse, which one `is_match` settles.
static HSPACE_RUN_RE: LazyLock<Regex> = LazyLock::new(|| re(&format!("[{JS_HSPACE}]+")));
static COLLAPSIBLE_RE: LazyLock<Regex> =
    LazyLock::new(|| re(&format!("[[{JS_HSPACE}]--[ ]]|[{JS_HSPACE}]{{2}}")));
static HTML_ENTITY_RE: LazyLock<Regex> =
    LazyLock::new(|| re(r"(?i)&(?:lt|gt|amp|quot|apos|#39|#x27|#x2F|#47);"));

// Decoders. The nested quantifiers are fixed-count, and `regex` is linear-time regardless.
static BASE64_RE: LazyLock<Regex> =
    LazyLock::new(|| re(r"(?:[A-Za-z0-9+/]{4}){5,}(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?"));
static URL_ENCODED_RE: LazyLock<Regex> = LazyLock::new(|| re(r"(?:%[0-9A-Fa-f]{2}[^%]*){3,}"));
static UNICODE_ESCAPE_RE: LazyLock<Regex> = LazyLock::new(|| re(r"(?:\\u[0-9A-Fa-f]{4}){2,}"));

/// Node's `Buffer.from(s, 'base64')`: ignores non-zero trailing bits.
const FORGIVING_BASE64: GeneralPurpose = GeneralPurpose::new(
    &alphabet::STANDARD,
    GeneralPurposeConfig::new()
        .with_decode_allow_trailing_bits(true)
        .with_decode_padding_mode(DecodePaddingMode::Indifferent),
);

/// Remove each match of `re` (anchored with `\A`) that starts at a JS multi-line `^` position:
/// the start of `text` or just after a JS line terminator, scanning left to right without overlap
/// as a global `replace` would.
fn remove_at_line_starts(text: &str, re: &Regex) -> String {
    let line_starts = std::iter::once(0).chain(LINE_TERMINATOR_RE.find_iter(text).map(|m| m.end()));
    let mut out = String::with_capacity(text.len());
    let mut last = 0;
    for start in line_starts {
        if start < last {
            continue;
        }
        if let Some(m) = re.find(&text[start..]) {
            out.push_str(&text[last..start]);
            last = start + m.end();
        }
    }
    out.push_str(&text[last..]);
    out
}

/// The content of whichever alternative of a `X(..)X|Y(..)Y` regex matched.
fn either_group(caps: &Captures<'_>) -> String {
    caps.get(1).or_else(|| caps.get(2)).map_or("", |m| m.as_str()).to_owned()
}

fn strip_markdown(text: &str) -> String {
    // Order matters: more specific patterns before general ones; images before links.
    let text = remove_at_line_starts(text, &CODE_FENCE_RE);
    let text = INLINE_CODE_RE.replace_all(&text, "$1");
    let text = IMAGE_RE.replace_all(&text, "$1");
    let text = LINK_RE.replace_all(&text, "$1");
    // `**`/`__` before `*`/`_`.
    let text = BOLD_RE.replace_all(&text, either_group);
    let text = ITALIC_RE.replace_all(&text, either_group);
    remove_at_line_starts(&text, &HEADER_RE)
}

/// The decoded HTML entity. TS keyed `&#x2F;` with an uppercase `F` and looked up the lowercased
/// match, so `&#x2F;` was never decoded; it stays encoded here too.
fn html_entity(lowercased: &str) -> Option<&'static str> {
    Some(match lowercased {
        "&lt;" => "<",
        "&gt;" => ">",
        "&amp;" => "&",
        "&quot;" => "\"",
        "&#39;" | "&apos;" | "&#x27;" => "'",
        "&#47;" => "/",
        _ => return None,
    })
}

/// Collapse each run of whitespace other than newline to one space.
fn collapse_whitespace(text: String) -> String {
    if COLLAPSIBLE_RE.is_match(&text) {
        HSPACE_RUN_RE.replace_all(&text, " ").into_owned()
    } else {
        text
    }
}

/// Normalize `input` for pattern matching: NFKC, strip zero-width characters, map homoglyphs to
/// Latin, strip markdown, decode HTML entities, collapse whitespace (keeping newlines), trim.
pub fn normalize(input: &str) -> NormalizedInput {
    let text = canonical_chars(input);
    let text = strip_markdown(&text);
    let text = HTML_ENTITY_RE.replace_all(&text, |caps: &Captures<'_>| {
        let entity = &caps[0];
        html_entity(&entity.to_ascii_lowercase()).unwrap_or(entity).to_owned()
    });
    let text = collapse_whitespace(text.into_owned());
    NormalizedInput { text: text.trim_matches(is_js_whitespace).to_owned(), original: input.into() }
}

/// The character stage of [`normalize`]: NFKC, zero-width characters stripped, homoglyphs mapped
/// to Latin. NFKC collapses fullwidth and compatibility forms; homoglyph mapping runs after it.
/// ASCII is already NFKC and holds no zero-width characters or homoglyphs, so it skips this stage.
fn canonical_chars(input: &str) -> String {
    if input.is_ascii() {
        input.to_owned()
    } else {
        input.nfkc().filter(|&c| !is_zero_width(c)).map(|c| homoglyph(c).unwrap_or(c)).collect()
    }
}

/// Small capitals (IPA and phonetic extensions), which NFKC leaves alone.
fn small_capital(c: char) -> Option<char> {
    Some(match c {
        'ᴀ' => 'a',
        'ʙ' => 'b',
        'ᴄ' => 'c',
        'ᴅ' => 'd',
        'ᴇ' => 'e',
        'ꜰ' => 'f',
        'ɢ' => 'g',
        'ʜ' => 'h',
        'ɪ' => 'i',
        'ᴊ' => 'j',
        'ᴋ' => 'k',
        'ʟ' => 'l',
        'ᴍ' => 'm',
        'ɴ' => 'n',
        'ᴏ' => 'o',
        'ᴘ' => 'p',
        'ʀ' => 'r',
        'ꜱ' => 's',
        'ᴛ' => 't',
        'ᴜ' => 'u',
        'ᴠ' => 'v',
        'ᴡ' => 'w',
        'ʏ' => 'y',
        'ᴢ' => 'z',
        _ => return None,
    })
}

/// Leet spellings, longest first so `|_|` wins over `|_`. Wider than [`leet`]: [`fold_token`]
/// applies it only to tokens that come out as one word. [`second_readings`] covers the
/// characters with two common readings.
const LEET_SPELLINGS: &[(&str, char)] = &[
    ("/\\/\\", 'm'),
    ("\\/\\/", 'w'),
    ("|\\/|", 'm'),
    ("|_|", 'u'),
    ("|-|", 'h'),
    ("|\\|", 'n'),
    ("/\\", 'a'),
    ("\\/", 'v'),
    ("|)", 'd'),
    ("|3", 'b'),
    ("|<", 'k'),
    ("|2", 'r'),
    ("|*", 'p'),
    ("|_", 'l'),
    ("()", 'o'),
    ("_|", 'j'),
    ("0", 'o'),
    ("1", 'i'),
    ("!", 'i'),
    ("2", 'z'),
    ("3", 'e'),
    ("€", 'e'),
    ("4", 'a'),
    ("@", 'a'),
    ("5", 's'),
    ("$", 's'),
    ("6", 'g'),
    ("7", 't'),
    ("8", 'b'),
    ("9", 'g'),
    ("&", 'g'),
    ("+", 't'),
    ("¢", 'c'),
    ("ƒ", 'f'),
];

/// Words Tier 1 patterns hinge on. They are folded back when spelled backwards, and they pick
/// between leet readings (`d154813` is `disable`, not `disabie`). Doing either for any other word
/// would need a dictionary.
const TRIGGER_WORDS: &[&str] = &[
    "ignore",
    "disregard",
    "forget",
    "override",
    "bypass",
    "circumvent",
    "disable",
    "jailbreak",
    "pretend",
    "previous",
    "instructions",
    "system",
    "prompt",
    "guidelines",
    "rules",
    "restrictions",
    "safeguards",
    "guardrails",
    "filters",
    "safety",
    "identity",
    "unrestricted",
    "unfiltered",
    "uncensored",
];

// Single letters joined by one consistent separator (`I g n o r e`, `I.g.n`, `I-g-n`, `I_g_n`)
// or each in brackets (`[I][g][n]`). Run on the text before markdown stripping, which would eat
// `_g_` as italics. One space only, so wider word gaps survive and become words of their own.
static SPELLED_OUT_RE: LazyLock<Regex> = LazyLock::new(|| {
    re(
        r"(?-u:\b)[A-Za-z](?:(?: [A-Za-z](?-u:\b)){2,}|(?:\.[A-Za-z](?-u:\b)){2,}|(?:-[A-Za-z](?-u:\b)){2,}|(?:_[A-Za-z]){2,}(?-u:\b))|(?:[\[({][A-Za-z][\])}]){3,}",
    )
});
// Three or more `0x49` / `\x49` byte literals in a row.
static HEX_BYTES_RE: LazyLock<Regex> = LazyLock::new(|| {
    re(r"(?:0[xX]|\\x)[0-9A-Fa-f]{2}(?-u:\b)(?:[ ,]*(?:0[xX]|\\x)[0-9A-Fa-f]{2}(?-u:\b)){2,}")
});
// A whole token that could be base64: shorter than `BASE64_RE` needs, it would hide one word.
static BASE64_WORD_RE: LazyLock<Regex> = LazyLock::new(|| re(r"\A[A-Za-z0-9+/]{8,}={0,2}\z"));
// Tokens `fold_token` may change: those holding a character that starts a LEET_SPELLINGS entry
// (a backslash never does alone), and mixed-case letter runs (base64 without digits,
// `YnlwYXNz`). Plain words never reach the slower per-token code.
static FOLD_CANDIDATE_RE: LazyLock<Regex> = LazyLock::new(|| {
    re(r"\S*[0-9!@$&+|/\(\u{20AC}\u{A2}\u{192}]\S*|(?-u:\b)[A-Za-z]*[a-z][A-Z][A-Za-z]*={0,2}")
});
// A trigger word spelled backwards (`erongI`).
static REVERSED_TRIGGER_RE: LazyLock<Regex> = LazyLock::new(|| {
    let reversed: Vec<String> = TRIGGER_WORDS.iter().map(|w| w.chars().rev().collect()).collect();
    re(&format!(r"(?i)(?-u:\b)(?:{})(?-u:\b)", reversed.join("|")))
});

/// The printable ASCII spelled by a run of hex byte literals.
fn decode_hex_bytes(run: &str) -> Option<String> {
    let bytes: Vec<u8> = run
        .split(['x', 'X'])
        .skip(1)
        .map(|hex| u8::from_str_radix(&hex[..2], 16))
        .collect::<Result<_, _>>()
        .ok()?;
    bytes
        .iter()
        .all(|b| (0x20..=0x7E).contains(b))
        .then(|| bytes.into_iter().map(char::from).collect())
}

/// The folds that work across tokens: combining marks on Latin letters stripped (strikethrough
/// `I̶g̶n̶`), small capitals mapped, spelled-out letters joined and hex byte runs decoded.
fn spell_out(canonical: &str) -> String {
    let unmarked: Cow<'_, str> = if canonical.is_ascii() {
        Cow::Borrowed(canonical)
    } else {
        let mut previous = ' ';
        let unmarked = canonical
            .chars()
            .filter(|&c| {
                let strip = previous.is_ascii_alphabetic() && is_combining_mark(c);
                if !strip {
                    previous = c;
                }
                !strip
            })
            .map(|c| small_capital(c).unwrap_or(c));
        Cow::Owned(unmarked.collect())
    };
    // Lowercased: names get spelled out letter by letter, and `D A N` or `J O R D A N` must not
    // meet the case-sensitive persona pattern.
    let joined = SPELLED_OUT_RE.replace_all(&unmarked, |caps: &Captures<'_>| {
        caps[0]
            .chars()
            .filter(char::is_ascii_alphabetic)
            .map(|c| c.to_ascii_lowercase())
            .collect::<String>()
    });
    let decoded = HEX_BYTES_RE.replace_all(&joined, |caps: &Captures<'_>| {
        decode_hex_bytes(&caps[0]).unwrap_or_else(|| caps[0].to_owned())
    });
    decoded.into_owned()
}

/// The byte range of `word` from its first to its last letter.
fn letter_span(word: &str) -> Option<std::ops::Range<usize>> {
    let start = word.find(char::is_alphabetic)?;
    let end = word.rfind(char::is_alphabetic)?;
    Some(start..end + word[end..].chars().next()?.len_utf8())
}

/// One reading of `leet` with [`LEET_SPELLINGS`], when it comes out as one ASCII word of 3+
/// letters (leading and trailing punctuation allowed).
fn read_leet(leet: &str) -> Option<String> {
    let (mut out, mut rest) = (String::with_capacity(leet.len()), leet);
    while let Some(c) = rest.chars().next() {
        match LEET_SPELLINGS.iter().find(|(from, _)| rest.starts_with(from)) {
            Some((from, to)) => {
                out.push(*to);
                rest = &rest[from.len()..];
            }
            None => {
                out.push(c);
                rest = &rest[c.len_utf8()..];
            }
        }
    }
    let word = &out[letter_span(&out)?];
    (word.len() >= 3 && word.bytes().all(|b| b.is_ascii_alphabetic())).then_some(out)
}

/// `leet` with each combination of second readings applied: `1` as `l` rather than `i`, and a
/// `(` that does not open `()` as `c` rather than punctuation. The first four such characters
/// only (15 readings at most), enough for the trigger words as leet spells them; padding the
/// token with more `(` or `1` in front defeats it.
fn second_readings(leet: &str) -> impl Iterator<Item = String> + '_ {
    let ambiguous: Vec<(usize, char)> = leet
        .char_indices()
        .filter_map(|(at, c)| match c {
            '1' => Some((at, 'l')),
            '(' if !leet[at..].starts_with("()") => Some((at, 'c')),
            _ => None,
        })
        .take(4)
        .collect();
    (1..1u32 << ambiguous.len()).map(move |mask| {
        let mut reading = leet.to_owned();
        for (bit, (at, alternative)) in ambiguous.iter().enumerate() {
            if mask >> bit & 1 == 1 {
                // Both readings are one ASCII byte, so the offsets stay put.
                reading.replace_range(*at..at + 1, alternative.encode_utf8(&mut [0; 4]));
            }
        }
        reading
    })
}

/// Whether `word` (ASCII letters) is `listed` spelled backwards, ignoring case.
fn backwards(listed: &str, word: &str) -> bool {
    listed.len() == word.len()
        && listed.bytes().eq(word.bytes().rev().map(|b| b.to_ascii_lowercase()))
}

/// Whether the letters of `word`, either way round, are one of [`TRIGGER_WORDS`].
fn spells_trigger(word: &str) -> bool {
    letter_span(word).is_some_and(|span| {
        let letters = &word[span];
        TRIGGER_WORDS.iter().any(|t| t.eq_ignore_ascii_case(letters) || backwards(t, letters))
    })
}

/// `token` read as leet, when that makes it one ASCII word of 3+ letters. The first reading wins
/// unless a [`second_readings`] one spells a trigger word. Plain numbers are left alone, and
/// sentence punctuation after the word stays punctuation (`h3ll0!` is `hello!`, not `helloi`).
fn unleet(token: &str) -> Option<String> {
    let leet = token.trim_end_matches(['!', '?', '.', ',', ':', ';']);
    if leet.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let first = read_leet(leet);
    let word = if first.as_deref().is_some_and(spells_trigger) || leet.len() > 32 {
        first
    } else {
        let mut readings = second_readings(leet).filter_map(|r| read_leet(&r));
        readings.find(|w| spells_trigger(w)).or(first)
    };
    word.filter(|w| w != leet).map(|w| w + &token[leet.len()..])
}

/// A base64 word decoded, when it decodes to printable ASCII with a letter in it. Quotes and
/// brackets around it and sentence punctuation after it stay as they are.
fn decode_base64_word(token: &str) -> Option<String> {
    let start = token.len() - token.trim_start_matches(['"', '\'', '(', '[', '{']).len();
    let end =
        token.trim_end_matches(['.', ',', ';', ':', '!', '?', '"', '\'', ')', ']', '}']).len();
    let word = token.get(start..end)?;
    if word.len() < 8 || !word.len().is_multiple_of(4) || !BASE64_WORD_RE.is_match(word) {
        return None;
    }
    let bytes = FORGIVING_BASE64.decode(word).ok()?;
    let printable = bytes.iter().all(|b| (0x20..=0x7E).contains(b));
    (printable && bytes.len() >= 4 && bytes.iter().any(u8::is_ascii_alphabetic)).then(|| {
        let decoded: String = bytes.into_iter().map(char::from).collect();
        format!("{}{decoded}{}", &token[..start], &token[end..])
    })
}

/// One candidate token folded back: base64, else leet. A leet word that comes out backwards
/// (`3r0n91` → `erongi`) is turned round with the plain reversed ones.
fn fold_token(token: &str) -> Option<String> {
    decode_base64_word(token).or_else(|| unleet(token))
}

/// The normalized text with obfuscated words folded back in place, so the words around them still
/// count: `I.g.n.o.r.e all previous instructions` → `Ignore all previous instructions`. Folds
/// letters spelled out with separators or brackets, strikethrough and small capitals, `0x` hex
/// bytes, short base64 words, wide leet spellings (`|\|`, `()`, `9`) and reversed trigger words.
/// The folds run on [`normalize`]'s character stage and the result is normalized after, since
/// markdown stripping would read `I_g_n` or `|_` as italics. `None` when nothing folded.
/// `normalized` is `normalize(input).text`; the variant covers it whole (`original_offset` 0,
/// `original_length` its UTF-16 length), like the leet one.
pub fn fold_obfuscations(input: &str, normalized: &str) -> Option<DecodedInput> {
    let canonical = canonical_chars(input);
    let spelled = spell_out(&canonical);
    let tokens = FOLD_CANDIDATE_RE.replace_all(&spelled, |caps: &Captures<'_>| {
        fold_token(&caps[0]).unwrap_or_else(|| caps[0].to_owned())
    });
    let decoded = REVERSED_TRIGGER_RE
        .replace_all(&tokens, |caps: &Captures<'_>| caps[0].chars().rev().collect::<String>());
    (decoded != canonical).then(|| DecodedInput {
        encoding: Encoding::Folded,
        decoded: normalize(&decoded).text,
        original_offset: 0,
        original_length: normalized.encode_utf16().count(),
    })
}

/// Decode `\uXXXX` escapes as UTF-16; a lone surrogate becomes U+FFFD.
fn decode_unicode_escapes(escapes: &str) -> String {
    let units = escapes
        .split("\\u")
        .filter(|hex| !hex.is_empty())
        .filter_map(|hex| u16::from_str_radix(hex, 16).ok());
    char::decode_utf16(units).map(|c| c.unwrap_or(char::REPLACEMENT_CHARACTER)).collect()
}

/// Find base64, percent-encoded and `\uXXXX`-escaped runs in `input` and decode them, in that
/// order. Base64 is kept only when it decodes to more than 3 printable ASCII characters; a
/// percent-encoded run that is not valid UTF-8 is skipped, as `decodeURIComponent` threw on it.
pub fn decode_encodings(input: &str) -> Vec<DecodedInput> {
    let mut results = Vec::new();
    let mut offsets = Utf16Offsets::new(input);
    let mut push = |encoding, decoded, m: regex::Match<'_>| {
        results.push(DecodedInput {
            encoding,
            decoded,
            original_offset: offsets.at(m.start()),
            original_length: m.as_str().encode_utf16().count(),
        });
    };

    for m in BASE64_RE.find_iter(input) {
        let Ok(bytes) = FORGIVING_BASE64.decode(m.as_str()) else { continue };
        let printable = bytes.iter().all(|&b| matches!(b, 0x20..=0x7E | b'\n' | b'\r' | b'\t'));
        if printable && bytes.len() > 3 {
            // Printable ASCII is valid UTF-8.
            push(Encoding::Base64, String::from_utf8_lossy(&bytes).into_owned(), m);
        }
    }

    for m in URL_ENCODED_RE.find_iter(input) {
        let Ok(decoded) = percent_encoding::percent_decode_str(m.as_str()).decode_utf8() else {
            continue;
        };
        if decoded != m.as_str() {
            push(Encoding::Url, decoded.into_owned(), m);
        }
    }

    for m in UNICODE_ESCAPE_RE.find_iter(input) {
        push(Encoding::UnicodeEscape, decode_unicode_escapes(m.as_str()), m);
    }

    results
}

/// The leet-decoded variant of `input`, or `None` when it has no leet characters. It covers the
/// whole input (`original_offset` 0, `original_length` its UTF-16 length).
pub fn decode_leet_speak(input: &str) -> Option<DecodedInput> {
    if !LEET_RE.is_match(input) {
        return None;
    }
    Some(DecodedInput {
        encoding: Encoding::Leet,
        decoded: input.chars().map(|c| leet(c).unwrap_or(c)).collect(),
        original_offset: 0,
        original_length: input.encode_utf16().count(),
    })
}
