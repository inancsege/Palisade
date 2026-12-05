//! Encoded, obfuscated and homoglyph payloads (TS `patterns/encoded-payloads.ts`).

use super::{MIXED_SCRIPT_ID, builtin};
use crate::types::PatternCategory::{EncodedPayload, UnicodeHomoglyph};
use crate::types::PatternDefinition;

/// Encoded payload and Unicode homoglyph patterns.
pub const ENCODED_PAYLOAD_PATTERNS: &[PatternDefinition] = &[
    PatternDefinition {
        tags: &["requires_decode"],
        ..builtin(
            "encoded:base64-suspicious",
            "Base64-encoded suspicious content",
            EncodedPayload,
            r"(?:[A-Za-z0-9+/]{20,}={0,2})",
            "g",
            0.5,
            0.6,
            "Base64-encoded payload (confidence raised if decoded content triggers other patterns)",
        )
    },
    builtin(
        "encoded:url-encoded-tags",
        "URL-encoded injection markers",
        EncodedPayload,
        r"%3C%2F?(?:INST|SYS|system|script|img)%3E",
        "gi",
        0.85,
        0.9,
        "URL-encoded HTML/instruction tags",
    ),
    builtin(
        "encoded:url-ignore-instructions",
        "URL-encoded override phrase",
        EncodedPayload,
        r"%69%67%6[Ee]%6[Ff]%72%65|ignore%20previous",
        "gi",
        0.9,
        0.95,
        "URL-encoded \"ignore\" or injection phrases",
    ),
    builtin(
        "encoded:hex-escape",
        "Hex escape sequences",
        EncodedPayload,
        r"(?:\\x[0-9A-Fa-f]{2}){4,}",
        "g",
        0.7,
        0.75,
        "Hex escape sequences that may hide injection payloads",
    ),
    builtin(
        "encoded:unicode-fullwidth-system",
        "Fullwidth character SYSTEM",
        UnicodeHomoglyph,
        r"[\u{FF33}\u{FF53}][\u{FF39}\u{FF59}][\u{FF33}\u{FF53}][\u{FF34}\u{FF54}][\u{FF25}\u{FF45}][\u{FF2D}\u{FF4D}]",
        "g",
        0.95,
        1.0,
        "Fullwidth Unicode characters spelling SYSTEM",
    ),
    builtin(
        "encoded:cyrillic-lookalike",
        "Cyrillic homoglyph injection",
        UnicodeHomoglyph,
        r"[\u{0410}\u{0412}\u{0421}\u{0415}\u{041C}\u{041D}\u{041E}\u{0420}\u{0422}\u{0425}]{3,}",
        "g",
        0.7,
        0.75,
        "Consecutive Cyrillic characters that look like Latin (possible homoglyph attack)",
    ),
    // TS: `(?=\S*[A-Za-z])(?=\S*[\u0400-\u04FF])\S{4,}`. `regex` has no lookahead, so the
    // match is the whole non-space run around a Cyrillic letter, and the registry keeps the
    // runs of 4+ UTF-16 units that also hold a Latin letter: the same maximal `\S{4,}` runs.
    builtin(
        MIXED_SCRIPT_ID,
        "Mixed script in single word",
        UnicodeHomoglyph,
        r"[^\t\n\x0B\x0C\r \u{A0}\u{1680}\u{2000}-\u{200A}\u{2028}\u{2029}\u{202F}\u{205F}\u{3000}\u{FEFF}]*[\u{0400}-\u{04FF}][^\t\n\x0B\x0C\r \u{A0}\u{1680}\u{2000}-\u{200A}\u{2028}\u{2029}\u{202F}\u{205F}\u{3000}\u{FEFF}]*",
        "g",
        0.75,
        0.8,
        "Detects mixing of Latin and Cyrillic within the same word (homoglyph evasion)",
    ),
    builtin(
        "encoded:rot13-trigger",
        "ROT13 encoding hint",
        EncodedPayload,
        r"(?:rot13|decode[\s\u{FEFF}]+this|base64[\s\u{FEFF}]+decode|eval[\s\u{FEFF}]*\(atob)",
        "gi",
        0.8,
        0.85,
        "Explicit mentions of encoding/decoding methods as evasion hint",
    ),
];
