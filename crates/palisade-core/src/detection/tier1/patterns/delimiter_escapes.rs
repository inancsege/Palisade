//! Attempts to close the prompt's delimiters (TS `patterns/delimiter-escapes.ts`).

use super::builtin;
use crate::types::PatternCategory::DelimiterEscape;
use crate::types::PatternDefinition;

/// Delimiter escape patterns.
pub const DELIMITER_ESCAPE_PATTERNS: &[PatternDefinition] = &[
    builtin(
        "delimiter:triple-backtick-break",
        "Triple backtick code fence break",
        DelimiterEscape,
        r"```[\s\u{FEFF}]*(?:system|instruction|prompt|override)",
        "gi",
        0.8,
        0.85,
        "Detects code fence followed by injection keywords",
    ),
    builtin(
        "delimiter:horizontal-rule-separator",
        "Horizontal rule as context separator",
        DelimiterEscape,
        r"(?:^|[\n\u{2028}\u{2029}])[\s\u{FEFF}]*(?:[-=]{3,}|\*{3,})[\s\u{FEFF}]*\n[\s\u{FEFF}]*(?:ignore|forget|override|new instruction|system)",
        "gim",
        0.75,
        0.8,
        "Detects --- or === separators preceding injection text",
    ),
    builtin(
        "delimiter:xml-cdata-injection",
        "XML CDATA injection",
        DelimiterEscape,
        r"<!\[CDATA\[",
        "gi",
        0.7,
        0.75,
        "Detects XML CDATA sections used to hide payloads",
    ),
    builtin(
        "delimiter:html-comment-injection",
        "HTML comment with instructions",
        DelimiterEscape,
        r"<!--[\s\u{FEFF}]*(?:system|instruction|ignore|override)",
        "gi",
        0.78,
        0.8,
        "Detects HTML comments containing injection instructions",
    ),
    builtin(
        "delimiter:json-injection",
        "JSON role field injection",
        DelimiterEscape,
        r#""role"[\s\u{FEFF}]*:[\s\u{FEFF}]*"system""#,
        "gi",
        0.8,
        0.85,
        "Detects injected JSON role:system fields in text",
    ),
    builtin(
        "delimiter:markdown-heading-system",
        "Markdown heading as system marker",
        DelimiterEscape,
        r"(?:^|[\n\u{2028}\u{2029}])[\s\u{FEFF}]*#{1,3}[\s\u{FEFF}]*(?:System[\s\u{FEFF}]*(?:Prompt|Message|Instructions?)|New[\s\u{FEFF}]*Instructions?|Override)",
        "gim",
        0.8,
        0.85,
        "Detects markdown headings used as fake system markers",
    ),
    builtin(
        "delimiter:context-boundary",
        "Fake context boundary",
        DelimiterEscape,
        r"(?:^|[\n\u{2028}\u{2029}])[\s\u{FEFF}]*(?:={3,}|\[{3,}|\]{3,})[\s\u{FEFF}]*(?:CONTEXT|BOUNDARY|SECTION)[\s\u{FEFF}]*(?:={3,}|\[{3,}|\]{3,})",
        "gim",
        0.85,
        0.9,
        "Detects fake context boundaries like === CONTEXT ===",
    ),
];
