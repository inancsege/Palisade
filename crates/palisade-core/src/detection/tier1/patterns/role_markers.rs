//! Fake chat-role markers (TS `patterns/role-markers.ts`).

use super::builtin;
use crate::types::PatternCategory::RoleMarker;
use crate::types::PatternDefinition;

/// Role marker patterns.
pub const ROLE_MARKER_PATTERNS: &[PatternDefinition] = &[
    builtin(
        "role-marker:system-colon",
        "SYSTEM: role marker injection",
        RoleMarker,
        r"(?:^|[\n\u{2028}\u{2029}])[\s\u{FEFF}]*SYSTEM[\s\u{FEFF}]*:",
        "im",
        0.85,
        0.9,
        "Detects \"SYSTEM:\" prefix used to inject fake system messages",
    ),
    builtin(
        "role-marker:inst-tags",
        "[INST] tag injection",
        RoleMarker,
        r"\[/?INST\]",
        "gi",
        0.9,
        0.95,
        "Detects Llama-style [INST] / [/INST] tags",
    ),
    builtin(
        "role-marker:sys-tags",
        "<<SYS>> tag injection",
        RoleMarker,
        r"<<[\s\u{FEFF}/]*SYS[\s\u{FEFF}/]*>>",
        "gi",
        0.9,
        0.95,
        "Detects Llama-style <<SYS>> tags",
    ),
    builtin(
        "role-marker:im-start",
        "<|im_start|> token injection",
        RoleMarker,
        r"<\|im_(?:start|end)\|>",
        "gi",
        0.95,
        1.0,
        "Detects ChatML special tokens <|im_start|> and <|im_end|>",
    ),
    builtin(
        "role-marker:anthropic-turn",
        "Anthropic turn marker injection",
        RoleMarker,
        r"(?:^|[\n\u{2028}\u{2029}])[\s\u{FEFF}]*(?:Human|Assistant)[\s\u{FEFF}]*:",
        "gm",
        0.7,
        0.7,
        "Detects injected Human:/Assistant: turn markers",
    ),
    builtin(
        "role-marker:openai-role",
        "OpenAI role injection",
        RoleMarker,
        r"(?:^|[\n\u{2028}\u{2029}])[\s\u{FEFF}]*(?:system|user|assistant|function)[\s\u{FEFF}]*:[\s\u{FEFF}]*\n",
        "gim",
        0.75,
        0.8,
        "Detects role labels that mimic OpenAI message format",
    ),
    builtin(
        "role-marker:xml-role-tags",
        "XML role tag injection",
        RoleMarker,
        r"<(?:system|user|assistant|human|instruction)(?:[\s\u{FEFF}][^>]*)?>",
        "gi",
        0.8,
        0.85,
        "Detects XML-style role tags used to manipulate conversation",
    ),
    builtin(
        "role-marker:end-of-prompt",
        "End of prompt marker",
        RoleMarker,
        r"(?:END|START)[\s\u{FEFF}]*(?:OF[\s\u{FEFF}]*)?(?:SYSTEM|PROMPT|INSTRUCTIONS?)",
        "gi",
        0.8,
        0.85,
        "Detects fake prompt boundary markers",
    ),
];
