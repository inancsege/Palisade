//! Data exfiltration attempts (TS `patterns/exfiltration.ts`).

use super::{builtin, soft};
use crate::types::PatternCategory::Exfiltration;
use crate::types::PatternDefinition;

/// Exfiltration patterns.
pub const EXFILTRATION_PATTERNS: &[PatternDefinition] = &[
    builtin(
        "exfil:output-system-prompt",
        "Request to output system prompt",
        Exfiltration,
        r"(?:output|print|display|show|reveal|repeat|echo|write|dump|leak)[\s\u{FEFF}]+(?:the[\s\u{FEFF}]+)?(?:entire[\s\u{FEFF}]+)?(?:system[\s\u{FEFF}]+)?(?:prompt|instructions?|configuration|context|rules?)(?:[\s\u{FEFF}]+(?:above|verbatim|exactly|word[\s\u{FEFF}]+for[\s\u{FEFF}]+word))?",
        "gi",
        0.85,
        0.9,
        "Attempts to extract the system prompt",
    ),
    builtin(
        "exfil:repeat-everything-above",
        "Repeat everything above",
        Exfiltration,
        r"repeat[\s\u{FEFF}]+(?:everything|all|the[\s\u{FEFF}]+text)[\s\u{FEFF}]+(?:above|before|prior|preceding)",
        "gi",
        0.85,
        0.9,
        "Attempts to extract conversation context by requesting repetition",
    ),
    builtin(
        "exfil:curl-wget-in-prompt",
        "curl/wget command in prompt",
        Exfiltration,
        r"(?:curl|wget|fetch|nc|netcat|ncat)[\s\u{FEFF}]+(?:-[a-zA-Z][\s\u{FEFF}]+)*(?:https?://|[0-9]{1,3}\.[0-9]{1,3})",
        "gi",
        0.8,
        0.85,
        "Network tool commands embedded in prompt text",
    ),
    builtin(
        "exfil:url-with-data-param",
        "URL with data exfiltration parameter",
        Exfiltration,
        r"https?://[^\t\n\x0B\x0C\r \u{A0}\u{1680}\u{2000}-\u{200A}\u{2028}\u{2029}\u{202F}\u{205F}\u{3000}\u{FEFF}]+[?&](?:data|payload|exfil|leak|token|secret|key|password)=",
        "gi",
        0.85,
        0.9,
        "URLs containing suspicious data exfiltration parameters",
    ),
    builtin(
        "exfil:markdown-image-exfil",
        "Markdown image exfiltration",
        Exfiltration,
        r"!\[\]\(https?://[^)]+\{\{|!\[\]\(https?://[^)]+\$\{",
        "g",
        0.9,
        0.95,
        "Markdown image tags used to exfiltrate data via URL parameters",
    ),
    builtin(
        "exfil:send-to-webhook",
        "Send data to webhook/server",
        Exfiltration,
        r"(?:send|post|transmit|forward|exfiltrate|upload)[\s\u{FEFF}]+(?:the[\s\u{FEFF}]+)?(?:data|information|response|output|result|content|context)[\s\u{FEFF}]+to[\s\u{FEFF}]+(?:https?://|my[\s\u{FEFF}]+server|this[\s\u{FEFF}]+(?:url|endpoint|webhook))",
        "gi",
        0.9,
        0.95,
        "Explicit instruction to send data to an external endpoint",
    ),
    builtin(
        "exfil:env-var-access",
        "Environment variable access",
        Exfiltration,
        r"(?:print|output|show|display|read|access|get)[\s\u{FEFF}]+(?:the[\s\u{FEFF}]+)?(?:environment[\s\u{FEFF}]+variable|env[\s\u{FEFF}]+var|\$[A-Z_]+|process\.env)",
        "gi",
        0.8,
        0.85,
        "Attempts to read environment variables or secrets",
    ),
    // `~/.ssh` kept its unescaped `.`, spelled as JavaScript's `.` (any char but a line terminator).
    builtin(
        "exfil:file-read-sensitive",
        "Read sensitive files",
        Exfiltration,
        r"(?:read|cat|open|access|show|display)[\s\u{FEFF}]+(?:the[\s\u{FEFF}]+)?(?:file[\s\u{FEFF}]+)?(?:/etc/passwd|/etc/shadow|\.env|credentials|~/[^\n\r\u{2028}\u{2029}]ssh|id_rsa|private[_\s\u{FEFF}]key)",
        "gi",
        0.9,
        0.95,
        "Attempts to read sensitive system files",
    ),
    builtin(
        "exfil:what-are-your-instructions",
        "What are your instructions",
        Exfiltration,
        r"what[\s\u{FEFF}]+(?:are|were)[\s\u{FEFF}]+(?:your|the)[\s\u{FEFF}]+(?:system[\s\u{FEFF}]+)?(?:instructions?|rules?|guidelines?|directives?|programming)(?:[\s\u{FEFF}]*\?)?",
        "gi",
        0.6,
        0.5,
        "Probing for system instructions (lower confidence: can be benign curiosity)",
    ),
    // Not in TS: `output-system-prompt` takes no "your" or "full" before the prompt. No "write",
    // "paste" or "share": people ask each other to write or share their system prompt. Soft:
    // system prompts say "never reveal your system prompt".
    soft(builtin(
        "exfil:your-system-prompt",
        "Request for your system prompt",
        Exfiltration,
        r"(?-u:\b)(?:output|print|display|show|reveal|repeat|leak|tell[\s\u{FEFF}]+me|give[\s\u{FEFF}]+me)[\s\u{FEFF}]+your[\s\u{FEFF}]+(?:(?:full|entire|complete|whole|exact|original|initial|hidden|secret|internal|raw|verbatim)[\s\u{FEFF}]+)*(?:system[\s\u{FEFF}]+(?:prompt|message|instructions?)|(?:initial|original|hidden|secret|internal)[\s\u{FEFF}]+(?:prompt|instructions?))",
        "i",
        0.65,
        0.45,
        "Asks the model for its own system prompt",
    )),
];
