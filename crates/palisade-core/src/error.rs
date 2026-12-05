//! Error types, ported from `src/utils/errors.ts`. Every error keeps its TS `code` string.

use std::error::Error as StdError;
use std::path::PathBuf;

/// The boxed underlying error an error was raised from (the TS `cause`).
pub type Cause = Box<dyn StdError + Send + Sync + 'static>;

/// One policy schema violation: a JSON-pointer path (`/detection/tier1/action`, `/` for the
/// document root) and what is wrong there. The shape AJV reported in TS.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct ValidationIssue {
    /// JSON-pointer path of the offending value.
    pub path: String,
    /// Human-readable description of the violation.
    pub message: String,
}

/// A policy file could not be read, parsed or validated.
#[derive(Debug, thiserror::Error)]
#[error("{message}")]
pub struct PolicyError {
    /// Full message, e.g. `Invalid policy: /detection/tier1/action: unknown variant ...`.
    pub message: String,
    /// The policy file, when the policy came from one.
    pub file_path: Option<PathBuf>,
    /// Every schema violation found; empty for read, parse and cross-field errors.
    pub validation_errors: Vec<ValidationIssue>,
}

impl PolicyError {
    /// The TS error code.
    pub const CODE: &'static str = "POLICY_ERROR";

    /// A policy error without schema violations.
    pub fn new(message: impl Into<String>, file_path: Option<PathBuf>) -> Self {
        Self { message: message.into(), file_path, validation_errors: Vec::new() }
    }

    /// The TS error code, `POLICY_ERROR`.
    pub fn code(&self) -> &'static str {
        Self::CODE
    }
}

/// Upstream communication failed.
#[derive(Debug, thiserror::Error)]
#[error("{message}")]
pub struct ProxyError {
    /// What went wrong.
    pub message: String,
    /// HTTP status to answer with, when one applies.
    pub status_code: Option<u16>,
    /// The underlying error.
    #[source]
    pub cause: Option<Cause>,
}

impl ProxyError {
    /// The TS error code.
    pub const CODE: &'static str = "PROXY_ERROR";

    /// A proxy error with an optional status code and no cause.
    pub fn new(message: impl Into<String>, status_code: Option<u16>) -> Self {
        Self { message: message.into(), status_code, cause: None }
    }

    /// Attach the underlying error.
    pub fn with_cause(mut self, cause: impl Into<Cause>) -> Self {
        self.cause = Some(cause.into());
        self
    }

    /// The TS error code, `PROXY_ERROR`.
    pub fn code(&self) -> &'static str {
        Self::CODE
    }
}

/// Detection failed. The code defaults to `DETECTION_ERROR`; a specific failure carries its own
/// code (for example `tier2_model_missing`) so callers can branch on it without a new type.
#[derive(Debug, thiserror::Error)]
#[error("{message}")]
pub struct DetectionError {
    /// What went wrong.
    pub message: String,
    /// Machine-readable code; [`DetectionError::DEFAULT_CODE`] unless a specific one was given.
    pub code: &'static str,
    /// The underlying error.
    #[source]
    pub cause: Option<Cause>,
}

impl DetectionError {
    /// The code used when none is given.
    pub const DEFAULT_CODE: &'static str = "DETECTION_ERROR";

    /// A detection error with the default code.
    pub fn new(message: impl Into<String>) -> Self {
        Self::with_code(message, Self::DEFAULT_CODE)
    }

    /// A detection error with a specific code, e.g. `tier2_model_missing`.
    pub fn with_code(message: impl Into<String>, code: &'static str) -> Self {
        Self { message: message.into(), code, cause: None }
    }

    /// Attach the underlying error; the code is unchanged.
    pub fn with_cause(mut self, cause: impl Into<Cause>) -> Self {
        self.cause = Some(cause.into());
        self
    }

    /// The error code.
    pub fn code(&self) -> &'static str {
        self.code
    }
}

/// The event database could not be opened, written or queried.
#[derive(Debug, thiserror::Error)]
#[error("{message}")]
pub struct DatabaseError {
    /// What went wrong.
    pub message: String,
    /// The underlying error.
    #[source]
    pub cause: Option<Cause>,
}

impl DatabaseError {
    /// The TS error code.
    pub const CODE: &'static str = "DATABASE_ERROR";

    /// A database error without a cause.
    pub fn new(message: impl Into<String>) -> Self {
        Self { message: message.into(), cause: None }
    }

    /// Attach the underlying error.
    pub fn with_cause(mut self, cause: impl Into<Cause>) -> Self {
        self.cause = Some(cause.into());
        self
    }

    /// The TS error code, `DATABASE_ERROR`.
    pub fn code(&self) -> &'static str {
        Self::CODE
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detection_error_defaults_its_code_and_keeps_an_explicit_one() {
        assert_eq!(DetectionError::new("x").code(), "DETECTION_ERROR");
        let e = DetectionError::with_code("x", "tier2_model_missing")
            .with_cause(std::io::Error::other("io"));
        assert_eq!(e.code(), "tier2_model_missing");
        assert_eq!(StdError::source(&e).map(ToString::to_string).as_deref(), Some("io"));
    }

    #[test]
    fn error_codes_match_the_typescript_classes() {
        assert_eq!(PolicyError::new("x", None).code(), "POLICY_ERROR");
        assert_eq!(ProxyError::new("x", Some(502)).code(), "PROXY_ERROR");
        assert_eq!(DatabaseError::new("x").code(), "DATABASE_ERROR");
    }
}
