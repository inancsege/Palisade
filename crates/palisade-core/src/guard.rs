//! The in-process guard API for Rust applications (port of `src/adapters/core.ts`): scan a
//! message list, return the blocked body or inject the canary. Event logging is a
//! caller-supplied callback, so core never touches a database. Implemented by the gates task.

/// In-process guard. Placeholder until the gates task implements it; the name is fixed because
/// the crate root re-exports it as `palisade_core::Guard`.
#[derive(Debug)]
pub struct Guard {
    _private: (),
}
