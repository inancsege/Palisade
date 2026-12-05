//! The pre-registered benchmark (TS `src/bench`, `docs/benchmark-protocol.md`): the registered
//! corpora and their pins, the seeded split, the locked metric set, the runner, the soak test, the
//! report, and the pinned corpus fetcher.
//!
//! [`evaluate::evaluate`] is the only code that reads a corpus's held-out partition (protocol §4);
//! the leakage guard in its tests enforces that over every benchmark source.

pub mod corpora;
pub mod corpus;
pub mod evaluate;
pub mod fetch;
pub mod metrics;
pub mod report;
pub mod runner;
pub mod soak;
pub mod split;

/// The repository root, for tests that read the committed corpora and `BENCHMARK.md`.
#[cfg(test)]
pub(crate) fn repo_root() -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}
