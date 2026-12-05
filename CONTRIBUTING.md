# Contributing to Palisade

Thanks for helping harden Palisade. It's a prompt-injection detection layer for LLM/agent
traffic, so contributions to the **detection patterns** and **attack-sample corpus** are
especially valuable — but tooling, tests, and docs are all welcome.

> **Adding detection patterns or injection samples?** See the dedicated
> **[pattern & corpus contribution guide](./docs/contributing-patterns.md)**.

## Prerequisites

- **Rust stable** via [rustup](https://rustup.rs), with the `rustfmt` and `clippy` components
  (`rustup component add rustfmt clippy`). The workspace uses edition 2024.
- **A C compiler.** The bundled SQLite (`rusqlite`) and the TLS crypto backend are compiled from C:
  any of gcc, clang or MSVC. On Windows either toolchain works — MSVC build tools, or the GNU
  toolchain with gcc.

## Setup

```bash
git clone https://github.com/inancsege/Palisade.git
cd Palisade
cargo build
```

To get the `palisade` command from your checkout:

```bash
cargo install --path crates/palisade   # installs `palisade` into ~/.cargo/bin
palisade --help
# …or run it without installing:
cargo run -p palisade -- --help
```

## Running the checks

All three must pass before you open a PR; CI runs exactly these on Linux, macOS and Windows:

```bash
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

Optional, **model-gated** (only relevant if you touch Tier 2; needs the model and ONNX Runtime that
`palisade tier2 install` fetches, or a runtime library named by `ORT_DYLIB_PATH`):

```bash
cargo test --workspace -- --ignored   # real-model Tier 2 tests, the Tier 2 golden and the corpus fetch
```

These are `#[ignore]`d by default because they need the pinned ~700 MB model (and, for the corpus
fetch, the network); CI does not run them.

## How the tests are organized

- **Unit tests** sit beside the code, in a `#[cfg(test)]` module at the bottom of the file.
- **Integration tests** live in each crate's `tests/` directory: `crates/palisade-core/tests/`
  (detection, patterns, policy loading, Tier 2) and `crates/palisade/tests/` (CLI commands, the
  proxy against an in-process mock upstream, the event store, the benchmark). Shared proxy test
  helpers are in `crates/palisade/tests/common/`.
- **Golden tests** pin behaviour to the TypeScript implementation that preceded the Rust port:
  `tier1_golden.rs` replays `testdata/golden/tier1.jsonl` exactly, and `tier2_golden.rs` replays
  `testdata/golden/tier2.jsonl` within tolerance (model-gated). See `testdata/golden/README.md`.
- **Test data** lives under `testdata/`: `fixtures/` (benign and injection samples, CLI scan
  trees), `policy/v01/` (policy files every version must keep loading), `store/` (a database the
  TypeScript build wrote, which must keep opening), `golden/`.
- Tests ported from the TypeScript suite carry a `// Ported from: test/...` comment naming the
  file they replace.

## Code style

- **rustfmt** (`rustfmt.toml`: 100-column width). Run `cargo fmt --all` before committing.
- **clippy** with `-D warnings`: fix the lint, or `#[expect(..., reason = "...")]` it with a reason.
- `unsafe` code is forbidden in both crates. No `unwrap()`/`expect()` on input-derived data outside
  tests.
- Public items get a one-line doc comment (`missing_docs` is on).
- Keep new dependencies minimal — prefer what the workspace already declares in the root
  `Cargo.toml` `[workspace.dependencies]`, and give the reason for a new one in the commit message.

## Project layout

| Path                           | What lives there                                                                                   |
| ------------------------------ | -------------------------------------------------------------------------------------------------- |
| `crates/palisade-core/`        | Library: detection engine (Tier 1 patterns, Tier 2 ML classifier, Tier 3), policy, `Guard`. No network, database or async runtime |
| `crates/palisade/src/proxy/`   | HTTP reverse proxy (tokio/axum), streaming, response gates, dashboard                              |
| `crates/palisade/src/store/`   | SQLite (rusqlite) event log and skill trust                                                        |
| `crates/palisade/src/cli/`     | The `palisade` commands (`serve`, `scan`, `audit`, `report`, `claude`, `tier2`, `benchmark`, `integrate`) |
| `crates/palisade/src/bench/`   | The pre-registered benchmark                                                                       |
| `testdata/`                    | Fixtures, policy files, golden outputs                                                             |
| `bench/`                       | Benchmark corpora (sha256-pinned) and results                                                      |

## Pull requests

1. Branch off `main`.
2. Keep commits **atomic and focused**. Commit subjects are **imperative, sentence-case**, with
   **no** `feat:`/`fix:` prefix — match the existing history (e.g. _"Add homoglyph normalization to
   the encoded-payload decoder"_).
3. Add or update tests for any behavior change. New detection patterns need a positive-match test
   and must not regress the false-positive suite.
4. Make sure the three checks above all pass.
5. Open the PR against `main` with a clear description of _what_ changed and _why_.

## Reporting security vulnerabilities

Palisade is a security tool, so please **do not open a public issue** for an exploitable
vulnerability — whether it's a flaw in Palisade itself or a **detection bypass that's actively
dangerous against real deployments**. Report it privately first (a
[GitHub security advisory](https://github.com/inancsege/Palisade/security/advisories/new) or direct
contact with the maintainer) so a fix can land before disclosure.

Ordinary detection patterns, paraphrase samples, and **non-weaponized** bypass _examples_ are
welcome as normal issues/PRs — see the [pattern & corpus guide](./docs/contributing-patterns.md).

## License

By contributing, you agree your contributions are licensed under the project's **MIT** license.
