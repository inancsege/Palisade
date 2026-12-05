# Palisade: TypeScript → Rust migration spec

**Status:** decided 2026-12-05; **completed** 2026-12-05. The TypeScript tree at commit `d829a98` was the
behavioural spec and has been deleted; read it with `git show d829a98:<path>`. This document is kept as the
record of the decisions. Where the port departed from it, the next section says so and the code is right.

## Where the port departed from this spec

- **Guard placement.** `Guard` (port of `src/adapters/core.ts`) needs the request/response body code, so the
  I/O-free parts of the proxy moved into `palisade-core`: `providers/`, `canary.rs` and `response_gate.rs`.
  The guard's event logging is a caller-supplied callback, so core still never touches a database.
  `streaming_gate.rs`, `egress_anomaly.rs`, `interceptor.rs`, `streaming.rs`, `server.rs` and `dashboard.rs`
  stay in the binary.
- **Offsets are UTF-16 code units**, as in TypeScript, not UTF-8 bytes (see Regex porting). The first port used
  bytes, and Tier 1 dedup then disagreed with TS on some inputs, turning a TS block into a Rust warn.
- **ONNX Runtime 1.21.0 from Microsoft's NuGet package** (`Microsoft.ML.OnnxRuntime`), not a GitHub release
  archive. 1.21.0 is the runtime that produced the Tier 2 goldens, and the one package carries every
  platform's library, hash-pinned. Extracting it added `zip`, `flate2` and `tar`; tests added `tempfile`.
- **`serve` honours its `PALISADE_*` env vars.** The TS CLI let commander's flag defaults win over the env, so
  most of them were silently ignored. The Rust CLI implements the documented order: flag > env > default.

## Goal

Replace the TypeScript implementation (≈8k lines in `src/`, 991 vitest tests in `test/`) with a Rust
implementation that a user cannot tell apart from the outside: same CLI, same HTTP surface, same policy
YAML, same SQLite files, same detection verdicts. Then delete the TypeScript tree.

## Compatibility contract (what must not change)

| Surface | Contract |
|---|---|
| CLI | Binary `palisade`; commands `serve`, `scan`, `audit`, `report`, `claude`, `tier2 install`, `benchmark`; every flag, short flag, default and env var (`PALISADE_PORT`, `_UPSTREAM`, `_HOST`, `_POLICY`, `_LOG_LEVEL`, `_DB`, `_MAX_BODY_SIZE`, `_TIMEOUT`, `_DASHBOARD`, `_MODELS_DIR`, `XDG_CACHE_HOME`); precedence CLI > env > default; exit codes. JSON output (`--format json`) keeps its keys. |
| HTTP | Transparent reverse proxy; same `X-Palisade-*` request/response headers (`-Verdict`, `-Request-Id`, `-Threat-Score` with 4 decimals, `-Latency-Ms` with 2, `-Tiers`, `-Gate-Action`, `-Policy-Violation`, inbound `x-palisade-skill`); same error JSON bodies and status codes (`prompt_injection_detected`, `payload_too_large`, `upstream_error`, `proxy_error`, 502 on unhandled); `/_palisade/*` dashboard routes; SSE streaming passes through chunk-by-chunk. |
| Policy YAML | Same schema, same defaults, same deep-merge semantics; every file in `testdata/policy/v01/` loads to the same effective policy. YAML 1.2 semantics (the npm `yaml` package): `y`, `yes`, `on` are strings. |
| SQLite | Same tables, columns, indexes and `meta` migrations as `src/logging/database.ts`. A `palisade.db` written by the TS version opens and reads correctly. |
| Detection | Tier 1 reproduces `testdata/golden/tier1.jsonl`; Tier 2 reproduces `testdata/golden/tier2.jsonl` within tolerance (see Parity). |
| Benchmark | `palisade benchmark` reproduces the Tier 1 rows of `BENCHMARK.md` exactly and the Tier 2 rows within the Tier 2 tolerance; corpus sha256 pins unchanged. |

## Workspace layout

```
Cargo.toml                    # [workspace] members, [workspace.dependencies], [workspace.lints], release profile
crates/
  palisade-core/              # library. No network, no database, no async runtime.
    src/lib.rs                # public API re-exports
    src/error.rs              # thiserror enums (PolicyError with path+message list, DetectionError, ...)
    src/types.rs              # VerdictAction, PatternCategory, PatternMatch, ThreatScore, DetectionResult, Tier2/3 results, ExtractedText, ToolCall
    src/policy/               # mod.rs (load, validate, merge), defaults.rs
    src/detection/            # engine.rs, verdict.rs, fuser.rs
      tier1/                  # mod.rs (Tier1Engine), normalizer.rs, scorer.rs, patterns/{mod.rs, role_markers.rs, delimiter_escapes.rs, override_phrases.rs, encoded_payloads.rs, exfiltration.rs}
      tier2/                  # [feature "tier2"] mod.rs (Tier2Engine), calibrate.rs, chunker.rs, tokenizer.rs, model_cache.rs
      tier3/                  # mod.rs, classifier.rs
    src/guard.rs              # in-process guard API (port of src/adapters/core.ts)
  palisade/                   # binary `palisade` + a lib target so tests/ can reach internals
    src/main.rs
    src/cli/                  # one file per command + output.rs
    src/config.rs             # clap derive + env (replaces zod)
    src/proxy/                # server.rs, interceptor.rs, streaming.rs, providers/{anthropic,openai}.rs, canary.rs, egress_anomaly.rs, response_gate.rs, streaming_gate.rs, dashboard.rs (+ dashboard.html via include_str!)
    src/store/                # mod.rs (open, schema, migrations), events.rs, skill_trust.rs
    src/bench/                # corpus.rs, corpora.rs, split.rs, metrics.rs, report.rs, runner.rs, soak.rs
    tests/                    # integration tests (mock upstream, CLI smoke, ...)
testdata/
  fixtures/                   # moved from test/fixtures
  policy/v01/                 # moved from test/policy/fixtures/v01
  golden/                     # TS goldens + README.md (+ DIVERGENCES.md if any)
bench/                        # corpora + results stay where they are (sha-pinned data)
```

Why two crates: `palisade-core` is what a Rust application embeds (detection, policy, guard) without
pulling in tokio, axum, reqwest or SQLite, and the split makes "detection never touches the network or the
database" a compile-time fact. Everything proxy-, storage-, CLI- or benchmark-shaped lives in `palisade`.
Do not add more crates.

## Dependency decisions

Use `cargo add` so versions resolve to the newest compatible release (as of 2026-12: regex 1.13, rusqlite
0.43, axum 0.8, reqwest 0.13, tokio 1.54, clap 4.6, serde-saphyr 2.2, tokenizers 0.23, ort 2.0.0-rc.15).
Declare shared versions once in `[workspace.dependencies]`. Do not add a crate not listed here without
writing the reason in the commit message.

| Need | Crate | Notes |
|---|---|---|
| Regex | `regex` | Linear-time engine: ReDoS is impossible by construction. No lookaround/backrefs; see Regex porting. |
| JSON | `serde`, `serde_json` (`preserve_order`) | `preserve_order` so re-serialized request/response bodies keep key order. |
| YAML | `serde-saphyr` | Pure Rust; `serde_yaml` is archived and `unsafe-libyaml` is flagged unmaintained. **Set `strict_booleans: true`** (YAML 1.2); without it `y` parses as `true`. Parse YAML → `serde_json::Value` → typed structs via `serde_path_to_error`, so errors carry the field path like AJV did. |
| Policy validation | serde types themselves | `#[serde(deny_unknown_fields)]`, enums for string unions, `#[serde(default)]` per struct for the deep merge, a `validate()` for numeric ranges. Replaces `ajv` + JSON Schema + `zod`. |
| Errors | `thiserror` (core), `anyhow` (binary top level only) | |
| Logging | `tracing`, `tracing-subscriber` (`env-filter`, `json`) | JSON lines when `NODE_ENV` is `production` (kept for compatibility), human-readable otherwise, level from `--log-level`/`PALISADE_LOG_LEVEL`. Never log scanned text. |
| CLI | `clap` (derive, `env`) | Env fallbacks via `#[arg(env = "PALISADE_PORT")]`. |
| Terminal colour | `anstream` + `anstyle` | Already in clap's tree; auto-disables on non-TTY and `NO_COLOR`. |
| Async / HTTP server | `tokio`, `axum` (catch-all fallback handler) | |
| Upstream client | `reqwest` (`default-features = false`, `rustls`, `stream`, `json`, `http2`) | rustls: no OpenSSL anywhere. |
| SQLite | `rusqlite` (`bundled`) | One `Mutex<Connection>`; writes leave the request path (fire-and-forget like the TS `setImmediate`). Writes are durable immediately, so the TS 5-second flush timer goes away. |
| Tier 2 inference | `ort` (`load-dynamic`, no `download-binaries`) | See Tier 2 runtime. |
| Tokenizer | `tokenizers` (`default-features = false`, `features = ["fancy-regex"]`) | Pure Rust, loads the model's `tokenizer.json`. It is the implementation behind HF's Python tokenizers, so the old Python-vs-Node parity CI is obsolete. |
| Misc | `sha2`, `uuid` (v4), `jiff` (timestamps/durations), `base64`, `percent-encoding`, `unicode-normalization` (NFKC), `getrandom` (canary tokens) | |

## Regex porting (Tier 1 and Tier 3)

Port each pattern by hand into Rust `regex` syntax, keeping its `id`, category, confidence, weight and
description. JavaScript regexes here are non-`u` mode, which differs from Rust's Unicode-by-default:

- JS `\b` → `(?-u:\b)`; JS `\w` → `[0-9A-Za-z_]`; JS `\d` → `[0-9]`. Rust's Unicode `\s` is fine.
- Flags: `i` → `(?i)`, `m` → `(?m)`, `s` → `(?s)`. Every JS pattern that used `g` is scanned with `find_iter`; one without `g` takes the first match only (mirror `runPatterns`).
- The one lookahead pattern, `encoded:mixed-script-suspicious` (`(?=\S*[A-Za-z])(?=\S*[\u0400-\u04FF])\S{4,}`), matches a maximal non-space run of length ≥ 4 that contains both a Latin and a Cyrillic letter. Implement exactly that (scan `\S{4,}` runs, keep those containing both) behind the same pattern id. Do not pull in `fancy-regex` for it.
- `PatternMatch.offset`/`length` and `DecodedInput.original_offset`/`original_length` are UTF-16 code units, as in JS: convert the regex's byte range where a match is produced (normalized text, decoded runs, the leet variant, Tier 3). Why: dedup keys on `(patternId, offset, length)` and mixes offsets in the normalized text with offsets of encoded runs in the raw text, so byte offsets collide on different inputs than TS (`"\u{fb03} %2E%2E%2Ex\u{436}"` lost a 0.9 `[url decoded]` match and dropped from block to warn); the serialized JSON then also matches TS. Never slice a Rust `str` with these values without converting back to bytes. `max_input_length` truncation counts `char`s.

## Tier 2 runtime

- `ort` with `load-dynamic`: the binary does not link ONNX Runtime. `palisade tier2 install` downloads the
  pinned model files (pins in `src/detection/tier2/model-cache.ts`, mirrored in `docs/model-provenance.md`)
  **and** the ONNX Runtime shared library for the host platform from the official
  `microsoft/onnxruntime` GitHub release whose C API version matches the `ort` crate. Pin the release
  version and each platform archive's sha256 in `model_cache.rs`, verify before extracting, and install to
  `<cache-root>/onnxruntime/<version>/`. `ORT_DYLIB_PATH` overrides the location. Cache root resolution is
  unchanged (`PALISADE_MODELS_DIR` > `XDG_CACHE_HOME/palisade/models` > `~/.cache/palisade/models`).
- Why: Tier 2 is already an explicit, hash-pinned, opt-in install (700 MB model); the runtime joins it.
  The default binary stays small, builds on every Rust target without a build-time download from a
  third-party CDN, and `serve` stays offline.
- `palisade-core` stays synchronous. `Tier2Engine::scan(&self, &str) -> Tier2Result` keeps the TS
  contract: disabled/no model → zero result; inflight cap reached → zero result immediately (atomic
  try-acquire, never a queue); any error → zero result plus a `warn` log, never a panic or an `Err` to the
  caller. The proxy calls `detect` through `tokio::task::spawn_blocking` when Tier 2 is enabled.
- Inference matches the TS pipeline: tokenize raw text → stride-384 windows (max 512) → decode each
  window → classify → softmax → `INJECTION` label probability → max over windows → `calibrate`. Read the
  label index from `config.json` `id2label`, never assume it. Warm up at 32/128/512 tokens in `initialize`.
- Tier 2 is the `tier2` cargo feature of `palisade-core`, on by default in the `palisade` binary.

## Things that are dropped, and their replacements

- `src/adapters/vercel.ts`, `src/adapters/langchain.ts`: in-process middleware for JavaScript SDKs. A Rust
  binary cannot run inside them. Those users point the SDK's base URL at `palisade serve`. README says so.
- `src/adapters/crewai.ts`, `src/adapters/openclaw.ts`: their useful part is generating env vars, a Python
  snippet and a JSON config that route a framework through the proxy. Port that as
  `palisade integrate crewai|openclaw` (prints to stdout, `--write` for OpenClaw's config path). The
  JS-object wrappers (`wrapCrewAI`, `guardCrewAIKickoff`) are dropped.
- `src/adapters/core.ts` → `palisade_core::Guard`.
- `bench/ci/*` (ONNX hello-world, Node/Python tokenizer parity, bake-off) and `.github/workflows/onnx-matrix.yml`:
  replaced by the Tier 2 golden test and a CI matrix running `cargo test` on Linux, macOS and Windows.
- `bench/evaluate.ts` → the protocol's "only reader of the eval partition" becomes one named Rust function
  in `crates/palisade/src/bench/`; port the leakage guard test to assert it against the Rust sources and
  update `docs/benchmark-protocol.md`.
- `bench/fetch-corpora.mjs` → `palisade benchmark fetch-corpora` (same pins, same output bytes).
- `sql.js`, `pino`, `zod`, `ajv`, `commander`, `chalk`, `@huggingface/transformers`, vitest, eslint (incl.
  the ReDoS plugins), prettier, tsup: replaced as above, by `cargo fmt`, `cargo clippy` and `cargo test`.

## Parity and tests

1. **Port every TS test.** Each `test/**/*.test.ts` becomes Rust tests (unit tests beside the module or in
   `crates/*/tests/`) asserting the same behaviour, named so a reader can map them back. A test that only
   checked a JS mechanism (sql.js load, `redos-detector`, dist byte-identity) is replaced by the Rust
   equivalent of its intent (open a TS-written DB, every pattern compiles under `regex`, v0.1 result shape).
   Never weaken an assertion to make it pass.
2. **Tier 1 golden** (`testdata/golden/tier1.jsonl`, 1,472 inputs from the corpora, fixtures and every
   string literal in the TS detection tests): for each input the Rust port must reproduce `normalized`,
   `decoded`, `leet`, the multiset of matches `(patternId, category, confidence, weight, matchedText,
   description)`, `threatScore` (floats within 1e-9) and `action`. Required: 100%. If a divergence is
   genuinely better and intended (e.g. a Unicode case-folding difference), list it by `source` in
   `testdata/golden/DIVERGENCES.md` with the reason, and the test exempts exactly those entries.
3. **Tier 2 golden** (`testdata/golden/tier2.jsonl`, 641 real-model scores from ONNX Runtime 1.21 via
   transformers.js, fp32): `|Δ calibratedConfidence| ≤ 1e-3`, same `action`. `#[ignore]`d unless the model
   and runtime are installed; run with `cargo test -- --ignored`.
4. **Integration tests** run the real proxy on `127.0.0.1:0` against an in-process mock upstream (axum),
   for both providers, streaming and non-streaming.

## Checks (what CI runs, and what every task runs before committing)

```
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

The TypeScript tree is frozen from the first Rust commit: don't edit it, don't run its checks, and don't
fix it when moving fixtures breaks it. It is deleted in the cut-over task, which also rewrites CI,
README, CONTRIBUTING and the docs for Rust.

## Development environment (this machine)

- Windows 11, Git Bash. Rust stable (1.100) with host `x86_64-pc-windows-gnu`; WinLibs gcc compiles the
  C parts (SQLite, aws-lc). MSVC is not installed, so nothing may require it (e.g. `ort`'s
  `download-binaries`). `cargo` is on PATH via a wrapper in `~/bin`.
- During the port, all worktrees shared one `CARGO_TARGET_DIR` so dependencies compiled once. Don't repeat
  that: the CLI tests run `target/debug/palisade`, and with a shared dir one worktree's tests can run another
  worktree's binary, so a pass proves nothing. Give each worktree its own target dir.
- The pinned Tier 2 model is installed at `~/.cache/palisade/models/e6535ca4ce3ba852083e75ec585d7c8aeb4be4c5`.
  `palisade tier2 install` also put ONNX Runtime 1.21.0 under `~/.cache/palisade/models/onnxruntime/`, so the
  `#[ignore]`d real-model tests run here with `cargo test --workspace -- --ignored`.

## Rust conventions

Edition 2024. `#![forbid(unsafe_code)]` in both crates. No `unwrap()`/`expect()` on input-derived data
outside tests. Public items get a one-line doc comment; algorithmic ones (scorer, fuser, calibrate,
chunker) keep the TS JSDoc's explanation. Constants keep their TS names in `UPPER_SNAKE_CASE`. Commit
messages: imperative, sentence case, no prefixes (`git log` style).
