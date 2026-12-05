# Golden outputs from the TypeScript implementation

Captured from commit `d829a98` (the last TypeScript commit) by `generate.ts`, to prove the Rust port
behaves the same. See `docs/rust-migration.md` § Parity and tests for the required tolerances.

| File | Inputs | What it holds |
|---|---|---|
| `tier1.jsonl` | 1,472 unique texts: every row of `bench/corpus` and `bench/corpora/*`, every `test/fixtures` file and line, every string literal in the TS detection tests | `normalized`, `decoded` and `leet` variants, Tier 1 `matches`, `threatScore`, `action` under the default policy |
| `tier2.jsonl` | 641 texts: corpora rows and fixture lines | Real-model Tier 2 `calibratedConfidence` and `raw` (protectai/deberta-v3-base-prompt-injection-v2 @ `e6535ca`, fp32, ONNX Runtime 1.21 via transformers.js), with `ambiguous_band: [0, 1]` so every input reached Tier 2, plus `tier1Score`, `fusedOverall` and the fused `action` |

`generate.ts` needs the TypeScript tree, which the migration deletes. To regenerate:
`git checkout d829a98 -- . && npm ci && npx vite-node testdata/golden/generate.ts --tier2`.
