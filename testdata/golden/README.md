# Golden outputs from the TypeScript implementation

Captured from commit `d829a98` (the last TypeScript commit) by `generate.ts`, to prove the Rust port
behaves the same. See `docs/rust-migration.md` § Parity and tests for the required tolerances. The
generator was removed with the TypeScript tree: the commit before its deletion still has it: `git show "$(git rev-list -n 1 main -- testdata/golden/generate.ts)~:testdata/golden/generate.ts"`.
It ran against the TypeScript tree at `d829a98`.

| File | Inputs | What it holds |
|---|---|---|
| `tier1.jsonl` | 1,472 unique texts: every row of `bench/corpus` and `bench/corpora/*`, every `test/fixtures` file and line, every string literal in the TS detection tests | `normalized`, `decoded` and `leet` variants, Tier 1 `matches`, `threatScore`, `action` under the default policy |
| `tier2.jsonl` | 641 texts: corpora rows and fixture lines | Real-model Tier 2 `calibratedConfidence` and `raw` (protectai/deberta-v3-base-prompt-injection-v2 @ `e6535ca`, fp32, ONNX Runtime 1.21 via transformers.js), with `ambiguous_band: [0, 1]` so every input reached Tier 2, plus `tier1Score`, `fusedOverall` and the fused `action` |

To regenerate, check out the TypeScript tree in a scratch worktree, restore the generator into it and
run it there: `git worktree add ../palisade-ts d829a98 && cd ../palisade-ts &&
git show "$(git rev-list -n 1 main -- testdata/golden/generate.ts)~:testdata/golden/generate.ts" > testdata/golden/generate.ts && npm ci &&
npx vite-node testdata/golden/generate.ts --tier2`.
