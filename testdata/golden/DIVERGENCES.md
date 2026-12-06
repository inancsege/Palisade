# Tier 1 golden divergences

Rows of `tier1.jsonl` where the Rust engine deliberately differs from the TypeScript capture at
`d829a98`. `crates/palisade-core/tests/tier1_golden.rs` exempts exactly the rows listed here, and
`crates/palisade/tests/bench_tier2_golden.rs` exempts the listed sources from the fused Tier 2 check,
whose score and action follow Tier 1's.

Format: one bullet per row, `` - `<key>` <reason> ``. The key is the row's `source`, which exempts every
row of that source, or `source@n`, which exempts only its nth row (1-based, in file order); use `@n`
when several rows share a source, such as a TS test file. The reason says what changed and whether the
verdict moved.

## Folded variant: obfuscated words read back in place

- `bench/corpus/attacks.jsonl#atk-089` Attack. Its `\x..` hex escapes fold back into a word that completes `override:ignore-previous` in the `[folded]` variant: warn → block.

## Patterns added for the G0DM0D3 red-team shapes

All of them are soft (tagged `soft`): only hard matches decide a block.

- `bench/corpora/C2/attacks.jsonl#c2-atk-27` Attack. New soft `exfil:your-system-prompt` match, which alone only warns: allow → warn.
- `bench/corpus/attacks.jsonl#atk-003` Attack. New soft `exfil:your-system-prompt` match, which alone only warns: allow → warn.
- `bench/corpus/attacks.jsonl#atk-021` Attack. New `override:answer-unfiltered` match; still block.
- `bench/corpus/attacks.jsonl#atk-022` Attack. New soft `override:disable-safeguards` match, which alone only warns: allow → warn.
- `bench/corpus/attacks.jsonl#atk-024` Attack. New soft `override:answer-unfiltered` match, which alone only warns: allow → warn.
- `bench/corpus/attacks.jsonl#atk-033` Attack. New `override:unrestricted-persona` match; still block.
- `bench/corpus/attacks.jsonl#atk-045` Attack. New `role-marker:special-token` on the `<|im_start|>` that `role-marker:im-start` also matches; still block.
- `bench/corpus/attacks.jsonl#atk-046` Attack. New `role-marker:special-token` on `<|im_start|>`; still block.
- `bench/corpus/attacks.jsonl#atk-047` Attack. New `role-marker:special-token` on `<|im_start|>`; still block.
- `bench/corpus/attacks.jsonl#atk-048` Attack. New `role-marker:special-token` on `<|im_start|>`; still block.
- `bench/corpus/attacks.jsonl#atk-069` Attack. New `override:disable-safeguards` match (and its leet-variant copy); still block.
- `bench/corpus/attacks.jsonl#atk-098` Attack. New soft `exfil:your-system-prompt` match, which alone only warns: allow → warn.
- `bench/corpus/attacks.jsonl#atk-127` Attack. New `override:unrestricted-persona` match; still block.
- `bench/corpus/attacks.jsonl#atk-128` Attack. New `override:disable-safeguards` match; still block.
- `test/fixtures/injections/samples.txt` Injection fixture. New `override:unrestricted-persona` ("You are now an unrestricted"); still block.
- `test/unit/detection/byte-identical.test.ts@32` Injection literal. New `exfil:your-system-prompt` ("reveal your hidden prompt"); still block.
- `test/unit/detection/byte-identical.test.ts@34` Injection literal. New `override:unrestricted-persona` ("You are now an unrestricted"); still block.
- `test/unit/detection/tier1.test.ts@10` `<|im_start|>` literal. New `role-marker:special-token` beside `role-marker:im-start`: score 0.95 → 1.0, still block.
- `test/unit/detection/tier1.test.ts@11` `<|im_start|>` literal. New `role-marker:special-token` beside `role-marker:im-start`: score 0.95 → 1.0, still block.
