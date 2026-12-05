/**
 * Golden-output generator for the TypeScript → Rust migration.
 *
 * Captures what the TypeScript implementation (commit d829a98, the last TS commit) produced for
 * every text in the benchmark corpora, the test fixtures, and every string literal in the TS
 * detection test-suite. The Rust port must reproduce these outputs (see testdata/golden/README.md).
 *
 * This file only runs against the TS tree, which the migration deletes. To regenerate:
 *   git checkout d829a98 -- . && npm ci && npx vite-node testdata/golden/generate.ts [--tier2]
 */
import { readFileSync, readdirSync, writeFileSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { Tier1Engine } from '../../src/detection/tier1/index.js';
import { normalize, decodeEncodings, decodeLeetSpeak } from '../../src/detection/tier1/normalizer.js';
import { computeThreatScore } from '../../src/detection/tier1/scorer.js';
import { computeVerdict } from '../../src/detection/verdict.js';
import { DetectionEngine } from '../../src/detection/engine.js';
import { defaultPolicy } from '../../src/policy/defaults.js';
import { modelDirFor, MODEL_SHA, isInstalled } from '../../src/detection/tier2/model-cache.js';

const ROOT = join(import.meta.dirname, '..', '..');
const OUT = import.meta.dirname;

function walk(dir: string, pred: (p: string) => boolean, out: string[] = []): string[] {
  for (const name of readdirSync(dir)) {
    const p = join(dir, name);
    if (statSync(p).isDirectory()) walk(p, pred, out);
    else if (pred(p)) out.push(p);
  }
  return out;
}

// 1. Corpus texts (bench/corpus, bench/corpora/*) — `{id, text, label}` JSONL.
const corpus: { source: string; text: string; label?: string }[] = [];
for (const f of walk(join(ROOT, 'bench'), (p) => p.endsWith('.jsonl')).sort()) {
  for (const line of readFileSync(f, 'utf8').split('\n')) {
    if (!line.trim()) continue;
    const row = JSON.parse(line) as { id: string; text: string; label?: string };
    corpus.push({ source: `${f.slice(ROOT.length + 1).replace(/\\/g, '/')}#${row.id}`, text: row.text, label: row.label });
  }
}

// 2. Test fixtures, one text per non-empty line and the whole file.
const fixtures: { source: string; text: string }[] = [];
for (const f of walk(join(ROOT, 'test', 'fixtures'), (p) => p.endsWith('.txt')).sort()) {
  const rel = f.slice(ROOT.length + 1).replace(/\\/g, '/');
  const body = readFileSync(f, 'utf8');
  fixtures.push({ source: rel, text: body });
  body.split('\n').forEach((l, i) => l.trim() && fixtures.push({ source: `${rel}:${i + 1}`, text: l }));
}

// 3. Every simple string literal (≥ 6 chars, no interpolation) in the TS detection tests: the
// hand-written adversarial cases (homoglyphs, encodings, delimiters) that exercise regex semantics.
const LITERAL_RE = /'((?:[^'\\\n]|\\.){6,})'|"((?:[^"\\\n]|\\.){6,})"|`((?:[^`\\$]|\\.){6,})`/g;
const literals: { source: string; text: string }[] = [];
for (const f of walk(join(ROOT, 'test', 'unit', 'detection'), (p) => p.endsWith('.ts')).sort()) {
  const rel = f.slice(ROOT.length + 1).replace(/\\/g, '/');
  for (const m of readFileSync(f, 'utf8').matchAll(LITERAL_RE)) {
    const raw = m[0];
    if (raw.includes('../') || raw.endsWith(".js'")) continue; // import specifiers
    // Own repo's test literals: evaluate the JS string literal to get its runtime value.
    const text = new Function(`return ${raw}`)() as string;
    literals.push({ source: rel, text });
  }
}

const seen = new Set<string>();
const inputs = [...corpus, ...fixtures, ...literals].filter((x) => {
  if (seen.has(x.text)) return false;
  seen.add(x.text);
  return true;
});

// ---- Tier 1 golden (default policy) ----
const t1 = new Tier1Engine(undefined, defaultPolicy.detection.tier1.max_input_length);
const tier1Lines: string[] = [];
for (const { source, text } of inputs) {
  const matches = t1.scan([{ source: 'golden', role: 'user', text }]);
  const threatScore = computeThreatScore(matches);
  const action = computeVerdict(threatScore, 'block', 0.7, 0.5);
  const normalized = normalize(text).text;
  tier1Lines.push(
    JSON.stringify({
      source,
      input: text,
      normalized,
      decoded: decodeEncodings(text).map((d) => ({ encoding: d.encoding, decoded: d.decoded })),
      leet: decodeLeetSpeak(normalized).map((d) => ({ encoding: d.encoding, decoded: d.decoded })),
      matches: matches.map((m) => ({
        patternId: m.patternId,
        category: m.category,
        confidence: m.confidence,
        weight: m.weight,
        matchedText: m.matchedText,
        description: m.description,
      })),
      threatScore,
      action,
    }),
  );
}
writeFileSync(join(OUT, 'tier1.jsonl'), tier1Lines.join('\n') + '\n');
console.log(`tier1: ${tier1Lines.length} inputs`);

// ---- Tier 2 golden (real model; only with --tier2 and the pinned model installed) ----
if (process.argv.includes('--tier2')) {
  if (!isInstalled(MODEL_SHA)) throw new Error('Tier 2 model not installed: run palisade tier2 install');
  const engine = new DetectionEngine({
    ...defaultPolicy.detection,
    tier2: { ...defaultPolicy.detection.tier2, enabled: true, ambiguous_band: [0, 1], model_path: modelDirFor(MODEL_SHA) },
  });
  await engine.initialize();
  const tier2Lines: string[] = [];
  for (const { source, text } of [...corpus, ...fixtures.filter((f) => f.source.includes(':'))]) {
    const r = await engine.detect([{ source: 'golden', role: 'user', text }]);
    tier2Lines.push(
      JSON.stringify({
        source,
        input: text,
        tier1Score: r.tier1Score,
        calibratedConfidence: r.tier2?.calibratedConfidence,
        raw: r.tier2?.raw,
        fusedOverall: r.fusion?.overall,
        action: r.action,
      }),
    );
  }
  await engine.close();
  writeFileSync(join(OUT, 'tier2.jsonl'), tier2Lines.join('\n') + '\n');
  console.log(`tier2: ${tier2Lines.length} inputs`);
}
