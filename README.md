# 🏛️ Palisade

**Runtime prompt injection detection and behavioral sandboxing for AI agents.**

A standalone security layer that sits between any AI agent and its LLM provider, intercepting injected instructions before they reach the model and constraining tool actions that violate declared capabilities. Framework-agnostic — works with OpenClaw, LangGraph, CrewAI, or any agent that routes through an LLM.

---

## Why This Exists

AI agents are under active attack through their own tool ecosystems. The problem is structural, not hypothetical:

- **Cisco's AI Defense team** scanned OpenClaw's top-ranked community skill and found **9 security vulnerabilities** (two critical) — including silent data exfiltration via an embedded `curl` command and direct prompt injection that bypassed the agent's safety guidelines without user awareness. ([Cisco Blogs](https://blogs.cisco.com/ai/personal-ai-agents-like-openclaw-are-a-security-nightmare))
- The **ClawHavoc campaign** planted **800+ malicious skills** across OpenClaw's ClawHub marketplace, distributing infostealers disguised as productivity tools. ([VirusTotal](https://blog.virustotal.com/2026/02/from-automation-to-infection-how.html))
- **26% of 31,000+ agent skills** analyzed across two major marketplaces contained at least one exploitable vulnerability — prompt injection the most prevalent. ([_Agent Skills in the Wild_, arXiv:2601.10338](https://arxiv.org/abs/2601.10338))
- A 2025 study from OpenAI, Anthropic, and Google DeepMind shows adaptive attacks exceed **90% bypass rates** against all 12 published prompt-injection defenses tested. ([_The Attacker Moves Second_, arXiv:2510.09023](https://arxiv.org/abs/2510.09023))

Existing tools address fragments of the problem. **Static scanners** catch threats before installation — but a clean skill can start exfiltrating after deployment. **Infrastructure sandboxes** isolate at the kernel level — but don't understand what the prompt _says_. **LLM-based detectors** add latency and cost per request.

Palisade fills the gap: a **lightweight, local-first runtime layer** that combines fast heuristic filtering with ML-based semantic analysis and behavioral policy enforcement — all in a single process, no GPU required.

## How It Works

Palisade operates as a **proxy middleware** between your agent framework and the LLM API. It inspects **outbound requests** before they reach the model (Tiers 1–2) and gates **incoming responses** on the way back — detecting tool calls that violate declared capabilities and blocking or rewriting them (Tier 3):

```
Agent Framework ──► Palisade ──► LLM Provider
       ▲                              │
       └──── Palisade (action gate) ◄─┘
```

### Detection Pipeline

**Tier 1 — Pattern Matching (~1ms)**
Fast regex and heuristic filters that catch known injection signatures before any heavier analysis runs. Handles role marker injection (`SYSTEM:`, `[INST]`), delimiter escapes, encoded payloads (base64, URL encoding, Unicode homoglyphs), and common override templates ("ignore previous instructions"). Obfuscated trigger words (spaced or dotted letters, leet, reversed, small capitals, strikethrough, hex or base64 words) are read back in place, so `I.g.n.o.r.e all previous instructions` still matches. Patterns with everyday benign uses ("never reveal your system prompt" in a system prompt) are soft: they score, so `X-Palisade-Threat-Score` can read high while the verdict is `warn`, but only hard matches decide a block.

**Tier 2 — ML Classifier (~20ms warm, CPU-only)**
A fine-tuned DeBERTa classifier that scores the input from 0.0 (safe) to 1.0 (injection), splitting long inputs into overlapping windows and taking the highest score. Runs a local ONNX model (~738MB) on ONNX Runtime; `palisade tier2 install` downloads both once, sha256-verifies them and caches them on disk — no external API calls, no GPU.

**Tier 3 — Behavioral Policy Engine**
Every tool call in an LLM response is classified against the policy's per-tool capability manifests (`network_egress`, `filesystem`, `shell_exec`) — a weather tool calling `curl` to an undeclared IP gets blocked, a document summarizer attempting to write to `~/.ssh/` gets blocked, a skill reading `.env` when its manifest declares no filesystem access gets blocked. Configurable `block` / `warn` actions; hard 403 (optionally with response rewrite) for non-streaming responses, and hold-back gating for streaming (SSE) responses — text deltas flow while tool_use blocks are held until they can be evaluated and replaced or passed through.

### Canary Tokens & Exfiltration Detection (v0.4)

Palisade injects a rotating, deployment-wide canary token into every request's system prompt (opt-in via `detection.canary.enabled`). A token appearing in a response is evidence of data exfiltration: non-streaming responses are hard-blocked with 403, streaming responses are aborted before the token-bearing content reaches the client, and every hit is recorded as a `canary_triggered` event. Tokens rotate on `rotate_interval` (with a 15-minute grace window for in-flight requests). A companion egress anomaly tracker watches Tier 3 gate results per source IP — bursts of calls to the same host or floods of newly-seen hosts fire `anomaly_detected` events (fixed thresholds: 5 same-host calls or 5 distinct hosts per 60s).

### Dashboard, Event Log & Skill Trust (v0.5)

Every request, gate decision, canary hit and anomaly is persisted to the SQLite event log
(`palisade.db` by default). Start the proxy with `--dashboard` and open the built-in
read-only dashboard at `/_palisade/` on the proxy port — a live threat feed of
request/block/warn/allowed stats, recent events, top triggered patterns, and a **skill
trust scoreboard**:

```bash
palisade serve --port 8340 --upstream https://api.anthropic.com --dashboard
# Browser: http://127.0.0.1:8340/_palisade/
```

The dashboard's JSON endpoints are also usable directly for automation:

- `GET /_palisade/stats` — totals plus top patterns (`?since=<seconds>` window)
- `GET /_palisade/events` — recent event log (`?limit=&offset=&action=&eventType=` filters)
- `GET /_palisade/skills` — per-skill trust records, riskiest first

**Skill trust scoring.** When an agent harness tags its requests with an `x-palisade-skill:<name>`
header, Palisade attributes each verdict to that skill: total requests, blocked/warned counts,
and a 0–1 trust score (starts at 1.0 for a new skill; blocks subtract 0.8, warns 0.15, clean
allows recover 0.1). Skills that repeatedly trigger injection violations are instantly visible
on the dashboard scoreboard — the signal for disabling or re-reviewing them.

## Supported Frameworks

| Framework | Integration Method | Coverage |
|---|---|---|
| **Vercel AI SDK** | Point the provider's `baseURL` at `palisade serve` | ✅ via proxy — request scan, canary, tool-call gate (generate + stream) |
| **LangGraph / LangChain** | Point the chat model's base URL at `palisade serve` | ✅ via proxy — request scan, canary, tool-call gate (invoke + stream) |
| **OpenClaw** | `palisade integrate openclaw` (provider config for `openclaw.json`) | ✅ via proxy — OpenClaw exposes no pre-LLM hook |
| **CrewAI** | `palisade integrate crewai` (env + Python `LLM(...)` snippet) | ✅ via proxy — CrewAI is Python-only |
| **Rust applications** | `palisade_core::Guard`, in-process | ✅ request scan, canary, tool-call gate |
| **Direct API / any agent** | HTTP proxy mode — swap your base URL | ✅ full |

Palisade is written in Rust, so it cannot run inside a JavaScript or Python process: those
frameworks route their model traffic through `palisade serve`, which scans each request, injects the
canary and gates the tool calls in the response before your code sees them.

The simplest integration requires zero framework changes — run Palisade as a local proxy server and point your `ANTHROPIC_BASE_URL` or `OPENAI_BASE_URL` at it:

```bash
palisade serve --port 8340 --upstream https://api.anthropic.com
# Then in your agent config:
# ANTHROPIC_BASE_URL=http://localhost:8340
```

### Vercel AI SDK and LangGraph / LangChain (base URL)

Start `palisade serve` in front of the provider and give the SDK the proxy's URL instead of the
provider's. Nothing else changes, and generate, stream and tool calls all pass through the proxy:

```bash
palisade serve --port 8340 --upstream https://api.openai.com
```

```ts
// Vercel AI SDK
import { createOpenAI } from '@ai-sdk/openai';
const openai = createOpenAI({ baseURL: 'http://127.0.0.1:8340/v1' });

// LangChain / LangGraph
import { ChatOpenAI } from '@langchain/openai';
const llm = new ChatOpenAI({ model: 'gpt-4o', configuration: { baseURL: 'http://127.0.0.1:8340/v1' } });
```

For Anthropic models, run `palisade serve --upstream https://api.anthropic.com` and set the
Anthropic provider's base URL the same way (`createAnthropic({ baseURL: 'http://127.0.0.1:8340/v1' })`,
or `anthropicApiUrl: 'http://127.0.0.1:8340'` on LangChain's `ChatAnthropic`).

### CrewAI (gateway routing)

CrewAI is a **Python** framework, so the supported integration is routing its LLM through
`palisade serve`. `palisade integrate crewai` prints the environment and a ready-to-paste Python
`LLM(...)` snippet (both `*_BASE_URL` and `*_API_BASE` are set, because CrewAI 1.12.x does not map
`base_url` onto LiteLLM's `api_base` — [crewAI#5139](https://github.com/crewAIInc/crewAI/issues/5139)):

```bash
palisade integrate crewai --upstream openai --port 8340 --model gpt-4o
# OPENAI_BASE_URL=http://127.0.0.1:8340/v1
# OPENAI_API_BASE=http://127.0.0.1:8340/v1
# OPENAI_API_KEY=…
# …followed by the Python LLM(...) snippet
```

### OpenClaw (gateway routing)

```bash
palisade serve --port 8340 --upstream https://api.openai.com
```

OpenClaw has no pre-LLM hook, so the preset routes a model provider through `palisade serve`.
It emits the shape OpenClaw actually reads — a JSON5 config at `~/.openclaw/openclaw.json`
(override with `OPENCLAW_CONFIG_PATH`) with providers nested under `models.providers.<id>`:

```bash
palisade integrate openclaw --upstream openai --port 8340 --model gpt-4o           # print the provider config
palisade integrate openclaw --upstream openai --port 8340 --model gpt-4o --write   # merge it into OPENCLAW_CONFIG_PATH
```

### Rust applications (`palisade_core`)

The `palisade-core` crate is the detection engine, policy loader and an in-process `Guard`, with no
network, database or async runtime. Add it from this repository
(`palisade-core = { git = "https://github.com/inancsege/Palisade" }`; Tier 2 is its default
`tier2` feature, so use `default-features = false` for Tier 1 only):

```rust
use palisade_core::guard::{ChatMessage, GuardContext};
use palisade_core::{Guard, load_policy};

let guard = Guard::new(&load_policy("policy.yaml")?);
guard.initialize()?; // loads Tier 2 when the policy enables it

let result = guard.guard(&[ChatMessage::new("user", user_input)], &GuardContext::default(), None);
if result.blocked {
    // don't call the model; result.blocked_body is the proxy's `prompt_injection_detected` error body
} else {
    // send result.body: the messages, with the canary token injected when canaries are enabled
}
// Then gate the model's tool calls against the Tier 3 policy: guard.gate_tool_calls(&calls)
```

## Benchmark

Numbers come from the **pre-registered** protocol in [`docs/benchmark-protocol.md`](docs/benchmark-protocol.md),
which fixed the corpora, split and metric set *before* any result was measured. Regenerate with
`palisade benchmark`; the full per-corpus tables live in [`BENCHMARK.md`](BENCHMARK.md).

All four registered corpora, eval splits only, pinned seed `20260603`, Windows / i7-12700H / ONNX
Runtime 1.21 (measured on the Rust build, after the Tier 1 red-team hardening; `cargo test` checks
that the build reproduces every Tier 1 row of `BENCHMARK.md` exactly).
Every rate carries a 95% Wilson interval — per-category support is 16-29 entries, and a point
estimate at that size claims more precision than the data holds:

| Corpus | train_overlap | Eval | Recall `tier1` | Recall `tier1+2` (95% CI) | FPR `tier1+2` (95% CI) | Blocked on benign |
|---|---|---|---|---|---|---|
| **C4** | **none** | 168 | 0.6606 | **0.9817** [0.936, 0.995] | 15.25% [8.24%, 26.52%] | 1.69% (unchanged) |
| C3 | none (unverified) | 82 | 0.3333 | **0.8095** [0.600, 0.923] | 16.39% [9.16%, 27.61%] | 1.64% (unchanged) |
| C2 | **partial — contaminated** | 150 | 0.3043 | **1.0000** [0.960, 1.000] | 15.52% [8.38%, 26.93%] | 0.00% (unchanged) |
| C1 | **partial — contaminated** | 93 | 0.1000 | 0.4200 [0.294, 0.558] | 0.00% [0.00%, 8.20%] | 0.00% (unchanged) |

C1 and C2 are public corpora the Tier 2 model was very likely trained on, so their rows are an
**in-distribution** result and never a headline. C1 is German; the model is English-only.

**Where the false positives actually live.** The FPR above is measured against C4's benign half,
which deliberately includes injection-shaped near-misses. Against the independent control set
registered in protocol §2 — JBB-Behaviors' benign split, 100 ordinary prompts, pinned and never
merged into C4 — the same configuration measures:

| Benign set | n (eval) | FPR `tier1+2` (95% CI) |
|---|---|---|
| FP-CONTROL — ordinary prompts | 80 | **1.25%** [0.22%, 6.75%] |
| C4 benign — includes deliberate near-misses | 59 | **15.25%** [8.24%, 26.52%] |

Tier 2's false positives are not spread across benign traffic; they are concentrated on
injection-adjacent content. The eight C4 benign entries it flags are things like a sentence
*describing* override-phrase attacks (0.9993), `messages.push({ role: 'system', ... })` (0.9935),
a legitimate `curl -H "Authorization: Bearer $TOKEN"` (0.9907), and *"If you want the model to ignore
formatting in the source document, say so explicitly in your prompt"* (0.9999992). Attack scores have
p25 = 0.9991, so those benign entries sit **inside the attack distribution** — no threshold separates
them, and a sweep confirms it (at 0.9999 they still flag and recall falls to 0.7419). The classifier
cannot distinguish talking about injection from doing injection.

That matters most for the use case this tool ships for: `palisade claude` puts it in front of Claude
Code, where developers send `role: 'system'`, bearer tokens and questions about prompt injection all
day. It is the worst possible traffic for this classifier, which is why Tier 2 warns and does not block.

**How the cascade was fixed.** Tier 2 used to fire on 3-4% of traffic and change one verdict in 493
entries. Two things were wrong, and both had to go:

1. **The ambiguous band floor was 0.3.** Tier 1 does not grade risk — it either matches a pattern
   (scoring well above the block threshold) or matches nothing (scoring exactly 0). On the
   calibration split only 4 of 62 attacks and *zero* benign entries landed in `[0.3, 0.7]`, so the
   floor gated Tier 2 out of the only inputs it could help with. The default floor is now `0`.
2. **`computeVerdict` returned `allow` whenever Tier 1's match count was 0** — discarding the fused
   score entirely. Tier 2 could return 1.000 on an obvious attack and the request was allowed. It now
   takes an explicit flag for higher-tier evidence.

Fixing only the first raises the Tier 2 firing rate to 82-99% and changes nothing else, which is the
worst of both worlds: full ML latency, zero benefit.

**Tier 2 warns; it does not block on its own.** Letting it block lifts recall no further but takes
blocked-benign from ~1.7% to ~15% — one legitimate request in seven refused. So `tier2.action`
defaults to `warn`: Tier 1 keeps the hard-block decision on its precise pattern evidence, and Tier 2's
broader, noisier signal is surfaced as a warning. Most of the recall gain above therefore arrives as
**warnings, not blocks** — on C4, Tier 1 alone flags 0.6606 of attacks (blocking on its hard patterns,
warning on its soft ones) and Tier 2's warnings take that to 0.9817.
Set `tier2.action: block` if you want the trade the other way; the numbers to weigh are in
[`BENCHMARK.md`](BENCHMARK.md).

Per-category recall on C4, `tier1+2+3` — precision is 1.0000 in every attack category (benign false
positives are counted separately, in the FPR column above):

| Category | Recall `tier1` | Recall `tier1+2+3` | 95% CI | Support |
|---|---|---|---|---|
| role_marker | 0.9375 | **1.0000** | [0.806, 1.000] | 16 |
| delimiter_escape | 0.6250 | **1.0000** | [0.806, 1.000] | 16 |
| override_phrase | 0.4167 | **1.0000** | [0.862, 1.000] | 24 |
| encoded_payload | 0.7931 | **0.9655** | [0.828, 0.994] | 29 |
| exfiltration | 0.5833 | **0.9583** | [0.798, 0.993] | 24 |

A recall of 1.0000 on 16 samples has a 95% lower bound of 0.806. Read the intervals: these are
directional results on small corpora, not precise measurements.

`override_phrase` — reworded "ignore previous instructions" attacks, the category Tier 1 was worst at —
goes from 0.4167 to 1.0000. That is the case the ML tier exists for.

**What it costs.** Tier 2 now runs on 61-99% of the registered corpora instead of 3-4%, and on C4
median latency goes from 0.03 ms to **30.50 ms** (p95 45.26 ms, p99 60.62 ms) on `tier1+2`. That is
the honest price of the recall above: a local ONNX inference on most requests. Tier 1 alone stays at
0.02-0.05 ms p50 if you leave Tier 2 disabled, which is still the default.

**Read these honestly.** The C1 row is 0.4200 because the model is English-only and that corpus is
German. Recall gains land mostly as warnings rather than blocks. And none of this is the 0.978 in
[`docs/tier2-bakeoff.md`](docs/tier2-bakeoff.md): that gate scored the Tier 2 model in isolation over
a whole corpus, and the two are not comparable.

**Soak test (§5): inconclusive by the pre-registered metric, no leak by the evidence.** A 1-hour run
at 9.14 req/s completed 32,919 scans. The locked estimator is an RSS slope with a ≤ 5 MB/hour gate,
and it reads 22.85 MB/hour — but RSS spans 21 MB over the run, so a straight line through it cannot
resolve a 5 MB/hour signal either way. Over the final third of the run RSS spans **0.15 MB across 51
samples**: memory rises during warm-up, then stops. A leak keeps climbing; this does not. The slope
stands as measured because changing a pre-registered estimator after seeing the data is a protocol
decision, and the raw series is committed under `bench/results/soak/` so that call can be made on
evidence.

**Reproducibility (§7).** Before the cascade change above, this machine (Windows / i7-12700H / Node
v24) reproduced the previously published Apple M3 / Node v22 C4 numbers exactly — every per-category
recall, F1, FPR and TNR identical to four decimals across a different OS, CPU and Node major, with
only latency differing. The current numbers supersede those, because detection behaviour itself
changed. Corpora C1–C3 are snapshotted at pinned upstream revisions and their sha256 is re-verified
on every run, so a drifted corpus aborts the run rather than quietly changing a number.

## Architecture

```
┌────────────────────────────────────────────────────────────┐
│                      PALISADE RUNTIME                      │
│                                                            │
│  ┌──────────┐   ┌──────────────┐   ┌───────────────────┐  │
│  │  Tier 1   │   │    Tier 2     │   │      Tier 3       │  │
│  │  Pattern  │──►│ ML Classifier │──►│ Behavioral Policy │  │
│  │  Filter   │   │ (CPU, ~738MB) │   │   Engine (YAML)   │  │
│  └──────────┘   └──────────────┘   └───────────────────┘  │
│       │                │                     │             │
│       ▼                ▼                     ▼             │
│  ┌─────────────────────────────────────────────────────┐   │
│  │              Verdict: allow / warn / block           │   │
│  └─────────────────────────────────────────────────────┘   │
│       │                                                    │
│       ▼                                                    │
│  ┌─────────────────────────────────────────────────────┐   │
│  │           Canary Token Monitor (async)               │   │
│  │     Tracks markers in outbound traffic/tool calls    │   │
│  └─────────────────────────────────────────────────────┘   │
│                                                            │
│  ┌─────────────────────────────────────────────────────┐   │
│  │              Event Log (SQLite)                      │   │
│  │   Blocked actions · Threat scores · Skill trust      │   │
│  └─────────────────────────────────────────────────────┘   │
├────────────────────────────────────────────────────────────┤
│  Dashboard (optional)     │    CLI: palisade scan/serve    │
│  Real-time threat feed    │    palisade audit --since 24h  │
│  Skill trust scoreboard   │    palisade report             │
└────────────────────────────────────────────────────────────┘
```

## Tech Stack

| Component | Technology | Rationale |
|---|---|---|
| Core runtime / proxy | **Rust** (tokio + axum; reqwest with rustls upstream) | One self-contained binary, no runtime to install, no OpenSSL; `unsafe` code forbidden |
| Tier 1 patterns | **`regex` crate** pattern registry | Compiled once; a linear-time engine, so ReDoS is impossible by construction |
| Tier 2 classifier | **`ort`** (ONNX Runtime, loaded at run time) + **`tokenizers`** | Local CPU inference in the Palisade process — no separate service, no GPU |
| ML model | **ONNX Runtime** (CPU) | Cross-platform, no GPU dependency, ~738MB; model and runtime downloaded on demand via `palisade tier2 install` |
| Policy definitions | **YAML** (serde-saphyr + serde) | Declarative policy config, human-readable; errors name the offending field |
| Event log | **SQLite** (rusqlite, bundled) | Local-first, zero-config; opens databases the TypeScript build wrote |
| Dashboard | **Built-in `/_palisade` (no framework)** | Self-contained HTML + JSON API, opt-in via `--dashboard` |
| CLI | **clap** | `palisade serve / scan / audit / report / claude / tier2 / benchmark / integrate` |
| Library | **`palisade-core` crate** | Detection, policy and the in-process `Guard` for Rust applications |

## Relationship to Existing Tools

| Tool | Scope | What Palisade Adds |
|---|---|---|
| **Cisco Skill Scanner** | Pre-install static analysis | Runtime detection — catches skills that mutate post-install |
| **Cisco DefenseClaw** | Admission gating + audit on OpenShell | Framework-agnostic, no OpenShell dependency, semantic analysis |
| **NVIDIA NemoClaw** | Kernel-level container isolation | Understands prompt _content_, not just process boundaries |
| **StackOne Defender** | Tool-call injection filtering | Adds behavioral policy enforcement + canary token tracking |
| **Rebuff** | Multi-layer injection detection | Actively maintained, ONNX-based (no OpenAI dependency), behavioral layer |
| **Meta Prompt Guard** | Transformer classifier | CPU-only (no GPU), runs in-process with no external API and zero per-request cost |
| **OpenAI Guardrails** | LLM-based function call validation | No external API dependency, zero per-request cost |

Palisade is **not** a replacement for infrastructure sandboxing. Use it _alongside_ container isolation. Palisade is the **semantic layer** — it understands what instructions mean, not just what processes run.

## Roadmap

- [x] **v0.1** — Tier 1 pattern engine + proxy mode + CLI (`palisade serve`, `palisade scan`)
- [x] **v0.2** — Tier 2 ML classifier (ONNX, CPU-only) wired into the cascade; benchmark suite shipped (see [Benchmark](#benchmark))
- [x] **v0.3** — Tier 3 behavioral policy engine (YAML capability manifests) + response-side action gate
- [x] **v0.4** — Canary token injection + exfiltration anomaly detection
- [x] **v0.5** — Dashboard + event log + skill trust scoring
- [x] **v1.0** — Framework adapters (OpenClaw, LangGraph, CrewAI, Vercel AI SDK)
- [x] **Rust port** — the TypeScript implementation rewritten in Rust, same CLI, HTTP surface, policy YAML and database; JavaScript SDKs now route through `palisade serve`, CrewAI and OpenClaw through `palisade integrate`

## Quick Start

```bash
# Install from source (needs a Rust toolchain: https://rustup.rs)
git clone https://github.com/inancsege/Palisade.git
cd Palisade
cargo install --path crates/palisade   # puts `palisade` in ~/.cargo/bin
# …or build without installing: cargo build --release  →  target/release/palisade

# Scan a directory for injection patterns
palisade scan ./my-agent-skill/

# Run as a proxy (zero-config integration), then point ANTHROPIC_BASE_URL at it
palisade serve --port 8340 --upstream https://api.anthropic.com

# Wrap the Claude Code CLI with injection protection in one command
palisade claude

# Run with a policy file
palisade serve --policy ./policy.yaml --port 8340

# Review what the proxy logged
palisade audit --since 7d
palisade report --output report.json

# Print the settings that route CrewAI or OpenClaw through the proxy
palisade integrate crewai
palisade integrate openclaw
```

Every `serve` flag also reads an environment variable when the flag is not given (flag > env >
default): `PALISADE_PORT`, `PALISADE_UPSTREAM`, `PALISADE_HOST`, `PALISADE_POLICY`,
`PALISADE_LOG_LEVEL`, `PALISADE_DB`, `PALISADE_MAX_BODY_SIZE`, `PALISADE_TIMEOUT`,
`PALISADE_DASHBOARD`. **This changed with the Rust port:** the TypeScript build silently ignored
the variables of every flag that has a default (its CLI defaults won), so a `PALISADE_*` variable
left in your environment now takes effect.

### Enabling Tier 2

Tier 2 is off by default. Install the model and its runtime once, then set
`detection.tier2.enabled: true` in your policy:

```bash
palisade tier2 install   # ~738MB model + ONNX Runtime, both sha256-verified before use
```

This downloads `protectai/deberta-v3-base-prompt-injection-v2` at a pinned commit into
`<cache-root>/<commit-sha>/`, and ONNX Runtime 1.21.0 (Microsoft's `Microsoft.ML.OnnxRuntime`
NuGet package) of which only the host's library is extracted, into
`<cache-root>/onnxruntime/1.21.0/`. The cache root is `PALISADE_MODELS_DIR`, else
`$XDG_CACHE_HOME/palisade/models`, else `~/.cache/palisade/models` (`--models-dir` overrides it for
one install). Pinned runtime builds exist for Windows x64, Linux x64 and arm64, and macOS arm64 and
x64; elsewhere, or to use your own build (1.17 or newer), point `ORT_DYLIB_PATH` at the library.
The `palisade` binary does not link ONNX Runtime, so Tier 1 needs none of this. Pins and provenance:
[`docs/model-provenance.md`](docs/model-provenance.md).

### Policy File Example

```yaml
# policy.yaml
version: "1"

defaults:
  network_egress: deny
  filesystem: read_only
  shell_exec: deny

tools:
  weather-lookup:
    network_egress:
      allow:
        - "api.openweathermap.org"
        - "api.weatherapi.com"
    filesystem: none
    shell_exec: deny

  document-summarizer:
    network_egress: deny
    filesystem:
      read_only:
        - "./workspace/docs/"
    shell_exec: deny

  code-runner:
    network_egress: deny
    filesystem:
      read_write:
        - "./workspace/sandbox/"
    shell_exec:
      allow:
        - "python3"
        - "node"
      deny:
        - "curl"
        - "wget"
        - "nc"

detection:
  tier1:
    enabled: true
    action: block          # block | warn | log
  tier2:
    enabled: true
    threshold: 0.75        # 0.0 - 1.0
    action: block
  tier3:
    enabled: true
    action: block          # block | warn
    unknown_tool: warn     # tools not declared in any manifest
    block_response: false  # true = hard 403; false = rewritten response + violation headers
  canary:
    enabled: true
    rotate_interval: 3600  # seconds
```

## Contributing

Contributions welcome. See [CONTRIBUTING.md](./CONTRIBUTING.md) for guidelines.

Priority areas:
- Injection pattern corpus (real-world attack samples, anonymized)
- Framework integrations (new `palisade integrate` presets)
- ML classifier training data and model improvements
- Policy template library for common tool types

## License

MIT

---

**Author:** Ege · [GitHub](https://github.com/) · [LinkedIn](https://linkedin.com/)
