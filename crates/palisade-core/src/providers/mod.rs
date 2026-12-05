//! LLM provider adapters: text and tool-call extraction from Anthropic and OpenAI request and
//! response bodies, and streaming text extraction (TS `src/proxy/providers`). Pure body
//! handling, no I/O. Implemented by the providers task, which owns this directory.
