//! The axum proxy server: request scanning and blocking, upstream forwarding with reqwest,
//! `X-Palisade-*` headers, error bodies, body limit, timeout and event logging (TS
//! `src/proxy/server.ts`). Implemented by the proxy core task.
