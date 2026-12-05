//! The HTTP reverse proxy (TS `src/proxy`): intercept LLM API requests, scan them, block or
//! forward, and gate the responses. Provider parsing, canary tokens and the non-streaming
//! response gate are pure body handling and live in `palisade_core`.

pub mod dashboard;
pub mod egress_anomaly;
pub mod interceptor;
pub mod server;
pub mod streaming;
pub mod streaming_gate;
