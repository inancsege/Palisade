//! SSE pass-through: stream the upstream response to the client chunk by chunk while
//! accumulating its text, and the streaming gate trait (TS `src/proxy/streaming.ts`).
//! Implemented by the proxy core task.
