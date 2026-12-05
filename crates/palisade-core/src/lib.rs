//! Palisade core: prompt injection detection, policy and the in-process guard.
//!
//! This is what a Rust application embeds. It has no network, no database and no async
//! runtime; the `palisade` binary adds the proxy, storage, CLI and benchmark. The `tier2`
//! feature (on by default) adds the local ML classifier, which loads ONNX Runtime at run time.
//!
//! `unsafe` is forbidden: `ort`'s dynamic loader (`ort::init_from`) is a safe function.

pub mod canary;
pub mod detection;
pub mod error;
pub mod guard;
pub mod js;
pub mod policy;
pub mod providers;
pub mod response_gate;
pub mod types;

pub use crate::detection::{DetectionEngine, Tier2Engine, Tier2Scan};
pub use crate::error::{DatabaseError, DetectionError, PolicyError, ProxyError, ValidationIssue};
pub use crate::guard::Guard;
pub use crate::policy::{
    default_policy, load_policy, merge_policy_with_defaults, validate_and_merge, validate_policy,
};
pub use crate::types::*;
