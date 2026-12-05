//! Internals of the `palisade` binary: CLI, configuration, proxy, event store and benchmark.
//! A library target so integration tests can reach them; embedders want `palisade_core`.

pub mod bench;
pub mod cli;
pub mod config;
pub mod proxy;
pub mod store;
