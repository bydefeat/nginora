#![forbid(unsafe_code)]

//! Nginora CLI library surface exposing argument parsing and lifecycle entrypoints for the
//! `nginora` binary and conformance test harness.

pub use nginora_config::{CONFIG_SCHEMA_VERSION, NginoraConfig};

/// Canonical package version string reported by `nginora -v` / `nginora -V`.
pub const NGINORA_VERSION: &str = env!("CARGO_PKG_VERSION");
