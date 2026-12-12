#![forbid(unsafe_code)]

//! Declarative Nginx behavioral conformance test harness and differential `nginx:stable` oracle.

pub use nginora_config::NginoraConfig;
pub use nginora_proxy::RuntimeSnapshot;
