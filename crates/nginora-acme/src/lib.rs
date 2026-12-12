#![forbid(unsafe_code)]

//! Automated TLS (`instant-acme`) supporting HTTP-01, TLS-ALPN-01, and DNS-01 challenges,
//! `0600` atomic certificate storage, and background renewal scheduling.

pub use nginora_config::{AcmeChallenge, AcmeConfig};
