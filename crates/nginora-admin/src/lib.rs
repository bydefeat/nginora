#![forbid(unsafe_code)]

//! Isolated Control Plane REST/JSON Admin API (`axum` over Unix Domain Socket or mTLS),
//! RBAC authentication, serialized `MutationQueue`, and immutable audit logging.

pub use nginora_config::{AdminApiConfig, RuntimeOverlay};
pub use nginora_proxy::RuntimeSnapshot;
