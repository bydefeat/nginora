#![forbid(unsafe_code)]

//! Nginora 5-tier `server_name` matcher, hybrid Nginx/Radix/`matchit` `location` router,
//! `proxy_pass` URI rewriter, and lazy memoized variable engine.

pub use nginora_config::{LocationConfig, LocationModifier, NginoraConfig, ServerConfig};

/// Dense server identifier indexing into compiled router tables.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ServerId(pub u32);

/// Dense location identifier indexing into compiled router tables.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct LocationId(pub u32);
