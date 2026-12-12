#![forbid(unsafe_code)]

//! Cloudflare Pingora (`>= 0.9.1`) Data Plane integration: `RuntimeSnapshot`, `SnapshotCompiler`,
//! `NginoraProxy` (`impl ProxyHttp`), dynamic SNI `CertStore`, load balancing, active health
//! checks, TTL-aware DNS discovery, static file serving, compression, and HTTP caching.

use std::sync::Arc;

use arc_swap::ArcSwap;
pub use nginora_config::{ConfigDiff, NginoraConfig, ReloadTier, RuntimeOverlay};

/// Dense upstream pool identifier indexing into `RuntimeSnapshot` slices.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct UpstreamId(pub u32);

/// Immutable compiled Data Plane snapshot swapped atomically via [`ArcSwap`].
#[derive(Debug, Clone)]
pub struct RuntimeSnapshot {
    /// Monotonic configuration epoch number.
    pub epoch: u64,
    /// Effective merged configuration IR for this epoch.
    pub config: Arc<NginoraConfig>,
}

impl RuntimeSnapshot {
    /// Constructs a minimal bootstrap [`RuntimeSnapshot`].
    #[must_use]
    pub fn bootstrap(epoch: u64, config: NginoraConfig) -> Self {
        Self {
            epoch,
            config: Arc::new(config),
        }
    }

    /// Creates a lock-free [`ArcSwap`] handle initialized with this snapshot.
    #[must_use]
    pub fn into_shared(self) -> Arc<ArcSwap<Self>> {
        Arc::new(ArcSwap::from_pointee(self))
    }
}
