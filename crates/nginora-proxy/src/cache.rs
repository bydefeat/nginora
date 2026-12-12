//! HTTP response caching layer (`proxy_cache` / `cache_zone`) backed by `pingora-cache` (`MemCache`
//! + `CacheLock` stampede coalescing + `use_stale` resilience + exact/prefix `/v1/cache/purge`).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use arc_swap::ArcSwap;
use nginora_config::CacheZoneConfig;

/// Outcome recorded into `$upstream_cache_status` and `X-Cache-Status`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum CacheStatus {
    /// Caching not configured on this route.
    #[default]
    Disabled,
    /// Fresh cached response served directly (`HIT`).
    Hit,
    /// Cache miss forwarded to upstream (`MISS`).
    Miss,
    /// Explicitly bypassed via `proxy_cache_bypass` or uncacheable method (`BYPASS`).
    Bypass,
    /// Stale cached response served during upstream error or background update (`STALE`).
    Stale,
    /// Expired cached entry refreshed from upstream (`EXPIRED`).
    Expired,
    /// Conditional `304` revalidated cached entry (`REVALIDATED`).
    Revalidated,
}

impl CacheStatus {
    /// Returns the canonical Nginx `$upstream_cache_status` string (`None` when disabled).
    #[must_use]
    pub const fn as_header_str(self) -> Option<&'static str> {
        match self {
            Self::Disabled => None,
            Self::Hit => Some("HIT"),
            Self::Miss => Some("MISS"),
            Self::Bypass => Some("BYPASS"),
            Self::Stale => Some("STALE"),
            Self::Expired => Some("EXPIRED"),
            Self::Revalidated => Some("REVALIDATED"),
        }
    }
}

/// Live runtime state of a single named `cache_zone` / `proxy_cache_path`.
pub struct CacheZoneRuntime {
    /// Zone identifier.
    pub name: String,
    /// Zone configuration.
    pub config: CacheZoneConfig,
    /// Generation epoch incremented on zone-wide / prefix purge so invalidated keys miss cleanly.
    generation: AtomicU64,
    /// Tracked raw cache keys for prefix purge support (`POST /v1/cache/purge`).
    tracked_keys: ArcSwap<BTreeSet<String>>,
    /// Purged key tombstones (`(generation, raw_key)`).
    purged_keys: ArcSwap<BTreeSet<String>>,
    #[cfg(feature = "cache")]
    pub(crate) storage: &'static pingora_cache::MemCache,
    #[cfg(feature = "cache")]
    pub(crate) cache_lock: Option<&'static pingora_cache::lock::CacheKeyLockImpl>,
}

impl std::fmt::Debug for CacheZoneRuntime {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CacheZoneRuntime")
            .field("name", &self.name)
            .field("generation", &self.generation.load(Ordering::Relaxed))
            .finish()
    }
}

impl CacheZoneRuntime {
    /// Constructs a new [`CacheZoneRuntime`] from `cfg`.
    ///
    /// Note: `pingora_cache::HttpCache::enable` requires `&'static (dyn Storage + Sync)` and
    /// `Option<&'static CacheKeyLockImpl>`; zones are reconciled by name in [`CacheManager`] so
    /// unchanged zones reuse their static storage without leaking across reloads.
    #[must_use]
    pub fn new(cfg: CacheZoneConfig) -> Self {
        #[cfg(feature = "cache")]
        let storage: &'static pingora_cache::MemCache =
            Box::leak(Box::new(pingora_cache::MemCache::new()));
        #[cfg(feature = "cache")]
        let cache_lock: Option<&'static pingora_cache::lock::CacheKeyLockImpl> = if cfg.lock {
            Some(Box::leak(Box::new(pingora_cache::lock::CacheLock::new(
                Duration::from_secs(10),
            ))))
        } else {
            None
        };

        Self {
            name: cfg.name.clone(),
            config: cfg,
            generation: AtomicU64::new(1),
            tracked_keys: ArcSwap::from_pointee(BTreeSet::new()),
            purged_keys: ArcSwap::from_pointee(BTreeSet::new()),
            #[cfg(feature = "cache")]
            storage,
            #[cfg(feature = "cache")]
            cache_lock,
        }
    }

    /// Current cache generation counter.
    #[must_use]
    pub fn generation(&self) -> u64 {
        self.generation.load(Ordering::Acquire)
    }

    /// Returns `true` if `raw_key` was explicitly tombstoned via `purge`.
    #[must_use]
    pub fn is_key_purged(&self, raw_key: &str) -> bool {
        self.purged_keys.load().contains(raw_key)
    }

    /// Registers `raw_key` on admission (bounded to `65_536` tracked entries to guarantee bounded RAM)
    /// and clears any prior tombstone for `raw_key`.
    pub fn record_admitted_key(&self, raw_key: &str) {
        if self.purged_keys.load().contains(raw_key) {
            let mut next_purged = (*self.purged_keys.load_full()).clone();
            next_purged.remove(raw_key);
            self.purged_keys.store(Arc::new(next_purged));
        }
        let current = self.tracked_keys.load();
        if !current.contains(raw_key) && current.len() < 65_536 {
            let mut next = (**current).clone();
            next.insert(raw_key.to_owned());
            self.tracked_keys.store(Arc::new(next));
        }
    }

    /// Purges entries matching an exact `key` or `prefix` (or flushes the whole zone if neither is set),
    /// returning the count of invalidated entries (`POST /v1/cache/purge`).
    pub fn purge(&self, exact_key: Option<&str>, prefix: Option<&str>) -> u64 {
        let tracked = self.tracked_keys.load_full();
        let mut matched: Vec<String> = Vec::new();

        if let Some(k) = exact_key {
            if tracked.contains(k) {
                matched.push(k.to_owned());
            } else {
                // Record tombstone even if key wasn't in tracked index yet
                let mut next_purged = (*self.purged_keys.load_full()).clone();
                next_purged.insert(k.to_owned());
                self.purged_keys.store(Arc::new(next_purged));
                return 1;
            }
        } else if let Some(pfx) = prefix {
            for k in tracked.iter() {
                if k.starts_with(pfx) {
                    matched.push(k.clone());
                }
            }
        } else {
            let count = tracked.len() as u64;
            self.generation.fetch_add(1, Ordering::AcqRel);
            self.tracked_keys.store(Arc::new(BTreeSet::new()));
            self.purged_keys.store(Arc::new(BTreeSet::new()));
            return count.max(1);
        }

        if matched.is_empty() {
            return 0;
        }

        let mut next_tracked = (*tracked).clone();
        let mut next_purged = (*self.purged_keys.load_full()).clone();
        for k in &matched {
            next_tracked.remove(k);
            next_purged.insert(k.clone());
        }
        self.tracked_keys.store(Arc::new(next_tracked));
        self.purged_keys.store(Arc::new(next_purged));
        matched.len() as u64
    }

    /// Builds a Pingora [`pingora_cache::CacheKey`] incorporating the zone's active generation.
    #[cfg(feature = "cache")]
    #[must_use]
    pub fn build_cache_key(&self, raw_key: &str) -> pingora_cache::CacheKey {
        let primary = format!(
            "{}:{}:{}:{raw_key}",
            self.name.len(),
            self.name,
            self.generation()
        );
        pingora_cache::CacheKey::new(primary, self.name.clone())
    }
}

/// Shared registry of active [`CacheZoneRuntime`]s reconciled across soft reloads.
#[derive(Debug, Default)]
pub struct CacheManager {
    zones: ArcSwap<BTreeMap<String, Arc<CacheZoneRuntime>>>,
}

impl CacheManager {
    /// Creates an empty [`CacheManager`].
    #[must_use]
    pub fn new() -> Self {
        Self {
            zones: ArcSwap::from_pointee(BTreeMap::new()),
        }
    }

    /// Reconciles configured `cache_zones` against active zones, reusing unchanged zones so cached
    /// responses survive Tier-1 `ArcSwap` soft reloads!
    pub fn reconcile(
        &self,
        configured: &BTreeMap<String, CacheZoneConfig>,
    ) -> BTreeMap<String, Arc<CacheZoneRuntime>> {
        let prev = self.zones.load();
        let mut next = BTreeMap::new();
        for (name, cfg) in configured {
            let zone = if let Some(existing) = prev.get(name)
                && &existing.config == cfg
            {
                Arc::clone(existing)
            } else {
                Arc::new(CacheZoneRuntime::new(cfg.clone()))
            };
            next.insert(name.clone(), zone);
        }
        self.zones.store(Arc::new(next.clone()));
        next
    }

    /// Looks up a live cache zone by name.
    #[must_use]
    pub fn get_zone(&self, name: &str) -> Option<Arc<CacheZoneRuntime>> {
        self.zones.load().get(name).cloned()
    }

    /// Purges entries from `zone_name` (`POST /v1/cache/purge`). Returns `None` if zone does not exist.
    pub fn purge(
        &self,
        zone_name: &str,
        exact_key: Option<&str>,
        prefix: Option<&str>,
    ) -> Option<u64> {
        let zone = self.get_zone(zone_name)?;
        Some(zone.purge(exact_key, prefix))
    }
}

/// Resolves the TTL duration for `status` from `proxy_cache_valid` rules (falling back to 60s on `200`/`301`/`302` if unspecified).
#[must_use]
pub fn resolve_cache_ttl(
    status: u16,
    rules: &[(Vec<u16>, nginora_config::DurationSpec)],
) -> Option<Duration> {
    for (codes, dur) in rules {
        // An empty `codes` slice corresponds to `proxy_cache_valid any <time>;`
        if codes.is_empty() && matches!(status, 200 | 301 | 302) {
            return Some(dur.as_duration());
        }
        if codes.contains(&status) {
            return Some(dur.as_duration());
        }
    }
    if rules.is_empty() && matches!(status, 200 | 301 | 302) {
        Some(Duration::from_secs(60))
    } else {
        None
    }
}
