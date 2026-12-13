//! HTTP response caching layer (`proxy_cache` / `cache_zone`) backed by `pingora-cache` (`MemCache`
//! + `CacheLock` stampede coalescing + `use_stale` resilience + exact/prefix `/v1/cache/purge`).
//!
//! Enforces `NGN-SEC-003` shared-cache security invariants:
//! - RFC 9111 §3 response cacheability filtering (`Set-Cookie`, `Vary: *`, `Cache-Control: private`,
//!   `no-store`, `no-cache`, `max-age=0`, `s-maxage=0`, `Pragma: no-cache`, expired `Expires`).
//! - RFC 9111 §4.1 `Vary` secondary variance key hashing (`compute_vary_hash` via `VarianceBuilder`).
//! - Race-free `ArcSwap::rcu` per-key epoch invalidation (bounded to `65_536` keys with generation
//!   rollover) so purged keys immediately miss AND cleanly re-cache subsequent upstream responses.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use arc_swap::ArcSwap;
use http::header;
use nginora_config::CacheZoneConfig;
#[cfg(feature = "cache")]
use pingora_http::RequestHeader;
use pingora_http::ResponseHeader;

/// Maximum tracked raw keys / per-key purge epochs per cache zone before generation rollover.
pub const MAX_TRACKED_CACHE_KEYS: usize = 65_536;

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
    /// Explicitly bypassed via `proxy_cache_bypass`, `Authorization`, or uncacheable method (`BYPASS`).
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

#[derive(Debug, Clone, Default)]
struct ZoneKeyIndex {
    /// Currently admitted raw keys (for prefix purge enumeration).
    tracked_keys: BTreeSet<String>,
    /// Monotonic per-key invalidation epochs (`raw_key -> epoch`) incremented on exact/prefix purge.
    key_epochs: BTreeMap<String, u64>,
}

/// Live runtime state of a single named `cache_zone` / `proxy_cache_path`.
pub struct CacheZoneRuntime {
    /// Zone identifier.
    pub name: String,
    /// Zone configuration.
    pub config: CacheZoneConfig,
    /// Generation epoch incremented on zone-wide purge (or epoch table rollover).
    generation: AtomicU64,
    /// Lock-free RCU-updated key tracking & per-key invalidation epochs (`NGN-SEC-003`).
    key_index: ArcSwap<ZoneKeyIndex>,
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
            key_index: ArcSwap::from_pointee(ZoneKeyIndex::default()),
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

    /// Current per-key invalidation epoch for `raw_key` (`0` if never individually purged in this generation).
    #[must_use]
    pub fn key_epoch(&self, raw_key: &str) -> u64 {
        let guard = self.key_index.load();
        if guard.key_epochs.is_empty() {
            return 0;
        }
        guard.key_epochs.get(raw_key).copied().unwrap_or(0)
    }

    /// Returns `true` if `raw_key` was purged in the current generation and has not yet been re-admitted.
    #[must_use]
    pub fn is_key_purged(&self, raw_key: &str) -> bool {
        let guard = self.key_index.load();
        guard.key_epochs.contains_key(raw_key) && !guard.tracked_keys.contains(raw_key)
    }

    /// Registers `raw_key` on admission (bounded to [`MAX_TRACKED_CACHE_KEYS`] entries via race-free
    /// `ArcSwap::rcu` to guarantee bounded RAM).
    pub fn record_admitted_key(&self, raw_key: &str) {
        if self.key_index.load().tracked_keys.contains(raw_key) {
            return;
        }
        self.key_index.rcu(|current| {
            if current.tracked_keys.contains(raw_key)
                || current.tracked_keys.len() >= MAX_TRACKED_CACHE_KEYS
            {
                return Arc::clone(current);
            }
            let mut next = (**current).clone();
            next.tracked_keys.insert(raw_key.to_owned());
            Arc::new(next)
        });
    }

    /// Purges entries matching an exact `key` or `prefix` (or flushes the whole zone if neither is set),
    /// returning the count of invalidated entries (`POST /v1/cache/purge`).
    ///
    /// Uses per-key epoch increments (`NGN-SEC-003`) rather than permanent tombstones so purged URLs
    /// miss immediately on the next request AND cleanly re-cache fresh upstream responses!
    pub fn purge(&self, exact_key: Option<&str>, prefix: Option<&str>) -> u64 {
        if exact_key.is_none() && prefix.is_none() {
            let count = self.key_index.load().tracked_keys.len() as u64;
            self.generation.fetch_add(1, Ordering::AcqRel);
            self.key_index.store(Arc::new(ZoneKeyIndex::default()));
            return count.max(1);
        }

        let mut purged_count = 0_u64;
        let mut overflow_flush = false;

        self.key_index.rcu(|current| {
            purged_count = 0;
            overflow_flush = false;
            let mut next = (**current).clone();

            if let Some(k) = exact_key {
                if !next.key_epochs.contains_key(k)
                    && next.key_epochs.len() >= MAX_TRACKED_CACHE_KEYS
                {
                    overflow_flush = true;
                    purged_count = 1;
                    return Arc::new(ZoneKeyIndex::default());
                }
                next.tracked_keys.remove(k);
                let entry = next.key_epochs.entry(k.to_owned()).or_insert(0);
                *entry = entry.saturating_add(1);
                purged_count = 1;
                return Arc::new(next);
            }

            if let Some(pfx) = prefix {
                let matched: Vec<String> = next
                    .tracked_keys
                    .iter()
                    .filter(|k| k.starts_with(pfx))
                    .cloned()
                    .collect();
                if matched.is_empty() {
                    return Arc::clone(current);
                }
                for k in &matched {
                    if !next.key_epochs.contains_key(k)
                        && next.key_epochs.len() >= MAX_TRACKED_CACHE_KEYS
                    {
                        overflow_flush = true;
                        purged_count = matched.len() as u64;
                        return Arc::new(ZoneKeyIndex::default());
                    }
                    next.tracked_keys.remove(k);
                    let entry = next.key_epochs.entry(k.clone()).or_insert(0);
                    *entry = entry.saturating_add(1);
                }
                purged_count = matched.len() as u64;
                return Arc::new(next);
            }

            Arc::clone(current)
        });

        if overflow_flush {
            self.generation.fetch_add(1, Ordering::AcqRel);
        }
        purged_count
    }

    /// Builds a Pingora [`pingora_cache::CacheKey`] incorporating the zone's active generation AND
    /// per-key purge epoch (`NGN-SEC-003`).
    #[cfg(feature = "cache")]
    #[must_use]
    pub fn build_cache_key(&self, raw_key: &str) -> pingora_cache::CacheKey {
        let primary = format!(
            "{}:{}:{}:{}:{raw_key}",
            self.name.len(),
            self.name,
            self.generation(),
            self.key_epoch(raw_key),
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

/// Evaluates RFC 9111 §3 shared-cache response cacheability (`NGN-SEC-003`).
///
/// Rejects responses carrying:
/// - `Set-Cookie` (prevents cross-user session/cookie leakage),
/// - `Vary: *`,
/// - `Cache-Control: private`, `no-store`, `no-cache`, `max-age=0`, or `s-maxage=0`,
/// - `Pragma: no-cache` (when not overridden by positive `s-maxage` / `max-age`),
/// - `Expires: 0` / `-1` / past IMF-fixdate (when not overridden by positive `s-maxage` / `max-age`).
#[must_use]
pub fn is_rfc9111_response_cacheable(resp: &ResponseHeader) -> bool {
    if resp.headers.contains_key(header::SET_COOKIE) {
        return false;
    }

    for vary_val in resp.headers.get_all(header::VARY) {
        let Ok(vary_str) = vary_val.to_str() else {
            return false;
        };
        if vary_str.split(',').any(|tok| tok.trim() == "*") {
            return false;
        }
    }

    let mut s_maxage: Option<u64> = None;
    let mut max_age: Option<u64> = None;

    for cc_val in resp.headers.get_all(header::CACHE_CONTROL) {
        let Ok(cc_str) = cc_val.to_str() else {
            return false;
        };
        for raw_dir in cc_str.split(',') {
            let dir = raw_dir.trim();
            if dir.is_empty() {
                continue;
            }
            let (name, opt_val) = match dir.split_once('=') {
                Some((n, v)) => (n.trim(), Some(v.trim().trim_matches('"'))),
                None => (dir, None),
            };
            if name.eq_ignore_ascii_case("private")
                || name.eq_ignore_ascii_case("no-store")
                || name.eq_ignore_ascii_case("no-cache")
            {
                return false;
            }
            if name.eq_ignore_ascii_case("s-maxage") {
                let Some(parsed) = opt_val.and_then(|v| v.parse::<u64>().ok()) else {
                    return false;
                };
                if parsed == 0 {
                    return false;
                }
                s_maxage = Some(parsed);
            } else if name.eq_ignore_ascii_case("max-age") {
                let Some(parsed) = opt_val.and_then(|v| v.parse::<u64>().ok()) else {
                    return false;
                };
                if parsed == 0 {
                    return false;
                }
                max_age = Some(parsed);
            }
        }
    }

    let has_explicit_positive_cc_ttl = s_maxage.is_some() || max_age.is_some();
    if !has_explicit_positive_cc_ttl {
        for pragma_val in resp.headers.get_all(header::PRAGMA) {
            let Ok(p_str) = pragma_val.to_str() else {
                return false;
            };
            if p_str
                .split(',')
                .any(|tok| tok.trim().eq_ignore_ascii_case("no-cache"))
            {
                return false;
            }
        }

        if let Some(exp_val) = resp.headers.get(header::EXPIRES) {
            let Ok(exp_str) = exp_val.to_str() else {
                return false;
            };
            let trimmed = exp_str.trim();
            if trimmed == "0" || trimmed.starts_with('-') {
                return false;
            }
            let now_unix = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0_i64, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX));
            match parse_http_date_unix(trimmed) {
                Some(exp_unix) if exp_unix <= now_unix => return false,
                None => return false,
                Some(_) => {}
            }
        }
    }

    true
}

/// Computes a 128-bit `pingora-cache` secondary variance hash from the upstream response's `Vary`
/// header list and the incoming request's corresponding headers (`NGN-SEC-003`).
#[cfg(feature = "cache")]
#[must_use]
pub fn compute_vary_hash(
    resp_headers: &http::HeaderMap,
    req: &RequestHeader,
) -> Option<pingora_cache::key::HashBinary> {
    let mut vary_names: BTreeSet<String> = BTreeSet::new();
    for vary_val in resp_headers.get_all(header::VARY) {
        let Ok(vary_str) = vary_val.to_str() else {
            continue;
        };
        for tok in vary_str.split(',') {
            let trimmed = tok.trim();
            if trimmed.is_empty() {
                continue;
            }
            if trimmed == "*" {
                return None;
            }
            vary_names.insert(trimmed.to_ascii_lowercase());
        }
    }
    if vary_names.is_empty() {
        return None;
    }

    let mut builder = pingora_cache::VarianceBuilder::new();
    for hdr_name in vary_names {
        let mut combined = Vec::new();
        let mut first = true;
        for val in req.headers.get_all(hdr_name.as_str()) {
            if !first {
                combined.push(0x1f);
            }
            first = false;
            combined.extend_from_slice(val.as_bytes());
        }
        builder.add_owned_name_value(hdr_name, combined);
    }
    builder.finalize()
}

fn parse_http_date_unix(raw: &str) -> Option<i64> {
    // Standard RFC 9110 IMF-fixdate: `Sun, 06 Nov 1994 08:49:37 GMT`
    let (_, after_comma) = raw.split_once(',')?;
    let mut parts = after_comma.split_whitespace();
    let day: u8 = parts.next()?.parse().ok()?;
    let month_str = parts.next()?;
    let year: i32 = parts.next()?.parse().ok()?;
    let hms = parts.next()?;
    let tz = parts.next()?;
    if !tz.eq_ignore_ascii_case("GMT") && !tz.eq_ignore_ascii_case("UTC") {
        return None;
    }
    let month = match month_str {
        "Jan" => time::Month::January,
        "Feb" => time::Month::February,
        "Mar" => time::Month::March,
        "Apr" => time::Month::April,
        "May" => time::Month::May,
        "Jun" => time::Month::June,
        "Jul" => time::Month::July,
        "Aug" => time::Month::August,
        "Sep" => time::Month::September,
        "Oct" => time::Month::October,
        "Nov" => time::Month::November,
        "Dec" => time::Month::December,
        _ => return None,
    };
    let mut hms_parts = hms.split(':');
    let hour: u8 = hms_parts.next()?.parse().ok()?;
    let minute: u8 = hms_parts.next()?.parse().ok()?;
    let second: u8 = hms_parts.next()?.parse().ok()?;
    if hms_parts.next().is_some() {
        return None;
    }
    let date = time::Date::from_calendar_date(year, month, day).ok()?;
    let tm = time::Time::from_hms(hour, minute, second).ok()?;
    Some(date.with_time(tm).assume_utc().unix_timestamp())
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
