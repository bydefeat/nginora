//! Lock-free shared upstream connection pools, 5 Nginx/Pingora load-balancing algorithms,
//! passive + active health checks (`tcp`, `http`, `https`, `grpc`), and TTL-aware async DNS
//! service discovery (`hickory-resolver`) with stale-on-error and SSRF CIDR guards.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr as InetSocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use arc_swap::ArcSwap;
use async_trait::async_trait;
use crossbeam_utils::CachePadded;
use hickory_resolver::TokioResolver;
use hickory_resolver::config::{NameServerConfigGroup, ResolverConfig, ResolverOpts};
use hickory_resolver::name_server::TokioConnectionProvider;
use ipnet::IpNet;
use nginora_config::{
    DnsResolverConfig, HealthCheckConfig, HealthCheckType, LbAlgorithm, RuntimeOverlay,
    ServerOverrideState, UpstreamConfig, UpstreamServerConfig,
};
use pingora_core::protocols::l4::socket::SocketAddr as PingoraSocketAddr;
use pingora_core::server::ShutdownWatch;
use pingora_core::services::background::BackgroundService;
use pingora_ketama::{Bucket as KetamaBucket, Continuum as KetamaContinuum};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// Monotonic process reference instant for lock-free `AtomicU64` millisecond timestamps.
fn monotonic_ms(epoch_instant: Instant) -> u64 {
    let elapsed = epoch_instant.elapsed().as_millis();
    u64::try_from(elapsed).unwrap_or(u64::MAX)
}

/// Compact lock-free health probe error code avoiding `Mutex<Option<String>>`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum ProbeErrorKind {
    /// No error.
    None = 0,
    /// Connection timed out.
    Timeout = 1,
    /// TCP connection refused or reset.
    ConnectFailed = 2,
    /// HTTP status outside `expect_status` range.
    UnexpectedStatus = 3,
    /// HTTP body missing `expect_body` substring.
    BodyMismatch = 4,
    /// gRPC health status not `SERVING`.
    GrpcNotServing = 5,
    /// Passive proxy failure threshold reached (`max_fails`).
    PassiveCircuitOpen = 6,
}

impl ProbeErrorKind {
    const fn from_u8(v: u8) -> Self {
        match v {
            1 => Self::Timeout,
            2 => Self::ConnectFailed,
            3 => Self::UnexpectedStatus,
            4 => Self::BodyMismatch,
            5 => Self::GrpcNotServing,
            6 => Self::PassiveCircuitOpen,
            _ => Self::None,
        }
    }

    /// Static description emitted in `GET /v1/upstreams` (`last_error`).
    #[must_use]
    pub const fn as_message(self) -> Option<&'static str> {
        match self {
            Self::None => None,
            Self::Timeout => Some("health probe timed out"),
            Self::ConnectFailed => Some("connection failed"),
            Self::UnexpectedStatus => Some("unexpected HTTP status code"),
            Self::BodyMismatch => Some("expected response body substring not found"),
            Self::GrpcNotServing => Some("gRPC health check returned non-SERVING"),
            Self::PassiveCircuitOpen => Some("passive max_fails threshold exceeded"),
        }
    }
}

/// Upstream & DNS resolution errors.
#[derive(Debug, Error)]
pub enum UpstreamError {
    /// No healthy peers available in upstream cluster.
    #[error("no healthy upstream peers available in '{0}'")]
    NoHealthyPeers(String),
    /// DNS lookup failed for dynamic upstream host.
    #[error("DNS resolution failed for '{host}': {message}")]
    DnsFailed {
        /// Hostname queried.
        host: String,
        /// Error reason.
        message: String,
    },
    /// Resolved IP blocked by `upstream_deny_cidrs` SSRF policy.
    #[error("upstream address '{ip}' for host '{host}' blocked by upstream_deny_cidrs SSRF policy")]
    SsrfDenied {
        /// Hostname queried.
        host: String,
        /// Denied IP address.
        ip: IpAddr,
    },
    /// Invalid peer address format.
    #[error("invalid upstream peer address '{0}'")]
    InvalidAddress(String),
}

/// Public per-server runtime state serialized by `GET /v1/upstreams`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct UpstreamServerStateView {
    /// Configured or discovered peer address.
    pub addr: String,
    /// Effective configured weight.
    pub weight: u32,
    /// Administrative state (`active`, `drain`, `down`).
    pub state: ServerOverrideState,
    /// Health classification (`"healthy"`, `"unhealthy"`).
    pub health: String,
    /// Live active in-flight connections across all Tokio workers.
    pub active_connections: u64,
    /// Whether this server is a backup peer.
    pub backup: bool,
    /// Last active probe latency in milliseconds, if measured.
    pub last_check_latency_ms: Option<f64>,
    /// Last health error description, if unhealthy.
    pub last_error: Option<String>,
}

/// Public summary of an upstream cluster serialized by `GET /v1/upstreams`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct UpstreamSummaryView {
    /// Upstream cluster name.
    pub name: String,
    /// Load-balancing algorithm identifier.
    pub algorithm: String,
    /// Runtime state of each peer in the cluster.
    pub servers: Vec<UpstreamServerStateView>,
}

/// Detailed view of a single upstream cluster serialized by `GET /v1/upstreams/{name}`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct UpstreamDetailView {
    /// Upstream cluster name.
    pub name: String,
    /// Load-balancing algorithm identifier.
    pub algorithm: String,
    /// Runtime state of each peer in the cluster.
    pub servers: Vec<UpstreamServerStateView>,
    /// Remaining DNS TTL in seconds for resolved peers, if applicable.
    pub dns_ttl_remaining_secs: Option<u64>,
    /// Whether active background health probing is configured.
    pub active_health_check_enabled: bool,
}

/// Lock-free atomic runtime state for a single backend peer.
pub struct PeerRuntime {
    /// Original address string (`"10.0.1.5:8080"`, `"unix:/run/app.sock"`, or `"api.local:8080"`).
    pub addr_str: String,
    /// Parsed Pingora socket address (TCP/IPv4/IPv6 or Unix Domain Socket).
    pub socket_addr: Option<PingoraSocketAddr>,
    /// Inet address if TCP/IP (used for Ketama ring and active probes).
    pub inet_addr: Option<InetSocketAddr>,
    /// Configured base weight (`>= 1`).
    pub weight: u32,
    /// Backup flag (`backup`).
    pub backup: bool,
    /// Administrative operational state (`Active`, `Drain`, `Down`).
    pub admin_state: ServerOverrideState,
    /// Maximum concurrent connections (`max_conns`), `None` if unlimited.
    pub max_conns: Option<u32>,
    /// Passive failure threshold (`max_fails`; `0` disables passive ejection).
    pub max_fails: u32,
    /// Passive failure window and ejection duration (`fail_timeout`).
    pub fail_timeout_ms: u64,
    /// Optional linear weight ramp-up duration after recovery (`slow_start`).
    pub slow_start_ms: Option<u64>,
    /// Reference instant for monotonic timestamps.
    clock_origin: Instant,

    // --- Cache-line isolated hot-path atomics ---
    active_conns: CachePadded<AtomicUsize>,
    active_healthy: CachePadded<AtomicBool>,
    passive_fails: CachePadded<AtomicU32>,
    passive_window_start_ms: CachePadded<AtomicU64>,
    passive_unhealthy_until_ms: CachePadded<AtomicU64>,
    consecutive_ok: CachePadded<AtomicU32>,
    consecutive_err: CachePadded<AtomicU32>,
    recovered_at_ms: CachePadded<AtomicU64>,
    last_check_latency_us: CachePadded<AtomicU64>,
    last_error: CachePadded<AtomicU8>,
}

impl std::fmt::Debug for PeerRuntime {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PeerRuntime")
            .field("addr_str", &self.addr_str)
            .field("weight", &self.weight)
            .field("backup", &self.backup)
            .field("admin_state", &self.admin_state)
            .field("healthy", &self.is_healthy())
            .finish()
    }
}

impl PeerRuntime {
    /// Builds a [`PeerRuntime`] from IR config and optional administrative overlay state.
    #[must_use]
    pub fn from_config(
        cfg: &UpstreamServerConfig,
        override_weight: Option<u32>,
        override_state: Option<ServerOverrideState>,
        resolved_inet: Option<InetSocketAddr>,
        clock_origin: Instant,
    ) -> Self {
        let weight = override_weight.unwrap_or(cfg.weight).max(1);
        let admin_state = if cfg.down {
            ServerOverrideState::Down
        } else {
            override_state.unwrap_or(ServerOverrideState::Active)
        };

        let (socket_addr, inet_addr) = if let Some(inet) = resolved_inet {
            (Some(PingoraSocketAddr::Inet(inet)), Some(inet))
        } else {
            parse_peer_socket_addr(&cfg.addr)
        };

        Self {
            addr_str: resolved_inet.map_or_else(|| cfg.addr.clone(), |sa| sa.to_string()),
            socket_addr,
            inet_addr,
            weight,
            backup: cfg.backup,
            admin_state,
            max_conns: cfg.max_conns,
            max_fails: cfg.max_fails,
            fail_timeout_ms: cfg.fail_timeout.millis.max(1000),
            slow_start_ms: cfg.slow_start.map(|d| d.millis).filter(|&m| m > 0),
            clock_origin,
            active_conns: CachePadded::new(AtomicUsize::new(0)),
            active_healthy: CachePadded::new(AtomicBool::new(!cfg.down)),
            passive_fails: CachePadded::new(AtomicU32::new(0)),
            passive_window_start_ms: CachePadded::new(AtomicU64::new(0)),
            passive_unhealthy_until_ms: CachePadded::new(AtomicU64::new(0)),
            consecutive_ok: CachePadded::new(AtomicU32::new(0)),
            consecutive_err: CachePadded::new(AtomicU32::new(0)),
            recovered_at_ms: CachePadded::new(AtomicU64::new(0)),
            last_check_latency_us: CachePadded::new(AtomicU64::new(0)),
            last_error: CachePadded::new(AtomicU8::new(ProbeErrorKind::None as u8)),
        }
    }

    /// Returns `true` if this peer is administratively `Active` AND passes both active and passive
    /// health checks.
    #[must_use]
    pub fn is_healthy(&self) -> bool {
        if self.admin_state != ServerOverrideState::Active || self.socket_addr.is_none() {
            return false;
        }
        if !self.active_healthy.load(Ordering::Acquire) {
            return false;
        }
        let until = self.passive_unhealthy_until_ms.load(Ordering::Acquire);
        if until == 0 {
            return true;
        }
        let now = monotonic_ms(self.clock_origin);
        if now >= until {
            // Half-open recovery window reached: clear circuit so a probe request is admitted.
            let _ = self.passive_unhealthy_until_ms.compare_exchange(
                until,
                0,
                Ordering::AcqRel,
                Ordering::Relaxed,
            );
            self.passive_fails.store(0, Ordering::Release);
            true
        } else {
            false
        }
    }

    /// Computes effective weight accounting for `slow_start` linear ramp-up after recovery.
    #[must_use]
    pub fn effective_weight(&self) -> u32 {
        let base = self.weight.max(1);
        let Some(ramp_ms) = self.slow_start_ms else {
            return base;
        };
        let rec = self.recovered_at_ms.load(Ordering::Acquire);
        if rec == 0 {
            return base;
        }
        let elapsed = monotonic_ms(self.clock_origin).saturating_sub(rec);
        if elapsed >= ramp_ms {
            return base;
        }
        let scaled = u64::from(base).saturating_mul(elapsed) / ramp_ms.max(1);
        u32::try_from(scaled).unwrap_or(base).clamp(1, base)
    }

    /// Current live active connections on this peer.
    #[must_use]
    pub fn active_connections(&self) -> usize {
        self.active_conns.load(Ordering::Relaxed)
    }

    /// Attempts to acquire a connection slot on this peer, enforcing `max_conns` atomically.
    pub fn try_acquire_conn(self: &Arc<Self>) -> Option<ActiveConnGuard> {
        match self.max_conns {
            None => {
                self.active_conns.fetch_add(1, Ordering::Relaxed);
                Some(ActiveConnGuard {
                    peer: Arc::clone(self),
                })
            }
            Some(limit) => {
                let cap = limit as usize;
                let mut current = self.active_conns.load(Ordering::Relaxed);
                loop {
                    if current >= cap {
                        return None;
                    }
                    match self.active_conns.compare_exchange_weak(
                        current,
                        current + 1,
                        Ordering::AcqRel,
                        Ordering::Relaxed,
                    ) {
                        Ok(_) => {
                            return Some(ActiveConnGuard {
                                peer: Arc::clone(self),
                            });
                        }
                        Err(actual) => current = actual,
                    }
                }
            }
        }
    }

    /// Records a passive upstream connect/read failure (`max_fails` / `fail_timeout`).
    pub fn record_passive_failure(&self) {
        if self.max_fails == 0 {
            return;
        }
        let now = monotonic_ms(self.clock_origin);
        let win_start = self.passive_window_start_ms.load(Ordering::Acquire);
        if win_start == 0 || now.saturating_sub(win_start) > self.fail_timeout_ms {
            self.passive_window_start_ms.store(now, Ordering::Release);
            self.passive_fails.store(1, Ordering::Release);
            if self.max_fails <= 1 {
                self.trip_passive_circuit(now);
            }
        } else {
            let fails = self.passive_fails.fetch_add(1, Ordering::AcqRel) + 1;
            if fails >= self.max_fails {
                self.trip_passive_circuit(now);
            }
        }
    }

    fn trip_passive_circuit(&self, now_ms: u64) {
        self.passive_unhealthy_until_ms.store(
            now_ms.saturating_add(self.fail_timeout_ms),
            Ordering::Release,
        );
        self.last_error
            .store(ProbeErrorKind::PassiveCircuitOpen as u8, Ordering::Release);
    }

    /// Records a successful proxied response, resetting passive failure streak.
    pub fn record_passive_success(&self) {
        if self.passive_fails.load(Ordering::Relaxed) != 0 {
            self.passive_fails.store(0, Ordering::Release);
        }
        if self.passive_unhealthy_until_ms.load(Ordering::Relaxed) != 0 {
            self.passive_unhealthy_until_ms.store(0, Ordering::Release);
            self.recovered_at_ms
                .store(monotonic_ms(self.clock_origin), Ordering::Release);
        }
    }

    /// Records an active health probe outcome, enforcing `rise` and `fall` state transitions.
    pub fn record_active_probe(
        &self,
        result: Result<Duration, ProbeErrorKind>,
        rise: u32,
        fall: u32,
    ) {
        match result {
            Ok(latency) => {
                let us = u64::try_from(latency.as_micros()).unwrap_or(u64::MAX);
                self.last_check_latency_us.store(us, Ordering::Release);
                self.consecutive_err.store(0, Ordering::Release);
                let ok_streak = self.consecutive_ok.fetch_add(1, Ordering::AcqRel) + 1;
                if ok_streak >= rise.max(1) {
                    let was_healthy = self.active_healthy.swap(true, Ordering::AcqRel);
                    self.last_error
                        .store(ProbeErrorKind::None as u8, Ordering::Release);
                    if !was_healthy {
                        self.recovered_at_ms
                            .store(monotonic_ms(self.clock_origin), Ordering::Release);
                    }
                }
            }
            Err(kind) => {
                self.consecutive_ok.store(0, Ordering::Release);
                self.last_error.store(kind as u8, Ordering::Release);
                let err_streak = self.consecutive_err.fetch_add(1, Ordering::AcqRel) + 1;
                if err_streak >= fall.max(1) {
                    self.active_healthy.store(false, Ordering::Release);
                }
            }
        }
    }

    /// Builds a serializable [`UpstreamServerStateView`] snapshot for Admin API & metrics.
    #[must_use]
    pub fn view(&self) -> UpstreamServerStateView {
        let healthy = self.is_healthy();
        let lat_us = self.last_check_latency_us.load(Ordering::Acquire);
        let last_check_latency_ms = (lat_us > 0).then(|| (lat_us as f64) / 1000.0);
        let err_kind = ProbeErrorKind::from_u8(self.last_error.load(Ordering::Acquire));
        UpstreamServerStateView {
            addr: self.addr_str.clone(),
            weight: self.weight,
            state: self.admin_state,
            health: if healthy {
                "healthy".to_owned()
            } else {
                "unhealthy".to_owned()
            },
            active_connections: self.active_connections() as u64,
            backup: self.backup,
            last_check_latency_ms,
            last_error: if healthy {
                None
            } else {
                err_kind.as_message().map(str::to_owned)
            },
        }
    }

    /// Prometheus `nginora_upstream_health_status` gauge value (`1.0` healthy, `0.5` drain, `0.0` unhealthy/down).
    #[must_use]
    pub fn prometheus_health_value(&self) -> f64 {
        match self.admin_state {
            ServerOverrideState::Drain => 0.5,
            ServerOverrideState::Down => 0.0,
            ServerOverrideState::Active => {
                if self.is_healthy() {
                    1.0
                } else {
                    0.0
                }
            }
        }
    }
}

/// RAII guard decrementing [`PeerRuntime`]'s active connection counter on drop.
#[derive(Debug)]
pub struct ActiveConnGuard {
    peer: Arc<PeerRuntime>,
}

impl ActiveConnGuard {
    /// Borrows the selected [`PeerRuntime`].
    #[must_use]
    pub fn peer(&self) -> &Arc<PeerRuntime> {
        &self.peer
    }
}

impl Drop for ActiveConnGuard {
    fn drop(&mut self) {
        self.peer.active_conns.fetch_sub(1, Ordering::Relaxed);
    }
}

/// Parses an upstream server address string (`127.0.0.1:8080`, `[::1]:8080`, or `unix:/path`)
/// into Pingora's `SocketAddr`. Unresolved DNS hostnames return `(None, None)` until resolved.
#[must_use]
pub fn parse_peer_socket_addr(raw: &str) -> (Option<PingoraSocketAddr>, Option<InetSocketAddr>) {
    let trimmed = raw.trim();
    #[cfg(unix)]
    if let Some(uds_path) = trimmed.strip_prefix("unix:") {
        if let Ok(uds) = std::os::unix::net::SocketAddr::from_pathname(uds_path) {
            return (Some(PingoraSocketAddr::Unix(uds)), None);
        }
        return (None, None);
    }
    if let Ok(inet) = trimmed.parse::<InetSocketAddr>() {
        return (Some(PingoraSocketAddr::Inet(inet)), Some(inet));
    }
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        let inet = InetSocketAddr::new(ip, 80);
        return (Some(PingoraSocketAddr::Inet(inet)), Some(inet));
    }
    (None, None)
}

/// Immutable compiled peer set + Smooth Weighted Round-Robin schedule + Ketama continuum.
/// Swapped atomically via [`ArcSwap`] when DNS service discovery updates resolved IPs.
struct PeerSet {
    primaries: Box<[Arc<PeerRuntime>]>,
    backups: Box<[Arc<PeerRuntime>]>,
    /// Precomputed Nginx Smooth Weighted Round-Robin index sequence over `primaries`.
    swrr_schedule: Box<[u16]>,
    /// Precomputed Smooth Weighted Round-Robin index sequence over `backups`.
    backup_swrr_schedule: Box<[u16]>,
    /// Consistent hashing ring (`hash ... consistent;`) over primary Inet peers.
    ketama_ring: Option<KetamaContinuum>,
    /// Map from InetSocketAddr back to primary index for Ketama lookup.
    inet_to_primary: BTreeMap<InetSocketAddr, usize>,
}

impl PeerSet {
    fn build(peers: Vec<Arc<PeerRuntime>>, build_ketama: bool) -> Self {
        let mut primaries = Vec::new();
        let mut backups = Vec::new();
        for p in peers {
            if p.backup {
                backups.push(p);
            } else {
                primaries.push(p);
            }
        }

        let swrr_schedule = build_smooth_wrr_schedule(&primaries);
        let backup_swrr_schedule = build_smooth_wrr_schedule(&backups);

        let mut inet_to_primary = BTreeMap::new();
        let ketama_ring = if build_ketama {
            let mut buckets = Vec::new();
            for (idx, peer) in primaries.iter().enumerate() {
                if let Some(inet) = peer.inet_addr
                    && peer.admin_state == ServerOverrideState::Active
                {
                    inet_to_primary.entry(inet).or_insert(idx);
                    buckets.push(KetamaBucket::new(inet, peer.weight.max(1)));
                }
            }
            (!buckets.is_empty()).then(|| KetamaContinuum::new(&buckets))
        } else {
            None
        };

        Self {
            primaries: primaries.into_boxed_slice(),
            backups: backups.into_boxed_slice(),
            swrr_schedule,
            backup_swrr_schedule,
            ketama_ring,
            inet_to_primary,
        }
    }
}

/// Precomputes one exact Nginx Smooth Weighted Round-Robin period (normalized by GCD and capped
/// at 4,096 slots) so runtime selection executes in $O(1)$ via a single atomic `fetch_add`.
fn build_smooth_wrr_schedule(peers: &[Arc<PeerRuntime>]) -> Box<[u16]> {
    if peers.is_empty() {
        return Box::new([]);
    }
    let weights: Vec<u32> = peers.iter().map(|p| p.weight.max(1)).collect();
    let mut divisor = weights.first().copied().unwrap_or(1);
    for &w in &weights {
        divisor = gcd_u32(divisor, w);
    }
    let divisor = divisor.max(1);

    let mut scaled: Vec<i64> = weights
        .iter()
        .map(|&w| i64::from((w / divisor).max(1)))
        .collect();
    let total: i64 = scaled.iter().sum();
    if total > 4096 {
        let factor = ((total + 4095) / 4096).max(1);
        for w in &mut scaled {
            *w = (*w / factor).max(1);
        }
    }
    let period = usize::try_from(scaled.iter().sum::<i64>().max(1)).unwrap_or(1);
    let total_weight: i64 = scaled.iter().sum();

    let mut current = vec![0_i64; peers.len()];
    let mut schedule = Vec::with_capacity(period);

    for _ in 0..period {
        let mut best_idx: usize = 0;
        let mut best_val = i64::MIN;
        for (idx, cur) in current.iter_mut().enumerate() {
            let eff = scaled.get(idx).copied().unwrap_or(1);
            *cur = cur.saturating_add(eff);
            if *cur > best_val {
                best_val = *cur;
                best_idx = idx;
            }
        }
        if let Some(slot) = current.get_mut(best_idx) {
            *slot = slot.saturating_sub(total_weight);
        }
        if let Ok(idx16) = u16::try_from(best_idx) {
            schedule.push(idx16);
        }
    }
    schedule.into_boxed_slice()
}

const fn gcd_u32(mut a: u32, mut b: u32) -> u32 {
    while b != 0 {
        let r = a % b;
        a = b;
        b = r;
    }
    a
}

/// Context passed into [`UpstreamPool::select_peer`] for hash/sticky/retry decisions.
pub struct PeerSelectInput<'a> {
    /// Trusted client IP (used by `ip_hash`).
    pub client_ip: Option<IpAddr>,
    /// Evaluated hash key bytes (used by `hash <expr> [consistent];`).
    pub hash_key: Option<&'a [u8]>,
    /// Peer address strings already attempted during this request (`proxy_next_upstream`).
    pub attempted_addrs: &'a [String],
}

/// Shared cross-thread upstream cluster runtime.
pub struct UpstreamPool {
    /// Cluster name (`upstream <name>`).
    pub name: String,
    /// Configured IR definition (retained to detect unchanged upstreams on reload).
    pub config: UpstreamConfig,
    /// Load-balancing algorithm.
    pub algorithm: LbAlgorithm,
    /// Lock-free active peer set (atomically updated on DNS refresh).
    peer_set: ArcSwap<PeerSet>,
    /// Unresolved hostname templates `(server_cfg, host, port)` managed by `DnsDiscoveryService`.
    dns_targets: Vec<(UpstreamServerConfig, String, u16)>,
    /// Monotonic round-robin & PRNG cursor.
    rr_cursor: CachePadded<AtomicUsize>,
    /// Remaining DNS TTL in seconds (for `GET /v1/upstreams/{name}`).
    dns_ttl_secs: AtomicU64,
    /// Monotonic clock origin for timestamps.
    clock_origin: Instant,
}

impl std::fmt::Debug for UpstreamPool {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UpstreamPool")
            .field("name", &self.name)
            .field("algorithm", &self.algorithm)
            .finish()
    }
}

impl UpstreamPool {
    /// Compiles an [`UpstreamPool`] from `UpstreamConfig` and `RuntimeOverlay`.
    #[must_use]
    pub fn from_config(
        cfg: &UpstreamConfig,
        overlay: &RuntimeOverlay,
        has_dns_resolver: bool,
        clock_origin: Instant,
    ) -> Self {
        let overrides = overlay.server_overrides.get(&cfg.name);
        let dyn_servers = overlay.dynamic_servers.get(&cfg.name);

        let mut peers = Vec::with_capacity(cfg.servers.len());
        let mut dns_targets = Vec::new();

        for srv in &cfg.servers {
            let ov = overrides.and_then(|m| m.get(&srv.addr));
            let peer = Arc::new(PeerRuntime::from_config(
                srv,
                ov.and_then(|o| o.weight),
                ov.map(|o| o.state),
                None,
                clock_origin,
            ));
            if peer.socket_addr.is_none()
                && (srv.resolve || has_dns_resolver)
                && let Some((host, port)) = split_host_port(&srv.addr, 80)
            {
                dns_targets.push((srv.clone(), host, port));
            }
            peers.push(peer);
        }

        if let Some(dynamic_list) = dyn_servers {
            for dyn_srv in dynamic_list {
                let synth = UpstreamServerConfig {
                    addr: dyn_srv.addr.clone(),
                    weight: dyn_srv.weight.max(1),
                    backup: dyn_srv.backup,
                    ..UpstreamServerConfig::default()
                };
                let ov = overrides.and_then(|m| m.get(&dyn_srv.addr));
                peers.push(Arc::new(PeerRuntime::from_config(
                    &synth,
                    ov.and_then(|o| o.weight),
                    ov.map(|o| o.state),
                    None,
                    clock_origin,
                )));
            }
        }

        let build_ketama = matches!(
            cfg.lb,
            LbAlgorithm::Hash {
                consistent: true,
                ..
            }
        );
        let set = PeerSet::build(peers, build_ketama);

        Self {
            name: cfg.name.clone(),
            config: cfg.clone(),
            algorithm: cfg.lb.clone(),
            peer_set: ArcSwap::from_pointee(set),
            dns_targets,
            rr_cursor: CachePadded::new(AtomicUsize::new(0)),
            dns_ttl_secs: AtomicU64::new(0),
            clock_origin,
        }
    }

    /// Returns `true` if this upstream has hostname targets requiring background DNS resolution.
    #[must_use]
    pub fn has_dns_targets(&self) -> bool {
        !self.dns_targets.is_empty()
    }

    /// Borrows the DNS targets `(server_cfg, hostname, port)` for `DnsDiscoveryService`.
    #[must_use]
    pub fn dns_targets(&self) -> &[(UpstreamServerConfig, String, u16)] {
        &self.dns_targets
    }

    /// Snapshot of all current peers (primary + backup) for health probing and Admin API views.
    #[must_use]
    pub fn all_peers(&self) -> Vec<Arc<PeerRuntime>> {
        let guard = self.peer_set.load();
        let mut out = Vec::with_capacity(guard.primaries.len() + guard.backups.len());
        out.extend(guard.primaries.iter().cloned());
        out.extend(guard.backups.iter().cloned());
        out
    }

    /// Total active in-flight connections summed across all peers in this upstream.
    #[must_use]
    pub fn total_active_connections(&self) -> usize {
        let guard = self.peer_set.load();
        guard
            .primaries
            .iter()
            .chain(guard.backups.iter())
            .map(|p| p.active_connections())
            .sum()
    }

    /// Atomically merges freshly resolved DNS peers while preserving static peers and warm health state.
    pub fn update_resolved_dns_peers(
        &self,
        resolved_by_host: &BTreeMap<(String, u16), Vec<InetSocketAddr>>,
        ttl_secs: u64,
    ) {
        let current = self.peer_set.load();
        let mut existing_by_addr: BTreeMap<String, Arc<PeerRuntime>> = BTreeMap::new();
        for p in current.primaries.iter().chain(current.backups.iter()) {
            existing_by_addr.insert(p.addr_str.clone(), Arc::clone(p));
        }

        let mut next_peers: Vec<Arc<PeerRuntime>> = Vec::new();
        // Retain static peers that already had valid socket_addr and weren't unresolved hostnames
        for srv in &self.config.servers {
            let (sock, _) = parse_peer_socket_addr(&srv.addr);
            if sock.is_some() {
                if let Some(existing) = existing_by_addr.get(&srv.addr) {
                    next_peers.push(Arc::clone(existing));
                } else {
                    next_peers.push(Arc::new(PeerRuntime::from_config(
                        srv,
                        None,
                        None,
                        None,
                        self.clock_origin,
                    )));
                }
            }
        }

        for (srv_cfg, host, port) in &self.dns_targets {
            if let Some(addrs) = resolved_by_host.get(&(host.clone(), *port)) {
                for &inet in addrs {
                    let key = inet.to_string();
                    if let Some(existing) = existing_by_addr.get(&key) {
                        next_peers.push(Arc::clone(existing));
                    } else {
                        next_peers.push(Arc::new(PeerRuntime::from_config(
                            srv_cfg,
                            None,
                            None,
                            Some(inet),
                            self.clock_origin,
                        )));
                    }
                }
            }
        }

        if !next_peers.is_empty() {
            let build_ketama = matches!(
                self.algorithm,
                LbAlgorithm::Hash {
                    consistent: true,
                    ..
                }
            );
            let new_set = PeerSet::build(next_peers, build_ketama);
            self.peer_set.store(Arc::new(new_set));
            self.dns_ttl_secs.store(ttl_secs, Ordering::Release);
        }
    }

    /// Selects a healthy peer and acquires an [`ActiveConnGuard`] in lock-free $O(k)$ time.
    ///
    /// Automatically skips unhealthy, `Down`, `Drain`, `max_conns`-saturated, and previously
    /// attempted peers, falling back to `backup` peers when no primary peer is available.
    #[must_use]
    pub fn select_peer(&self, input: &PeerSelectInput<'_>) -> Option<ActiveConnGuard> {
        let guard = self.peer_set.load();

        if let Some(conn) = self.select_from_tier(
            &guard.primaries,
            &guard.swrr_schedule,
            guard.ketama_ring.as_ref(),
            &guard.inet_to_primary,
            input,
        ) {
            return Some(conn);
        }

        self.select_from_tier(
            &guard.backups,
            &guard.backup_swrr_schedule,
            None,
            &BTreeMap::new(),
            input,
        )
    }

    fn select_from_tier(
        &self,
        peers: &[Arc<PeerRuntime>],
        schedule: &[u16],
        ketama: Option<&KetamaContinuum>,
        inet_to_idx: &BTreeMap<InetSocketAddr, usize>,
        input: &PeerSelectInput<'_>,
    ) -> Option<ActiveConnGuard> {
        if peers.is_empty() {
            return None;
        }

        let is_eligible = |peer: &Arc<PeerRuntime>| -> bool {
            peer.is_healthy() && !input.attempted_addrs.iter().any(|a| a == &peer.addr_str)
        };

        match &self.algorithm {
            LbAlgorithm::WeightedRoundRobin => self.select_swrr(peers, schedule, &is_eligible),
            LbAlgorithm::LeastConn => {
                let mut best: Option<&Arc<PeerRuntime>> = None;
                let mut best_score = u64::MAX;
                let offset = self.rr_cursor.fetch_add(1, Ordering::Relaxed);
                for step in 0..peers.len() {
                    let idx = (offset.wrapping_add(step)) % peers.len();
                    if let Some(candidate) = peers.get(idx)
                        && is_eligible(candidate)
                    {
                        let active = candidate.active_connections() as u64;
                        let eff_w = u64::from(candidate.effective_weight().max(1));
                        let score = (active.saturating_add(1)).saturating_mul(1024) / eff_w;
                        if score < best_score {
                            best_score = score;
                            best = Some(candidate);
                        }
                    }
                }
                if let Some(winner) = best
                    && let Some(g) = winner.try_acquire_conn()
                {
                    return Some(g);
                }
                self.select_linear_fallback(peers, &is_eligible)
            }
            LbAlgorithm::IpHash => {
                let hash = compute_nginx_ip_hash(input.client_ip);
                self.select_hashed_index(peers, schedule, hash, &is_eligible)
            }
            LbAlgorithm::Hash { consistent, .. } => {
                let key_bytes = input.hash_key.unwrap_or(b"");
                if *consistent && let Some(ring) = ketama {
                    let mut ring_idx = ring.node_idx(key_bytes);
                    for _ in 0..peers.len().saturating_mul(4).max(8) {
                        if let Some(inet) = ring.get_addr(&mut ring_idx)
                            && let Some(&p_idx) = inet_to_idx.get(inet)
                            && let Some(peer) = peers.get(p_idx)
                            && is_eligible(peer)
                            && let Some(g) = peer.try_acquire_conn()
                        {
                            return Some(g);
                        }
                    }
                }
                let hash = fnv1a_64(key_bytes);
                self.select_hashed_index(peers, schedule, hash, &is_eligible)
            }
            LbAlgorithm::Random { two, least_conn } => {
                let seed = splitmix64(self.rr_cursor.fetch_add(1, Ordering::Relaxed) as u64);
                let idx_a = (seed as usize) % peers.len();
                if !*two || peers.len() == 1 {
                    if let Some(p) = peers.get(idx_a)
                        && is_eligible(p)
                        && let Some(g) = p.try_acquire_conn()
                    {
                        return Some(g);
                    }
                    return self.select_linear_fallback(peers, &is_eligible);
                }
                let idx_b = ((seed >> 32) as usize) % (peers.len() - 1);
                let idx_b = if idx_b >= idx_a { idx_b + 1 } else { idx_b };
                let cand_a = peers.get(idx_a).filter(|p| is_eligible(p));
                let cand_b = peers.get(idx_b).filter(|p| is_eligible(p));
                let preferred = match (cand_a, cand_b) {
                    (Some(a), Some(b)) => {
                        if *least_conn {
                            let score_a = (a.active_connections() as u64 + 1) * 1024
                                / u64::from(a.effective_weight().max(1));
                            let score_b = (b.active_connections() as u64 + 1) * 1024
                                / u64::from(b.effective_weight().max(1));
                            if score_a <= score_b { Some(a) } else { Some(b) }
                        } else if a.effective_weight() >= b.effective_weight() {
                            Some(a)
                        } else {
                            Some(b)
                        }
                    }
                    (Some(a), None) => Some(a),
                    (None, Some(b)) => Some(b),
                    (None, None) => None,
                };
                if let Some(winner) = preferred
                    && let Some(g) = winner.try_acquire_conn()
                {
                    return Some(g);
                }
                self.select_linear_fallback(peers, &is_eligible)
            }
        }
    }

    fn select_swrr<F>(
        &self,
        peers: &[Arc<PeerRuntime>],
        schedule: &[u16],
        is_eligible: &F,
    ) -> Option<ActiveConnGuard>
    where
        F: Fn(&Arc<PeerRuntime>) -> bool,
    {
        if !schedule.is_empty() {
            let start = self.rr_cursor.fetch_add(1, Ordering::Relaxed);
            let max_probes = schedule.len().min(peers.len().saturating_mul(4).max(8));
            for step in 0..max_probes {
                let slot = (start.wrapping_add(step)) % schedule.len();
                if let Some(&peer_idx) = schedule.get(slot)
                    && let Some(peer) = peers.get(usize::from(peer_idx))
                    && is_eligible(peer)
                    && let Some(g) = peer.try_acquire_conn()
                {
                    return Some(g);
                }
            }
        }
        self.select_linear_fallback(peers, is_eligible)
    }

    fn select_hashed_index<F>(
        &self,
        peers: &[Arc<PeerRuntime>],
        schedule: &[u16],
        hash: u64,
        is_eligible: &F,
    ) -> Option<ActiveConnGuard>
    where
        F: Fn(&Arc<PeerRuntime>) -> bool,
    {
        if !schedule.is_empty() {
            let base = (hash as usize) % schedule.len();
            for step in 0..schedule.len() {
                let slot = (base.wrapping_add(step)) % schedule.len();
                if let Some(&peer_idx) = schedule.get(slot)
                    && let Some(peer) = peers.get(usize::from(peer_idx))
                    && is_eligible(peer)
                    && let Some(g) = peer.try_acquire_conn()
                {
                    return Some(g);
                }
            }
        }
        self.select_linear_fallback(peers, is_eligible)
    }

    fn select_linear_fallback<F>(
        &self,
        peers: &[Arc<PeerRuntime>],
        is_eligible: &F,
    ) -> Option<ActiveConnGuard>
    where
        F: Fn(&Arc<PeerRuntime>) -> bool,
    {
        let offset = self.rr_cursor.load(Ordering::Relaxed);
        for step in 0..peers.len() {
            let idx = (offset.wrapping_add(step)) % peers.len();
            if let Some(peer) = peers.get(idx)
                && is_eligible(peer)
                && let Some(g) = peer.try_acquire_conn()
            {
                return Some(g);
            }
        }
        None
    }

    /// Formats the algorithm label for Admin API responses.
    #[must_use]
    pub fn algorithm_name(&self) -> &'static str {
        match &self.algorithm {
            LbAlgorithm::WeightedRoundRobin => "weighted_round_robin",
            LbAlgorithm::LeastConn => "least_conn",
            LbAlgorithm::IpHash => "ip_hash",
            LbAlgorithm::Hash {
                consistent: true, ..
            } => "hash_consistent",
            LbAlgorithm::Hash {
                consistent: false, ..
            } => "hash",
            LbAlgorithm::Random { two: true, .. } => "random_two",
            LbAlgorithm::Random { two: false, .. } => "random",
        }
    }

    /// Builds [`UpstreamSummaryView`] for `GET /v1/upstreams`.
    #[must_use]
    pub fn summary_view(&self) -> UpstreamSummaryView {
        let servers = self.all_peers().iter().map(|p| p.view()).collect();
        UpstreamSummaryView {
            name: self.name.clone(),
            algorithm: self.algorithm_name().to_owned(),
            servers,
        }
    }

    /// Builds [`UpstreamDetailView`] for `GET /v1/upstreams/{name}`.
    #[must_use]
    pub fn detail_view(&self) -> UpstreamDetailView {
        let summary = self.summary_view();
        let ttl = self.dns_ttl_secs.load(Ordering::Acquire);
        UpstreamDetailView {
            name: summary.name,
            algorithm: summary.algorithm,
            servers: summary.servers,
            dns_ttl_remaining_secs: (ttl > 0).then_some(ttl),
            active_health_check_enabled: self.config.health_check.is_some(),
        }
    }
}

/// Computes Nginx-exact `ip_hash` over IPv4 `/24` prefix (first 3 octets!) or full 16-byte IPv6.
#[must_use]
pub fn compute_nginx_ip_hash(ip: Option<IpAddr>) -> u64 {
    let ip = ip.unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST));
    let mut hash: u64 = 89;
    match ip {
        IpAddr::V4(v4) => {
            let octets = v4.octets();
            // Nginx hashes strictly the /24 prefix (first 3 octets) for IPv4!
            for &b in octets.get(..3).unwrap_or(&octets) {
                hash = (hash.wrapping_mul(113).wrapping_add(u64::from(b))) % 6271;
            }
        }
        IpAddr::V6(v6) => {
            for b in v6.octets() {
                hash = (hash.wrapping_mul(113).wrapping_add(u64::from(b))) % 6271;
            }
        }
    }
    hash
}

fn fnv1a_64(bytes: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in bytes {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    h
}

const fn splitmix64(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9e37_79b9_7f4a_7c15);
    x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^ (x >> 31)
}

fn split_host_port(raw: &str, default_port: u16) -> Option<(String, u16)> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.starts_with("unix:") {
        return None;
    }
    if let Some(rest) = trimmed.strip_prefix('[') {
        let (host, after) = rest.split_once(']')?;
        let port = if let Some(p_str) = after.strip_prefix(':') {
            p_str.parse::<u16>().ok()?
        } else {
            default_port
        };
        return Some((host.to_owned(), port));
    }
    if let Some((host, p_str)) = trimmed.rsplit_once(':')
        && !host.contains(':')
        && let Ok(port) = p_str.parse::<u16>()
    {
        return Some((host.to_owned(), port));
    }
    Some((trimmed.to_owned(), default_port))
}

/// Global shared registry of active [`UpstreamPool`]s reconciled across soft reloads.
#[derive(Debug)]
pub struct UpstreamRuntimeRegistry {
    /// Lock-free map of active upstream pools by name.
    pools: ArcSwap<BTreeMap<String, Arc<UpstreamPool>>>,
    /// Monotonic origin timestamp shared across peer state trackers.
    clock_origin: Instant,
}

impl Default for UpstreamRuntimeRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl UpstreamRuntimeRegistry {
    /// Creates an empty [`UpstreamRuntimeRegistry`].
    #[must_use]
    pub fn new() -> Self {
        Self {
            pools: ArcSwap::from_pointee(BTreeMap::new()),
            clock_origin: Instant::now(),
        }
    }

    /// Reconciles `new_upstreams` + `overlay` against existing pools, reusing unchanged
    /// `Arc<UpstreamPool>` instances so warm connection gauges and health states survive Tier-1 reloads!
    pub fn reconcile(
        &self,
        new_upstreams: &BTreeMap<String, UpstreamConfig>,
        old_overlay: Option<&RuntimeOverlay>,
        new_overlay: &RuntimeOverlay,
        has_dns_resolver: bool,
    ) -> (Vec<Arc<UpstreamPool>>, BTreeMap<String, u32>) {
        let prev = self.pools.load();
        let mut next_map: BTreeMap<String, Arc<UpstreamPool>> = BTreeMap::new();
        let mut dense_vec: Vec<Arc<UpstreamPool>> = Vec::with_capacity(new_upstreams.len());
        let mut name_to_id: BTreeMap<String, u32> = BTreeMap::new();

        for (name, cfg) in new_upstreams {
            let overlay_unchanged = old_overlay.is_some_and(|old_ov| {
                old_ov.server_overrides.get(name) == new_overlay.server_overrides.get(name)
                    && old_ov.dynamic_servers.get(name) == new_overlay.dynamic_servers.get(name)
            });

            let pool = if let Some(existing) = prev.get(name)
                && &existing.config == cfg
                && overlay_unchanged
            {
                Arc::clone(existing)
            } else {
                Arc::new(UpstreamPool::from_config(
                    cfg,
                    new_overlay,
                    has_dns_resolver,
                    self.clock_origin,
                ))
            };

            let id = u32::try_from(dense_vec.len()).unwrap_or(u32::MAX);
            name_to_id.insert(name.clone(), id);
            dense_vec.push(Arc::clone(&pool));
            next_map.insert(name.clone(), pool);
        }

        self.pools.store(Arc::new(next_map));
        (dense_vec, name_to_id)
    }

    /// Looks up a live upstream pool by name (used by Admin API & background health checks).
    #[must_use]
    pub fn get(&self, name: &str) -> Option<Arc<UpstreamPool>> {
        self.pools.load().get(name).cloned()
    }

    /// Lists all active upstream pools.
    #[must_use]
    pub fn list_pools(&self) -> Vec<Arc<UpstreamPool>> {
        self.pools.load().values().cloned().collect()
    }

    /// Produces [`UpstreamSummaryView`]s for `GET /v1/upstreams`.
    #[must_use]
    pub fn summaries(&self) -> Vec<UpstreamSummaryView> {
        self.pools
            .load()
            .values()
            .map(|p| p.summary_view())
            .collect()
    }

    /// Produces [`UpstreamDetailView`] for `GET /v1/upstreams/{name}`.
    #[must_use]
    pub fn detail(&self, name: &str) -> Option<UpstreamDetailView> {
        self.pools.load().get(name).map(|p| p.detail_view())
    }
}

// ============================================================================
// Active Health Checker (TCP / HTTP / HTTPS / gRPC)
// ============================================================================

/// Executes a single non-blocking health probe against `peer` according to `hc`.
pub async fn probe_peer_once(
    peer: &PeerRuntime,
    hc: &HealthCheckConfig,
    http_client: &reqwest::Client,
) -> Result<Duration, ProbeErrorKind> {
    let Some(inet) = peer.inet_addr else {
        return Ok(Duration::ZERO);
    };
    let timeout = hc.timeout.as_duration().max(Duration::from_millis(50));
    let started = Instant::now();

    match hc.check_type {
        HealthCheckType::Tcp => {
            match tokio::time::timeout(timeout, tokio::net::TcpStream::connect(inet)).await {
                Ok(Ok(_stream)) => Ok(started.elapsed()),
                Ok(Err(_)) => Err(ProbeErrorKind::ConnectFailed),
                Err(_) => Err(ProbeErrorKind::Timeout),
            }
        }
        HealthCheckType::Http | HealthCheckType::Https => {
            let scheme = if hc.check_type == HealthCheckType::Https {
                "https"
            } else {
                "http"
            };
            let uri = hc.uri.as_deref().unwrap_or("/");
            let path = if uri.starts_with('/') {
                uri.to_owned()
            } else {
                format!("/{uri}")
            };
            let url = format!("{scheme}://{inet}{path}");
            let send_fut = http_client.get(url).timeout(timeout).send();
            let resp = match tokio::time::timeout(timeout, send_fut).await {
                Ok(Ok(r)) => r,
                Ok(Err(e)) if e.is_timeout() => return Err(ProbeErrorKind::Timeout),
                Ok(Err(_)) => return Err(ProbeErrorKind::ConnectFailed),
                Err(_) => return Err(ProbeErrorKind::Timeout),
            };
            let code = resp.status().as_u16();
            let (min_s, max_s) = hc.expect_status.unwrap_or((200, 299));
            if code < min_s || code > max_s {
                return Err(ProbeErrorKind::UnexpectedStatus);
            }
            if let Some(ref needle) = hc.expect_body {
                let body_bytes = match tokio::time::timeout(timeout, resp.bytes()).await {
                    Ok(Ok(b)) => b,
                    _ => return Err(ProbeErrorKind::BodyMismatch),
                };
                let text = String::from_utf8_lossy(&body_bytes);
                if !text.contains(needle.as_str()) {
                    return Err(ProbeErrorKind::BodyMismatch);
                }
            }
            Ok(started.elapsed())
        }
        HealthCheckType::Grpc => probe_grpc_health(inet, timeout, http_client, started).await,
    }
}

async fn probe_grpc_health(
    inet: InetSocketAddr,
    timeout: Duration,
    http_client: &reqwest::Client,
    started: Instant,
) -> Result<Duration, ProbeErrorKind> {
    // Standard gRPC length-prefixed empty HealthCheckRequest frame (0 compressed, 0 length).
    let frame: [u8; 5] = [0, 0, 0, 0, 0];
    let url = format!("http://{inet}/grpc.health.v1.Health/Check");
    let req = http_client
        .post(url)
        .header("content-type", "application/grpc")
        .header("te", "trailers")
        .timeout(timeout)
        .body(frame.to_vec());

    let resp = match tokio::time::timeout(timeout, req.send()).await {
        Ok(Ok(r)) => r,
        Ok(Err(e)) if e.is_timeout() => return Err(ProbeErrorKind::Timeout),
        Ok(Err(_)) => {
            // Fallback raw TCP check if backend isn't speaking H2 prior-knowledge to reqwest default
            return probe_raw_tcp_fallback(inet, timeout, started).await;
        }
        Err(_) => return Err(ProbeErrorKind::Timeout),
    };
    if resp.status().as_u16() != 200 {
        return Err(ProbeErrorKind::GrpcNotServing);
    }
    if let Some(gs) = resp.headers().get("grpc-status")
        && gs.as_bytes() != b"0"
    {
        return Err(ProbeErrorKind::GrpcNotServing);
    }
    let body = match tokio::time::timeout(timeout, resp.bytes()).await {
        Ok(Ok(b)) => b,
        _ => return Err(ProbeErrorKind::GrpcNotServing),
    };
    // Protobuf HealthCheckResponse { ServingStatus status = 1; } -> SERVING = 1 -> tag 0x08, val 0x01
    if body.is_empty() || (body.len() >= 7 && body.get(5..7) == Some(&[0x08, 0x01])) {
        Ok(started.elapsed())
    } else {
        Err(ProbeErrorKind::GrpcNotServing)
    }
}

async fn probe_raw_tcp_fallback(
    inet: InetSocketAddr,
    timeout: Duration,
    started: Instant,
) -> Result<Duration, ProbeErrorKind> {
    let mut stream = match tokio::time::timeout(timeout, tokio::net::TcpStream::connect(inet)).await
    {
        Ok(Ok(s)) => s,
        Ok(Err(_)) => return Err(ProbeErrorKind::ConnectFailed),
        Err(_) => return Err(ProbeErrorKind::Timeout),
    };
    // Send HTTP/2 client connection preface and verify server responds with SETTINGS frame
    if tokio::time::timeout(
        timeout,
        stream.write_all(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"),
    )
    .await
    .is_err()
    {
        return Err(ProbeErrorKind::ConnectFailed);
    }
    let mut hdr = [0_u8; 9];
    match tokio::time::timeout(timeout, stream.read_exact(&mut hdr)).await {
        Ok(Ok(_)) if hdr.get(3) == Some(&0x04) => Ok(started.elapsed()),
        _ => Err(ProbeErrorKind::GrpcNotServing),
    }
}

/// Pingora `BackgroundService` executing active health checks across all configured upstreams.
pub struct ActiveHealthCheckService {
    registry: Arc<UpstreamRuntimeRegistry>,
    tick_interval: Duration,
}

impl ActiveHealthCheckService {
    /// Creates a new [`ActiveHealthCheckService`] sharing the global [`UpstreamRuntimeRegistry`].
    #[must_use]
    pub fn new(registry: Arc<UpstreamRuntimeRegistry>, tick_interval: Duration) -> Self {
        Self {
            registry,
            tick_interval: tick_interval.max(Duration::from_millis(250)),
        }
    }

    /// Runs a single sweep of active health checks across all pools with `health_check` enabled.
    pub async fn run_sweep(&self, client: &reqwest::Client) {
        let pools = self.registry.list_pools();
        for pool in pools {
            if let Some(ref hc) = pool.config.health_check {
                for peer in pool.all_peers() {
                    if peer.admin_state == ServerOverrideState::Down {
                        continue;
                    }
                    let outcome = probe_peer_once(&peer, hc, client).await;
                    peer.record_active_probe(outcome, hc.rise, hc.fall);
                }
            }
        }
    }
}

#[async_trait]
impl BackgroundService for ActiveHealthCheckService {
    async fn start(&self, mut shutdown: ShutdownWatch) {
        let client = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .pool_max_idle_per_host(2)
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());

        let mut ticker = tokio::time::interval(self.tick_interval);
        loop {
            tokio::select! {
                _ = shutdown.changed() => {
                    if *shutdown.borrow() {
                        break;
                    }
                }
                _ = ticker.tick() => {
                    self.run_sweep(&client).await;
                }
            }
        }
    }
}

// ============================================================================
// Async TTL-Aware DNS Resolver & Service Discovery (`hickory-resolver`)
// ============================================================================

/// Maximum entries retained in [`AsyncDnsResolver`]'s TTL cache (`NGN-SEC-055`).
pub const MAX_DNS_CACHE_ENTRIES: usize = 4_096;

/// Async non-blocking DNS resolver supporting custom nameservers, TTL clamping, stale-on-error,
/// bounded RCU cache capacity, and `upstream_deny_cidrs` SSRF enforcement.
pub struct AsyncDnsResolver {
    resolver: TokioResolver,
    min_ttl: Duration,
    max_ttl: Duration,
    fixed_ttl: Option<Duration>,
    timeout: Duration,
    error_count: AtomicU64,
    cache: ArcSwap<BTreeMap<String, (Vec<IpAddr>, Instant)>>,
}

impl std::fmt::Debug for AsyncDnsResolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AsyncDnsResolver")
            .field("min_ttl", &self.min_ttl)
            .field("max_ttl", &self.max_ttl)
            .field("fixed_ttl", &self.fixed_ttl)
            .field("errors", &self.error_count.load(Ordering::Relaxed))
            .finish()
    }
}

impl AsyncDnsResolver {
    /// Builds an [`AsyncDnsResolver`] from optional `DnsResolverConfig` (falling back to system/Cloudflare defaults).
    #[must_use]
    pub fn from_config(cfg: Option<&DnsResolverConfig>) -> Self {
        let mut opts = ResolverOpts::default();
        let timeout = cfg
            .map(|c| c.timeout.as_duration())
            .unwrap_or(Duration::from_secs(5))
            .max(Duration::from_millis(100));
        opts.timeout = timeout;

        let resolver_cfg = if let Some(dns_cfg) = cfg
            && !dns_cfg.servers.is_empty()
        {
            let mut ips = Vec::new();
            let mut custom_port = 53_u16;
            for srv in &dns_cfg.servers {
                if let Ok(sa) = srv.parse::<InetSocketAddr>() {
                    ips.push(sa.ip());
                    custom_port = sa.port();
                } else if let Ok(ip) = srv.parse::<IpAddr>() {
                    ips.push(ip);
                }
            }
            if ips.is_empty() {
                ResolverConfig::default()
            } else {
                let ns_group = NameServerConfigGroup::from_ips_clear(&ips, custom_port, true);
                ResolverConfig::from_parts(None, Vec::new(), ns_group)
            }
        } else {
            ResolverConfig::default()
        };

        let mut builder =
            TokioResolver::builder_with_config(resolver_cfg, TokioConnectionProvider::default());
        *builder.options_mut() = opts;
        let resolver = builder.build();

        Self {
            resolver,
            min_ttl: Duration::from_secs(5),
            max_ttl: Duration::from_secs(300),
            fixed_ttl: cfg.and_then(|c| c.valid).map(|d| d.as_duration()),
            timeout,
            error_count: AtomicU64::new(0),
            cache: ArcSwap::from_pointee(BTreeMap::new()),
        }
    }

    /// Total number of failed DNS queries (for `nginora_dns_lookup_errors_total`).
    #[must_use]
    pub fn error_count(&self) -> u64 {
        self.error_count.load(Ordering::Relaxed)
    }

    /// Current number of cached hostnames in the bounded TTL cache.
    #[must_use]
    pub fn cached_entry_count(&self) -> usize {
        self.cache.load().len()
    }

    /// Inserts or updates a resolved hostname in the bounded (`<= 4_096`) TTL cache using race-free RCU.
    pub fn insert_cached_entry(&self, host: String, ips: Vec<IpAddr>, ttl: Duration) {
        let now = Instant::now();
        let expires_at = now + ttl;
        self.cache.rcu(|current| {
            let mut next = (**current).clone();
            if !next.contains_key(&host) && next.len() >= MAX_DNS_CACHE_ENTRIES {
                next.retain(|_, (_, exp)| *exp > now);
                if next.len() >= MAX_DNS_CACHE_ENTRIES
                    && let Some(oldest_key) = next
                        .iter()
                        .min_by_key(|(_, (_, exp))| *exp)
                        .map(|(k, _)| k.clone())
                {
                    next.remove(&oldest_key);
                }
            }
            next.insert(host.clone(), (ips.clone(), expires_at));
            Arc::new(next)
        });
    }

    /// Resolves `host` to IP addresses, respecting TTL cache, stale-on-error fallback, and SSRF deny CIDRs.
    pub async fn resolve_host(
        &self,
        host: &str,
        deny_cidrs: &[IpNet],
    ) -> Result<(Vec<IpAddr>, Duration), UpstreamError> {
        if let Ok(ip) = host.parse::<IpAddr>() {
            check_ssrf_cidrs(host, ip, deny_cidrs)?;
            return Ok((vec![ip], Duration::from_secs(300)));
        }

        let now = Instant::now();
        {
            let cached = self.cache.load();
            if let Some((ips, expires_at)) = cached.get(host)
                && *expires_at > now
            {
                for &ip in ips {
                    check_ssrf_cidrs(host, ip, deny_cidrs)?;
                }
                return Ok((ips.clone(), expires_at.saturating_duration_since(now)));
            }
        }

        match tokio::time::timeout(self.timeout, self.resolver.lookup_ip(host)).await {
            Ok(Ok(lookup)) => {
                let ips: Vec<IpAddr> = lookup.iter().collect();
                if ips.is_empty() {
                    return self.stale_or_err(host, "empty DNS answer", deny_cidrs);
                }
                for &ip in &ips {
                    check_ssrf_cidrs(host, ip, deny_cidrs)?;
                }
                let raw_ttl = lookup
                    .valid_until()
                    .checked_duration_since(Instant::now())
                    .unwrap_or(self.min_ttl);
                let ttl = self
                    .fixed_ttl
                    .unwrap_or_else(|| raw_ttl.clamp(self.min_ttl, self.max_ttl));

                self.insert_cached_entry(host.to_owned(), ips.clone(), ttl);
                Ok((ips, ttl))
            }
            Ok(Err(e)) => self.stale_or_err(host, &e.to_string(), deny_cidrs),
            Err(_) => self.stale_or_err(host, "DNS lookup timed out", deny_cidrs),
        }
    }

    fn stale_or_err(
        &self,
        host: &str,
        reason: &str,
        deny_cidrs: &[IpNet],
    ) -> Result<(Vec<IpAddr>, Duration), UpstreamError> {
        self.error_count.fetch_add(1, Ordering::Relaxed);
        let cached = self.cache.load();
        if let Some((stale_ips, _)) = cached.get(host)
            && !stale_ips.is_empty()
        {
            for &ip in stale_ips {
                check_ssrf_cidrs(host, ip, deny_cidrs)?;
            }
            tracing::warn!(
                host = host,
                reason = reason,
                "DNS lookup failed; serving stale-on-error IPs"
            );
            return Ok((stale_ips.clone(), self.min_ttl));
        }
        Err(UpstreamError::DnsFailed {
            host: host.to_owned(),
            message: reason.to_owned(),
        })
    }
}

/// Canonicalizes IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d` -> `a.b.c.d`) so IPv4 SSRF CIDRs
/// (`127.0.0.0/8`, `169.254.0.0/16`, RFC1918) cannot be bypassed via IPv6 mapped literals or AAAA records (`NGN-SEC-005`).
#[must_use]
pub const fn canonicalize_ssrf_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(v4) => IpAddr::V4(v4),
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
    }
}

fn canonicalize_ssrf_net(net: IpNet) -> IpNet {
    match net {
        IpNet::V4(_) => net.trunc(),
        IpNet::V6(v6net) => {
            if v6net.prefix_len() >= 96
                && let Some(v4) = v6net.addr().to_ipv4_mapped()
                && let Ok(v4net) = ipnet::Ipv4Net::new(v4, v6net.prefix_len().saturating_sub(96))
            {
                return IpNet::V4(v4net.trunc());
            }
            IpNet::V6(v6net.trunc())
        }
    }
}

/// Validates that `ip` (including IPv4-mapped IPv6 `::ffff:a.b.c.d`) does not fall within any
/// configured `upstream_deny_cidrs` SSRF block (`NGN-SEC-005`).
pub fn check_ssrf_cidrs(host: &str, ip: IpAddr, deny_cidrs: &[IpNet]) -> Result<(), UpstreamError> {
    let canonical_ip = canonicalize_ssrf_ip(ip);
    for &raw_net in deny_cidrs {
        let net = canonicalize_ssrf_net(raw_net);
        if net.contains(&canonical_ip) || raw_net.contains(&ip) {
            return Err(UpstreamError::SsrfDenied {
                host: host.to_owned(),
                ip,
            });
        }
    }
    Ok(())
}

/// Pingora `BackgroundService` refreshing dynamic DNS upstream hostnames on TTL cadence.
pub struct DnsDiscoveryService {
    registry: Arc<UpstreamRuntimeRegistry>,
    resolver: Arc<ArcSwap<AsyncDnsResolver>>,
    refresh_tick: Duration,
}

impl DnsDiscoveryService {
    /// Creates a new [`DnsDiscoveryService`].
    #[must_use]
    pub fn new(
        registry: Arc<UpstreamRuntimeRegistry>,
        resolver: Arc<ArcSwap<AsyncDnsResolver>>,
        refresh_tick: Duration,
    ) -> Self {
        Self {
            registry,
            resolver,
            refresh_tick: refresh_tick.max(Duration::from_secs(1)),
        }
    }

    /// Executes one non-blocking DNS refresh pass across all pools with hostname targets.
    pub async fn refresh_once(&self) {
        let dns = self.resolver.load_full();
        for pool in self.registry.list_pools() {
            if !pool.has_dns_targets() {
                continue;
            }
            let mut resolved_map: BTreeMap<(String, u16), Vec<InetSocketAddr>> = BTreeMap::new();
            let mut min_ttl_secs = 300_u64;
            for (_srv, host, port) in pool.dns_targets() {
                if let Ok((ips, ttl)) = dns.resolve_host(host, &[]).await {
                    min_ttl_secs = min_ttl_secs.min(ttl.as_secs().max(1));
                    let sock_addrs = ips
                        .into_iter()
                        .map(|ip| InetSocketAddr::new(ip, *port))
                        .collect();
                    resolved_map.insert((host.clone(), *port), sock_addrs);
                }
            }
            if !resolved_map.is_empty() {
                pool.update_resolved_dns_peers(&resolved_map, min_ttl_secs);
            }
        }
    }
}

#[async_trait]
impl BackgroundService for DnsDiscoveryService {
    async fn start(&self, mut shutdown: ShutdownWatch) {
        let mut ticker = tokio::time::interval(self.refresh_tick);
        loop {
            tokio::select! {
                _ = shutdown.changed() => {
                    if *shutdown.borrow() {
                        break;
                    }
                }
                _ = ticker.tick() => {
                    self.refresh_once().await;
                }
            }
        }
    }
}
