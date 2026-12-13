//! IP/CIDR/ASN access control, compressed binary prefix radix trie, trusted `real_ip` resolution,
//! and TTL-aware dynamic IP ban table.
//!
//! All structures in this module are immutable after compilation and completely lock-free on the
//! request hot path ($O(32)$ for IPv4, $O(128)$ for IPv6, zero heap allocations per lookup).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use ahash::AHashSet;
use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use nginora_config::{AccessRule, IpBanEntry};
use serde::{Deserialize, Serialize};

use crate::WafError;
use crate::mmdb::{MmdbLookupResult, MmdbReader};

/// Canonicalizes an [`IpAddr`] so dual-stack IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`)
/// are normalized to [`IpAddr::V4`], preventing IPv4 CIDR ban/ACL bypasses on `[::]` listeners.
#[must_use]
#[inline]
pub const fn canonical_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(v4) => IpAddr::V4(v4),
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
    }
}

/// Canonicalizes an [`IpAddr`] for rate-limiting and connection-limiting buckets (`NGN-SEC-028`):
/// - IPv4 and IPv4-mapped IPv6 (`::ffff:a.b.c.d`) map to their exact `/32` IPv4 string.
/// - Native IPv6 addresses are masked to their `/64` routing prefix (`xxxx:xxxx:xxxx:xxxx::/64`)
///   so an attacker rotating through $2^{64}$ addresses in a single `/64` allocation cannot evade
///   per-client `limit_req` or `limit_conn` quotas.
#[must_use]
pub fn canonical_rate_limit_ip_key(ip: IpAddr) -> String {
    match canonical_ip(ip) {
        IpAddr::V4(v4) => v4.to_string(),
        IpAddr::V6(v6) => {
            let masked = u128::from(v6) & 0xffff_ffff_ffff_ffff_0000_0000_0000_0000;
            let prefix_addr = Ipv6Addr::from(masked);
            format!("{prefix_addr}/64")
        }
    }
}

/// Normalizes a raw rate/connection-limit key string: if `key` parses as an [`IpAddr`], applies
/// [`canonical_rate_limit_ip_key`] (`::ffff:` canonicalization + IPv6 `/64` subnet masking);
/// otherwise returns `Cow::Borrowed(key)` with zero allocation.
#[must_use]
pub fn normalize_rate_limit_key(key: &str) -> std::borrow::Cow<'_, str> {
    if key.contains(':')
        && let Ok(ip) = key.parse::<IpAddr>()
    {
        return std::borrow::Cow::Owned(canonical_rate_limit_ip_key(ip));
    }
    std::borrow::Cow::Borrowed(key)
}

/// Canonicalizes an [`IpNet`] so IPv4-mapped IPv6 networks (`::ffff:a.b.c.0/120`) map cleanly to
/// IPv4 networks (`a.b.c.0/24`).
#[must_use]
pub fn canonical_net(net: IpNet) -> IpNet {
    match net {
        IpNet::V4(_) => net.trunc(),
        IpNet::V6(v6net) => {
            if v6net.prefix_len() >= 96 {
                if let Some(v4) = v6net.addr().to_ipv4_mapped() {
                    let v4_prefix = v6net.prefix_len().saturating_sub(96);
                    if let Ok(mapped) = Ipv4Net::new(v4, v4_prefix) {
                        return IpNet::V4(mapped.trunc());
                    }
                }
            }
            IpNet::V6(v6net.trunc())
        }
    }
}

/// Parses an IP literal or CIDR string (or `"all"`) into one or more canonical [`IpNet`]s.
pub fn parse_ip_or_cidr(spec: &str) -> Result<Vec<IpNet>, WafError> {
    let trimmed = spec.trim();
    if trimmed.eq_ignore_ascii_case("all") {
        let v4_all = Ipv4Net::new(Ipv4Addr::UNSPECIFIED, 0)
            .map_err(|e| WafError::InvalidCidr(format!("{trimmed}: {e}")))?;
        let v6_all = Ipv6Net::new(Ipv6Addr::UNSPECIFIED, 0)
            .map_err(|e| WafError::InvalidCidr(format!("{trimmed}: {e}")))?;
        return Ok(vec![IpNet::V4(v4_all), IpNet::V6(v6_all)]);
    }

    if let Ok(net) = trimmed.parse::<IpNet>() {
        return Ok(vec![canonical_net(net)]);
    }

    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        let net = match canonical_ip(ip) {
            IpAddr::V4(v4) => IpNet::V4(
                Ipv4Net::new(v4, 32)
                    .map_err(|e| WafError::InvalidCidr(format!("{trimmed}: {e}")))?,
            ),
            IpAddr::V6(v6) => IpNet::V6(
                Ipv6Net::new(v6, 128)
                    .map_err(|e| WafError::InvalidCidr(format!("{trimmed}: {e}")))?,
            ),
        };
        return Ok(vec![net]);
    }

    Err(WafError::InvalidCidr(trimmed.to_owned()))
}

// ============================================================================
// Arena-Backed Binary Prefix Radix Trie (O(32) IPv4 / O(128) IPv6)
// ============================================================================

#[derive(Debug, Clone)]
struct BitTrieNode<V> {
    children: [Option<u32>; 2],
    values: Vec<V>,
}

impl<V> Default for BitTrieNode<V> {
    fn default() -> Self {
        Self {
            children: [None, None],
            values: Vec::new(),
        }
    }
}

#[derive(Debug, Clone)]
struct BitTrie<V> {
    nodes: Vec<BitTrieNode<V>>,
}

impl<V> Default for BitTrie<V> {
    fn default() -> Self {
        Self {
            nodes: vec![BitTrieNode::default()],
        }
    }
}

impl<V> BitTrie<V> {
    fn new() -> Self {
        Self::default()
    }

    fn insert_bits(&mut self, bits: u128, total_bits: u8, prefix_len: u8, value: V) {
        let mut curr_idx: usize = 0;
        let limit = prefix_len.min(total_bits);
        let mut step: u8 = 0;
        while step < limit {
            let shift = total_bits.saturating_sub(1).saturating_sub(step);
            let bit = ((bits >> shift) & 1) as usize;
            let next_existing = self
                .nodes
                .get(curr_idx)
                .and_then(|node| node.children.get(bit).copied().flatten());

            let next_idx = if let Some(idx) = next_existing {
                idx as usize
            } else {
                let new_idx = self.nodes.len();
                self.nodes.push(BitTrieNode::default());
                if let Some(node) = self.nodes.get_mut(curr_idx) {
                    if let Some(slot) = node.children.get_mut(bit) {
                        *slot = u32::try_from(new_idx).ok();
                    }
                }
                new_idx
            };
            curr_idx = next_idx;
            step = step.saturating_add(1);
        }

        if let Some(node) = self.nodes.get_mut(curr_idx) {
            node.values.push(value);
        }
    }

    /// Visits every prefix node matching `bits` from shortest prefix (`0`) to longest (`total_bits`).
    #[inline]
    fn visit_matching_prefixes<F>(&self, bits: u128, total_bits: u8, mut visitor: F)
    where
        F: FnMut(&[V]) -> bool,
    {
        let mut curr_idx: usize = 0;
        if let Some(root) = self.nodes.first() {
            if !root.values.is_empty() && !visitor(&root.values) {
                return;
            }
        } else {
            return;
        }

        let mut step: u8 = 0;
        while step < total_bits {
            let shift = total_bits.saturating_sub(1).saturating_sub(step);
            let bit = ((bits >> shift) & 1) as usize;
            let Some(next_u32) = self
                .nodes
                .get(curr_idx)
                .and_then(|n| n.children.get(bit).copied().flatten())
            else {
                break;
            };
            curr_idx = next_u32 as usize;
            let Some(node) = self.nodes.get(curr_idx) else {
                break;
            };
            if !node.values.is_empty() && !visitor(&node.values) {
                return;
            }
            step = step.saturating_add(1);
        }
    }
}

/// Dual-family IPv4 ($O(32)$) and IPv6 ($O(128)$) binary prefix radix trie.
#[derive(Debug, Clone)]
pub struct IpRadixTrie<V> {
    v4: BitTrie<V>,
    v6: BitTrie<V>,
    entry_count: usize,
}

impl<V> Default for IpRadixTrie<V> {
    fn default() -> Self {
        Self {
            v4: BitTrie::new(),
            v6: BitTrie::new(),
            entry_count: 0,
        }
    }
}

impl<V> IpRadixTrie<V> {
    /// Creates an empty [`IpRadixTrie`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns the number of inserted CIDR entries.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.entry_count
    }

    /// Returns `true` if the trie holds zero CIDR entries.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.entry_count == 0
    }

    /// Inserts `value` under `net` (canonicalizing IPv4-mapped IPv6 networks automatically).
    pub fn insert(&mut self, net: IpNet, value: V) {
        match canonical_net(net) {
            IpNet::V4(v4) => {
                let bits = u128::from(u32::from(v4.addr()));
                self.v4.insert_bits(bits, 32, v4.prefix_len(), value);
            }
            IpNet::V6(v6) => {
                let bits = u128::from(v6.addr());
                self.v6.insert_bits(bits, 128, v6.prefix_len(), value);
            }
        }
        self.entry_count = self.entry_count.saturating_add(1);
    }

    /// Returns `true` if any prefix in the trie contains `ip`.
    #[must_use]
    pub fn contains_ip(&self, ip: IpAddr) -> bool {
        let mut matched = false;
        self.visit_matches(ip, |_vals| {
            matched = true;
            false
        });
        matched
    }

    /// Returns the last value attached to the **longest matching prefix** for `ip`.
    #[must_use]
    pub fn longest_prefix_match(&self, ip: IpAddr) -> Option<&V> {
        // Walk directly so we can return a borrowed `&V` tied to `&self`.
        match canonical_ip(ip) {
            IpAddr::V4(v4) => longest_in_bittrie(&self.v4, u128::from(u32::from(v4)), 32),
            IpAddr::V6(v6) => longest_in_bittrie(&self.v6, u128::from(v6), 128),
        }
    }

    /// Visits all prefix value slices matching `ip` from shortest prefix to longest prefix.
    /// Returning `false` from `visitor` stops traversal early.
    pub fn visit_matches<F>(&self, ip: IpAddr, visitor: F)
    where
        F: FnMut(&[V]) -> bool,
    {
        match canonical_ip(ip) {
            IpAddr::V4(v4) => {
                self.v4
                    .visit_matching_prefixes(u128::from(u32::from(v4)), 32, visitor);
            }
            IpAddr::V6(v6) => {
                self.v6
                    .visit_matching_prefixes(u128::from(v6), 128, visitor);
            }
        }
    }
}

fn longest_in_bittrie<V>(trie: &BitTrie<V>, bits: u128, total_bits: u8) -> Option<&V> {
    let mut best: Option<&V> = trie.nodes.first().and_then(|n| n.values.last());
    let mut curr_idx: usize = 0;
    let mut step: u8 = 0;
    while step < total_bits {
        let shift = total_bits.saturating_sub(1).saturating_sub(step);
        let bit = ((bits >> shift) & 1) as usize;
        let Some(next_u32) = trie
            .nodes
            .get(curr_idx)
            .and_then(|n| n.children.get(bit).copied().flatten())
        else {
            break;
        };
        curr_idx = next_u32 as usize;
        let Some(node) = trie.nodes.get(curr_idx) else {
            break;
        };
        if let Some(val) = node.values.last() {
            best = Some(val);
        }
        step = step.saturating_add(1);
    }
    best
}

// ============================================================================
// Trusted `real_ip` Resolver (`ngx_http_realip_module` parity)
// ============================================================================

/// Mode used by [`RealIpResolver`] to extract the downstream client IP from a trusted proxy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RealIpSource {
    /// Extract client IP from PROXY protocol header (`real_ip_header proxy_protocol;`).
    ProxyProtocol,
    /// Extract client IP from an HTTP header (default `X-Real-IP`, commonly `X-Forwarded-For`).
    Header(String),
}

/// Precompiled `set_real_ip_from` + `real_ip_header` + `real_ip_recursive` resolver.
///
/// Untrusted peer connections NEVER override `$remote_addr`, preventing `X-Forwarded-For` spoofing.
#[derive(Debug, Clone)]
pub struct RealIpResolver {
    trusted_proxies: IpRadixTrie<()>,
    trust_unix_domain: bool,
    source: RealIpSource,
    recursive: bool,
}

impl Default for RealIpResolver {
    fn default() -> Self {
        Self {
            trusted_proxies: IpRadixTrie::new(),
            trust_unix_domain: false,
            source: RealIpSource::Header("X-Real-IP".to_owned()),
            recursive: false,
        }
    }
}

impl RealIpResolver {
    /// Compiles a [`RealIpResolver`] from `http`-level configuration directives.
    pub fn compile(
        set_real_ip_from: &[String],
        real_ip_header: Option<&str>,
        real_ip_recursive: bool,
    ) -> Result<Self, WafError> {
        let mut trusted_proxies = IpRadixTrie::new();
        let mut trust_unix_domain = false;

        for entry in set_real_ip_from {
            let trimmed = entry.trim();
            if trimmed.eq_ignore_ascii_case("unix:") {
                trust_unix_domain = true;
                continue;
            }
            for net in parse_ip_or_cidr(trimmed)? {
                trusted_proxies.insert(net, ());
            }
        }

        let header_raw = real_ip_header.unwrap_or("X-Real-IP").trim();
        let source = if header_raw.eq_ignore_ascii_case("proxy_protocol") {
            RealIpSource::ProxyProtocol
        } else {
            RealIpSource::Header(header_raw.to_owned())
        };

        Ok(Self {
            trusted_proxies,
            trust_unix_domain,
            source,
            recursive: real_ip_recursive,
        })
    }

    /// Returns the configured HTTP header name (defaulting to `"X-Real-IP"`), so Data Plane
    /// callers never diverge on default header selection (`NGN-SEC-020`).
    ///
    /// Check [`Self::uses_proxy_protocol`] first when `real_ip_header proxy_protocol;` is active.
    #[must_use]
    pub fn expected_header_name(&self) -> &str {
        match &self.source {
            RealIpSource::ProxyProtocol => "X-Real-IP",
            RealIpSource::Header(name) => name.as_str(),
        }
    }

    /// Returns `true` when `real_ip_header proxy_protocol;` is configured.
    #[must_use]
    pub const fn uses_proxy_protocol(&self) -> bool {
        matches!(self.source, RealIpSource::ProxyProtocol)
    }

    /// Returns `Some(header_name)` when extracting from an HTTP header, or `None` when using
    /// `proxy_protocol`.
    #[must_use]
    pub fn header_source(&self) -> Option<&str> {
        match &self.source {
            RealIpSource::ProxyProtocol => None,
            RealIpSource::Header(name) => Some(name.as_str()),
        }
    }

    /// Returns `true` if `ip` (or Unix domain socket) is an explicitly trusted upstream proxy.
    #[must_use]
    pub fn is_trusted_proxy(&self, ip: IpAddr, is_unix_peer: bool) -> bool {
        if is_unix_peer && self.trust_unix_domain {
            return true;
        }
        self.trusted_proxies.contains_ip(ip)
    }

    /// Resolves the authoritative client [`IpAddr`] from a single header value (`NGN-SEC-020`).
    #[must_use]
    pub fn resolve(
        &self,
        peer_ip: IpAddr,
        is_unix_peer: bool,
        proxy_protocol_ip: Option<IpAddr>,
        header_value: Option<&str>,
    ) -> IpAddr {
        match header_value {
            Some(val) => self.resolve_multi(peer_ip, is_unix_peer, proxy_protocol_ip, &[val]),
            None => self.resolve_multi(peer_ip, is_unix_peer, proxy_protocol_ip, &[]),
        }
    }

    /// Resolves the authoritative client [`IpAddr`] across **all** occurrences of the configured
    /// `real_ip_header` in wire declaration order, traversing header lines from **last to first**
    /// and tokens from **right to left**, halting immediately (`break`) on the first unparseable
    /// token (`NGN-SEC-020` anti-spoofing parity with `ngx_http_realip_module`).
    #[must_use]
    pub fn resolve_multi(
        &self,
        peer_ip: IpAddr,
        is_unix_peer: bool,
        proxy_protocol_ip: Option<IpAddr>,
        header_values_in_order: &[&str],
    ) -> IpAddr {
        let peer_ip = canonical_ip(peer_ip);
        if self.trusted_proxies.is_empty() && !self.trust_unix_domain {
            return peer_ip;
        }
        if !self.is_trusted_proxy(peer_ip, is_unix_peer) {
            return peer_ip;
        }

        match &self.source {
            RealIpSource::ProxyProtocol => proxy_protocol_ip.map_or(peer_ip, canonical_ip),
            RealIpSource::Header(_) => {
                if header_values_in_order.is_empty() {
                    return peer_ip;
                }
                self.resolve_from_header_slice(header_values_in_order, peer_ip)
            }
        }
    }

    fn resolve_from_header_slice(
        &self,
        headers_in_order: &[&str],
        fallback_peer: IpAddr,
    ) -> IpAddr {
        // Walk header lines in reverse order (rightmost / proxy-appended header first), and within
        // each header walk comma-separated tokens from right to left. Halt immediately (`break`) on
        // the first malformed/empty token so an attacker sending `"1.2.3.4, unknown"` can NEVER
        // trick the resolver into skipping `"unknown"` and trusting `"1.2.3.4"`.
        let mut last_accepted_trusted: Option<IpAddr> = None;

        'outer: for &raw_header in headers_in_order.iter().rev() {
            for part in raw_header.rsplit(',') {
                let Some(candidate) = parse_forwarded_addr_token(part) else {
                    break 'outer;
                };
                let candidate = canonical_ip(candidate);
                if !self.recursive {
                    return candidate;
                }
                if !self.trusted_proxies.contains_ip(candidate) {
                    return candidate;
                }
                last_accepted_trusted = Some(candidate);
            }
        }

        // If every valid token encountered before halting/exhaustion was a trusted proxy, return
        // the furthest-left valid trusted hop (or `fallback_peer` if the rightmost token itself
        // was malformed).
        last_accepted_trusted.unwrap_or(fallback_peer)
    }
}

/// Parses an address token from `X-Forwarded-For` / `X-Real-IP` (`203.0.113.5`, `203.0.113.5:54321`,
/// `[2001:db8::1]:443`, or `2001:db8::1`).
fn parse_forwarded_addr_token(token: &str) -> Option<IpAddr> {
    let trimmed = token.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        return Some(ip);
    }
    if let Ok(sock) = trimmed.parse::<SocketAddr>() {
        return Some(sock.ip());
    }
    if let Some(bracketed) = trimmed.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        if let Ok(v6) = bracketed.parse::<Ipv6Addr>() {
            return Some(IpAddr::V6(v6));
        }
    }
    None
}

// ============================================================================
// Ordered Nginx `allow` / `deny` AccessControlList
// ============================================================================

/// Outcome of evaluating an Nginx `allow` / `deny` rule list.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AccessDecision {
    /// Request IP is permitted.
    Allow,
    /// Request IP is rejected with `403 Forbidden`.
    Deny,
}

#[derive(Debug, Clone, Copy)]
struct OrderedAclEntry {
    order: u32,
    decision: AccessDecision,
}

/// Precompiled Nginx `allow` / `deny` rule list achieving first-match-wins declaration precedence
/// in $O(32)$ (IPv4) / $O(128)$ (IPv6) time via binary radix trie traversal.
#[derive(Debug, Clone, Default)]
pub struct AccessControlList {
    trie: IpRadixTrie<OrderedAclEntry>,
}

impl AccessControlList {
    /// Compiles an ordered slice of [`AccessRule`] directives.
    pub fn compile(rules: &[AccessRule]) -> Result<Self, WafError> {
        let mut trie = IpRadixTrie::new();
        for (idx, rule) in rules.iter().enumerate() {
            let order = u32::try_from(idx).unwrap_or(u32::MAX);
            let (spec, decision) = match rule {
                AccessRule::Allow(s) => (s.as_str(), AccessDecision::Allow),
                AccessRule::Deny(s) => (s.as_str(), AccessDecision::Deny),
            };
            for net in parse_ip_or_cidr(spec)? {
                trie.insert(net, OrderedAclEntry { order, decision });
            }
        }
        Ok(Self { trie })
    }

    /// Returns `true` if no `allow`/`deny` rules are configured.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.trie.is_empty()
    }

    /// Evaluates `client_ip` against the ACL; defaults to [`AccessDecision::Allow`] if unmatched.
    #[must_use]
    pub fn check(&self, client_ip: IpAddr) -> AccessDecision {
        if self.trie.is_empty() {
            return AccessDecision::Allow;
        }
        let mut best: Option<OrderedAclEntry> = None;
        self.trie.visit_matches(client_ip, |entries| {
            for entry in entries {
                match best {
                    None => best = Some(*entry),
                    Some(curr) if entry.order < curr.order => best = Some(*entry),
                    _ => {}
                }
            }
            true
        });
        best.map_or(AccessDecision::Allow, |entry| entry.decision)
    }
}

// ============================================================================
// Dynamic & Static IP/CIDR Ban Table with Inline Monotonic & Unix TTL Pruning
// ============================================================================

/// Compiled ban metadata stored inside [`IpBanTable`].
#[derive(Debug, Clone)]
struct CompiledBan {
    cidr: IpNet,
    expires_at_unix: Option<u64>,
    expires_at_instant: Option<Instant>,
    reason: String,
    created_by: String,
}

impl CompiledBan {
    #[inline]
    fn is_active(&self, now_instant: Instant, now_unix: u64) -> bool {
        if let Some(exp_inst) = self.expires_at_instant {
            if now_instant >= exp_inst {
                return false;
            }
        }
        if let Some(exp_unix) = self.expires_at_unix {
            if now_unix >= exp_unix {
                return false;
            }
        }
        true
    }
}

/// Result of checking a client IP against [`IpBanTable`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BanDecision {
    /// IP is not under any active ban.
    Allowed,
    /// IP matched an active CIDR ban.
    Banned {
        /// Matching banned CIDR.
        cidr: IpNet,
        /// Ban reason recorded by operator or automation.
        reason: String,
    },
}

/// Active ban summary returned for `GET /v1/waf/bans`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActiveBanInfo {
    /// Canonical CIDR string.
    pub cidr: String,
    /// Remaining TTL in seconds (`None` = permanent ban).
    pub remaining_ttl_secs: Option<u64>,
    /// Operator-supplied ban reason.
    pub reason: String,
    /// Creator identity.
    pub created_by: String,
}

/// Immutable binary radix trie of dynamic Admin API bans (`POST /v1/waf/bans`) with inline
/// monotonic `Instant` and Unix timestamp TTL pruning.
#[derive(Debug, Clone, Default)]
pub struct IpBanTable {
    trie: IpRadixTrie<CompiledBan>,
    all_entries: Vec<CompiledBan>,
}

impl IpBanTable {
    /// Compiles an [`IpBanTable`] from [`IpBanEntry`] items at the current wall/monotonic clock.
    #[must_use]
    pub fn compile<'a, I>(entries: I) -> Self
    where
        I: IntoIterator<Item = &'a IpBanEntry>,
    {
        let now_instant = Instant::now();
        let now_unix = current_unix_secs();
        Self::compile_at(entries, now_instant, now_unix)
    }

    /// Compiles an [`IpBanTable`] anchored to explicit `(compile_instant, compile_unix)` clocks
    /// for deterministic TTL testing.
    #[must_use]
    pub fn compile_at<'a, I>(entries: I, compile_instant: Instant, compile_unix: u64) -> Self
    where
        I: IntoIterator<Item = &'a IpBanEntry>,
    {
        let mut trie = IpRadixTrie::new();
        let mut all_entries = Vec::new();

        for entry in entries {
            if let Some(exp_unix) = entry.expires_at_unix {
                if exp_unix <= compile_unix {
                    continue;
                }
            }
            let expires_at_instant = entry.expires_at_unix.and_then(|exp_unix| {
                let delta_secs = exp_unix.saturating_sub(compile_unix);
                compile_instant.checked_add(Duration::from_secs(delta_secs))
            });
            let cidr = canonical_net(entry.cidr);
            let compiled = CompiledBan {
                cidr,
                expires_at_unix: entry.expires_at_unix,
                expires_at_instant,
                reason: entry.reason.clone(),
                created_by: entry.created_by.clone(),
            };
            trie.insert(cidr, compiled.clone());
            all_entries.push(compiled);
        }

        Self { trie, all_entries }
    }

    /// Checks `client_ip` against active bans using the current monotonic and Unix clocks.
    #[must_use]
    pub fn check(&self, client_ip: IpAddr) -> BanDecision {
        if self.trie.is_empty() {
            return BanDecision::Allowed;
        }
        self.check_at(client_ip, Instant::now(), current_unix_secs())
    }

    /// Checks `client_ip` against active bans at explicit `(now_instant, now_unix)` clocks.
    #[must_use]
    pub fn check_at(&self, client_ip: IpAddr, now_instant: Instant, now_unix: u64) -> BanDecision {
        if self.trie.is_empty() {
            return BanDecision::Allowed;
        }
        let mut matched_ban: Option<BanDecision> = None;
        self.trie.visit_matches(client_ip, |bans| {
            for ban in bans {
                if ban.is_active(now_instant, now_unix) {
                    matched_ban = Some(BanDecision::Banned {
                        cidr: ban.cidr,
                        reason: ban.reason.clone(),
                    });
                    return false;
                }
            }
            true
        });
        matched_ban.unwrap_or(BanDecision::Allowed)
    }

    /// Lists all currently unexpired dynamic bans for `GET /v1/waf/bans`.
    #[must_use]
    pub fn active_bans(&self, now_unix: u64) -> Vec<ActiveBanInfo> {
        let now_instant = Instant::now();
        self.all_entries
            .iter()
            .filter(|b| b.is_active(now_instant, now_unix))
            .map(|b| ActiveBanInfo {
                cidr: b.cidr.to_string(),
                remaining_ttl_secs: b.expires_at_unix.map(|exp| exp.saturating_sub(now_unix)),
                reason: b.reason.clone(),
                created_by: b.created_by.clone(),
            })
            .collect()
    }
}

// ============================================================================
// ASN & Country GeoIP Lookup + Access Control
// ============================================================================

/// CIDR-to-ASN and optional ISO-3166-1 alpha-2 country mapping entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AsnRangeEntry {
    /// IPv4 or IPv6 network block.
    pub cidr: IpNet,
    /// Autonomous System Number (e.g., `13335`).
    pub asn: u32,
    /// Optional uppercase 2-letter country code (e.g., `b"US"`).
    pub country_code: Option<[u8; 2]>,
}

/// Metadata resolved for an IP address from [`AsnAcl`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AsnGeoMetadata {
    /// Autonomous System Number.
    pub asn: u32,
    /// Optional 2-letter uppercase ASCII country code.
    pub country_code: Option<[u8; 2]>,
}

impl AsnGeoMetadata {
    /// Returns the 2-letter country code as `&str` if valid UTF-8.
    #[must_use]
    pub fn country_str(&self) -> Option<&str> {
        self.country_code
            .as_ref()
            .and_then(|bytes| std::str::from_utf8(bytes).ok())
    }
}

/// Outcome of evaluating [`AsnAcl`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AsnDecision {
    /// IP is permitted (with optional resolved metadata for `$geoip_asn` / `$geoip_country_code`).
    Allow(Option<AsnGeoMetadata>),
    /// IP belongs to a blocked ASN.
    DenyAsn(u32),
    /// IP belongs to a blocked ISO country code.
    DenyCountry([u8; 2]),
}

/// Lock-free radix-trie and optional MaxMind `.mmdb` ASN & Country access controller and metadata lookup table.
#[derive(Debug, Clone, Default)]
pub struct AsnAcl {
    table: IpRadixTrie<AsnGeoMetadata>,
    denied_asns: AHashSet<u32>,
    allowed_asns: Option<AHashSet<u32>>,
    denied_countries: AHashSet<[u8; 2]>,
    allowed_countries: Option<AHashSet<[u8; 2]>>,
    mmdb_country: Option<Arc<MmdbReader>>,
    mmdb_asn: Option<Arc<MmdbReader>>,
}

impl AsnAcl {
    /// Constructs a new [`AsnAcl`] from CIDR-to-ASN mappings and deny/allow sets.
    #[must_use]
    pub fn compile(
        ranges: &[AsnRangeEntry],
        denied_asns: impl IntoIterator<Item = u32>,
        allowed_asns: Option<Vec<u32>>,
        denied_countries: impl IntoIterator<Item = [u8; 2]>,
    ) -> Self {
        let mut table = IpRadixTrie::new();
        for entry in ranges {
            let country_code = entry
                .country_code
                .map(|[a, b]| [a.to_ascii_uppercase(), b.to_ascii_uppercase()]);
            table.insert(
                entry.cidr,
                AsnGeoMetadata {
                    asn: entry.asn,
                    country_code,
                },
            );
        }
        Self {
            table,
            denied_asns: denied_asns.into_iter().collect(),
            allowed_asns: allowed_asns.map(|v| v.into_iter().collect()),
            denied_countries: denied_countries
                .into_iter()
                .map(|[a, b]| [a.to_ascii_uppercase(), b.to_ascii_uppercase()])
                .collect(),
            allowed_countries: None,
            mmdb_country: None,
            mmdb_asn: None,
        }
    }

    /// Configures an explicit country allowlist (ISO 3166-1 alpha-2 codes); any unmatched or
    /// non-listed country is denied with [`AsnDecision::DenyCountry`].
    #[must_use]
    pub fn with_allowed_countries(
        mut self,
        allowed: Option<impl IntoIterator<Item = [u8; 2]>>,
    ) -> Self {
        self.allowed_countries = allowed.map(|iter| {
            iter.into_iter()
                .map(|[a, b]| [a.to_ascii_uppercase(), b.to_ascii_uppercase()])
                .collect()
        });
        self
    }

    /// Attaches a single combined (or country/ASN) MaxMind `.mmdb` reader for lock-free lookups.
    #[must_use]
    pub fn with_mmdb(mut self, reader: Arc<MmdbReader>) -> Self {
        self.mmdb_country = Some(Arc::clone(&reader));
        if self.mmdb_asn.is_none() {
            self.mmdb_asn = Some(reader);
        }
        self
    }

    /// Attaches separate Country and ASN MaxMind `.mmdb` readers.
    #[must_use]
    pub fn with_mmdb_readers(
        mut self,
        country_db: Option<Arc<MmdbReader>>,
        asn_db: Option<Arc<MmdbReader>>,
    ) -> Self {
        self.mmdb_country = country_db;
        self.mmdb_asn = asn_db;
        self
    }

    /// Resolves rich MMDB metadata (including `country_name` and `as_org`) for `client_ip`.
    #[must_use]
    pub fn lookup_full(&self, client_ip: IpAddr) -> Option<MmdbLookupResult> {
        let mut merged = MmdbLookupResult::default();
        let mut found = false;

        if let Some(static_meta) = self.table.longest_prefix_match(client_ip).copied() {
            found = true;
            if static_meta.asn != 0 {
                merged.asn = Some(static_meta.asn);
            }
            if let Some(cc) = static_meta.country_str() {
                merged.country_iso = Some(cc.to_owned());
            }
        }

        if let Some(ref country_db) = self.mmdb_country
            && let Some(res) = country_db.lookup(client_ip)
        {
            found = true;
            if merged.country_iso.is_none() {
                merged.country_iso = res.country_iso;
            }
            if merged.country_name.is_none() {
                merged.country_name = res.country_name;
            }
            if merged.asn.is_none() {
                merged.asn = res.asn;
            }
            if merged.as_org.is_none() {
                merged.as_org = res.as_org;
            }
        }

        if let Some(ref asn_db) = self.mmdb_asn
            && let Some(res) = asn_db.lookup(client_ip)
        {
            found = true;
            if merged.asn.is_none() {
                merged.asn = res.asn;
            }
            if merged.as_org.is_none() {
                merged.as_org = res.as_org;
            }
            if merged.country_iso.is_none() {
                merged.country_iso = res.country_iso;
            }
            if merged.country_name.is_none() {
                merged.country_name = res.country_name;
            }
        }

        found.then_some(merged)
    }

    /// Resolves `(asn, country_code)` for `client_ip` using longest-prefix match and attached `.mmdb` readers.
    #[must_use]
    pub fn lookup(&self, client_ip: IpAddr) -> Option<AsnGeoMetadata> {
        let (has_any, asn_opt, cc_opt) = self.resolve_geo_parts(client_ip);
        if !has_any {
            return None;
        }
        Some(AsnGeoMetadata {
            asn: asn_opt.unwrap_or(0),
            country_code: cc_opt,
        })
    }

    fn resolve_geo_parts(&self, client_ip: IpAddr) -> (bool, Option<u32>, Option<[u8; 2]>) {
        let mut has_any = false;
        let mut asn_opt: Option<u32> = None;
        let mut cc_opt: Option<[u8; 2]> = None;

        if !self.table.is_empty()
            && let Some(m) = self.table.longest_prefix_match(client_ip).copied()
        {
            has_any = true;
            asn_opt = Some(m.asn);
            cc_opt = m.country_code;
        }

        if (asn_opt.is_none() || cc_opt.is_none())
            && let Some(ref country_db) = self.mmdb_country
            && let Some(res) = country_db.lookup(client_ip)
        {
            has_any = true;
            if cc_opt.is_none() {
                cc_opt = res.country_iso.as_deref().and_then(parse_iso2_code);
            }
            if asn_opt.is_none() {
                asn_opt = res.asn;
            }
        }

        if (asn_opt.is_none() || cc_opt.is_none())
            && let Some(ref asn_db) = self.mmdb_asn
            && let Some(res) = asn_db.lookup(client_ip)
        {
            has_any = true;
            if asn_opt.is_none() {
                asn_opt = res.asn;
            }
            if cc_opt.is_none() {
                cc_opt = res.country_iso.as_deref().and_then(parse_iso2_code);
            }
        }

        (has_any, asn_opt, cc_opt)
    }

    /// Evaluates ASN and country blocking policies for `client_ip`.
    #[must_use]
    pub fn check(&self, client_ip: IpAddr) -> AsnDecision {
        let (has_any, asn_opt, cc_opt) = self.resolve_geo_parts(client_ip);

        if let Some(asn) = asn_opt {
            if self.denied_asns.contains(&asn) {
                return AsnDecision::DenyAsn(asn);
            }
            if let Some(allowed) = &self.allowed_asns
                && !allowed.contains(&asn)
            {
                return AsnDecision::DenyAsn(asn);
            }
        } else if self.allowed_asns.is_some() {
            // Strict allowlist active and IP did not resolve to any allowed ASN.
            return AsnDecision::DenyAsn(0);
        }

        if let Some(cc) = cc_opt {
            if self.denied_countries.contains(&cc) {
                return AsnDecision::DenyCountry(cc);
            }
            if let Some(allowed) = &self.allowed_countries
                && !allowed.contains(&cc)
            {
                return AsnDecision::DenyCountry(cc);
            }
        } else if self.allowed_countries.is_some() {
            return AsnDecision::DenyCountry(*b"??");
        }

        let meta = has_any.then_some(AsnGeoMetadata {
            asn: asn_opt.unwrap_or(0),
            country_code: cc_opt,
        });
        AsnDecision::Allow(meta)
    }
}

#[inline]
fn parse_iso2_code(code: &str) -> Option<[u8; 2]> {
    let bytes = code.trim().as_bytes();
    if bytes.len() == 2
        && let (Some(&a), Some(&b)) = (bytes.first(), bytes.get(1))
        && a.is_ascii_alphabetic()
        && b.is_ascii_alphabetic()
    {
        return Some([a.to_ascii_uppercase(), b.to_ascii_uppercase()]);
    }
    None
}

/// Returns current Unix timestamp in seconds, saturating to `0` if system clock precedes 1970.
#[must_use]
pub fn current_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}
