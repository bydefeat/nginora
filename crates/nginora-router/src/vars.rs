//! Lazy memoized Nginx/Nginora variable engine (`VarTables`, `LazyVarBag`, `VarEngine`).
//!
//! - Immutable compiled lookup tables (`map`, `geo`, `split_clients`) live inside `RuntimeSnapshot`.
//! - Per-request `LazyVarBag` allocates zero heap memory until a dynamic variable, capture, or
//!   `map`/`geo`/`split_clients` variable is actually accessed.
//! - `map`, `geo`, and `split_clients` evaluate lazily on first read and memoize the result for
//!   the rest of the request, with cycle protection.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use ahash::AHashMap;
use bytes::{BufMut, BytesMut};
use nginora_config::{GeoConfig, MapConfig, SplitClientsConfig};
use regex::{Regex, RegexBuilder, RegexSet};
use smallvec::SmallVec;

use crate::RouterError;
use crate::template::{TemplateString, VarId, VarRef};

/// Maximum recursion depth when resolving nested `map`/`geo`/`split_clients` variables.
const MAX_VAR_EVAL_DEPTH: u8 = 8;

/// Immutable compiled `map`, `geo`, and `split_clients` lookup tables.
#[derive(Debug, Clone, Default)]
pub struct VarTables {
    maps: Box<[CompiledMap]>,
    geos: Box<[CompiledGeo]>,
    split_clients: Box<[CompiledSplitClients]>,
    index: AHashMap<Box<str>, LazyTableRef>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LazyTableRef {
    Map(usize),
    Geo(usize),
    SplitClients(usize),
}

impl VarTables {
    /// Compiles all `map`, `geo`, and `split_clients` definitions from `http {}`.
    pub fn compile(
        maps: &[MapConfig],
        geos: &[GeoConfig],
        split_clients: &[SplitClientsConfig],
    ) -> Result<Self, RouterError> {
        let mut compiled_maps = Vec::with_capacity(maps.len());
        let mut compiled_geos = Vec::with_capacity(geos.len());
        let mut compiled_splits = Vec::with_capacity(split_clients.len());
        let mut index = AHashMap::with_capacity(maps.len() + geos.len() + split_clients.len());

        for map_cfg in maps {
            let compiled = CompiledMap::compile(map_cfg)?;
            let slot = compiled_maps.len();
            let target = strip_dollar(&map_cfg.target);
            index.insert(target.into(), LazyTableRef::Map(slot));
            compiled_maps.push(compiled);
        }

        for geo_cfg in geos {
            let compiled = CompiledGeo::compile(geo_cfg)?;
            let slot = compiled_geos.len();
            let target = strip_dollar(&geo_cfg.target);
            index.insert(target.into(), LazyTableRef::Geo(slot));
            compiled_geos.push(compiled);
        }

        for split_cfg in split_clients {
            let compiled = CompiledSplitClients::compile(split_cfg)?;
            let slot = compiled_splits.len();
            let target = strip_dollar(&split_cfg.target);
            index.insert(target.into(), LazyTableRef::SplitClients(slot));
            compiled_splits.push(compiled);
        }

        Ok(Self {
            maps: compiled_maps.into_boxed_slice(),
            geos: compiled_geos.into_boxed_slice(),
            split_clients: compiled_splits.into_boxed_slice(),
            index,
        })
    }

    /// Returns `true` if `var_name` (without leading `$`) is backed by a `map`, `geo`, or `split_clients`.
    #[must_use]
    pub fn has_lazy_var(&self, var_name: &str) -> bool {
        self.index.contains_key(var_name)
    }
}

fn strip_dollar(name: &str) -> &str {
    name.strip_prefix('$').unwrap_or(name)
}

// ============================================================================
// Compiled `map` Block
// ============================================================================

#[derive(Debug, Clone)]
struct CompiledMapRegex {
    regex: Regex,
    value: TemplateString,
    has_captures: bool,
}

#[derive(Debug, Clone)]
struct CompiledMap {
    source: TemplateString,
    default_value: TemplateString,
    hostnames: bool,
    exact: AHashMap<Box<str>, TemplateString>,
    /// Leading wildcards (`*.example.com`) stored by lowercase suffix (e.g. `".example.com"`),
    /// sorted longest-first so first match is longest wildcard.
    leading_wildcards: Box<[(Box<str>, TemplateString)]>,
    /// Trailing wildcards (`www.example.*`) stored by lowercase prefix (e.g. `"www.example."`),
    /// sorted longest-first.
    trailing_wildcards: Box<[(Box<str>, TemplateString)]>,
    regex_set: Option<RegexSet>,
    regex_entries: Box<[CompiledMapRegex]>,
}

impl CompiledMap {
    fn compile(cfg: &MapConfig) -> Result<Self, RouterError> {
        let source = TemplateString::compile(&cfg.source);
        let default_value = cfg
            .default_value
            .as_deref()
            .map(TemplateString::compile)
            .unwrap_or_else(|| TemplateString::literal(""));

        let mut exact: AHashMap<Box<str>, TemplateString> = AHashMap::new();
        let mut leading: Vec<(Box<str>, TemplateString)> = Vec::new();
        let mut trailing: Vec<(Box<str>, TemplateString)> = Vec::new();
        let mut regex_patterns: Vec<String> = Vec::new();
        let mut regex_entries: Vec<CompiledMapRegex> = Vec::new();

        for (raw_pat, raw_val) in &cfg.entries {
            let val = TemplateString::compile(raw_val);

            if let Some(pat) = raw_pat.strip_prefix("~*") {
                let re = RegexBuilder::new(pat)
                    .case_insensitive(true)
                    .build()
                    .map_err(|err| RouterError::InvalidRegex {
                        pattern: raw_pat.clone(),
                        reason: err.to_string(),
                    })?;
                let has_captures = re.captures_len() > 1;
                regex_patterns.push(format!("(?i:{pat})"));
                regex_entries.push(CompiledMapRegex {
                    regex: re,
                    value: val,
                    has_captures,
                });
            } else if let Some(pat) = raw_pat.strip_prefix('~') {
                let re = Regex::new(pat).map_err(|err| RouterError::InvalidRegex {
                    pattern: raw_pat.clone(),
                    reason: err.to_string(),
                })?;
                let has_captures = re.captures_len() > 1;
                regex_patterns.push(pat.to_owned());
                regex_entries.push(CompiledMapRegex {
                    regex: re,
                    value: val,
                    has_captures,
                });
            } else if cfg.hostnames {
                let lower = raw_pat.to_ascii_lowercase();
                if let Some(suffix) = lower.strip_prefix("*.") {
                    leading.push((format!(".{suffix}").into_boxed_str(), val));
                } else if let Some(domain) = lower.strip_prefix('.') {
                    exact.insert(domain.into(), val.clone());
                    leading.push((format!(".{domain}").into_boxed_str(), val));
                } else if let Some(prefix) = lower.strip_suffix(".*") {
                    trailing.push((format!("{prefix}.").into_boxed_str(), val));
                } else {
                    exact.insert(lower.into_boxed_str(), val);
                }
            } else {
                // Nginx `map` exact strings are case-insensitive unless matched via regex,
                // wait: in Nginx `map`, string keys are case-insensitive (`volatile` notwithstanding).
                // Wait: exact match checks lowercase in Nginx `map`! Let's store lowercase for lookup.
                exact.insert(raw_pat.to_ascii_lowercase().into_boxed_str(), val);
            }
        }

        // Longest wildcard first for deterministic Nginx precedence.
        leading.sort_by_key(|a| std::cmp::Reverse(a.0.len()));
        trailing.sort_by_key(|a| std::cmp::Reverse(a.0.len()));

        let regex_set = if regex_patterns.is_empty() {
            None
        } else {
            Some(
                RegexSet::new(&regex_patterns).map_err(|err| RouterError::InvalidRegex {
                    pattern: format!("map {}", cfg.target),
                    reason: err.to_string(),
                })?,
            )
        };

        Ok(Self {
            source,
            default_value,
            hostnames: cfg.hostnames,
            exact,
            leading_wildcards: leading.into_boxed_slice(),
            trailing_wildcards: trailing.into_boxed_slice(),
            regex_set,
            regex_entries: regex_entries.into_boxed_slice(),
        })
    }

    fn lookup<'a>(&'a self, input: &str) -> (&'a TemplateString, Option<SmallVec<[Box<str>; 4]>>) {
        let lower = input.to_ascii_lowercase();
        let key = if self.hostnames {
            lower.strip_suffix('.').unwrap_or(&lower)
        } else {
            lower.as_str()
        };

        if let Some(val) = self.exact.get(key) {
            return (val, None);
        }

        if self.hostnames {
            for (suffix, val) in &self.leading_wildcards {
                if key.ends_with(suffix.as_ref()) && key.len() > suffix.len() {
                    return (val, None);
                }
            }
            for (prefix, val) in &self.trailing_wildcards {
                if key.starts_with(prefix.as_ref()) && key.len() > prefix.len() {
                    return (val, None);
                }
            }
        }

        if let Some(ref set) = self.regex_set {
            if let Some(idx) = set.matches(input).iter().next() {
                if let Some(entry) = self.regex_entries.get(idx) {
                    if entry.has_captures && entry.value.has_variables() {
                        if let Some(caps) = entry.regex.captures(input) {
                            let mut extracted = SmallVec::new();
                            for group in 1..caps.len() {
                                let text = caps.get(group).map_or("", |m| m.as_str());
                                extracted.push(text.into());
                            }
                            return (&entry.value, Some(extracted));
                        }
                    }
                    return (&entry.value, None);
                }
            }
        }

        (&self.default_value, None)
    }
}

// ============================================================================
// Compiled `geo` Block (IPv4/IPv6 CIDR Longest-Prefix Match)
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Ipv4Cidr {
    network: u32,
    mask: u32,
    prefix_len: u8,
}

impl Ipv4Cidr {
    fn contains(self, addr: Ipv4Addr) -> bool {
        (u32::from(addr) & self.mask) == self.network
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Ipv6Cidr {
    network: u128,
    mask: u128,
    prefix_len: u8,
}

impl Ipv6Cidr {
    fn contains(self, addr: Ipv6Addr) -> bool {
        (u128::from(addr) & self.mask) == self.network
    }
}

#[derive(Debug, Clone)]
struct CompiledGeo {
    source: Option<TemplateString>,
    default_value: Box<str>,
    /// Sorted by descending `prefix_len` so first match is the most specific CIDR!
    v4_entries: Box<[(Ipv4Cidr, Box<str>)]>,
    /// Sorted by descending `prefix_len` so first match is the most specific CIDR!
    v6_entries: Box<[(Ipv6Cidr, Box<str>)]>,
}

impl CompiledGeo {
    fn compile(cfg: &GeoConfig) -> Result<Self, RouterError> {
        let source = cfg.source.as_deref().map(TemplateString::compile);
        let default_value: Box<str> = cfg.default_value.as_deref().unwrap_or("").into();

        let mut v4_entries = Vec::new();
        let mut v6_entries = Vec::new();

        for (cidr_str, val) in &cfg.entries {
            match parse_cidr(cidr_str)? {
                ParsedCidr::V4(c) => v4_entries.push((c, val.as_str().into())),
                ParsedCidr::V6(c) => v6_entries.push((c, val.as_str().into())),
            }
        }

        v4_entries.sort_by_key(|a| std::cmp::Reverse(a.0.prefix_len));
        v6_entries.sort_by_key(|a| std::cmp::Reverse(a.0.prefix_len));

        Ok(Self {
            source,
            default_value,
            v4_entries: v4_entries.into_boxed_slice(),
            v6_entries: v6_entries.into_boxed_slice(),
        })
    }

    fn lookup(&self, ip_str: &str) -> &str {
        let Ok(ip) = ip_str.trim().parse::<IpAddr>() else {
            return &self.default_value;
        };
        match ip {
            IpAddr::V4(v4) => {
                for (cidr, val) in &self.v4_entries {
                    if cidr.contains(v4) {
                        return val;
                    }
                }
            }
            IpAddr::V6(v6) => {
                for (cidr, val) in &self.v6_entries {
                    if cidr.contains(v6) {
                        return val;
                    }
                }
            }
        }
        &self.default_value
    }
}

enum ParsedCidr {
    V4(Ipv4Cidr),
    V6(Ipv6Cidr),
}

fn parse_cidr(raw: &str) -> Result<ParsedCidr, RouterError> {
    let trimmed = raw.trim();
    if let Some((ip_part, prefix_part)) = trimmed.split_once('/') {
        let ip: IpAddr = ip_part.parse().map_err(|_| RouterError::InvalidCidr {
            cidr: raw.to_owned(),
        })?;
        let prefix_len: u8 = prefix_part.parse().map_err(|_| RouterError::InvalidCidr {
            cidr: raw.to_owned(),
        })?;
        match ip {
            IpAddr::V4(v4) => {
                if prefix_len > 32 {
                    return Err(RouterError::InvalidCidr {
                        cidr: raw.to_owned(),
                    });
                }
                let mask = if prefix_len == 0 {
                    0u32
                } else {
                    !0u32 << (32 - prefix_len)
                };
                Ok(ParsedCidr::V4(Ipv4Cidr {
                    network: u32::from(v4) & mask,
                    mask,
                    prefix_len,
                }))
            }
            IpAddr::V6(v6) => {
                if prefix_len > 128 {
                    return Err(RouterError::InvalidCidr {
                        cidr: raw.to_owned(),
                    });
                }
                let mask = if prefix_len == 0 {
                    0u128
                } else {
                    !0u128 << (128 - prefix_len)
                };
                Ok(ParsedCidr::V6(Ipv6Cidr {
                    network: u128::from(v6) & mask,
                    mask,
                    prefix_len,
                }))
            }
        }
    } else {
        let ip: IpAddr = trimmed.parse().map_err(|_| RouterError::InvalidCidr {
            cidr: raw.to_owned(),
        })?;
        match ip {
            IpAddr::V4(v4) => Ok(ParsedCidr::V4(Ipv4Cidr {
                network: u32::from(v4),
                mask: !0u32,
                prefix_len: 32,
            })),
            IpAddr::V6(v6) => Ok(ParsedCidr::V6(Ipv6Cidr {
                network: u128::from(v6),
                mask: !0u128,
                prefix_len: 128,
            })),
        }
    }
}

// ============================================================================
// Compiled `split_clients` Block (Deterministic MurmurHash3_x86_32)
// ============================================================================

#[derive(Debug, Clone)]
struct CompiledSplitClients {
    key: TemplateString,
    /// Flat sorted bucket boundaries `(upper_bound_inclusive, value)`.
    buckets: Box<[(u32, Box<str>)]>,
}

impl CompiledSplitClients {
    fn compile(cfg: &SplitClientsConfig) -> Result<Self, RouterError> {
        let key = TemplateString::compile(&cfg.key);
        let mut buckets: Vec<(u32, Box<str>)> = Vec::with_capacity(cfg.buckets.len());
        let mut cumulative_pct = 0.0f64;

        for (pct_opt, value) in &cfg.buckets {
            match pct_opt {
                Some(pct) => {
                    if !pct.is_finite() || *pct < 0.0 {
                        return Err(RouterError::InvalidSplitClients {
                            target: cfg.target.clone(),
                            reason: format!("invalid percentage {pct}"),
                        });
                    }
                    cumulative_pct += *pct;
                    if cumulative_pct > 100.000_001 {
                        return Err(RouterError::InvalidSplitClients {
                            target: cfg.target.clone(),
                            reason: format!("cumulative percentage {cumulative_pct}% exceeds 100%"),
                        });
                    }
                    let clamped = cumulative_pct.clamp(0.0, 100.0);
                    let bound = if clamped >= 100.0 {
                        u32::MAX
                    } else {
                        ((clamped / 100.0) * f64::from(u32::MAX)).round() as u32
                    };
                    buckets.push((bound, value.as_str().into()));
                }
                None => {
                    // `*` remainder bucket covers up to `u32::MAX`.
                    buckets.push((u32::MAX, value.as_str().into()));
                }
            }
        }

        Ok(Self {
            key,
            buckets: buckets.into_boxed_slice(),
        })
    }

    fn lookup(&self, key_bytes: &[u8]) -> &str {
        let hash = murmur3_x86_32(key_bytes, 0);
        for (upper, val) in &self.buckets {
            if hash <= *upper {
                return val;
            }
        }
        ""
    }
}

/// Pure-Rust deterministic MurmurHash3_x86_32 (`#![forbid(unsafe_code)]`, zero allocations).
#[must_use]
pub fn murmur3_x86_32(data: &[u8], seed: u32) -> u32 {
    const C1: u32 = 0xcc9e_2d51;
    const C2: u32 = 0x1b87_3593;

    let mut h1 = seed;
    let mut chunks = data.chunks_exact(4);
    for chunk in &mut chunks {
        if let [b0, b1, b2, b3] = *chunk {
            let mut k1 = u32::from_le_bytes([b0, b1, b2, b3]);
            k1 = k1.wrapping_mul(C1);
            k1 = k1.rotate_left(15);
            k1 = k1.wrapping_mul(C2);

            h1 ^= k1;
            h1 = h1.rotate_left(13);
            h1 = h1.wrapping_mul(5).wrapping_add(0xe654_6b64);
        }
    }

    let rem = chunks.remainder();
    let mut k1 = 0u32;
    if let Some(&b2) = rem.get(2) {
        k1 ^= u32::from(b2) << 16;
    }
    if let Some(&b1) = rem.get(1) {
        k1 ^= u32::from(b1) << 8;
    }
    if let Some(&b0) = rem.first() {
        k1 ^= u32::from(b0);
        k1 = k1.wrapping_mul(C1);
        k1 = k1.rotate_left(15);
        k1 = k1.wrapping_mul(C2);
        h1 ^= k1;
    }

    h1 ^= data.len() as u32;
    h1 ^= h1 >> 16;
    h1 = h1.wrapping_mul(0x85eb_ca6b);
    h1 ^= h1 >> 13;
    h1 = h1.wrapping_mul(0xc2b2_ae35);
    h1 ^= h1 >> 16;
    h1
}

// ============================================================================
// Request Context, Lazy Per-Request Bag, and `VarEngine`
// ============================================================================

/// Read-only view of request/connection/upstream/response metadata used by [`VarEngine`].
///
/// Designed to be populated cheaply from Pingora's `Session` and `NginoraCtx`.
#[derive(Debug, Default)]
pub struct RequestVarContext<'a> {
    /// `$request_method` (e.g. `"GET"`).
    pub method: &'a str,
    /// `$scheme` (`"http"` or `"https"`).
    pub scheme: &'a str,
    /// Normalized `$host` (lowercase, port stripped).
    pub host: &'a str,
    /// Raw `Host` header (`$http_host`).
    pub http_host: &'a str,
    /// Normalized `$uri` (may be updated by `rewrite`).
    pub uri: &'a str,
    /// Untouched raw `$request_uri` (path + `?query`).
    pub request_uri: &'a str,
    /// Raw query string (`$args` / `$query_string`, without `?`).
    pub args: &'a str,
    /// `$server_protocol` (e.g. `"HTTP/1.1"`, `"HTTP/2.0"`).
    pub server_protocol: &'a str,
    /// `$remote_addr` (after `set_real_ip_from` resolution).
    pub remote_addr: &'a str,
    /// `$remote_port`.
    pub remote_port: &'a str,
    /// `$realip_remote_addr` (original peer IP before `real_ip` replacement).
    pub realip_remote_addr: &'a str,
    /// `$server_addr`.
    pub server_addr: &'a str,
    /// `$server_port`.
    pub server_port: &'a str,
    /// Matched `$server_name`.
    pub server_name: &'a str,
    /// `$request_id`.
    pub request_id: &'a str,
    /// `$content_type`.
    pub content_type: &'a str,
    /// `$content_length`.
    pub content_length: &'a str,
    /// `$remote_user`.
    pub remote_user: &'a str,
    /// `$proxy_protocol_addr`.
    pub proxy_protocol_addr: &'a str,
    /// `$proxy_protocol_port`.
    pub proxy_protocol_port: &'a str,
    /// `$geoip_country_code`.
    pub geoip_country_code: &'a str,
    /// `$geoip_asn`.
    pub geoip_asn: &'a str,
    /// `$ssl_protocol`.
    pub ssl_protocol: &'a str,
    /// `$ssl_cipher`.
    pub ssl_cipher: &'a str,
    /// `$ssl_server_name`.
    pub ssl_server_name: &'a str,
    /// `$ssl_session_reused`.
    pub ssl_session_reused: &'a str,
    /// `$ssl_client_verify`.
    pub ssl_client_verify: &'a str,
    /// `$ssl_client_s_dn`.
    pub ssl_client_s_dn: &'a str,
    /// `$ssl_client_i_dn`.
    pub ssl_client_i_dn: &'a str,
    /// `$ssl_client_serial`.
    pub ssl_client_serial: &'a str,
    /// `$upstream_addr`.
    pub upstream_addr: &'a str,
    /// `$upstream_status`.
    pub upstream_status: &'a str,
    /// `$upstream_response_time`.
    pub upstream_response_time: &'a str,
    /// `$upstream_connect_time`.
    pub upstream_connect_time: &'a str,
    /// `$upstream_header_time`.
    pub upstream_header_time: &'a str,
    /// `$upstream_cache_status`.
    pub upstream_cache_status: &'a str,
    /// `$status`.
    pub status: &'a str,
    /// `$body_bytes_sent`.
    pub body_bytes_sent: &'a str,
    /// `$bytes_sent`.
    pub bytes_sent: &'a str,
    /// `$request_length`.
    pub request_length: &'a str,
    /// `$request_time`.
    pub request_time: &'a str,
    /// `$time_local`.
    pub time_local: &'a str,
    /// `$time_iso8601`.
    pub time_iso8601: &'a str,
    /// `$document_root`.
    pub document_root: &'a str,
    /// `$realpath_root`.
    pub realpath_root: &'a str,
    /// `$fastcgi_script_name`.
    pub fastcgi_script_name: &'a str,
    /// `$fastcgi_path_info`.
    pub fastcgi_path_info: &'a str,
    /// `$nginora_waf_action`.
    pub waf_action: &'a str,
    /// `$nginora_waf_score`.
    pub waf_score: &'a str,
    /// Request headers (lowercase name -> value) for `$http_*` and `$cookie_*`.
    pub request_headers: &'a [(String, String)],
    /// Sent response headers (lowercase name -> value) for `$sent_http_*`.
    pub sent_headers: &'a [(String, String)],
    /// Upstream response headers (lowercase name -> value) for `$upstream_http_*`.
    pub upstream_headers: &'a [(String, String)],
}

impl<'a> RequestVarContext<'a> {
    /// Looks up a request header case-insensitively.
    #[must_use]
    pub fn get_request_header(&self, lower_name: &str) -> Option<&'a str> {
        self.request_headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(lower_name))
            .map(|(_, v)| v.as_str())
    }

    /// Looks up a sent response header case-insensitively.
    #[must_use]
    pub fn get_sent_header(&self, lower_name: &str) -> Option<&'a str> {
        self.sent_headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(lower_name))
            .map(|(_, v)| v.as_str())
    }

    /// Looks up an upstream response header case-insensitively.
    #[must_use]
    pub fn get_upstream_header(&self, lower_name: &str) -> Option<&'a str> {
        self.upstream_headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(lower_name))
            .map(|(_, v)| v.as_str())
    }

    /// Extracts `$arg_<name>` from `self.args` without allocating.
    #[must_use]
    pub fn get_arg(&self, name: &str) -> Option<&'a str> {
        if self.args.is_empty() || name.is_empty() {
            return None;
        }
        for pair in self.args.split('&') {
            if let Some((k, v)) = pair.split_once('=') {
                if k == name {
                    return Some(v);
                }
            } else if pair == name {
                return Some("");
            }
        }
        None
    }

    /// Extracts `$cookie_<name>` from the `Cookie` request header without allocating.
    #[must_use]
    pub fn get_cookie(&self, name: &str) -> Option<&'a str> {
        let cookie_hdr = self.get_request_header("cookie")?;
        for pair in cookie_hdr.split(';') {
            let trimmed = pair.trim();
            if let Some((k, v)) = trimmed.split_once('=') {
                if k.trim() == name {
                    return Some(v.trim());
                }
            }
        }
        None
    }
}

/// Per-request mutable variable state (zero heap allocation until first dynamic variable use).
#[derive(Debug, Clone, Default)]
pub struct LazyVarBag {
    /// Explicit `set $var value;` assignments (take priority over lazy tables).
    set_vars: AHashMap<Box<str>, Box<str>>,
    /// Memoized results of `map` / `geo` / `split_clients` evaluations.
    memo: AHashMap<Box<str>, Box<str>>,
    /// Numbered regex captures (`$1`..`$9`).
    captures: SmallVec<[Box<str>; 4]>,
    /// Named regex captures (`(?<name>...)`).
    named_captures: AHashMap<Box<str>, Box<str>>,
    /// `matchit` route parameters (`$route_param_<name>`).
    route_params: SmallVec<[(Box<str>, Box<str>); 4]>,
    /// Optional overridden `$uri` after `rewrite` execution.
    uri_override: Option<String>,
    /// Optional overridden `$args` after `rewrite` execution.
    args_override: Option<String>,
    /// Diagnostic counter tracking how many lazy table evaluations were actually performed.
    lazy_eval_count: u32,
}

impl LazyVarBag {
    /// Creates an empty [`LazyVarBag`] with zero heap allocations.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Stores a `set $name value;` variable assignment.
    pub fn set_var(&mut self, name: &str, value: impl Into<Box<str>>) {
        let key = strip_dollar(name);
        self.set_vars.insert(key.into(), value.into());
    }

    /// Replaces numbered captures (`$1`..`$9`).
    pub fn set_captures(&mut self, captures: SmallVec<[Box<str>; 4]>) {
        self.captures = captures;
    }

    /// Stores a named regex capture.
    pub fn set_named_capture(&mut self, name: &str, value: impl Into<Box<str>>) {
        self.named_captures.insert(name.into(), value.into());
    }

    /// Stores `matchit` route parameters (`$route_param_<name>`).
    pub fn set_route_params(&mut self, params: SmallVec<[(Box<str>, Box<str>); 4]>) {
        self.route_params = params;
    }

    /// Sets the rewritten `$uri` for the remainder of the request.
    pub fn set_uri(&mut self, uri: String) {
        self.uri_override = Some(uri);
    }

    /// Sets the rewritten `$args` for the remainder of the request.
    pub fn set_args(&mut self, args: String) {
        self.args_override = Some(args);
    }

    /// Returns the overridden `$uri`, if rewritten.
    #[must_use]
    pub fn uri_override(&self) -> Option<&str> {
        self.uri_override.as_deref()
    }

    /// Returns the overridden `$args`, if rewritten.
    #[must_use]
    pub fn args_override(&self) -> Option<&str> {
        self.args_override.as_deref()
    }

    /// Returns how many times a `map`/`geo`/`split_clients` table was evaluated (for memoization tests).
    #[must_use]
    pub const fn lazy_eval_count(&self) -> u32 {
        self.lazy_eval_count
    }

    /// Clears memoized lazy evaluations (e.g. if a rewrite changed `$uri` or `set` changed a source var).
    pub fn invalidate_memo(&mut self) {
        self.memo.clear();
    }
}

/// Lazy memoized variable resolver combining compiled [`VarTables`], [`RequestVarContext`],
/// and per-request [`LazyVarBag`].
pub struct VarEngine<'a> {
    tables: &'a VarTables,
    ctx: &'a RequestVarContext<'a>,
    bag: &'a mut LazyVarBag,
}

impl<'a> VarEngine<'a> {
    /// Creates a new [`VarEngine`] bound to the active snapshot's tables and current request state.
    pub fn new(
        tables: &'a VarTables,
        ctx: &'a RequestVarContext<'a>,
        bag: &'a mut LazyVarBag,
    ) -> Self {
        Self { tables, ctx, bag }
    }

    /// Returns a reference to the underlying per-request [`LazyVarBag`].
    #[must_use]
    pub fn bag(&self) -> &LazyVarBag {
        self.bag
    }

    /// Returns a mutable reference to the underlying per-request [`LazyVarBag`].
    pub fn bag_mut(&mut self) -> &mut LazyVarBag {
        self.bag
    }

    /// Returns the active `$uri` (reflecting any `rewrite` override).
    #[must_use]
    pub fn current_uri(&self) -> &str {
        self.bag.uri_override.as_deref().unwrap_or(self.ctx.uri)
    }

    /// Returns the active `$args` (reflecting any `rewrite` override).
    #[must_use]
    pub fn current_args(&self) -> &str {
        self.bag.args_override.as_deref().unwrap_or(self.ctx.args)
    }

    /// Evaluates a [`VarRef`] and appends its bytes into `out`.
    pub fn resolve_into(&mut self, var: &VarRef, out: &mut BytesMut) {
        self.resolve_into_depth(var, out, 0);
    }

    /// Evaluates a variable name (`"$host"` or `"host"`) into a `String`.
    #[must_use]
    pub fn get(&mut self, name: &str) -> String {
        let var = VarRef::parse(name);
        let mut buf = BytesMut::with_capacity(32);
        self.resolve_into(&var, &mut buf);
        String::from_utf8_lossy(&buf).into_owned()
    }

    /// Renders a [`TemplateString`] into `out`.
    pub fn render_into(&mut self, template: &TemplateString, out: &mut BytesMut) {
        self.render_into_depth(template, out, 0);
    }

    /// Renders a [`TemplateString`] into a `String`.
    #[must_use]
    pub fn render_string(&mut self, template: &TemplateString) -> String {
        if let Some(s) = template.as_static() {
            return s.to_owned();
        }
        let mut buf = BytesMut::with_capacity(64);
        self.render_into(template, &mut buf);
        String::from_utf8_lossy(&buf).into_owned()
    }

    fn render_into_depth(&mut self, template: &TemplateString, out: &mut BytesMut, depth: u8) {
        for part in template.parts() {
            match part {
                crate::template::TemplatePart::Literal(s) => out.put_slice(s.as_bytes()),
                crate::template::TemplatePart::Var(var) => self.resolve_into_depth(var, out, depth),
            }
        }
    }

    fn resolve_into_depth(&mut self, var: &VarRef, out: &mut BytesMut, depth: u8) {
        if depth >= MAX_VAR_EVAL_DEPTH {
            return;
        }
        match var {
            VarRef::Builtin(id) => self.resolve_builtin(*id, out),
            VarRef::HttpHeader(name) => {
                if let Some(val) = self.ctx.get_request_header(name) {
                    out.put_slice(val.as_bytes());
                }
            }
            VarRef::SentHttpHeader(name) => {
                if let Some(val) = self.ctx.get_sent_header(name) {
                    out.put_slice(val.as_bytes());
                }
            }
            VarRef::UpstreamHttpHeader(name) => {
                if let Some(val) = self.ctx.get_upstream_header(name) {
                    out.put_slice(val.as_bytes());
                }
            }
            VarRef::Arg(name) => {
                let args = self.current_args();
                if let Some(val) = find_query_arg(args, name) {
                    out.put_slice(val.as_bytes());
                }
            }
            VarRef::Cookie(name) => {
                if let Some(val) = self.ctx.get_cookie(name) {
                    out.put_slice(val.as_bytes());
                }
            }
            VarRef::Capture(n) => {
                let idx = usize::from(n.saturating_sub(1));
                if let Some(val) = self.bag.captures.get(idx) {
                    out.put_slice(val.as_bytes());
                }
            }
            VarRef::RouteParam(name) => {
                if let Some((_, val)) = self
                    .bag
                    .route_params
                    .iter()
                    .find(|(k, _)| k.as_ref() == name.as_ref())
                {
                    out.put_slice(val.as_bytes());
                }
            }
            VarRef::Custom(name) => {
                self.resolve_custom(name, out, depth);
            }
        }
    }

    fn resolve_builtin(&self, id: VarId, out: &mut BytesMut) {
        match id {
            VarId::Request => {
                out.put_slice(self.ctx.method.as_bytes());
                out.put_u8(b' ');
                out.put_slice(self.ctx.request_uri.as_bytes());
                out.put_u8(b' ');
                out.put_slice(self.ctx.server_protocol.as_bytes());
            }
            VarId::RequestMethod => out.put_slice(self.ctx.method.as_bytes()),
            VarId::Scheme => out.put_slice(self.ctx.scheme.as_bytes()),
            VarId::Host => out.put_slice(self.ctx.host.as_bytes()),
            VarId::HttpHost => out.put_slice(self.ctx.http_host.as_bytes()),
            VarId::Uri => out.put_slice(self.current_uri().as_bytes()),
            VarId::RequestUri => out.put_slice(self.ctx.request_uri.as_bytes()),
            VarId::Args | VarId::QueryString => out.put_slice(self.current_args().as_bytes()),
            VarId::IsArgs => {
                if !self.current_args().is_empty() {
                    out.put_u8(b'?');
                }
            }
            VarId::ServerProtocol => out.put_slice(self.ctx.server_protocol.as_bytes()),
            VarId::ContentType => out.put_slice(self.ctx.content_type.as_bytes()),
            VarId::ContentLength => out.put_slice(self.ctx.content_length.as_bytes()),
            VarId::RequestLength => out.put_slice(self.ctx.request_length.as_bytes()),
            VarId::RequestTime => out.put_slice(self.ctx.request_time.as_bytes()),
            VarId::TimeLocal => out.put_slice(self.ctx.time_local.as_bytes()),
            VarId::TimeIso8601 => out.put_slice(self.ctx.time_iso8601.as_bytes()),
            VarId::RemoteUser => out.put_slice(self.ctx.remote_user.as_bytes()),
            VarId::RequestId => out.put_slice(self.ctx.request_id.as_bytes()),
            VarId::RemoteAddr => out.put_slice(self.ctx.remote_addr.as_bytes()),
            VarId::BinaryRemoteAddr => {
                if let Ok(ip) = self.ctx.remote_addr.parse::<IpAddr>() {
                    match ip {
                        IpAddr::V4(v4) => out.put_slice(&v4.octets()),
                        IpAddr::V6(v6) => out.put_slice(&v6.octets()),
                    }
                } else {
                    out.put_slice(self.ctx.remote_addr.as_bytes());
                }
            }
            VarId::RemotePort => out.put_slice(self.ctx.remote_port.as_bytes()),
            VarId::RealipRemoteAddr => out.put_slice(self.ctx.realip_remote_addr.as_bytes()),
            VarId::ServerAddr => out.put_slice(self.ctx.server_addr.as_bytes()),
            VarId::ServerPort => out.put_slice(self.ctx.server_port.as_bytes()),
            VarId::ServerName => out.put_slice(self.ctx.server_name.as_bytes()),
            VarId::ProxyAddXForwardedFor => {
                if let Some(existing) = self.ctx.get_request_header("x-forwarded-for") {
                    if !existing.is_empty() {
                        out.put_slice(existing.as_bytes());
                        out.put_slice(b", ");
                    }
                }
                out.put_slice(self.ctx.remote_addr.as_bytes());
            }
            VarId::ProxyProtocolAddr => out.put_slice(self.ctx.proxy_protocol_addr.as_bytes()),
            VarId::ProxyProtocolPort => out.put_slice(self.ctx.proxy_protocol_port.as_bytes()),
            VarId::GeoipCountryCode => out.put_slice(self.ctx.geoip_country_code.as_bytes()),
            VarId::GeoipAsn => out.put_slice(self.ctx.geoip_asn.as_bytes()),
            VarId::SslProtocol => out.put_slice(self.ctx.ssl_protocol.as_bytes()),
            VarId::SslCipher => out.put_slice(self.ctx.ssl_cipher.as_bytes()),
            VarId::SslServerName => out.put_slice(self.ctx.ssl_server_name.as_bytes()),
            VarId::SslSessionReused => out.put_slice(self.ctx.ssl_session_reused.as_bytes()),
            VarId::SslClientVerify => out.put_slice(self.ctx.ssl_client_verify.as_bytes()),
            VarId::SslClientSDn => out.put_slice(self.ctx.ssl_client_s_dn.as_bytes()),
            VarId::SslClientIDn => out.put_slice(self.ctx.ssl_client_i_dn.as_bytes()),
            VarId::SslClientSerial => out.put_slice(self.ctx.ssl_client_serial.as_bytes()),
            VarId::UpstreamAddr => out.put_slice(self.ctx.upstream_addr.as_bytes()),
            VarId::UpstreamStatus => out.put_slice(self.ctx.upstream_status.as_bytes()),
            VarId::UpstreamResponseTime => {
                out.put_slice(self.ctx.upstream_response_time.as_bytes())
            }
            VarId::UpstreamConnectTime => out.put_slice(self.ctx.upstream_connect_time.as_bytes()),
            VarId::UpstreamHeaderTime => out.put_slice(self.ctx.upstream_header_time.as_bytes()),
            VarId::UpstreamCacheStatus => out.put_slice(self.ctx.upstream_cache_status.as_bytes()),
            VarId::Status => out.put_slice(self.ctx.status.as_bytes()),
            VarId::BodyBytesSent => out.put_slice(self.ctx.body_bytes_sent.as_bytes()),
            VarId::BytesSent => out.put_slice(self.ctx.bytes_sent.as_bytes()),
            VarId::DocumentRoot => out.put_slice(self.ctx.document_root.as_bytes()),
            VarId::RealpathRoot => out.put_slice(self.ctx.realpath_root.as_bytes()),
            VarId::FastcgiScriptName => out.put_slice(self.ctx.fastcgi_script_name.as_bytes()),
            VarId::FastcgiPathInfo => out.put_slice(self.ctx.fastcgi_path_info.as_bytes()),
            VarId::NginoraWafAction => out.put_slice(self.ctx.waf_action.as_bytes()),
            VarId::NginoraWafScore => out.put_slice(self.ctx.waf_score.as_bytes()),
        }
    }

    fn resolve_custom(&mut self, name: &str, out: &mut BytesMut, depth: u8) {
        // 1. Explicit `set` variables take precedence.
        if let Some(val) = self.bag.set_vars.get(name) {
            out.put_slice(val.as_bytes());
            return;
        }
        // 2. Named regex captures (`(?<subdomain>...)`).
        if let Some(val) = self.bag.named_captures.get(name) {
            out.put_slice(val.as_bytes());
            return;
        }
        // 3. Previously memoized lazy table result.
        if let Some(val) = self.bag.memo.get(name) {
            out.put_slice(val.as_bytes());
            return;
        }
        // 4. Lazy evaluation of `map` / `geo` / `split_clients` + memoization.
        let Some(&table_ref) = self.tables.index.get(name) else {
            return;
        };

        let evaluated: Box<str> = match table_ref {
            LazyTableRef::Map(slot) => {
                let Some(map) = self.tables.maps.get(slot) else {
                    return;
                };
                let mut src_buf = BytesMut::with_capacity(32);
                self.render_into_depth(&map.source, &mut src_buf, depth + 1);
                let src_str = String::from_utf8_lossy(&src_buf);
                let (val_tpl, maybe_caps) = map.lookup(&src_str);

                // If the map regex extracted captures, render with those captures temporarily
                // without clobbering outer location captures.
                let mut val_buf = BytesMut::with_capacity(32);
                if let Some(caps) = maybe_caps {
                    let prev_caps = std::mem::replace(&mut self.bag.captures, caps);
                    self.render_into_depth(val_tpl, &mut val_buf, depth + 1);
                    self.bag.captures = prev_caps;
                } else {
                    self.render_into_depth(val_tpl, &mut val_buf, depth + 1);
                }
                String::from_utf8_lossy(&val_buf)
                    .into_owned()
                    .into_boxed_str()
            }
            LazyTableRef::Geo(slot) => {
                let Some(geo) = self.tables.geos.get(slot) else {
                    return;
                };
                if let Some(ref src_tpl) = geo.source {
                    let mut src_buf = BytesMut::with_capacity(48);
                    self.render_into_depth(src_tpl, &mut src_buf, depth + 1);
                    let ip_str = String::from_utf8_lossy(&src_buf);
                    geo.lookup(&ip_str).into()
                } else {
                    geo.lookup(self.ctx.remote_addr).into()
                }
            }
            LazyTableRef::SplitClients(slot) => {
                let Some(split) = self.tables.split_clients.get(slot) else {
                    return;
                };
                let mut key_buf = BytesMut::with_capacity(64);
                self.render_into_depth(&split.key, &mut key_buf, depth + 1);
                split.lookup(&key_buf).into()
            }
        };

        self.bag.lazy_eval_count = self.bag.lazy_eval_count.saturating_add(1);
        out.put_slice(evaluated.as_bytes());
        self.bag.memo.insert(name.into(), evaluated);
    }
}

fn find_query_arg<'a>(args: &'a str, name: &str) -> Option<&'a str> {
    if args.is_empty() || name.is_empty() {
        return None;
    }
    for pair in args.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            if k == name {
                return Some(v);
            }
        } else if pair == name {
            return Some("");
        }
    }
    None
}
