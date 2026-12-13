//! Unified `LocalResponseWriter` (`ResponsePolicyEngine`), pre-classified static/dynamic header
//! templates, `gzip`/`brotli`/`zstd` content compression, and path-traversal-hardened static file
//! handler (`root`, `alias`, `try_files`, `index`, `ETag`, `Range`, `autoindex`).

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::io::Write;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use ahash::AHashMap;
use arc_swap::ArcSwap;
use bytes::Bytes;
use flate2::Compression;
use flate2::write::GzEncoder;
use http::header::{self, HeaderName, HeaderValue};
use nginora_config::{CompressionConfig, DisableSymlinks, HeaderDirective, StaticFileConfig};
use pingora_error::{Error, ErrorType, OrErr, Result as PingoraResult};
use pingora_http::ResponseHeader;
use pingora_proxy::Session;
use tokio::io::{AsyncReadExt, AsyncSeekExt};

/// Server banner when `server_tokens off;` (default secure posture).
pub const SERVER_HEADER_SHORT: &str = "nginora";
/// Server banner when `server_tokens on;`.
pub const SERVER_HEADER_FULL: &str = concat!("nginora/", env!("CARGO_PKG_VERSION"));
static SERVER_HV_SHORT: HeaderValue = HeaderValue::from_static(SERVER_HEADER_SHORT);
static SERVER_HV_FULL: HeaderValue = HeaderValue::from_static(SERVER_HEADER_FULL);

/// Negotiated HTTP response compression encoding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ContentEncoding {
    /// Zstandard (`zstd`).
    Zstd,
    /// Brotli (`br`).
    Brotli,
    /// Gzip (`gzip`).
    Gzip,
}

impl ContentEncoding {
    /// Returns the HTTP `Content-Encoding` token.
    #[must_use]
    pub const fn as_header_value(self) -> HeaderValue {
        match self {
            Self::Zstd => HeaderValue::from_static("zstd"),
            Self::Brotli => HeaderValue::from_static("br"),
            Self::Gzip => HeaderValue::from_static("gzip"),
        }
    }
}

/// Pre-classified header template avoiding per-request `String` allocations on static headers.
#[derive(Debug, Clone)]
pub enum CompiledHeaderTemplate {
    /// Constant header value cloned in $O(1)$ via `Bytes` reference count (zero heap allocation).
    Static {
        /// Pre-parsed HTTP header name.
        name: HeaderName,
        /// Pre-parsed HTTP header value.
        value: HeaderValue,
        /// Apply on all response status codes (`always`).
        always: bool,
    },
    /// Template containing `$var` or `${var}` placeholders expanded into a reusable scratch buffer.
    Dynamic {
        /// Pre-parsed HTTP header name.
        name: HeaderName,
        /// Raw template string containing `$var` references.
        template: String,
        /// Apply on all response status codes (`always`).
        always: bool,
    },
}

impl CompiledHeaderTemplate {
    /// Compiles a [`HeaderDirective`] into either [`Self::Static`] or [`Self::Dynamic`].
    pub fn compile(dir: &HeaderDirective) -> Option<Self> {
        let name = HeaderName::from_bytes(dir.name.trim().as_bytes()).ok()?;
        if contains_unescaped_var(&dir.value) {
            Some(Self::Dynamic {
                name,
                template: dir.value.clone(),
                always: dir.always,
            })
        } else {
            let unescaped = dir.value.replace("\\$", "$");
            let value = HeaderValue::from_str(&unescaped).ok()?;
            Some(Self::Static {
                name,
                value,
                always: dir.always,
            })
        }
    }
}

/// Returns `true` if `s` contains an unescaped `$` variable reference.
#[must_use]
pub fn contains_unescaped_var(s: &str) -> bool {
    let bytes = s.as_bytes();
    let mut idx = 0;
    while let Some(&b) = bytes.get(idx) {
        if b == b'\\' {
            idx += 2;
            continue;
        }
        if b == b'$'
            && let Some(&next) = bytes.get(idx + 1)
            && (next == b'{' || next.is_ascii_alphanumeric() || next == b'_')
        {
            return true;
        }
        idx += 1;
    }
    false
}

/// Extracts all `$var` / `${var}` names referenced in `template`.
pub fn collect_template_vars<'a>(template: &'a str, out: &mut Vec<&'a str>) {
    let bytes = template.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let Some(&b) = bytes.get(i) else {
            break;
        };
        if b == b'\\' {
            i += 2;
            continue;
        }
        if b == b'$' {
            if bytes.get(i + 1) == Some(&b'{') {
                if let Some(rel_end) = template.get(i + 2..).and_then(|s| s.find('}')) {
                    if let Some(name) = template.get(i + 2..i + 2 + rel_end)
                        && !name.is_empty()
                        && !out.contains(&name)
                    {
                        out.push(name);
                    }
                    i += 3 + rel_end;
                    continue;
                }
            } else {
                let start = i + 1;
                let mut end = start;
                while let Some(&ch) = bytes.get(end) {
                    if end == start && ch.is_ascii_digit() {
                        end += 1;
                        break;
                    }
                    if ch.is_ascii_alphanumeric() || ch == b'_' {
                        end += 1;
                    } else {
                        break;
                    }
                }
                if end > start
                    && let Some(name) = template.get(start..end)
                    && !out.contains(&name)
                {
                    out.push(name);
                    i = end;
                    continue;
                }
            }
        }
        i += 1;
    }
}

/// Expands `$var` and `${var}` placeholders into `scratch` without intermediate `String` allocations.
pub fn expand_template_into<'a, F>(template: &str, scratch: &mut String, resolve_var: &F)
where
    F: Fn(&str) -> Option<Cow<'a, str>>,
{
    scratch.clear();
    let bytes = template.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let Some(&b) = bytes.get(i) else {
            break;
        };
        if b == b'\\'
            && let Some(&escaped) = bytes.get(i + 1)
        {
            scratch.push(char::from(escaped));
            i += 2;
            continue;
        }
        if b == b'$' {
            if bytes.get(i + 1) == Some(&b'{') {
                if let Some(rel_end) = template.get(i + 2..).and_then(|s| s.find('}')) {
                    let var_name = template.get(i + 2..i + 2 + rel_end).unwrap_or("");
                    if let Some(val) = resolve_var(var_name) {
                        scratch.push_str(&val);
                    }
                    i += 3 + rel_end;
                    continue;
                }
            } else {
                let start = i + 1;
                let mut end = start;
                while let Some(&ch) = bytes.get(end) {
                    // Positional regex captures `$1`..`$9` are single-digit in Nginx!
                    if end == start && ch.is_ascii_digit() {
                        end += 1;
                        break;
                    }
                    if ch.is_ascii_alphanumeric() || ch == b'_' {
                        end += 1;
                    } else {
                        break;
                    }
                }
                if end > start {
                    let var_name = template.get(start..end).unwrap_or("");
                    if let Some(val) = resolve_var(var_name) {
                        scratch.push_str(&val);
                    }
                    i = end;
                    continue;
                }
            }
        }
        if let Some(rest) = template.get(i..)
            && let Some(ch) = rest.chars().next()
        {
            scratch.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }
}

/// Resolves Nginx + Nginora `add_header` / `proxy_set_header` inheritance between parent and child:
/// - Empty child inherits parent.
/// - Any child entry marked `inherit: true` merges parent followed by child.
/// - Otherwise child replaces parent (standard Nginx semantics).
#[must_use]
pub fn resolve_inherited_headers(
    parent: &[HeaderDirective],
    child: &[HeaderDirective],
) -> Vec<HeaderDirective> {
    if child.is_empty() {
        return parent.to_vec();
    }
    if child.iter().any(|h| h.inherit) {
        let mut merged: Vec<HeaderDirective> = parent
            .iter()
            .filter(|ph| {
                if ph.name.eq_ignore_ascii_case("set-cookie") {
                    !child.contains(ph)
                } else {
                    !child
                        .iter()
                        .any(|ch| ch.name.eq_ignore_ascii_case(&ph.name))
                }
            })
            .cloned()
            .collect();
        merged.extend_from_slice(child);
        merged
    } else {
        child.to_vec()
    }
}

/// Pre-compiled `expires` policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CompiledExpires {
    /// `expires off;`
    Off,
    /// `expires epoch;`
    Epoch,
    /// `expires max;`
    Max,
    /// `expires -1;` (`Cache-Control: no-cache`)
    NoCache,
    /// Positive relative TTL in seconds (`Cache-Control: max-age=N` + `Expires`).
    MaxAge(u64),
}

impl CompiledExpires {
    /// Parses an Nginx `expires` argument string (`"off"`, `"epoch"`, `"max"`, `"-1"`, `"1h"`, `"30d"`).
    #[must_use]
    pub fn parse(raw: &str) -> Self {
        let s = raw.trim();
        match s {
            "" | "off" => Self::Off,
            "epoch" => Self::Epoch,
            "max" => Self::Max,
            _ if s.starts_with('-') => Self::NoCache,
            _ => parse_duration_secs(s).map_or(Self::Off, |secs| {
                if secs == 0 {
                    Self::NoCache
                } else {
                    Self::MaxAge(secs)
                }
            }),
        }
    }
}

fn parse_duration_secs(raw: &str) -> Option<u64> {
    let s = raw.trim();
    if let Some(v) = s.strip_suffix("ms") {
        return v.parse::<u64>().ok().map(|ms| ms / 1000);
    }
    let (num_str, mult) = if let Some(v) = s.strip_suffix('s') {
        (v, 1_u64)
    } else if let Some(v) = s.strip_suffix('m') {
        (v, 60)
    } else if let Some(v) = s.strip_suffix('h') {
        (v, 3600)
    } else if let Some(v) = s.strip_suffix('d') {
        (v, 86_400)
    } else if let Some(v) = s.strip_suffix('w') {
        (v, 7 * 86_400)
    } else if let Some(v) = s.strip_suffix('M') {
        (v, 30 * 86_400)
    } else if let Some(v) = s.strip_suffix('y') {
        (v, 365 * 86_400)
    } else {
        (s, 1)
    };
    num_str
        .trim()
        .parse::<u64>()
        .ok()
        .map(|n| n.saturating_mul(mult))
}

/// Pre-compiled per-route response mutation policy shared by BOTH `LocalResponseWriter` (all
/// `request_filter -> Ok(true)` short-circuits) and `ProxyHttp::response_filter` (proxied traffic).
#[derive(Debug, Clone)]
pub struct CompiledResponsePolicy {
    /// Compiled `add_header` directives for this scope.
    pub add_headers: Box<[CompiledHeaderTemplate]>,
    /// Optional compiled `expires` rule.
    pub expires: Option<CompiledExpires>,
    /// Optional `charset` parameter (e.g. `"utf-8"`).
    pub charset: Option<String>,
    /// Emit full version in `Server` header (`server_tokens`).
    pub server_tokens: bool,
    /// Compression settings (`gzip`, `brotli`, `zstd`).
    pub compression: CompressionConfig,
}

impl Default for CompiledResponsePolicy {
    fn default() -> Self {
        Self {
            add_headers: Box::new([]),
            expires: None,
            charset: None,
            server_tokens: false,
            compression: CompressionConfig::default(),
        }
    }
}

impl CompiledResponsePolicy {
    /// Returns `true` if any `add_header` directive uses dynamic `$var` interpolation.
    #[must_use]
    pub fn has_dynamic_headers(&self) -> bool {
        self.add_headers
            .iter()
            .any(|h| matches!(h, CompiledHeaderTemplate::Dynamic { .. }))
    }

    /// Collects all unique `$var` names referenced by dynamic `add_header` templates.
    pub fn collect_dynamic_vars<'a>(&'a self, out: &mut Vec<&'a str>) {
        for h in self.add_headers.iter() {
            if let CompiledHeaderTemplate::Dynamic { template, .. } = h {
                collect_template_vars(template, out);
            }
        }
    }

    /// Applies `Server`, `charset`, `expires`, `X-Cache-Status`, and `add_header` rules to `resp`.
    pub fn apply_headers<'a, F>(
        &self,
        resp: &mut ResponseHeader,
        cache_status_header: Option<&'static str>,
        scratch: &mut String,
        resolve_var: &F,
    ) where
        F: Fn(&str) -> Option<Cow<'a, str>>,
    {
        let status = resp.status.as_u16();

        // 1. Server banner (`server_tokens`)
        let banner = if self.server_tokens {
            SERVER_HV_FULL.clone()
        } else {
            SERVER_HV_SHORT.clone()
        };
        let _ = resp.insert_header(header::SERVER, banner);

        // 2. Charset suffix on eligible text Content-Types
        if let Some(ref cs) = self.charset
            && let Some(ct_val) = resp.headers.get(header::CONTENT_TYPE).cloned()
            && let Ok(ct_str) = ct_val.to_str()
            && !ct_str.to_ascii_lowercase().contains("charset=")
            && is_charset_eligible_mime(ct_str)
        {
            let updated = format!("{ct_str}; charset={cs}");
            let _ = resp.insert_header(header::CONTENT_TYPE, &updated);
        }

        // 3. `expires` (`Cache-Control` + `Expires`) on 200/201/204/206/301/302/303/304/307/308
        if is_nginx_positive_status(status)
            && let Some(ref exp) = self.expires
        {
            apply_expires(resp, exp);
        }

        // 4. Optional `X-Cache-Status`
        if let Some(cs) = cache_status_header {
            let _ = resp.insert_header("x-cache-status", cs);
        }

        // 5. `add_header` (respecting Nginx status eligibility + `always` + omitting empty dynamic values)
        for tmpl in self.add_headers.iter() {
            match tmpl {
                CompiledHeaderTemplate::Static {
                    name,
                    value,
                    always,
                } => {
                    if (*always || is_nginx_positive_status(status)) && !value.is_empty() {
                        let _ = resp.append_header(name.clone(), value.clone());
                    }
                }
                CompiledHeaderTemplate::Dynamic {
                    name,
                    template,
                    always,
                } => {
                    if *always || is_nginx_positive_status(status) {
                        expand_template_into(template, scratch, resolve_var);
                        if !scratch.is_empty()
                            && let Ok(hv) = HeaderValue::from_str(scratch)
                        {
                            let _ = resp.append_header(name.clone(), hv);
                        }
                    }
                }
            }
        }
    }

    /// Negotiates response compression for `resp` given client `accept_encoding` and optional known body length.
    ///
    /// Mutates `resp` (`Content-Encoding`, `Vary: Accept-Encoding`, weakens `ETag`, strips `Content-Length`
    /// when streaming compressed chunks) if compression applies.
    #[must_use]
    pub fn negotiate_compression(
        &self,
        resp: &mut ResponseHeader,
        accept_encoding: Option<&str>,
        known_body_len: Option<usize>,
    ) -> Option<ContentEncoding> {
        let cfg = &self.compression;
        if !cfg.gzip && !cfg.brotli && !cfg.zstd {
            return None;
        }
        if !cfg.gzip_vary && accept_encoding.is_none() {
            return None;
        }
        let status = resp.status.as_u16();
        if status < 200 || status == 204 || status == 206 || status == 304 {
            return None;
        }
        if resp.headers.contains_key(header::CONTENT_ENCODING) {
            return None;
        }
        let ct = resp
            .headers
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        let base_mime = ct.split(';').next().unwrap_or("").trim();
        if base_mime.eq_ignore_ascii_case("text/event-stream") {
            return None;
        }
        if !mime_matches_gzip_types(base_mime, &cfg.gzip_types) {
            return None;
        }
        if let Some(len) = known_body_len
            && len < cfg.gzip_min_length
        {
            return None;
        }

        if cfg.gzip_vary {
            ensure_vary_accept_encoding(resp);
        }

        let ae = accept_encoding?;
        let chosen = select_best_encoding(ae, cfg)?;

        ensure_vary_accept_encoding(resp);
        weaken_etag(resp);
        let _ = resp.insert_header(header::CONTENT_ENCODING, chosen.as_header_value());
        resp.remove_header(&header::CONTENT_LENGTH);
        Some(chosen)
    }
}

const fn is_nginx_positive_status(status: u16) -> bool {
    matches!(
        status,
        200 | 201 | 204 | 206 | 301 | 302 | 303 | 304 | 307 | 308
    )
}

fn is_charset_eligible_mime(ct: &str) -> bool {
    let base = ct.split(';').next().unwrap_or("").trim();
    base.starts_with("text/")
        || base.eq_ignore_ascii_case("application/javascript")
        || base.eq_ignore_ascii_case("application/json")
        || base.eq_ignore_ascii_case("application/xml")
}

fn mime_matches_gzip_types(base_mime: &str, allowed: &[String]) -> bool {
    if base_mime.is_empty() {
        return false;
    }
    if base_mime.eq_ignore_ascii_case("text/html") {
        // In Nginx, `text/html` is ALWAYS eligible when gzip/brotli/zstd is enabled.
        return true;
    }
    for item in allowed {
        if item == "*" || item.eq_ignore_ascii_case(base_mime) {
            return true;
        }
    }
    false
}

fn select_best_encoding(accept_encoding: &str, cfg: &CompressionConfig) -> Option<ContentEncoding> {
    let mut q_zstd = 0.0_f32;
    let mut q_br = 0.0_f32;
    let mut q_gzip = 0.0_f32;

    for part in accept_encoding.split(',') {
        let mut segments = part.trim().split(';');
        let Some(alg) = segments.next().map(str::trim) else {
            continue;
        };
        let mut q = 1.0_f32;
        for param in segments {
            if let Some(q_str) = param.trim().strip_prefix("q=")
                && let Ok(parsed) = q_str.parse::<f32>()
            {
                q = parsed.clamp(0.0, 1.0);
            }
        }
        if q <= 0.0 {
            continue;
        }
        if alg.eq_ignore_ascii_case("zstd") {
            q_zstd = q_zstd.max(q);
        } else if alg.eq_ignore_ascii_case("br") {
            q_br = q_br.max(q);
        } else if alg.eq_ignore_ascii_case("gzip") {
            q_gzip = q_gzip.max(q);
        } else if alg == "*" {
            if q_zstd == 0.0 {
                q_zstd = q;
            }
            if q_br == 0.0 {
                q_br = q;
            }
            if q_gzip == 0.0 {
                q_gzip = q;
            }
        }
    }

    // Priority tie-break: zstd > br > gzip
    let mut candidates: [(Option<ContentEncoding>, f32); 3] = [
        (cfg.zstd.then_some(ContentEncoding::Zstd), q_zstd),
        (cfg.brotli.then_some(ContentEncoding::Brotli), q_br),
        (cfg.gzip.then_some(ContentEncoding::Gzip), q_gzip),
    ];
    candidates.sort_by(|a, b| b.1.partial_cmp(&a.1).unwrap_or(std::cmp::Ordering::Equal));
    candidates
        .into_iter()
        .find(|(enc, q)| enc.is_some() && *q > 0.0)
        .and_then(|(enc, _)| enc)
}

fn ensure_vary_accept_encoding(resp: &mut ResponseHeader) {
    if let Some(existing) = resp.headers.get(header::VARY).cloned()
        && let Ok(s) = existing.to_str()
    {
        if s.split(',')
            .any(|tok| tok.trim().eq_ignore_ascii_case("accept-encoding") || tok.trim() == "*")
        {
            return;
        }
        let merged = format!("{s}, Accept-Encoding");
        let _ = resp.insert_header(header::VARY, &merged);
        return;
    }
    let _ = resp.insert_header(header::VARY, "Accept-Encoding");
}

fn weaken_etag(resp: &mut ResponseHeader) {
    if let Some(etag) = resp.headers.get(header::ETAG).cloned()
        && let Ok(s) = etag.to_str()
        && !s.starts_with("W/")
        && s.starts_with('"')
    {
        let weak = format!("W/{s}");
        let _ = resp.insert_header(header::ETAG, &weak);
    }
}

fn apply_expires(resp: &mut ResponseHeader, exp: &CompiledExpires) {
    match exp {
        CompiledExpires::Off => {}
        CompiledExpires::Epoch => {
            let _ = resp.insert_header(header::EXPIRES, "Thu, 01 Jan 1970 00:00:01 GMT");
            let _ = resp.insert_header(header::CACHE_CONTROL, "no-cache");
        }
        CompiledExpires::Max => {
            let _ = resp.insert_header(header::EXPIRES, "Thu, 31 Dec 2037 23:55:55 GMT");
            let _ = resp.insert_header(header::CACHE_CONTROL, "max-age=315360000");
        }
        CompiledExpires::NoCache => {
            let _ = resp.insert_header(header::CACHE_CONTROL, "no-cache");
        }
        CompiledExpires::MaxAge(secs) => {
            let cc = format!("max-age={secs}");
            let _ = resp.insert_header(header::CACHE_CONTROL, &cc);
            let target = SystemTime::now() + Duration::from_secs(*secs);
            if let Some(http_date) = format_http_date(target) {
                let _ = resp.insert_header(header::EXPIRES, &http_date);
            }
        }
    }
}

/// Formats a [`SystemTime`] as an RFC 7231 IMF-fixdate string (`Sun, 06 Nov 1994 08:49:37 GMT`).
#[must_use]
pub fn format_http_date(ts: SystemTime) -> Option<String> {
    let dur = ts.duration_since(UNIX_EPOCH).ok()?;
    let secs = i64::try_from(dur.as_secs()).ok()?;
    let dt = time::OffsetDateTime::from_unix_timestamp(secs).ok()?;
    let weekday = match dt.weekday() {
        time::Weekday::Monday => "Mon",
        time::Weekday::Tuesday => "Tue",
        time::Weekday::Wednesday => "Wed",
        time::Weekday::Thursday => "Thu",
        time::Weekday::Friday => "Fri",
        time::Weekday::Saturday => "Sat",
        time::Weekday::Sunday => "Sun",
    };
    let month = match dt.month() {
        time::Month::January => "Jan",
        time::Month::February => "Feb",
        time::Month::March => "Mar",
        time::Month::April => "Apr",
        time::Month::May => "May",
        time::Month::June => "Jun",
        time::Month::July => "Jul",
        time::Month::August => "Aug",
        time::Month::September => "Sep",
        time::Month::October => "Oct",
        time::Month::November => "Nov",
        time::Month::December => "Dec",
    };
    Some(format!(
        "{weekday}, {:02} {month} {:04} {:02}:{:02}:{:02} GMT",
        dt.day(),
        dt.year(),
        dt.hour(),
        dt.minute(),
        dt.second()
    ))
}

/// Compresses a complete response body buffer using the negotiated [`ContentEncoding`].
#[must_use]
pub fn compress_full_body(encoding: ContentEncoding, level: u32, raw: &[u8]) -> Option<Bytes> {
    match encoding {
        ContentEncoding::Gzip => {
            let mut enc = GzEncoder::new(Vec::new(), Compression::new(level.clamp(1, 9)));
            enc.write_all(raw).ok()?;
            let out = enc.finish().ok()?;
            Some(Bytes::from(out))
        }
        ContentEncoding::Brotli => {
            let mut out = Vec::new();
            {
                let mut writer =
                    brotli::CompressorWriter::new(&mut out, 4096, level.clamp(1, 11), 22);
                writer.write_all(raw).ok()?;
                writer.flush().ok()?;
            }
            Some(Bytes::from(out))
        }
        ContentEncoding::Zstd => {
            let lvl = i32::try_from(level.clamp(1, 19)).unwrap_or(3);
            let out = zstd::stream::encode_all(raw, lvl).ok()?;
            Some(Bytes::from(out))
        }
    }
}

/// Incremental streaming compressor used by `response_body_filter` and streaming local responses.
pub enum StreamCompressor {
    /// Incremental Gzip compressor.
    Gzip(GzEncoder<Vec<u8>>),
    /// Incremental Brotli compressor.
    Brotli(Box<brotli::CompressorWriter<Vec<u8>>>),
    /// Incremental Zstd compressor.
    Zstd(zstd::stream::write::Encoder<'static, Vec<u8>>),
}

impl std::fmt::Debug for StreamCompressor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Gzip(_) => f.write_str("StreamCompressor::Gzip"),
            Self::Brotli(_) => f.write_str("StreamCompressor::Brotli"),
            Self::Zstd(_) => f.write_str("StreamCompressor::Zstd"),
        }
    }
}

impl StreamCompressor {
    /// Creates a new [`StreamCompressor`] for `encoding`.
    pub fn new(encoding: ContentEncoding, level: u32) -> Option<Self> {
        match encoding {
            ContentEncoding::Gzip => Some(Self::Gzip(GzEncoder::new(
                Vec::new(),
                Compression::new(level.clamp(1, 9)),
            ))),
            ContentEncoding::Brotli => Some(Self::Brotli(Box::new(brotli::CompressorWriter::new(
                Vec::new(),
                4096,
                level.clamp(1, 11),
                22,
            )))),
            ContentEncoding::Zstd => {
                let lvl = i32::try_from(level.clamp(1, 19)).unwrap_or(3);
                let enc = zstd::stream::write::Encoder::new(Vec::new(), lvl).ok()?;
                Some(Self::Zstd(enc))
            }
        }
    }

    /// Feeds a chunk and returns any immediately produced compressed bytes.
    pub fn encode_chunk(&mut self, data: &[u8], end_of_stream: bool) -> Bytes {
        match self {
            Self::Gzip(enc) => {
                if !data.is_empty() {
                    let _ = enc.write_all(data);
                }
                if end_of_stream {
                    let _ = enc.try_finish();
                } else {
                    let _ = enc.flush();
                }
                let drained = std::mem::take(enc.get_mut());
                Bytes::from(drained)
            }
            Self::Brotli(enc) => {
                if !data.is_empty() {
                    let _ = enc.write_all(data);
                }
                let _ = enc.flush();
                let inner_buf = enc.get_mut();
                let drained = std::mem::take(inner_buf);
                Bytes::from(drained)
            }
            Self::Zstd(enc) => {
                if !data.is_empty() {
                    let _ = enc.write_all(data);
                }
                if end_of_stream {
                    let _ = enc.do_finish();
                } else {
                    let _ = enc.flush();
                }
                let drained = std::mem::take(enc.get_mut());
                Bytes::from(drained)
            }
        }
    }
}

// ============================================================================
// Unified `LocalResponseWriter`
// ============================================================================

/// Unified writer for ALL locally generated HTTP responses in `ProxyHttp::request_filter` (`Ok(true)`).
///
/// Guarantees that ACME HTTP-01, WAF `403`/`429`/Challenge, `return`, `error_page`, static files,
/// and `fastcgi_pass` execute the exact same `add_header`, `expires`, `charset`, `server_tokens`,
/// and content-compression pipeline as proxied responses.
pub struct LocalResponseWriter;

impl LocalResponseWriter {
    /// Emits a complete buffered local HTTP response (headers + optional compressed/raw body)
    /// and returns total payload bytes written.
    pub async fn write_buffered<'a, F>(
        session: &mut Session,
        status: u16,
        content_type: Option<&str>,
        extra_headers: &[(HeaderName, HeaderValue)],
        body: Bytes,
        policy: &CompiledResponsePolicy,
        resolve_var: &F,
    ) -> PingoraResult<usize>
    where
        F: Fn(&str) -> Option<Cow<'a, str>>,
    {
        let is_head_request = session.req_header().method == http::Method::HEAD;
        // Nginx special code `444`: close downstream connection immediately without sending headers.
        if status == 444 {
            session.as_downstream_mut().set_keepalive(None);
            session.as_downstream_mut().shutdown().await;
            return Ok(0);
        }

        let mut resp = ResponseHeader::build(status, Some(8 + extra_headers.len())).or_err(
            ErrorType::InternalError,
            "failed to build local ResponseHeader",
        )?;

        if let Some(ct) = content_type {
            let _ = resp.insert_header(header::CONTENT_TYPE, ct);
        }
        for (k, v) in extra_headers {
            let _ = resp.append_header(k.clone(), v.clone());
        }

        let mut scratch = String::new();
        policy.apply_headers(&mut resp, None, &mut scratch, resolve_var);

        let mut final_body = body;
        let compression_possible = !final_body.is_empty()
            && !is_head_request
            && (policy.compression.gzip || policy.compression.brotli || policy.compression.zstd)
            && final_body.len() >= policy.compression.gzip_min_length;
        if compression_possible {
            let accept_enc = session
                .req_header()
                .headers
                .get(header::ACCEPT_ENCODING)
                .and_then(|v| v.to_str().ok());
            let negotiated =
                policy.negotiate_compression(&mut resp, accept_enc, Some(final_body.len()));
            if let Some(enc) = negotiated
                && let Some(compressed) =
                    compress_full_body(enc, policy.compression.gzip_comp_level, &final_body)
            {
                final_body = compressed;
            }
        }

        let send_no_body = is_head_request || status == 204 || status == 304 || status < 200;
        if status != 204 && status != 304 && status >= 200 {
            let _ = resp.set_content_length(final_body.len());
        }

        session
            .write_response_header(Box::new(resp), send_no_body || final_body.is_empty())
            .await?;

        if send_no_body || final_body.is_empty() {
            if !send_no_body {
                session
                    .write_response_body(Some(Bytes::new()), true)
                    .await?;
            }
            return Ok(0);
        }

        let len = final_body.len();
        session.write_response_body(Some(final_body), true).await?;
        Ok(len)
    }

    /// Emits a sanitized standard error response (`400`, `403`, `404`, `413`, `415`, `421`, `429`, `502`, `503`, `504`)
    /// through [`LocalResponseWriter`] without ever leaking internal details.
    pub async fn write_sanitized_error<'a, F>(
        session: &mut Session,
        status: u16,
        _is_head_request: bool,
        policy: &CompiledResponsePolicy,
        resolve_var: &F,
    ) -> PingoraResult<usize>
    where
        F: Fn(&str) -> Option<Cow<'a, str>>,
    {
        let reason = http::StatusCode::from_u16(status)
            .ok()
            .and_then(|s| s.canonical_reason())
            .unwrap_or("Error");
        let body = Bytes::from(format!(
            "<html><head><title>{status} {reason}</title></head><body><center><h1>{status} {reason}</h1></center><hr><center>nginora</center></body></html>\n"
        ));
        Self::write_buffered(
            session,
            status,
            Some("text/html"),
            &[],
            body,
            policy,
            resolve_var,
        )
        .await
    }

    /// Begins a streaming local response (used for large static files and `fastcgi_pass` `FCGI_STDOUT` chunks),
    /// returning an optional [`StreamCompressor`] if chunked compression was negotiated.
    pub async fn begin_streaming<'a, F>(
        session: &mut Session,
        mut resp: ResponseHeader,
        known_body_len: Option<usize>,
        is_head_request: bool,
        policy: &CompiledResponsePolicy,
        resolve_var: &F,
    ) -> PingoraResult<Option<StreamCompressor>>
    where
        F: Fn(&str) -> Option<Cow<'a, str>>,
    {
        let mut scratch = String::new();
        policy.apply_headers(&mut resp, None, &mut scratch, resolve_var);

        let accept_enc = session
            .req_header()
            .headers
            .get(header::ACCEPT_ENCODING)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);

        let compressor = policy
            .negotiate_compression(&mut resp, accept_enc.as_deref(), known_body_len)
            .and_then(|enc| StreamCompressor::new(enc, policy.compression.gzip_comp_level));

        if compressor.is_none()
            && let Some(len) = known_body_len
        {
            let _ = resp.set_content_length(len);
        }

        session
            .write_response_header(Box::new(resp), is_head_request)
            .await?;
        Ok(compressor)
    }

    /// Streams a body chunk through an optional [`StreamCompressor`] to `session`.
    pub async fn write_stream_chunk(
        session: &mut Session,
        compressor: &mut Option<StreamCompressor>,
        chunk: Bytes,
        end_of_stream: bool,
    ) -> PingoraResult<usize> {
        let out = if let Some(comp) = compressor.as_mut() {
            comp.encode_chunk(&chunk, end_of_stream)
        } else {
            chunk
        };
        let len = out.len();
        if !out.is_empty() || end_of_stream {
            session
                .write_response_body(Some(out), end_of_stream)
                .await?;
        }
        Ok(len)
    }
}

// ============================================================================
// Hardened Static File Handler (`root`, `alias`, `index`, `try_files`, `Range`)
// ============================================================================

/// Outcome of attempting to serve a static file or `try_files` rule.
#[derive(Debug)]
pub enum StaticOutcome {
    /// Response was completely written to downstream (`request_filter` returns `Ok(true)`).
    Served {
        /// HTTP status emitted.
        status: u16,
        /// Payload bytes sent.
        bytes_sent: usize,
    },
    /// `try_files` fell back to an internal URI or `@named` location redirect.
    InternalRedirect(String),
    /// Location has no static file root/alias configured.
    NotConfigured,
}

/// Maximum number of cached small static assets inside a [`StaticFileCache`] instance.
pub const STATIC_CACHE_MAX_ENTRIES: usize = 256;
/// Maximum size of a single static file cached in [`StaticFileCache`] (`256 KiB`).
pub const STATIC_CACHE_MAX_FILE_BYTES: usize = 256 * 1024;
/// Maximum total memory across raw + pre-compressed buffers in [`StaticFileCache`] (`16 MiB`).
pub const STATIC_CACHE_MAX_TOTAL_BYTES: usize = 16 * 1024 * 1024;
/// Freshness TTL for [`StaticFileCache`] entries (`2s`).
pub const STATIC_CACHE_TTL: Duration = Duration::from_secs(2);

static ACCEPT_RANGES_BYTES: HeaderValue = HeaderValue::from_static("bytes");

/// Lookup key isolating static assets by root/alias, location prefix, URI, symlink policy, and index list.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct StaticCacheKey {
    /// Configured `alias` or `root` base directory.
    pub base_dir: String,
    /// Matched `location` pattern prefix.
    pub location_prefix: String,
    /// Normalized `$uri`.
    pub normalized_uri: String,
    /// `true` when `alias` was configured instead of `root`.
    pub is_alias: bool,
    /// Effective `disable_symlinks` policy (NEVER mix `on` and `off` results).
    pub disable_symlinks: DisableSymlinks,
    /// Effective directory `index` candidate list.
    pub index: Vec<String>,
}

/// Immutable cached small static file entry stored in [`StaticFileCache`].
#[derive(Debug, Clone)]
pub struct CachedStaticAsset {
    /// Uncompressed file contents (`Bytes` O(1) ref-counted slice).
    pub body: Bytes,
    /// Optional pre-compressed gzip body + compression level when eligible.
    pub gzip_body: Option<(u32, Bytes)>,
    /// Pre-formatted Nginx ETag string (`"<mtime_hex>-<size_hex>"`).
    pub etag_str: String,
    /// Pre-validated ETag [`HeaderValue`].
    pub etag_hv: Option<HeaderValue>,
    /// Pre-formatted RFC 7231 `Last-Modified` [`HeaderValue`].
    pub last_modified_hv: Option<HeaderValue>,
    /// Resolved MIME type string.
    pub content_type: String,
    /// Insertion timestamp for bounded TTL revalidation.
    pub inserted_at: Instant,
    total_bytes: usize,
}

#[derive(Debug, Clone, Default)]
struct StaticCacheState {
    entries: AHashMap<StaticCacheKey, Arc<CachedStaticAsset>>,
    total_bytes: usize,
}

/// Lock-free bounded L1 in-memory micro-cache for verified small static assets (`<= 256 KiB`).
///
/// Only populated *after* [`verify_walk_and_containment_sync`] confirms `disable_symlinks` and
/// canonical root containment (`NGN-SEC-004` / `NGN-SEC-035`). Fresh instances are created per
/// `RuntimeSnapshot` so Tier-1 config reloads invalidate cached entries immediately.
#[derive(Debug, Default)]
pub struct StaticFileCache {
    state: ArcSwap<StaticCacheState>,
}

impl StaticFileCache {
    /// Creates an empty [`StaticFileCache`].
    #[must_use]
    pub fn new() -> Self {
        Self {
            state: ArcSwap::from_pointee(StaticCacheState::default()),
        }
    }

    /// Lock-free lookup returning a fresh cached asset if present and within [`STATIC_CACHE_TTL`].
    #[must_use]
    pub fn get(&self, key: &StaticCacheKey, now: Instant) -> Option<Arc<CachedStaticAsset>> {
        let guard = self.state.load();
        let asset = guard.entries.get(key)?;
        if now.saturating_duration_since(asset.inserted_at) >= STATIC_CACHE_TTL {
            return None;
        }
        Some(Arc::clone(asset))
    }

    /// Inserts a verified small static asset into the bounded cache via lock-free RCU.
    pub fn insert(&self, key: StaticCacheKey, asset: CachedStaticAsset) {
        if asset.total_bytes > STATIC_CACHE_MAX_FILE_BYTES.saturating_mul(2) {
            return;
        }
        let now = asset.inserted_at;
        let incoming_bytes = asset.total_bytes;
        let asset_arc = Arc::new(asset);

        self.state.rcu(|current| {
            let mut next = (**current).clone();

            // 1. Prune expired entries first.
            next.entries.retain(|_, v| {
                let keep = now.saturating_duration_since(v.inserted_at) < STATIC_CACHE_TTL;
                if !keep {
                    next.total_bytes = next.total_bytes.saturating_sub(v.total_bytes);
                }
                keep
            });

            // 2. Replace existing entry byte accounting if key already present.
            if let Some(prev) = next.entries.remove(&key) {
                next.total_bytes = next.total_bytes.saturating_sub(prev.total_bytes);
            }

            // 3. Evict oldest entries if cardinality or byte budget would be exceeded.
            while next.entries.len() >= STATIC_CACHE_MAX_ENTRIES
                || next.total_bytes.saturating_add(incoming_bytes) > STATIC_CACHE_MAX_TOTAL_BYTES
            {
                let oldest_key = next
                    .entries
                    .iter()
                    .min_by_key(|(_, v)| v.inserted_at)
                    .map(|(k, _)| k.clone());
                let Some(evict_k) = oldest_key else {
                    break;
                };
                if let Some(evicted) = next.entries.remove(&evict_k) {
                    next.total_bytes = next.total_bytes.saturating_sub(evicted.total_bytes);
                }
            }

            next.total_bytes = next.total_bytes.saturating_add(incoming_bytes);
            next.entries.insert(key.clone(), Arc::clone(&asset_arc));
            Arc::new(next)
        });
    }
}

/// Input parameters for [`StaticFileHandler::serve`].
pub struct StaticServeParams<'a> {
    /// Normalized `$uri` path.
    pub normalized_uri: &'a str,
    /// Matched location prefix (used for `alias` replacement).
    pub location_prefix: &'a str,
    /// Static file configuration (`root`, `alias`, `index`, `try_files`, `etag`, `autoindex`).
    pub cfg: &'a StaticFileConfig,
    /// Custom MIME type mapping (`types {}`).
    pub mime_types: &'a BTreeMap<String, String>,
    /// Fallback MIME type (`default_type`).
    pub default_type: &'a str,
    /// Pre-compiled response header & compression policy.
    pub policy: &'a CompiledResponsePolicy,
    /// Optional lock-free bounded L1 static file micro-cache.
    pub static_cache: Option<&'a StaticFileCache>,
}

/// Path-traversal-hardened async static file server.
pub struct StaticFileHandler;

impl StaticFileHandler {
    /// Resolves and serves a static asset for `params.normalized_uri`, enforcing canonical root containment,
    /// `try_files`, `index`, `ETag`, `Last-Modified`, `304`, `206` byte ranges, and `autoindex`.
    pub async fn serve<'a, F>(
        session: &mut Session,
        params: &StaticServeParams<'a>,
        resolve_var: &F,
    ) -> PingoraResult<StaticOutcome>
    where
        F: Fn(&str) -> Option<Cow<'a, str>>,
    {
        let cfg = params.cfg;
        let normalized_uri = params.normalized_uri;
        let location_prefix = params.location_prefix;
        let policy = params.policy;
        let base_dir_str = match (&cfg.alias, &cfg.root) {
            (Some(alias), _) => alias.as_str(),
            (None, Some(root)) => root.as_str(),
            (None, None) => return Ok(StaticOutcome::NotConfigured),
        };
        let is_alias = cfg.alias.is_some();
        let method = &session.req_header().method;
        let is_head = method == http::Method::HEAD;
        if method != http::Method::GET && !is_head {
            let sent = LocalResponseWriter::write_sanitized_error(
                session,
                405,
                is_head,
                policy,
                resolve_var,
            )
            .await?;
            return Ok(StaticOutcome::Served {
                status: 405,
                bytes_sent: sent,
            });
        }

        // Reject NUL bytes immediately (`400 Bad Request`).
        if normalized_uri.contains('\0') {
            let sent = LocalResponseWriter::write_sanitized_error(
                session,
                400,
                is_head,
                policy,
                resolve_var,
            )
            .await?;
            return Ok(StaticOutcome::Served {
                status: 400,
                bytes_sent: sent,
            });
        }

        let has_range = session.req_header().headers.contains_key(header::RANGE);

        // Lock-free L1 micro-cache fast path (zero `spawn_blocking` and zero filesystem syscalls!).
        let cache_key = if cfg.try_files.is_empty() && !has_range && params.static_cache.is_some() {
            let key = StaticCacheKey {
                base_dir: base_dir_str.to_owned(),
                location_prefix: location_prefix.to_owned(),
                normalized_uri: normalized_uri.to_owned(),
                is_alias,
                disable_symlinks: cfg.disable_symlinks.clone(),
                index: cfg.index.clone(),
            };
            if let Some(cache) = params.static_cache
                && let Some(asset) = cache.get(&key, Instant::now())
            {
                return Self::serve_cached_asset(session, &asset, is_head, params, resolve_var)
                    .await;
            }
            Some(key)
        } else {
            None
        };

        // Evaluate `try_files` if configured.
        if !cfg.try_files.is_empty()
            && let Some((fallback, candidates)) = cfg.try_files.split_last()
        {
            let mut scratch = String::new();
            for cand_tmpl in candidates {
                expand_template_into(cand_tmpl, &mut scratch, resolve_var);
                let check_dir = scratch.ends_with('/');
                let cand_uri = scratch.trim_end_matches('/');
                let probe_uri = if cand_uri.is_empty() { "/" } else { cand_uri };
                if let ContainedPathResolution::Resolved(resolved) = resolve_contained_path(
                    base_dir_str,
                    location_prefix,
                    probe_uri,
                    is_alias,
                    &cfg.disable_symlinks,
                )
                .await
                {
                    if let Ok(meta) = tokio::fs::metadata(&resolved).await {
                        if check_dir && meta.is_dir() {
                            return Self::serve_resolved_path(
                                session,
                                base_dir_str,
                                &resolved,
                                is_head,
                                params,
                                resolve_var,
                            )
                            .await;
                        } else if !check_dir && meta.is_file() {
                            return Self::serve_file(
                                session,
                                &resolved,
                                &meta,
                                is_head,
                                params,
                                resolve_var,
                            )
                            .await;
                        }
                    }
                }
            }
            expand_template_into(fallback, &mut scratch, resolve_var);
            if let Some(code_str) = scratch.strip_prefix('=')
                && let Ok(code) = code_str.parse::<u16>()
            {
                let sent = LocalResponseWriter::write_sanitized_error(
                    session,
                    code,
                    is_head,
                    policy,
                    resolve_var,
                )
                .await?;
                return Ok(StaticOutcome::Served {
                    status: code,
                    bytes_sent: sent,
                });
            }
            return Ok(StaticOutcome::InternalRedirect(scratch));
        }

        // Fast single-hop `spawn_blocking` miss path: resolves canonical path containment,
        // `disable_symlinks`, directory `index`, metadata, and small file read (`<= 256 KiB`) in 1 hop.
        let resolved_bundle = resolve_and_read_single_hop(
            base_dir_str,
            location_prefix,
            normalized_uri,
            is_alias,
            &cfg.disable_symlinks,
            &cfg.index,
            !has_range,
        )
        .await;

        match resolved_bundle {
            SingleHopStaticResult::Forbidden => {
                let sent = LocalResponseWriter::write_sanitized_error(
                    session,
                    403,
                    is_head,
                    policy,
                    resolve_var,
                )
                .await?;
                Ok(StaticOutcome::Served {
                    status: 403,
                    bytes_sent: sent,
                })
            }
            SingleHopStaticResult::NotFound => {
                let sent = LocalResponseWriter::write_sanitized_error(
                    session,
                    404,
                    is_head,
                    policy,
                    resolve_var,
                )
                .await?;
                Ok(StaticOutcome::Served {
                    status: 404,
                    bytes_sent: sent,
                })
            }
            SingleHopStaticResult::InternalRedirect(redir) => {
                Ok(StaticOutcome::InternalRedirect(redir))
            }
            SingleHopStaticResult::DirWithoutIndex {
                dir_path,
                saw_forbidden_index,
            } => {
                if cfg.autoindex && !saw_forbidden_index {
                    return Self::serve_autoindex(
                        session,
                        &dir_path,
                        params.normalized_uri,
                        is_head,
                        policy,
                        resolve_var,
                    )
                    .await;
                }
                let sent = LocalResponseWriter::write_sanitized_error(
                    session,
                    403,
                    is_head,
                    policy,
                    resolve_var,
                )
                .await?;
                Ok(StaticOutcome::Served {
                    status: 403,
                    bytes_sent: sent,
                })
            }
            SingleHopStaticResult::File {
                path,
                meta,
                small_bytes: Some(raw_vec),
            } => {
                let file_len = meta.len();
                let mtime = meta.modified().unwrap_or(UNIX_EPOCH);
                let mtime_secs = mtime
                    .duration_since(UNIX_EPOCH)
                    .unwrap_or(Duration::ZERO)
                    .as_secs();
                let etag_str = format!("\"{mtime_secs:x}-{file_len:x}\"");
                let etag_hv = HeaderValue::from_str(&etag_str).ok();
                let last_modified_hv =
                    format_http_date(mtime).and_then(|s| HeaderValue::from_str(&s).ok());
                let content_type =
                    detect_mime_type(&path, params.mime_types, params.default_type).to_owned();
                let raw_bytes = Bytes::from(raw_vec);

                let comp_cfg = &params.policy.compression;
                let base_mime = content_type.split(';').next().unwrap_or("").trim();
                let gzip_body = if comp_cfg.gzip
                    && raw_bytes.len() >= comp_cfg.gzip_min_length
                    && mime_matches_gzip_types(base_mime, &comp_cfg.gzip_types)
                {
                    compress_full_body(ContentEncoding::Gzip, comp_cfg.gzip_comp_level, &raw_bytes)
                        .map(|gz| (comp_cfg.gzip_comp_level, gz))
                } else {
                    None
                };

                let total_bytes =
                    raw_bytes.len() + gzip_body.as_ref().map_or(0, |(_, gz)| gz.len());
                let asset = CachedStaticAsset {
                    body: raw_bytes,
                    gzip_body,
                    etag_str,
                    etag_hv,
                    last_modified_hv,
                    content_type,
                    inserted_at: Instant::now(),
                    total_bytes,
                };
                if let (Some(cache), Some(key)) = (params.static_cache, cache_key) {
                    cache.insert(key, asset.clone());
                }
                Self::serve_cached_asset(session, &asset, is_head, params, resolve_var).await
            }
            SingleHopStaticResult::File {
                path,
                meta,
                small_bytes: None,
            } => Self::serve_file(session, &path, &meta, is_head, params, resolve_var).await,
        }
    }

    async fn serve_cached_asset<'a, F>(
        session: &mut Session,
        asset: &CachedStaticAsset,
        is_head: bool,
        params: &StaticServeParams<'a>,
        resolve_var: &F,
    ) -> PingoraResult<StaticOutcome>
    where
        F: Fn(&str) -> Option<Cow<'a, str>>,
    {
        let emit_etag = params.cfg.etag.unwrap_or(true);
        let policy = params.policy;

        if emit_etag
            && let Some(inm) = session
                .req_header()
                .headers
                .get(header::IF_NONE_MATCH)
                .and_then(|v| v.to_str().ok())
            && etag_matches(inm, &asset.etag_str)
        {
            let mut hdrs = Vec::with_capacity(2);
            if let Some(ref hv) = asset.etag_hv {
                hdrs.push((header::ETAG, hv.clone()));
            }
            if let Some(ref hv) = asset.last_modified_hv {
                hdrs.push((header::LAST_MODIFIED, hv.clone()));
            }
            LocalResponseWriter::write_buffered(
                session,
                304,
                None,
                &hdrs,
                Bytes::new(),
                policy,
                resolve_var,
            )
            .await?;
            return Ok(StaticOutcome::Served {
                status: 304,
                bytes_sent: 0,
            });
        }

        let mut resp = ResponseHeader::build(200, Some(8)).or_err(
            ErrorType::InternalError,
            "failed to build cached static ResponseHeader",
        )?;
        let _ = resp.insert_header(header::CONTENT_TYPE, asset.content_type.as_str());
        let _ = resp.insert_header(header::ACCEPT_RANGES, ACCEPT_RANGES_BYTES.clone());
        if emit_etag && let Some(ref hv) = asset.etag_hv {
            let _ = resp.insert_header(header::ETAG, hv.clone());
        }
        if let Some(ref hv) = asset.last_modified_hv {
            let _ = resp.insert_header(header::LAST_MODIFIED, hv.clone());
        }

        let mut scratch = String::new();
        policy.apply_headers(&mut resp, None, &mut scratch, resolve_var);

        let mut final_body = asset.body.clone();
        let comp_cfg = &policy.compression;
        if !is_head
            && !final_body.is_empty()
            && (comp_cfg.gzip || comp_cfg.brotli || comp_cfg.zstd)
            && final_body.len() >= comp_cfg.gzip_min_length
        {
            let accept_enc = session
                .req_header()
                .headers
                .get(header::ACCEPT_ENCODING)
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned);
            if let Some(enc) = policy.negotiate_compression(
                &mut resp,
                accept_enc.as_deref(),
                Some(final_body.len()),
            ) {
                if enc == ContentEncoding::Gzip
                    && let Some((cached_lvl, ref gz)) = asset.gzip_body
                    && cached_lvl == comp_cfg.gzip_comp_level
                {
                    final_body = gz.clone();
                } else if let Some(compressed) =
                    compress_full_body(enc, comp_cfg.gzip_comp_level, &final_body)
                {
                    final_body = compressed;
                }
            }
        }

        let _ = resp.set_content_length(final_body.len());
        let no_body = is_head || final_body.is_empty();
        session
            .write_response_header(Box::new(resp), no_body)
            .await?;

        if no_body {
            if !is_head {
                session
                    .write_response_body(Some(Bytes::new()), true)
                    .await?;
            }
            return Ok(StaticOutcome::Served {
                status: 200,
                bytes_sent: 0,
            });
        }

        let len = final_body.len();
        session.write_response_body(Some(final_body), true).await?;
        Ok(StaticOutcome::Served {
            status: 200,
            bytes_sent: len,
        })
    }

    async fn serve_resolved_path<'a, F>(
        session: &mut Session,
        base_dir_str: &str,
        target_path: &Path,
        is_head: bool,
        params: &StaticServeParams<'a>,
        resolve_var: &F,
    ) -> PingoraResult<StaticOutcome>
    where
        F: Fn(&str) -> Option<Cow<'a, str>>,
    {
        let cfg = params.cfg;
        let policy = params.policy;
        let Ok(meta) = tokio::fs::metadata(target_path).await else {
            let sent = LocalResponseWriter::write_sanitized_error(
                session,
                404,
                is_head,
                policy,
                resolve_var,
            )
            .await?;
            return Ok(StaticOutcome::Served {
                status: 404,
                bytes_sent: sent,
            });
        };

        if meta.is_dir() {
            let default_idx = [String::from("index.html")];
            let indexes: &[String] = if cfg.index.is_empty() {
                &default_idx
            } else {
                &cfg.index
            };
            let mut saw_forbidden_index = false;
            for idx_name in indexes {
                if idx_name.starts_with('/') {
                    return Ok(StaticOutcome::InternalRedirect(idx_name.clone()));
                }
                if idx_name.contains("..") || idx_name.contains('\\') || idx_name.contains('\0') {
                    saw_forbidden_index = true;
                    continue;
                }
                match resolve_contained_index_candidate(
                    base_dir_str,
                    target_path,
                    idx_name,
                    &cfg.disable_symlinks,
                )
                .await
                {
                    IndexResolution::ResolvedFile(canonical_idx, idx_meta) => {
                        return Self::serve_file(
                            session,
                            &canonical_idx,
                            &idx_meta,
                            is_head,
                            params,
                            resolve_var,
                        )
                        .await;
                    }
                    IndexResolution::Forbidden => {
                        saw_forbidden_index = true;
                    }
                    IndexResolution::NotFound => {}
                }
            }

            if cfg.autoindex && !saw_forbidden_index {
                return Self::serve_autoindex(
                    session,
                    target_path,
                    params.normalized_uri,
                    is_head,
                    policy,
                    resolve_var,
                )
                .await;
            }

            let sent = LocalResponseWriter::write_sanitized_error(
                session,
                403,
                is_head,
                policy,
                resolve_var,
            )
            .await?;
            return Ok(StaticOutcome::Served {
                status: 403,
                bytes_sent: sent,
            });
        }

        Self::serve_file(session, target_path, &meta, is_head, params, resolve_var).await
    }

    async fn serve_file<'a, F>(
        session: &mut Session,
        file_path: &Path,
        meta: &std::fs::Metadata,
        is_head: bool,
        params: &StaticServeParams<'a>,
        resolve_var: &F,
    ) -> PingoraResult<StaticOutcome>
    where
        F: Fn(&str) -> Option<Cow<'a, str>>,
    {
        let emit_etag = params.cfg.etag.unwrap_or(true);
        let mime_types = params.mime_types;
        let default_type = params.default_type;
        let policy = params.policy;
        let file_len = meta.len();
        let mtime = meta.modified().unwrap_or(UNIX_EPOCH);
        let mtime_secs = mtime
            .duration_since(UNIX_EPOCH)
            .unwrap_or(Duration::ZERO)
            .as_secs();
        // Nginx ETag format: `"<mtime_hex>-<size_hex>"`
        let etag_val = format!("\"{mtime_secs:x}-{file_len:x}\"");
        let last_mod_str = format_http_date(mtime);
        let content_type = detect_mime_type(file_path, mime_types, default_type);

        // Conditional `If-None-Match` (`304 Not Modified`)
        if emit_etag
            && let Some(inm) = session
                .req_header()
                .headers
                .get(header::IF_NONE_MATCH)
                .and_then(|v| v.to_str().ok())
            && etag_matches(inm, &etag_val)
        {
            let mut hdrs = Vec::with_capacity(2);
            if let Ok(hv) = HeaderValue::from_str(&etag_val) {
                hdrs.push((header::ETAG, hv));
            }
            if let Some(ref lm) = last_mod_str
                && let Ok(hv) = HeaderValue::from_str(lm)
            {
                hdrs.push((header::LAST_MODIFIED, hv));
            }
            LocalResponseWriter::write_buffered(
                session,
                304,
                None,
                &hdrs,
                Bytes::new(),
                policy,
                resolve_var,
            )
            .await?;
            return Ok(StaticOutcome::Served {
                status: 304,
                bytes_sent: 0,
            });
        }

        // Single-range `Range: bytes=start-end` support (`206` / `416`)
        let range_hdr = session
            .req_header()
            .headers
            .get(header::RANGE)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);

        let (status, start_pos, send_len, content_range_hdr) = if let Some(ref raw_range) =
            range_hdr
            && let Some(parsed) = parse_single_byte_range(raw_range, file_len)
        {
            match parsed {
                Ok((start, end)) => {
                    let len = end.saturating_sub(start).saturating_add(1);
                    let cr = format!("bytes {start}-{end}/{file_len}");
                    (206_u16, start, len, Some(cr))
                }
                Err(()) => {
                    let cr = format!("bytes */{file_len}");
                    let mut extra = Vec::new();
                    if let Ok(hv) = HeaderValue::from_str(&cr) {
                        extra.push((header::CONTENT_RANGE, hv));
                    }
                    let sent = LocalResponseWriter::write_buffered(
                        session,
                        416,
                        Some("text/plain"),
                        &extra,
                        Bytes::from_static(b"Range Not Satisfiable\n"),
                        policy,
                        resolve_var,
                    )
                    .await?;
                    return Ok(StaticOutcome::Served {
                        status: 416,
                        bytes_sent: sent,
                    });
                }
            }
        } else {
            (200_u16, 0_u64, file_len, None)
        };

        let mut resp = ResponseHeader::build(status, Some(8)).or_err(
            ErrorType::InternalError,
            "failed to build static file ResponseHeader",
        )?;
        let _ = resp.insert_header(header::CONTENT_TYPE, content_type);
        let _ = resp.insert_header(header::ACCEPT_RANGES, "bytes");
        if emit_etag {
            let _ = resp.insert_header(header::ETAG, &etag_val);
        }
        if let Some(ref lm) = last_mod_str {
            let _ = resp.insert_header(header::LAST_MODIFIED, lm);
        }
        if let Some(ref cr) = content_range_hdr {
            let _ = resp.insert_header(header::CONTENT_RANGE, cr);
        }

        let known_usize = usize::try_from(send_len).ok();
        let mut compressor = LocalResponseWriter::begin_streaming(
            session,
            resp,
            known_usize,
            is_head,
            policy,
            resolve_var,
        )
        .await?;

        if is_head || send_len == 0 {
            if !is_head {
                LocalResponseWriter::write_stream_chunk(
                    session,
                    &mut compressor,
                    Bytes::new(),
                    true,
                )
                .await?;
            }
            return Ok(StaticOutcome::Served {
                status,
                bytes_sent: 0,
            });
        }

        let Ok(mut file) = tokio::fs::File::open(file_path).await else {
            return Err(Error::explain(
                ErrorType::HTTPStatus(404),
                "static file disappeared before read",
            ));
        };
        if start_pos > 0 {
            file.seek(std::io::SeekFrom::Start(start_pos))
                .await
                .or_err(ErrorType::InternalError, "failed to seek static file")?;
        }

        let mut remaining = send_len;
        let mut total_sent = 0_usize;

        while remaining > 0 {
            let to_read = usize::try_from(remaining.min(64 * 1024)).unwrap_or(64 * 1024);
            let mut chunk = vec![0_u8; to_read];
            let n = file
                .read(&mut chunk)
                .await
                .or_err(ErrorType::InternalError, "failed reading static file chunk")?;
            if n == 0 {
                break;
            }
            chunk.truncate(n);
            remaining = remaining.saturating_sub(n as u64);
            let eos = remaining == 0;
            total_sent += LocalResponseWriter::write_stream_chunk(
                session,
                &mut compressor,
                Bytes::from(chunk),
                eos,
            )
            .await?;
        }

        if remaining > 0 {
            total_sent += LocalResponseWriter::write_stream_chunk(
                session,
                &mut compressor,
                Bytes::new(),
                true,
            )
            .await?;
        }

        Ok(StaticOutcome::Served {
            status,
            bytes_sent: total_sent,
        })
    }

    async fn serve_autoindex<'a, F>(
        session: &mut Session,
        dir_path: &Path,
        normalized_uri: &str,
        is_head: bool,
        policy: &CompiledResponsePolicy,
        resolve_var: &F,
    ) -> PingoraResult<StaticOutcome>
    where
        F: Fn(&str) -> Option<Cow<'a, str>>,
    {
        let Ok(mut rd) = tokio::fs::read_dir(dir_path).await else {
            let sent = LocalResponseWriter::write_sanitized_error(
                session,
                403,
                is_head,
                policy,
                resolve_var,
            )
            .await?;
            return Ok(StaticOutcome::Served {
                status: 403,
                bytes_sent: sent,
            });
        };

        let mut names: Vec<String> = Vec::new();
        while let Ok(Some(entry)) = rd.next_entry().await {
            let mut name = entry.file_name().to_string_lossy().into_owned();
            if let Ok(ft) = entry.file_type().await
                && ft.is_dir()
            {
                name.push('/');
            }
            names.push(name);
        }
        names.sort();

        let escaped_title = escape_html(normalized_uri);
        let mut html = format!(
            "<html><head><title>Index of {escaped_title}</title></head><body><h1>Index of {escaped_title}</h1><hr><pre><a href=\"../\">../</a>\n"
        );
        for name in names {
            let esc = escape_html(&name);
            html.push_str(&format!("<a href=\"{esc}\">{esc}</a>\n"));
        }
        html.push_str("</pre><hr></body></html>\n");

        let sent = LocalResponseWriter::write_buffered(
            session,
            200,
            Some("text/html; charset=utf-8"),
            &[],
            Bytes::from(html),
            policy,
            resolve_var,
        )
        .await?;
        Ok(StaticOutcome::Served {
            status: 200,
            bytes_sent: sent,
        })
    }
}

#[derive(Debug)]
enum ContainedPathResolution {
    Resolved(PathBuf),
    NotFound,
    Forbidden,
}

#[derive(Debug)]
enum IndexResolution {
    ResolvedFile(PathBuf, std::fs::Metadata),
    NotFound,
    Forbidden,
}

/// Checks a single filesystem entry against `disable_symlinks` (`NGN-SEC-004`).
fn check_component_symlink_policy(
    entry_path: &Path,
    canonical_from: Option<&Path>,
    policy: &DisableSymlinks,
) -> Result<std::fs::Metadata, ContainedPathResolution> {
    let lstat = std::fs::symlink_metadata(entry_path).map_err(|e| {
        if e.kind() == std::io::ErrorKind::PermissionDenied {
            ContainedPathResolution::Forbidden
        } else {
            ContainedPathResolution::NotFound
        }
    })?;

    if !lstat.file_type().is_symlink() {
        return Ok(lstat);
    }

    // If `from=<prefix>` is configured and `entry_path` is strictly above `canonical_from`, allow.
    if let Some(from_dir) = canonical_from
        && !entry_path.starts_with(from_dir)
    {
        return std::fs::metadata(entry_path).map_err(|_| ContainedPathResolution::NotFound);
    }

    match policy {
        DisableSymlinks::Off => {
            std::fs::metadata(entry_path).map_err(|_| ContainedPathResolution::NotFound)
        }
        DisableSymlinks::On { .. } => Err(ContainedPathResolution::Forbidden),
        DisableSymlinks::IfNotOwner { .. } => {
            let target_meta =
                std::fs::metadata(entry_path).map_err(|_| ContainedPathResolution::Forbidden)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                if lstat.uid() != target_meta.uid() {
                    return Err(ContainedPathResolution::Forbidden);
                }
            }
            Ok(target_meta)
        }
    }
}

fn verify_walk_and_containment_sync(
    base_owned: &Path,
    start_dir: &Path,
    rel_path: &Path,
    policy: &DisableSymlinks,
) -> ContainedPathResolution {
    let canonical_from: Option<PathBuf> = match policy {
        DisableSymlinks::Off => None,
        DisableSymlinks::On { from } | DisableSymlinks::IfNotOwner { from } => {
            from.as_deref().and_then(|p| std::fs::canonicalize(p).ok())
        }
    };

    // Check `base_owned` itself when symlink checking is enabled (unless `from` is deeper than `base_owned`).
    if !matches!(policy, DisableSymlinks::Off)
        && let Err(res) =
            check_component_symlink_policy(base_owned, canonical_from.as_deref(), policy)
    {
        return res;
    }

    let Ok(canonical_base) = std::fs::canonicalize(base_owned) else {
        return ContainedPathResolution::NotFound;
    };

    let mut cur = if start_dir == base_owned {
        canonical_base.clone()
    } else {
        match std::fs::canonicalize(start_dir) {
            Ok(c) if c.starts_with(&canonical_base) => c,
            Ok(_) => return ContainedPathResolution::Forbidden,
            Err(_) => return ContainedPathResolution::NotFound,
        }
    };

    for comp in rel_path.components() {
        match comp {
            Component::CurDir => {}
            Component::Normal(seg) => {
                cur.push(seg);
                if let Err(res) =
                    check_component_symlink_policy(&cur, canonical_from.as_deref(), policy)
                {
                    return res;
                }
            }
            _ => return ContainedPathResolution::Forbidden,
        }
    }

    let Ok(canonical_target) = std::fs::canonicalize(&cur) else {
        return ContainedPathResolution::NotFound;
    };
    if canonical_target.starts_with(&canonical_base) {
        ContainedPathResolution::Resolved(canonical_target)
    } else {
        ContainedPathResolution::Forbidden
    }
}

enum SingleHopStaticResult {
    File {
        path: PathBuf,
        meta: std::fs::Metadata,
        small_bytes: Option<Vec<u8>>,
    },
    DirWithoutIndex {
        dir_path: PathBuf,
        saw_forbidden_index: bool,
    },
    InternalRedirect(String),
    NotFound,
    Forbidden,
}

async fn resolve_and_read_single_hop(
    base_dir: &str,
    location_prefix: &str,
    normalized_uri: &str,
    is_alias: bool,
    disable_symlinks: &DisableSymlinks,
    indexes: &[String],
    allow_small_read: bool,
) -> SingleHopStaticResult {
    let rel_raw = if is_alias {
        normalized_uri
            .strip_prefix(location_prefix)
            .unwrap_or(normalized_uri)
    } else {
        normalized_uri
    };
    let rel_trimmed = rel_raw.trim_start_matches('/');
    let rel_path_check = Path::new(rel_trimmed);
    for comp in rel_path_check.components() {
        if !matches!(comp, Component::Normal(_) | Component::CurDir) {
            return SingleHopStaticResult::Forbidden;
        }
    }

    let base_owned = PathBuf::from(base_dir);
    let rel_owned = PathBuf::from(rel_trimmed);
    let policy = disable_symlinks.clone();
    let idx_list: Vec<String> = if indexes.is_empty() {
        vec![String::from("index.html")]
    } else {
        indexes.to_vec()
    };

    tokio::task::spawn_blocking(move || {
        let resolved =
            match verify_walk_and_containment_sync(&base_owned, &base_owned, &rel_owned, &policy) {
                ContainedPathResolution::Resolved(p) => p,
                ContainedPathResolution::Forbidden => return SingleHopStaticResult::Forbidden,
                ContainedPathResolution::NotFound => return SingleHopStaticResult::NotFound,
            };

        let Ok(meta) = std::fs::metadata(&resolved) else {
            return SingleHopStaticResult::NotFound;
        };

        let (file_path, file_meta) = if meta.is_dir() {
            let mut saw_forbidden = false;
            let mut chosen: Option<(PathBuf, std::fs::Metadata)> = None;
            for idx_name in &idx_list {
                if idx_name.starts_with('/') {
                    return SingleHopStaticResult::InternalRedirect(idx_name.clone());
                }
                if idx_name.contains("..") || idx_name.contains('\\') || idx_name.contains('\0') {
                    saw_forbidden = true;
                    continue;
                }
                let idx_rel = Path::new(idx_name);
                if idx_rel
                    .components()
                    .any(|c| !matches!(c, Component::Normal(_) | Component::CurDir))
                {
                    saw_forbidden = true;
                    continue;
                }
                match verify_walk_and_containment_sync(&base_owned, &resolved, idx_rel, &policy) {
                    ContainedPathResolution::Resolved(canon_idx) => {
                        if let Ok(m) = std::fs::metadata(&canon_idx)
                            && m.is_file()
                        {
                            chosen = Some((canon_idx, m));
                            break;
                        }
                    }
                    ContainedPathResolution::Forbidden => saw_forbidden = true,
                    ContainedPathResolution::NotFound => {}
                }
            }
            match chosen {
                Some(pair) => pair,
                None => {
                    return SingleHopStaticResult::DirWithoutIndex {
                        dir_path: resolved,
                        saw_forbidden_index: saw_forbidden,
                    };
                }
            }
        } else {
            (resolved, meta)
        };

        let small_bytes =
            if allow_small_read && file_meta.len() <= STATIC_CACHE_MAX_FILE_BYTES as u64 {
                std::fs::read(&file_path).ok()
            } else {
                None
            };

        SingleHopStaticResult::File {
            path: file_path,
            meta: file_meta,
            small_bytes,
        }
    })
    .await
    .unwrap_or(SingleHopStaticResult::NotFound)
}

/// Resolves `normalized_uri` against `base_dir` (`root` or `alias`) on `spawn_blocking`, enforcing
/// `disable_symlinks` (`NGN-SEC-004`) and canonical root containment (`canonical_target.starts_with(&canonical_base)`).
async fn resolve_contained_path(
    base_dir: &str,
    location_prefix: &str,
    normalized_uri: &str,
    is_alias: bool,
    disable_symlinks: &DisableSymlinks,
) -> ContainedPathResolution {
    let rel_raw = if is_alias {
        normalized_uri
            .strip_prefix(location_prefix)
            .unwrap_or(normalized_uri)
    } else {
        normalized_uri
    };
    let rel_trimmed = rel_raw.trim_start_matches('/');

    // Reject any `..` or root/prefix components before touching filesystem.
    let rel_path_check = Path::new(rel_trimmed);
    for comp in rel_path_check.components() {
        if !matches!(comp, Component::Normal(_) | Component::CurDir) {
            return ContainedPathResolution::Forbidden;
        }
    }

    let base_owned = PathBuf::from(base_dir);
    let rel_owned = PathBuf::from(rel_trimmed);
    let policy = disable_symlinks.clone();

    tokio::task::spawn_blocking(move || {
        verify_walk_and_containment_sync(&base_owned, &base_owned, &rel_owned, &policy)
    })
    .await
    .unwrap_or(ContainedPathResolution::NotFound)
}

/// Resolves a directory `index` candidate on `spawn_blocking`, enforcing `disable_symlinks` (`NGN-SEC-004`)
/// and canonical root containment (`NGN-SEC-035`) so symlinked `index.html` files cannot escape `root`/`alias`.
async fn resolve_contained_index_candidate(
    base_dir: &str,
    target_dir: &Path,
    idx_name: &str,
    disable_symlinks: &DisableSymlinks,
) -> IndexResolution {
    let idx_rel = Path::new(idx_name);
    for comp in idx_rel.components() {
        if !matches!(comp, Component::Normal(_) | Component::CurDir) {
            return IndexResolution::Forbidden;
        }
    }
    let base_owned = PathBuf::from(base_dir);
    let dir_owned = target_dir.to_path_buf();
    let idx_owned = PathBuf::from(idx_name);
    let policy = disable_symlinks.clone();

    tokio::task::spawn_blocking(move || {
        match verify_walk_and_containment_sync(&base_owned, &dir_owned, &idx_owned, &policy) {
            ContainedPathResolution::Resolved(canonical_idx) => {
                match std::fs::metadata(&canonical_idx) {
                    Ok(meta) if meta.is_file() => {
                        IndexResolution::ResolvedFile(canonical_idx, meta)
                    }
                    _ => IndexResolution::NotFound,
                }
            }
            ContainedPathResolution::Forbidden => IndexResolution::Forbidden,
            ContainedPathResolution::NotFound => IndexResolution::NotFound,
        }
    })
    .await
    .unwrap_or(IndexResolution::NotFound)
}

fn etag_matches(if_none_match: &str, current_etag: &str) -> bool {
    let stripped_cur = current_etag.strip_prefix("W/").unwrap_or(current_etag);
    for item in if_none_match.split(',') {
        let tok = item.trim();
        if tok == "*" {
            return true;
        }
        let stripped_tok = tok.strip_prefix("W/").unwrap_or(tok);
        if stripped_tok == stripped_cur {
            return true;
        }
    }
    false
}

/// Parses a single HTTP `Range: bytes=start-end` header against `file_len`.
/// Returns `None` if not a single byte range (falls back to `200 OK`), `Some(Err(()))` for `416`.
fn parse_single_byte_range(raw: &str, file_len: u64) -> Option<Result<(u64, u64), ()>> {
    let spec = raw.trim().strip_prefix("bytes=")?;
    if spec.contains(',') {
        // Multi-range requests fall back cleanly to full 200 response or Pingora cache range filter.
        return None;
    }
    let (start_s, end_s) = spec.split_once('-')?;
    if file_len == 0 {
        return Some(Err(()));
    }
    if start_s.is_empty() {
        // Suffix range `bytes=-500`
        let suffix = end_s.parse::<u64>().ok()?;
        if suffix == 0 {
            return Some(Err(()));
        }
        let start = file_len.saturating_sub(suffix);
        return Some(Ok((start, file_len - 1)));
    }
    let start = start_s.parse::<u64>().ok()?;
    if start >= file_len {
        return Some(Err(()));
    }
    let end = if end_s.is_empty() {
        file_len - 1
    } else {
        let parsed_end = end_s.parse::<u64>().ok()?;
        if parsed_end < start {
            return Some(Err(()));
        }
        parsed_end.min(file_len - 1)
    };
    Some(Ok((start, end)))
}

fn detect_mime_type<'a>(
    path: &Path,
    custom_types: &'a BTreeMap<String, String>,
    default_type: &'a str,
) -> &'a str {
    let Some(ext) = path.extension().and_then(|e| e.to_str()) else {
        return default_type;
    };
    let lower = ext.to_ascii_lowercase();
    if let Some(found) = custom_types.get(&lower) {
        return found.as_str();
    }
    match lower.as_str() {
        "html" | "htm" => "text/html",
        "css" => "text/css",
        "js" | "mjs" => "application/javascript",
        "json" => "application/json",
        "txt" => "text/plain",
        "xml" => "application/xml",
        "svg" => "image/svg+xml",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "gif" => "image/gif",
        "webp" => "image/webp",
        "ico" => "image/x-icon",
        "wasm" => "application/wasm",
        "pdf" => "application/pdf",
        _ => default_type,
    }
}

fn escape_html(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}
