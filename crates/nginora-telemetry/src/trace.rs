//! W3C Trace Context (`traceparent` / `tracestate`) propagator, span builder, and lightweight
//! non-blocking OpenTelemetry OTLP/HTTP JSON span recorder.

use std::borrow::Cow;
use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use nginora_config::TracingConfig;
use serde::{Deserialize, Serialize};
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;

use crate::error::{TelemetryError, TraceContextError};
use crate::request_id::{next_non_zero_bytes16, next_non_zero_u64};

/// Canonical HTTP header name for W3C Traceparent.
pub const TRACEPARENT_HEADER: &str = "traceparent";

/// Canonical HTTP header name for W3C Tracestate.
pub const TRACESTATE_HEADER: &str = "tracestate";

/// Default bounded capacity of the non-blocking OTLP span export queue.
pub const DEFAULT_SPAN_QUEUE_CAPACITY: usize = 8192;

/// Maximum number of vendor `key=value` entries allowed in W3C `tracestate`.
pub const MAX_TRACESTATE_ENTRIES: usize = 32;

/// Maximum byte length accepted for an incoming W3C `tracestate` header (`NGN-SEC-060`).
pub const MAX_TRACESTATE_HEADER_BYTES: usize = 4096;

/// Maximum number of attributes recorded on any single OpenTelemetry span (`NGN-SEC-060`).
pub const MAX_SPAN_ATTRIBUTES: usize = 64;

/// Default maximum span count per OTLP/HTTP JSON export batch (`NGN-SEC-061`).
pub const DEFAULT_OTLP_BATCH_SIZE: usize = 512;

/// Default periodic flush interval for the OTLP/HTTP background exporter (`NGN-SEC-061`).
pub const DEFAULT_OTLP_FLUSH_INTERVAL: Duration = Duration::from_secs(2);

/// Default strict per-batch HTTP export timeout for the OTLP/HTTP exporter (`NGN-SEC-061`).
pub const DEFAULT_OTLP_EXPORT_TIMEOUT: Duration = Duration::from_secs(3);

/// Canonical OTLP/gRPC `TraceService/Export` HTTP/2 path (`:4317`).
pub const OTLP_GRPC_EXPORT_PATH: &str =
    "/opentelemetry.proto.collector.trace.v1.TraceService/Export";

const LOWER_HEX: [u8; 16] = *b"0123456789abcdef";

#[inline]
const fn decode_lower_hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        _ => None,
    }
}

#[inline]
fn decode_lower_hex_byte(hi: u8, lo: u8) -> Option<u8> {
    let h = decode_lower_hex_nibble(hi)?;
    let l = decode_lower_hex_nibble(lo)?;
    Some((h << 4) | l)
}

#[inline]
fn encode_lower_hex_byte(byte: u8) -> (u8, u8) {
    let hi = LOWER_HEX
        .get(usize::from(byte >> 4))
        .copied()
        .unwrap_or(b'0');
    let lo = LOWER_HEX
        .get(usize::from(byte & 0x0F))
        .copied()
        .unwrap_or(b'0');
    (hi, lo)
}

/// 128-bit W3C Trace ID (always non-zero, formatted as 32 lowercase hex characters).
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct TraceId([u8; 16]);

impl TraceId {
    /// Generates a new lock-free, guaranteed non-zero 128-bit [`TraceId`].
    #[must_use]
    pub fn generate() -> Self {
        Self(next_non_zero_bytes16())
    }

    /// Constructs a [`TraceId`] from raw 16 bytes, returning `None` if all bytes are zero.
    #[must_use]
    pub fn from_bytes(bytes: [u8; 16]) -> Option<Self> {
        if bytes == [0_u8; 16] {
            None
        } else {
            Some(Self(bytes))
        }
    }

    /// Parses a strict 32-character lowercase hexadecimal W3C `trace-id`.
    ///
    /// Rejects uppercase hex characters and the all-zero `00000000000000000000000000000000` ID
    /// per the W3C Trace Context specification.
    ///
    /// # Errors
    ///
    /// Returns [`TraceContextError::InvalidTraceId`] if the input is malformed or all zeros.
    pub fn from_hex(hex_str: &str) -> Result<Self, TraceContextError> {
        let raw = hex_str.as_bytes();
        if raw.len() != 32 {
            return Err(TraceContextError::InvalidTraceId);
        }
        let mut out = [0_u8; 16];
        for (idx, slot) in out.iter_mut().enumerate() {
            let hi = raw
                .get(idx * 2)
                .copied()
                .ok_or(TraceContextError::InvalidTraceId)?;
            let lo = raw
                .get(idx * 2 + 1)
                .copied()
                .ok_or(TraceContextError::InvalidTraceId)?;
            *slot = decode_lower_hex_byte(hi, lo).ok_or(TraceContextError::InvalidTraceId)?;
        }
        Self::from_bytes(out).ok_or(TraceContextError::InvalidTraceId)
    }

    /// Returns the raw 16-byte representation.
    #[inline]
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }

    /// Encodes this [`TraceId`] into a stack-allocated 32-byte lowercase hex array.
    #[inline]
    #[must_use]
    pub fn to_hex_bytes(&self) -> [u8; 32] {
        let mut out = [0_u8; 32];
        for (idx, &b) in self.0.iter().enumerate() {
            let (hi, lo) = encode_lower_hex_byte(b);
            if let Some(s_hi) = out.get_mut(idx * 2) {
                *s_hi = hi;
            }
            if let Some(s_lo) = out.get_mut(idx * 2 + 1) {
                *s_lo = lo;
            }
        }
        out
    }

    /// Encodes this [`TraceId`] as a 32-character lowercase hex `String`.
    #[must_use]
    pub fn to_hex_string(&self) -> String {
        let hex = self.to_hex_bytes();
        std::str::from_utf8(&hex).unwrap_or("").to_owned()
    }

    /// Extracts the lower 64 bits for deterministic trace-ID ratio sampling.
    #[inline]
    #[must_use]
    pub fn sampling_u64(&self) -> u64 {
        let mut lo = [0_u8; 8];
        if let Some(src) = self.0.get(8..16) {
            lo.copy_from_slice(src);
        }
        u64::from_be_bytes(lo)
    }
}

impl fmt::Display for TraceId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let hex = self.to_hex_bytes();
        f.write_str(std::str::from_utf8(&hex).unwrap_or(""))
    }
}

impl fmt::Debug for TraceId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "TraceId({self})")
    }
}

impl Serialize for TraceId {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        let hex = self.to_hex_bytes();
        serializer.serialize_str(std::str::from_utf8(&hex).unwrap_or(""))
    }
}

impl<'de> Deserialize<'de> for TraceId {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let s = String::deserialize(deserializer)?;
        Self::from_hex(&s).map_err(serde::de::Error::custom)
    }
}

/// 64-bit W3C Span / Parent ID (always non-zero, formatted as 16 lowercase hex characters).
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct SpanId([u8; 8]);

impl SpanId {
    /// Generates a new lock-free, guaranteed non-zero 64-bit [`SpanId`].
    #[must_use]
    pub fn generate() -> Self {
        Self(next_non_zero_u64().to_be_bytes())
    }

    /// Constructs a [`SpanId`] from raw 8 bytes, returning `None` if all bytes are zero.
    #[must_use]
    pub fn from_bytes(bytes: [u8; 8]) -> Option<Self> {
        if bytes == [0_u8; 8] {
            None
        } else {
            Some(Self(bytes))
        }
    }

    /// Parses a strict 16-character lowercase hexadecimal W3C `parent-id` / `span-id`.
    ///
    /// # Errors
    ///
    /// Returns [`TraceContextError::InvalidSpanId`] if the input is malformed or all zeros.
    pub fn from_hex(hex_str: &str) -> Result<Self, TraceContextError> {
        let raw = hex_str.as_bytes();
        if raw.len() != 16 {
            return Err(TraceContextError::InvalidSpanId);
        }
        let mut out = [0_u8; 8];
        for (idx, slot) in out.iter_mut().enumerate() {
            let hi = raw
                .get(idx * 2)
                .copied()
                .ok_or(TraceContextError::InvalidSpanId)?;
            let lo = raw
                .get(idx * 2 + 1)
                .copied()
                .ok_or(TraceContextError::InvalidSpanId)?;
            *slot = decode_lower_hex_byte(hi, lo).ok_or(TraceContextError::InvalidSpanId)?;
        }
        Self::from_bytes(out).ok_or(TraceContextError::InvalidSpanId)
    }

    /// Returns the raw 8-byte representation.
    #[inline]
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 8] {
        &self.0
    }

    /// Encodes this [`SpanId`] into a stack-allocated 16-byte lowercase hex array.
    #[inline]
    #[must_use]
    pub fn to_hex_bytes(&self) -> [u8; 16] {
        let mut out = [0_u8; 16];
        for (idx, &b) in self.0.iter().enumerate() {
            let (hi, lo) = encode_lower_hex_byte(b);
            if let Some(s_hi) = out.get_mut(idx * 2) {
                *s_hi = hi;
            }
            if let Some(s_lo) = out.get_mut(idx * 2 + 1) {
                *s_lo = lo;
            }
        }
        out
    }

    /// Encodes this [`SpanId`] as a 16-character lowercase hex `String`.
    #[must_use]
    pub fn to_hex_string(&self) -> String {
        let hex = self.to_hex_bytes();
        std::str::from_utf8(&hex).unwrap_or("").to_owned()
    }
}

impl fmt::Display for SpanId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let hex = self.to_hex_bytes();
        f.write_str(std::str::from_utf8(&hex).unwrap_or(""))
    }
}

impl fmt::Debug for SpanId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SpanId({self})")
    }
}

impl Serialize for SpanId {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        let hex = self.to_hex_bytes();
        serializer.serialize_str(std::str::from_utf8(&hex).unwrap_or(""))
    }
}

impl<'de> Deserialize<'de> for SpanId {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let s = String::deserialize(deserializer)?;
        Self::from_hex(&s).map_err(serde::de::Error::custom)
    }
}

/// 8-bit W3C `trace-flags` field.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub struct TraceFlags(pub u8);

impl TraceFlags {
    /// Empty flags (`00` — not sampled).
    pub const NONE: Self = Self(0x00);

    /// W3C `sampled` bit (`01`).
    pub const SAMPLED: Self = Self(0x01);

    /// Creates [`TraceFlags`] from a boolean `sampled` decision.
    #[inline]
    #[must_use]
    pub const fn from_sampled(sampled: bool) -> Self {
        if sampled { Self::SAMPLED } else { Self::NONE }
    }

    /// Returns `true` if the `sampled` bit (`0x01`) is set.
    #[inline]
    #[must_use]
    pub const fn is_sampled(self) -> bool {
        (self.0 & 0x01) != 0
    }
}

/// Stack-allocated, zero-heap-allocation 55-byte formatted W3C `traceparent` header value
/// (`"00-<32-hex-trace-id>-<16-hex-span-id>-<2-hex-flags>"`).
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct TraceParentHeader([u8; 55]);

impl TraceParentHeader {
    /// Returns the 55-byte ASCII `&str` suitable for direct `HeaderValue::from_bytes` injection.
    #[inline]
    #[must_use]
    pub fn as_str(&self) -> &str {
        std::str::from_utf8(&self.0).unwrap_or("")
    }

    /// Returns the raw 55-byte ASCII slice.
    #[inline]
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 55] {
        &self.0
    }
}

impl AsRef<str> for TraceParentHeader {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl fmt::Display for TraceParentHeader {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl fmt::Debug for TraceParentHeader {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "TraceParentHeader({:?})", self.as_str())
    }
}

/// Parsed W3C `traceparent` header (`version-trace_id-parent_id-trace_flags`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct TraceParent {
    /// W3C traceparent version (currently `0x00`).
    pub version: u8,
    /// Globally unique 128-bit trace identifier.
    pub trace_id: TraceId,
    /// Caller's 64-bit span identifier (`parent-id`).
    pub parent_id: SpanId,
    /// W3C trace flags (`0x01` = sampled).
    pub flags: TraceFlags,
}

impl TraceParent {
    /// Constructs a version `00` [`TraceParent`].
    #[inline]
    #[must_use]
    pub const fn new(trace_id: TraceId, parent_id: SpanId, sampled: bool) -> Self {
        Self {
            version: 0x00,
            trace_id,
            parent_id,
            flags: TraceFlags::from_sampled(sampled),
        }
    }

    /// Parses a W3C `traceparent` header according to the W3C Trace Context Level 1 specification.
    ///
    /// - Trims optional HTTP whitespace (`' '` and `'\t'`) without stripping CR/LF.
    /// - Rejects version `ff` and uppercase hex digits.
    /// - Rejects extra trailing `-` fields when `version == 00`, while tolerating trailing `-`
    ///   fields for future versions `01..=fe` (provided they contain only safe printable ASCII).
    /// - Rejects all-zero `trace-id` or all-zero `parent-id`.
    ///
    /// # Errors
    ///
    /// Returns [`TraceContextError`] on any W3C specification violation.
    pub fn parse(header_value: &str) -> Result<Self, TraceContextError> {
        let trimmed = header_value.trim_matches(|c| c == ' ' || c == '\t');
        if trimmed.bytes().any(|b| !(0x20..=0x7E).contains(&b)) {
            return Err(TraceContextError::InvalidSegmentCount);
        }

        let mut parts = trimmed.split('-');
        let ver_str = parts.next().ok_or(TraceContextError::InvalidSegmentCount)?;
        let trace_str = parts.next().ok_or(TraceContextError::InvalidSegmentCount)?;
        let parent_str = parts.next().ok_or(TraceContextError::InvalidSegmentCount)?;
        let flags_str = parts.next().ok_or(TraceContextError::InvalidSegmentCount)?;

        let ver_bytes = ver_str.as_bytes();
        if ver_bytes.len() != 2 {
            return Err(TraceContextError::InvalidVersion);
        }
        let version = decode_lower_hex_byte(
            ver_bytes.first().copied().unwrap_or(0),
            ver_bytes.get(1).copied().unwrap_or(0),
        )
        .ok_or(TraceContextError::InvalidVersion)?;

        if version == 0xff {
            return Err(TraceContextError::InvalidVersion);
        }

        let has_extra = parts.next().is_some();
        if version == 0x00 && has_extra {
            return Err(TraceContextError::TrailingSegmentsForV00);
        }

        let trace_id = TraceId::from_hex(trace_str)?;
        let parent_id = SpanId::from_hex(parent_str)?;

        // For future versions > 00, W3C allows flags_str to be followed by `-...` (already split)
        // as long as flags_str itself is 2 lowercase hex chars.
        let flag_bytes = flags_str.as_bytes();
        if flag_bytes.len() != 2 {
            return Err(TraceContextError::InvalidTraceFlags);
        }
        let flags_raw = decode_lower_hex_byte(
            flag_bytes.first().copied().unwrap_or(0),
            flag_bytes.get(1).copied().unwrap_or(0),
        )
        .ok_or(TraceContextError::InvalidTraceFlags)?;

        Ok(Self {
            version: 0x00,
            trace_id,
            parent_id,
            flags: TraceFlags(flags_raw),
        })
    }

    /// Encodes this [`TraceParent`] into a 55-byte stack [`TraceParentHeader`] at version `00`
    /// with zero heap allocations.
    #[must_use]
    pub fn encode_header(&self) -> TraceParentHeader {
        let mut out = [b'-'; 55];
        let (v_hi, v_lo) = encode_lower_hex_byte(0x00);
        if let Some(s) = out.get_mut(0) {
            *s = v_hi;
        }
        if let Some(s) = out.get_mut(1) {
            *s = v_lo;
        }
        let trace_hex = self.trace_id.to_hex_bytes();
        if let Some(dst) = out.get_mut(3..35) {
            dst.copy_from_slice(&trace_hex);
        }
        let span_hex = self.parent_id.to_hex_bytes();
        if let Some(dst) = out.get_mut(36..52) {
            dst.copy_from_slice(&span_hex);
        }
        let (f_hi, f_lo) = encode_lower_hex_byte(self.flags.0);
        if let Some(s) = out.get_mut(53) {
            *s = f_hi;
        }
        if let Some(s) = out.get_mut(54) {
            *s = f_lo;
        }
        TraceParentHeader(out)
    }

    /// Returns `true` if the `sampled` flag (`0x01`) is enabled.
    #[inline]
    #[must_use]
    pub const fn is_sampled(&self) -> bool {
        self.flags.is_sampled()
    }
}

impl fmt::Display for TraceParent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.encode_header().as_str())
    }
}

/// Validated W3C `tracestate` vendor `key=value` ordered list (capped at 32 members).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct TraceState {
    entries: Vec<(String, String)>,
}

impl TraceState {
    /// Creates an empty [`TraceState`].
    #[must_use]
    pub const fn new() -> Self {
        Self {
            entries: Vec::new(),
        }
    }

    /// Parses and validates a W3C `tracestate` header value.
    ///
    /// Enforces a strict [`MAX_TRACESTATE_HEADER_BYTES`] (`4,096`-byte) header length ceiling,
    /// rejects CR/LF or control characters, validates W3C key/value grammar, and halts scanning
    /// once [`MAX_TRACESTATE_ENTRIES`] (`32`) entries have been collected (`NGN-SEC-060`).
    ///
    /// # Errors
    ///
    /// Returns [`TraceContextError::InvalidTraceState`] if the header exceeds `4,096` bytes or
    /// any inspected non-empty member violates W3C syntax.
    pub fn parse(header_value: &str) -> Result<Self, TraceContextError> {
        if header_value.len() > MAX_TRACESTATE_HEADER_BYTES {
            return Err(TraceContextError::InvalidTraceState(
                "tracestate exceeds 4096-byte maximum length",
            ));
        }
        if header_value
            .bytes()
            .any(|b| (b < 0x20 && b != b'\t') || b > 0x7E)
        {
            return Err(TraceContextError::InvalidTraceState(
                "contains illegal control or non-ASCII characters",
            ));
        }

        let mut entries: Vec<(String, String)> = Vec::new();
        for member in header_value.split(',') {
            if entries.len() >= MAX_TRACESTATE_ENTRIES {
                break;
            }
            let trimmed = member.trim_matches(|c| c == ' ' || c == '\t');
            if trimmed.is_empty() {
                continue;
            }
            let (key, val) =
                trimmed
                    .split_once('=')
                    .ok_or(TraceContextError::InvalidTraceState(
                        "list member missing '=' delimiter",
                    ))?;
            if !is_valid_tracestate_key(key) {
                return Err(TraceContextError::InvalidTraceState(
                    "invalid tracestate key syntax",
                ));
            }
            if !is_valid_tracestate_value(val) {
                return Err(TraceContextError::InvalidTraceState(
                    "invalid tracestate value syntax",
                ));
            }
            if entries.iter().any(|(existing, _)| existing == key) {
                return Err(TraceContextError::InvalidTraceState(
                    "duplicate key in tracestate",
                ));
            }
            entries.push((key.to_owned(), val.to_owned()));
        }

        Ok(Self { entries })
    }

    /// Looks up a vendor value by key.
    #[must_use]
    pub fn get(&self, key: &str) -> Option<&str> {
        self.entries
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.as_str())
    }

    /// Inserts or updates a vendor `key=value` entry at the front of the list per W3C mutation rules.
    ///
    /// # Errors
    ///
    /// Returns [`TraceContextError::InvalidTraceState`] if `key` or `value` is syntactically invalid.
    pub fn upsert(&mut self, key: &str, value: &str) -> Result<(), TraceContextError> {
        if !is_valid_tracestate_key(key) {
            return Err(TraceContextError::InvalidTraceState(
                "invalid tracestate key syntax",
            ));
        }
        if !is_valid_tracestate_value(value) {
            return Err(TraceContextError::InvalidTraceState(
                "invalid tracestate value syntax",
            ));
        }
        self.entries.retain(|(existing, _)| existing != key);
        self.entries.insert(0, (key.to_owned(), value.to_owned()));
        if self.entries.len() > MAX_TRACESTATE_ENTRIES {
            self.entries.truncate(MAX_TRACESTATE_ENTRIES);
        }
        Ok(())
    }

    /// Returns `true` if no vendor entries are present.
    #[inline]
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Returns the number of vendor entries.
    #[inline]
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Formats the list into a W3C `tracestate` HTTP header string.
    #[must_use]
    pub fn to_header_value(&self) -> String {
        let mut out = String::new();
        for (idx, (k, v)) in self.entries.iter().enumerate() {
            if idx > 0 {
                out.push(',');
            }
            out.push_str(k);
            out.push('=');
            out.push_str(v);
        }
        out
    }
}

impl fmt::Display for TraceState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_header_value())
    }
}

fn is_valid_tracestate_key(key: &str) -> bool {
    if key.is_empty() || key.len() > 256 {
        return false;
    }
    if let Some((tenant, system)) = key.split_once('@') {
        if tenant.is_empty() || tenant.len() > 241 || system.is_empty() || system.len() > 14 {
            return false;
        }
        let first_t = tenant.as_bytes().first().copied().unwrap_or(0);
        let first_s = system.as_bytes().first().copied().unwrap_or(0);
        if !(first_t.is_ascii_lowercase() || first_t.is_ascii_digit())
            || !first_s.is_ascii_lowercase()
        {
            return false;
        }
        tenant.bytes().all(is_tracestate_key_char) && system.bytes().all(is_tracestate_key_char)
    } else {
        let first = key.as_bytes().first().copied().unwrap_or(0);
        (first.is_ascii_lowercase() || first.is_ascii_digit())
            && key.bytes().all(is_tracestate_key_char)
    }
}

#[inline]
const fn is_tracestate_key_char(b: u8) -> bool {
    b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-' | b'*' | b'/')
}

fn is_valid_tracestate_value(val: &str) -> bool {
    if val.is_empty() || val.len() > 256 {
        return false;
    }
    let last = val.as_bytes().last().copied().unwrap_or(0);
    // W3C value ends in `nblk-chr` (0x21..=0x7E excluding ',' and '=')
    if last == b' ' || last == b',' || last == b'=' || !(0x21..=0x7E).contains(&last) {
        return false;
    }
    val.bytes()
        .all(|b| (0x20..=0x7E).contains(&b) && b != b',' && b != b'=')
}

/// Extracted incoming downstream W3C Trace Context.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtractedTraceContext {
    /// Validated incoming `traceparent`.
    pub traceparent: TraceParent,
    /// Optional validated incoming `tracestate`.
    pub tracestate: Option<TraceState>,
}

/// Stateless W3C Trace Context (`traceparent` + `tracestate`) HTTP header propagator.
#[derive(Debug, Clone, Copy, Default)]
pub struct W3cTracePropagator;

impl W3cTracePropagator {
    /// Extracts W3C Trace Context from incoming HTTP `traceparent` and `tracestate` headers.
    ///
    /// Per the W3C Trace Context specification:
    /// - If `traceparent` is absent or invalid, `None` is returned and `tracestate` is ignored.
    /// - If `traceparent` is valid and `tracestate` is malformed, `traceparent` is preserved while
    ///   the malformed `tracestate` is discarded.
    #[must_use]
    pub fn extract(
        traceparent_header: Option<&str>,
        tracestate_header: Option<&str>,
    ) -> Option<ExtractedTraceContext> {
        let tp_raw = traceparent_header?;
        let traceparent = TraceParent::parse(tp_raw).ok()?;
        let tracestate = tracestate_header
            .and_then(|ts_raw| TraceState::parse(ts_raw).ok())
            .filter(|ts| !ts.is_empty());
        Some(ExtractedTraceContext {
            traceparent,
            tracestate,
        })
    }

    /// Formats outbound `traceparent` (zero-alloc 55-byte stack header) and optional `tracestate`
    /// for upstream HTTP header injection (`upstream_request_filter`).
    #[must_use]
    pub fn inject(
        trace_id: TraceId,
        span_id: SpanId,
        sampled: bool,
        tracestate: Option<&TraceState>,
    ) -> (TraceParentHeader, Option<String>) {
        let header = TraceParent::new(trace_id, span_id, sampled).encode_header();
        let state = tracestate
            .filter(|ts| !ts.is_empty())
            .map(TraceState::to_header_value);
        (header, state)
    }
}

/// OpenTelemetry Span Kind (`SPAN_KIND_*` numeric values match OTLP protobuf/JSON spec).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SpanKind {
    /// Internal operation (e.g., WAF evaluation phase).
    #[default]
    Internal,
    /// Downstream HTTP ingress request handled by Nginora.
    Server,
    /// Outbound HTTP/FastCGI/gRPC call to upstream peer.
    Client,
}

impl SpanKind {
    /// Returns the OTLP numeric `SpanKind` code (`1` = Internal, `2` = Server, `3` = Client).
    #[inline]
    #[must_use]
    pub const fn otlp_code(self) -> u8 {
        match self {
            Self::Internal => 1,
            Self::Server => 2,
            Self::Client => 3,
        }
    }
}

/// OpenTelemetry Span completion status.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SpanStatus {
    /// Default unset status (`0`).
    #[default]
    Unset,
    /// Explicit success (`1`).
    Ok,
    /// Operation failed (`2`) with human-readable description.
    Error {
        /// Sanitized error summary.
        message: String,
    },
}

impl SpanStatus {
    #[inline]
    const fn otlp_code(&self) -> u8 {
        match self {
            Self::Unset => 0,
            Self::Ok => 1,
            Self::Error { .. } => 2,
        }
    }
}

/// Typed OpenTelemetry span attribute value.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum SpanAttributeValue {
    /// UTF-8 string value.
    String(String),
    /// 64-bit signed integer value.
    Int(i64),
    /// 64-bit floating-point value.
    Float(f64),
    /// Boolean value.
    Bool(bool),
}

impl From<&str> for SpanAttributeValue {
    fn from(value: &str) -> Self {
        Self::String(value.to_owned())
    }
}

impl From<String> for SpanAttributeValue {
    fn from(value: String) -> Self {
        Self::String(value)
    }
}

impl From<i64> for SpanAttributeValue {
    fn from(value: i64) -> Self {
        Self::Int(value)
    }
}

impl From<u16> for SpanAttributeValue {
    fn from(value: u16) -> Self {
        Self::Int(i64::from(value))
    }
}

impl From<u64> for SpanAttributeValue {
    fn from(value: u64) -> Self {
        Self::Int(i64::try_from(value).unwrap_or(i64::MAX))
    }
}

impl From<f64> for SpanAttributeValue {
    fn from(value: f64) -> Self {
        Self::Float(value)
    }
}

impl From<bool> for SpanAttributeValue {
    fn from(value: bool) -> Self {
        Self::Bool(value)
    }
}

/// Key-value attribute attached to an OpenTelemetry span.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SpanAttribute {
    /// Attribute key (e.g., `"http.request.method"`).
    pub key: Cow<'static, str>,
    /// Attribute value.
    pub value: SpanAttributeValue,
}

/// Immutable completed OpenTelemetry span ready for OTLP/HTTP JSON batch export.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FinishedSpan {
    /// 128-bit W3C trace identifier.
    pub trace_id: TraceId,
    /// 64-bit W3C span identifier.
    pub span_id: SpanId,
    /// Optional 64-bit parent span identifier.
    pub parent_span_id: Option<SpanId>,
    /// Logical operation name.
    pub name: Cow<'static, str>,
    /// OpenTelemetry span kind.
    pub kind: SpanKind,
    /// Start wall-clock Unix epoch timestamp in nanoseconds.
    pub start_unix_nano: u64,
    /// End wall-clock Unix epoch timestamp in nanoseconds.
    pub end_unix_nano: u64,
    /// Recorded attributes.
    pub attributes: Vec<SpanAttribute>,
    /// Completion status.
    pub status: SpanStatus,
}

/// Builder for starting a root or child [`TraceSpanHandle`].
pub struct SpanBuilder<'a> {
    tracer: &'a OtelTracer,
    name: Cow<'static, str>,
    kind: SpanKind,
    parent: Option<ExtractedTraceContext>,
    explicit_sampled: Option<bool>,
    trust_incoming_sampling: Option<bool>,
    initial_attributes: Vec<SpanAttribute>,
}

impl<'a> SpanBuilder<'a> {
    /// Attaches incoming HTTP `traceparent` and `tracestate` headers (extracting parent context
    /// automatically if valid).
    #[must_use]
    pub fn with_incoming_headers(
        mut self,
        traceparent: Option<&str>,
        tracestate: Option<&str>,
    ) -> Self {
        self.parent = W3cTracePropagator::extract(traceparent, tracestate);
        self
    }

    /// Attaches an already-extracted [`ExtractedTraceContext`].
    #[must_use]
    pub fn with_parent_context(mut self, parent: ExtractedTraceContext) -> Self {
        self.parent = Some(parent);
        self
    }

    /// Overrides the sampling decision for this span.
    #[must_use]
    pub const fn with_sampled(mut self, sampled: bool) -> Self {
        self.explicit_sampled = Some(sampled);
        self
    }

    /// Controls whether an incoming `traceparent` `01` sampled flag is trusted (`NGN-SEC-060`).
    ///
    /// Defaults to the parent [`OtelTracer::trust_incoming_sampling`] policy (`false` by default
    /// at untrusted internet ingress).
    #[must_use]
    pub const fn with_trust_incoming_sampling(mut self, trust: bool) -> Self {
        self.trust_incoming_sampling = Some(trust);
        self
    }

    /// Adds an initial span attribute (recorded only if the resulting span is sampled, capped at
    /// [`MAX_SPAN_ATTRIBUTES`]).
    #[must_use]
    pub fn with_attribute(
        mut self,
        key: impl Into<Cow<'static, str>>,
        value: impl Into<SpanAttributeValue>,
    ) -> Self {
        if self.initial_attributes.len() < MAX_SPAN_ATTRIBUTES {
            self.initial_attributes.push(SpanAttribute {
                key: key.into(),
                value: value.into(),
            });
        }
        self
    }

    /// Starts the span, generating a fresh [`SpanId`] (and [`TraceId`] if root) and applying
    /// deterministic ratio sampling (honoring incoming `01` flags ONLY when
    /// `trust_incoming_sampling` is enabled — `NGN-SEC-060`).
    #[must_use]
    pub fn start(mut self) -> TraceSpanHandle {
        let (trace_id, parent_span_id, tracestate, parent_sampled) = match self.parent {
            Some(ctx) => (
                ctx.traceparent.trace_id,
                Some(ctx.traceparent.parent_id),
                ctx.tracestate,
                Some(ctx.traceparent.is_sampled()),
            ),
            None => (TraceId::generate(), None, None, None),
        };

        let trust_parent_flag = self
            .trust_incoming_sampling
            .unwrap_or_else(|| self.tracer.trust_incoming_sampling());

        let sampled = if let Some(explicit) = self.explicit_sampled {
            explicit
        } else if !self.tracer.is_enabled() {
            if trust_parent_flag {
                parent_sampled.unwrap_or(false)
            } else {
                false
            }
        } else if trust_parent_flag && let Some(p_sampled) = parent_sampled {
            p_sampled
        } else {
            self.tracer.should_sample(trace_id)
        };

        let record_locally = sampled && self.tracer.is_enabled();
        let mut attributes = if record_locally {
            std::mem::take(&mut self.initial_attributes)
        } else {
            Vec::new()
        };
        if attributes.len() > MAX_SPAN_ATTRIBUTES {
            attributes.truncate(MAX_SPAN_ATTRIBUTES);
        }

        TraceSpanHandle {
            trace_id,
            span_id: SpanId::generate(),
            parent_span_id,
            sampled,
            record_locally,
            tracestate,
            name: self.name,
            kind: self.kind,
            started_at: Instant::now(),
            start_unix_nano: current_unix_nanos(),
            attributes,
            status: SpanStatus::Unset,
        }
    }
}

/// Active per-request or per-phase trace span handle carried in `NginoraCtx` (`docs/ARCHITECTURE.md` §4.1).
///
/// Unsampled spans perform **zero heap allocations** for attributes while still maintaining valid
/// W3C `trace_id` and `span_id` values for `traceparent` header propagation and `access_log` correlation.
#[derive(Debug, Clone)]
pub struct TraceSpanHandle {
    trace_id: TraceId,
    span_id: SpanId,
    parent_span_id: Option<SpanId>,
    sampled: bool,
    record_locally: bool,
    tracestate: Option<TraceState>,
    name: Cow<'static, str>,
    kind: SpanKind,
    started_at: Instant,
    start_unix_nano: u64,
    attributes: Vec<SpanAttribute>,
    status: SpanStatus,
}

impl TraceSpanHandle {
    /// Returns the 128-bit W3C [`TraceId`] of this request/span.
    #[inline]
    #[must_use]
    pub const fn trace_id(&self) -> TraceId {
        self.trace_id
    }

    /// Returns the 64-bit W3C [`SpanId`] of this span.
    #[inline]
    #[must_use]
    pub const fn span_id(&self) -> SpanId {
        self.span_id
    }

    /// Returns the parent [`SpanId`], if any.
    #[inline]
    #[must_use]
    pub const fn parent_span_id(&self) -> Option<SpanId> {
        self.parent_span_id
    }

    /// Returns `true` if the W3C `sampled` flag is active on this span.
    #[inline]
    #[must_use]
    pub const fn is_sampled(&self) -> bool {
        self.sampled
    }

    /// Returns a reference to the propagated [`TraceState`], if present.
    #[inline]
    #[must_use]
    pub const fn tracestate(&self) -> Option<&TraceState> {
        self.tracestate.as_ref()
    }

    /// Formats the zero-allocation 55-byte outbound W3C `traceparent` header referencing this span
    /// as the `parent-id` (for injection in `upstream_request_filter`).
    #[inline]
    #[must_use]
    pub fn upstream_traceparent(&self) -> TraceParentHeader {
        TraceParent::new(self.trace_id, self.span_id, self.sampled).encode_header()
    }

    /// Formats both outbound `traceparent` and optional `tracestate` headers.
    #[must_use]
    pub fn outbound_headers(&self) -> (TraceParentHeader, Option<String>) {
        W3cTracePropagator::inject(
            self.trace_id,
            self.span_id,
            self.sampled,
            self.tracestate.as_ref(),
        )
    }

    /// Spawns a child span (e.g., for WAF evaluation or an upstream backend attempt) inheriting
    /// `trace_id`, `sampled`, and `tracestate` with `parent_span_id = Some(self.span_id)`.
    #[must_use]
    pub fn start_child(&self, name: impl Into<Cow<'static, str>>, kind: SpanKind) -> Self {
        Self {
            trace_id: self.trace_id,
            span_id: SpanId::generate(),
            parent_span_id: Some(self.span_id),
            sampled: self.sampled,
            record_locally: self.record_locally,
            tracestate: self.tracestate.clone(),
            name: name.into(),
            kind,
            started_at: Instant::now(),
            start_unix_nano: current_unix_nanos(),
            attributes: Vec::new(),
            status: SpanStatus::Unset,
        }
    }

    /// Records a typed attribute on this span (no-op with zero allocation if unsampled or once
    /// [`MAX_SPAN_ATTRIBUTES`] `64` attributes have been recorded — `NGN-SEC-060`).
    #[inline]
    pub fn set_attribute(
        &mut self,
        key: impl Into<Cow<'static, str>>,
        value: impl Into<SpanAttributeValue>,
    ) {
        if self.record_locally && self.attributes.len() < MAX_SPAN_ATTRIBUTES {
            self.attributes.push(SpanAttribute {
                key: key.into(),
                value: value.into(),
            });
        }
    }

    /// Returns the number of attributes currently recorded on this span.
    #[inline]
    #[must_use]
    pub fn attributes_len(&self) -> usize {
        self.attributes.len()
    }

    /// Records an HTTP status code attribute (`http.response.status_code`) and updates span status
    /// (`Error` for `5xx`, `Ok` for `1xx..=4xx`).
    #[inline]
    pub fn set_http_status(&mut self, status: u16) {
        if self.record_locally {
            self.set_attribute("http.response.status_code", status);
            if status >= 500 {
                self.status = SpanStatus::Error {
                    message: format!("HTTP {status}"),
                };
            } else if matches!(self.status, SpanStatus::Unset) {
                self.status = SpanStatus::Ok;
            }
        }
    }

    /// Explicitly sets the span's [`SpanStatus`].
    #[inline]
    pub fn set_status(&mut self, status: SpanStatus) {
        if self.record_locally {
            self.status = status;
        }
    }

    /// Completes this span and submits it non-blockingly to `tracer`'s bounded export queue when sampled.
    ///
    /// Never blocks Pingora Data Plane worker threads even if the OTLP collector is unreachable.
    pub fn finish(self, tracer: &OtelTracer) -> Option<FinishedSpan> {
        if !self.record_locally {
            return None;
        }
        let elapsed_nanos = u64::try_from(self.started_at.elapsed().as_nanos()).unwrap_or(u64::MAX);
        let end_unix_nano = self.start_unix_nano.saturating_add(elapsed_nanos);

        let finished = FinishedSpan {
            trace_id: self.trace_id,
            span_id: self.span_id,
            parent_span_id: self.parent_span_id,
            name: self.name,
            kind: self.kind,
            start_unix_nano: self.start_unix_nano,
            end_unix_nano,
            attributes: self.attributes,
            status: self.status,
        };

        tracer.submit_finished_span(finished.clone());
        Some(finished)
    }
}

#[inline]
fn current_unix_nanos() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0_u64, |d| u64::try_from(d.as_nanos()).unwrap_or(u64::MAX))
}

/// Receiver half of the non-blocking OpenTelemetry span export pipeline.
///
/// Owned exclusively by a single Control Plane / background OTLP exporter task (zero mutex locks).
#[derive(Debug)]
pub struct OtelSpanReceiver {
    rx: mpsc::Receiver<FinishedSpan>,
}

impl OtelSpanReceiver {
    /// Asynchronously awaits the next completed sampled [`FinishedSpan`].
    pub async fn recv(&mut self) -> Option<FinishedSpan> {
        self.rx.recv().await
    }

    /// Non-blockingly drains up to `max_batch` pending [`FinishedSpan`]s currently buffered.
    #[must_use]
    pub fn drain_batch(&mut self, max_batch: usize) -> Vec<FinishedSpan> {
        let limit = max_batch.max(1);
        let mut batch = Vec::new();
        while batch.len() < limit {
            match self.rx.try_recv() {
                Ok(span) => batch.push(span),
                Err(_) => break,
            }
        }
        batch
    }
}

/// Non-blocking OpenTelemetry W3C tracer and OTLP/HTTP JSON span batch encoder.
#[derive(Clone)]
pub struct OtelTracer {
    inner: Arc<OtelTracerInner>,
}

struct OtelTracerInner {
    enabled: bool,
    otlp_endpoint: String,
    service_name: String,
    sample_ratio: f64,
    sample_threshold: u64,
    always_sample: bool,
    never_sample: bool,
    trust_incoming_sampling: AtomicBool,
    tx: mpsc::Sender<FinishedSpan>,
    _retained_rx: Option<mpsc::Receiver<FinishedSpan>>,
    exported_enqueued: AtomicU64,
    dropped_spans: AtomicU64,
    exported_spans: AtomicU64,
    export_errors: AtomicU64,
}

impl fmt::Debug for OtelTracer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OtelTracer")
            .field("enabled", &self.inner.enabled)
            .field("service_name", &self.inner.service_name)
            .field("otlp_endpoint", &self.inner.otlp_endpoint)
            .field("sample_ratio", &self.inner.sample_ratio)
            .field("trust_incoming_sampling", &self.trust_incoming_sampling())
            .field("dropped_spans", &self.dropped_spans_count())
            .field("exported_spans", &self.exported_spans_count())
            .field("export_errors", &self.export_errors_count())
            .finish()
    }
}

impl Default for OtelTracer {
    fn default() -> Self {
        Self::disabled()
    }
}

impl OtelTracer {
    /// Creates a disabled [`OtelTracer`] (still performs W3C `traceparent` extraction/injection
    /// with zero span buffering overhead).
    #[must_use]
    pub fn disabled() -> Self {
        Self::with_capacity(None, 1)
    }

    /// Creates an [`OtelTracer`] from an optional [`TracingConfig`] with default queue capacity (`8,192`).
    #[must_use]
    pub fn from_config(config: Option<&TracingConfig>) -> Self {
        Self::with_capacity(config, DEFAULT_SPAN_QUEUE_CAPACITY)
    }

    /// Creates an [`OtelTracer`] retaining an internal bounded queue of `capacity`.
    #[must_use]
    pub fn with_capacity(config: Option<&TracingConfig>, capacity: usize) -> Self {
        let (inner, rx) = Self::build_inner(config, capacity, true);
        let _ = rx;
        Self {
            inner: Arc::new(inner),
        }
    }

    /// Creates a paired `(`[`OtelTracer`]`, `[`OtelSpanReceiver`]`)` pipeline with explicit
    /// bounded queue capacity so a dedicated background exporter task can drain and ship OTLP
    /// batches without any mutex synchronization.
    #[must_use]
    pub fn pipeline(config: Option<&TracingConfig>, capacity: usize) -> (Self, OtelSpanReceiver) {
        let (inner, rx) = Self::build_inner(config, capacity, false);
        (
            Self {
                inner: Arc::new(inner),
            },
            OtelSpanReceiver { rx },
        )
    }

    fn build_inner(
        config: Option<&TracingConfig>,
        capacity: usize,
        retain_rx_internally: bool,
    ) -> (OtelTracerInner, mpsc::Receiver<FinishedSpan>) {
        let queue_cap = capacity.max(1);
        let (tx, rx) = mpsc::channel(queue_cap);

        let (enabled, otlp_endpoint, service_name, raw_ratio) = match config {
            Some(cfg) => (
                true,
                cfg.otlp_endpoint.clone(),
                if cfg.service_name.is_empty() {
                    "nginora".to_owned()
                } else {
                    cfg.service_name.clone()
                },
                cfg.sample_ratio,
            ),
            None => (false, String::new(), "nginora".to_owned(), 0.0),
        };

        let sample_ratio = if raw_ratio.is_nan() {
            0.0
        } else {
            raw_ratio.clamp(0.0, 1.0)
        };
        let always_sample = sample_ratio >= 1.0;
        let never_sample = sample_ratio <= 0.0;
        let sample_threshold = if always_sample {
            u64::MAX
        } else if never_sample {
            0
        } else {
            (sample_ratio * (u64::MAX as f64)) as u64
        };

        let (retained, returned_rx) = if retain_rx_internally {
            let (_dummy_tx, dummy_rx) = mpsc::channel(1);
            (Some(rx), dummy_rx)
        } else {
            (None, rx)
        };

        (
            OtelTracerInner {
                enabled,
                otlp_endpoint,
                service_name,
                sample_ratio,
                sample_threshold,
                always_sample,
                never_sample,
                trust_incoming_sampling: AtomicBool::new(false),
                tx,
                _retained_rx: retained,
                exported_enqueued: AtomicU64::new(0),
                dropped_spans: AtomicU64::new(0),
                exported_spans: AtomicU64::new(0),
                export_errors: AtomicU64::new(0),
            },
            returned_rx,
        )
    }

    /// Configures whether incoming `traceparent` `01` sampled flags from downstream clients are
    /// trusted (`false` by default at untrusted internet ingress — `NGN-SEC-060`).
    #[must_use]
    pub fn with_trust_incoming_sampling(self, trust: bool) -> Self {
        self.set_trust_incoming_sampling(trust);
        self
    }

    /// Atomically updates the `trust_incoming_sampling` policy on this [`OtelTracer`].
    #[inline]
    pub fn set_trust_incoming_sampling(&self, trust: bool) {
        self.inner
            .trust_incoming_sampling
            .store(trust, Ordering::Release);
    }

    /// Returns `true` if incoming `traceparent` `01` flags are trusted.
    #[inline]
    #[must_use]
    pub fn trust_incoming_sampling(&self) -> bool {
        self.inner.trust_incoming_sampling.load(Ordering::Acquire)
    }

    /// Returns `true` if OTLP span recording is active.
    #[inline]
    #[must_use]
    pub fn is_enabled(&self) -> bool {
        self.inner.enabled
    }

    /// Returns the configured logical `service.name`.
    #[inline]
    #[must_use]
    pub fn service_name(&self) -> &str {
        &self.inner.service_name
    }

    /// Returns the configured OTLP/HTTP endpoint URL.
    #[inline]
    #[must_use]
    pub fn otlp_endpoint(&self) -> &str {
        &self.inner.otlp_endpoint
    }

    /// Returns the clamped sampling ratio in `[0.0, 1.0]`.
    #[inline]
    #[must_use]
    pub fn sample_ratio(&self) -> f64 {
        self.inner.sample_ratio
    }

    /// Creates a [`SpanBuilder`] for a new root or incoming-propagated span.
    #[must_use]
    pub fn span_builder(
        &self,
        name: impl Into<Cow<'static, str>>,
        kind: SpanKind,
    ) -> SpanBuilder<'_> {
        SpanBuilder {
            tracer: self,
            name: name.into(),
            kind,
            parent: None,
            explicit_sampled: None,
            trust_incoming_sampling: None,
            initial_attributes: Vec::new(),
        }
    }

    /// Convenience helper for starting a downstream HTTP ingress `Server` span from optional
    /// incoming `traceparent` and `tracestate` headers.
    #[must_use]
    pub fn start_ingress_span(
        &self,
        name: impl Into<Cow<'static, str>>,
        traceparent: Option<&str>,
        tracestate: Option<&str>,
    ) -> TraceSpanHandle {
        self.span_builder(name, SpanKind::Server)
            .with_incoming_headers(traceparent, tracestate)
            .start()
    }

    /// Fast-path unsampled W3C `traceparent` generator (`00-<trace_id>-<span_id>-00`) used
    /// when OTel export is disabled and the client did not supply an incoming `traceparent`,
    /// avoiding `SpanBuilder` and `Instant::now()` overhead on the hot path.
    #[inline]
    #[must_use]
    pub fn generate_fast_traceparent(&self) -> TraceParentHeader {
        TraceParent::new(TraceId::generate(), SpanId::generate(), false).encode_header()
    }

    #[inline]
    fn should_sample(&self, trace_id: TraceId) -> bool {
        if !self.inner.enabled || self.inner.never_sample {
            return false;
        }
        if self.inner.always_sample {
            return true;
        }
        trace_id.sampling_u64() <= self.inner.sample_threshold
    }

    #[inline]
    fn submit_finished_span(&self, span: FinishedSpan) {
        if !self.inner.enabled {
            return;
        }
        match self.inner.tx.try_send(span) {
            Ok(()) => {
                self.inner.exported_enqueued.fetch_add(1, Ordering::Relaxed);
            }
            Err(_) => {
                self.inner.dropped_spans.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    /// Returns the total number of sampled spans successfully queued for export.
    #[inline]
    #[must_use]
    pub fn enqueued_spans_count(&self) -> u64 {
        self.inner.exported_enqueued.load(Ordering::Relaxed)
    }

    /// Returns the total number of sampled spans dropped due to export queue backpressure.
    #[inline]
    #[must_use]
    pub fn dropped_spans_count(&self) -> u64 {
        self.inner.dropped_spans.load(Ordering::Relaxed)
    }

    /// Returns the total number of spans successfully shipped by the background OTLP exporter.
    #[inline]
    #[must_use]
    pub fn exported_spans_count(&self) -> u64 {
        self.inner.exported_spans.load(Ordering::Relaxed)
    }

    /// Returns the total number of failed or timed-out OTLP batch export attempts.
    #[inline]
    #[must_use]
    pub fn export_errors_count(&self) -> u64 {
        self.inner.export_errors.load(Ordering::Relaxed)
    }

    #[inline]
    fn record_export_success(&self, count: usize) {
        let n = u64::try_from(count).unwrap_or(u64::MAX);
        self.inner.exported_spans.fetch_add(n, Ordering::Relaxed);
    }

    #[inline]
    fn record_export_error(&self) {
        self.inner.export_errors.fetch_add(1, Ordering::Relaxed);
    }

    /// Spawns a dedicated background OTLP/HTTP JSON exporter task reading from `receiver`
    /// with strict bounded connect/export timeouts and HTTP redirects disabled (`NGN-SEC-061`).
    ///
    /// If tracing is disabled or `otlp_endpoint` is not a valid `http://` / `https://` URL,
    /// spawns a lightweight drain task or returns `None`.
    pub fn spawn_otlp_exporter(
        &self,
        receiver: OtelSpanReceiver,
        options: OtlpExporterOptions,
        shutdown: watch::Receiver<bool>,
    ) -> Option<JoinHandle<()>> {
        if !self.is_enabled() {
            return None;
        }
        let transport = match ReqwestOtlpTransport::new(options.export_timeout) {
            Ok(t) => Arc::new(t),
            Err(err) => {
                tracing::warn!(error = %err, "failed to build reqwest OTLP client; spans will not export");
                return None;
            }
        };
        self.spawn_otlp_exporter_with_transport(receiver, options, transport, shutdown)
    }

    /// Spawns the bounded-timeout OTLP/HTTP JSON background exporter task with an injected
    /// [`OtlpTransport`] (used in production with [`ReqwestOtlpTransport`] and in offline/sandboxed
    /// timeout tests).
    pub fn spawn_otlp_exporter_with_transport(
        &self,
        mut receiver: OtelSpanReceiver,
        options: OtlpExporterOptions,
        transport: Arc<dyn OtlpTransport>,
        mut shutdown: watch::Receiver<bool>,
    ) -> Option<JoinHandle<()>> {
        if !self.is_enabled() {
            return None;
        }
        let Some(resolved) = resolve_otlp_endpoint(self.otlp_endpoint()) else {
            tracing::warn!(
                endpoint = %self.otlp_endpoint(),
                "invalid OTLP endpoint URL (expected http://, https://, grpc://, or otlp_grpc)"
            );
            return None;
        };

        let tracer = self.clone();
        let batch_cap = options.batch_size.max(1);
        let flush_interval = options.flush_interval.max(Duration::from_millis(10));
        let export_timeout = options.export_timeout.max(Duration::from_millis(10));

        Some(tokio::spawn(async move {
            let mut batch: Vec<FinishedSpan> = Vec::with_capacity(batch_cap.min(512));
            let mut ticker = tokio::time::interval(flush_interval);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

            loop {
                if *shutdown.borrow() {
                    break;
                }
                tokio::select! {
                    changed = shutdown.changed() => {
                        if changed.is_err() || *shutdown.borrow() {
                            break;
                        }
                    }
                    maybe_span = receiver.recv() => {
                        match maybe_span {
                            Some(span) => {
                                batch.push(span);
                                if batch.len() < batch_cap {
                                    let extra = receiver.drain_batch(batch_cap - batch.len());
                                    batch.extend(extra);
                                }
                                if batch.len() >= batch_cap {
                                    flush_otlp_batch(
                                        &tracer,
                                        transport.as_ref(),
                                        &resolved,
                                        &mut batch,
                                        export_timeout,
                                    )
                                    .await;
                                }
                            }
                            None => break,
                        }
                    }
                    _ = ticker.tick() => {
                        if !batch.is_empty() {
                            flush_otlp_batch(
                                &tracer,
                                transport.as_ref(),
                                &resolved,
                                &mut batch,
                                export_timeout,
                            )
                            .await;
                        }
                    }
                }
            }

            // Bounded final drain on graceful shutdown.
            if batch.len() < batch_cap {
                let remaining = receiver.drain_batch(batch_cap - batch.len());
                batch.extend(remaining);
            }
            if !batch.is_empty() {
                flush_otlp_batch(
                    &tracer,
                    transport.as_ref(),
                    &resolved,
                    &mut batch,
                    export_timeout,
                )
                .await;
            }
        }))
    }

    /// Encodes a slice of [`FinishedSpan`]s into an OpenTelemetry OTLP/HTTP `v1/traces`
    /// `ExportTraceServiceRequest` JSON payload.
    ///
    /// # Errors
    ///
    /// Returns [`TelemetryError::Json`] if JSON serialization fails.
    pub fn encode_otlp_json_batch(&self, spans: &[FinishedSpan]) -> Result<String, TelemetryError> {
        let otlp_spans: Vec<OtlpJsonSpan<'_>> = spans
            .iter()
            .map(|s| OtlpJsonSpan {
                trace_id: s.trace_id.to_hex_string(),
                span_id: s.span_id.to_hex_string(),
                parent_span_id: s.parent_span_id.map(|p| p.to_hex_string()),
                name: s.name.as_ref(),
                kind: s.kind.otlp_code(),
                start_time_unix_nano: s.start_unix_nano.to_string(),
                end_time_unix_nano: s.end_unix_nano.to_string(),
                attributes: s
                    .attributes
                    .iter()
                    .map(|attr| OtlpJsonKeyValue {
                        key: attr.key.as_ref(),
                        value: OtlpJsonAnyValue::from(&attr.value),
                    })
                    .collect(),
                status: OtlpJsonStatus {
                    code: s.status.otlp_code(),
                    message: match &s.status {
                        SpanStatus::Error { message } => Some(message.as_str()),
                        SpanStatus::Unset | SpanStatus::Ok => None,
                    },
                },
            })
            .collect();

        let payload = OtlpExportTraceServiceRequest {
            resource_spans: vec![OtlpResourceSpans {
                resource: OtlpResource {
                    attributes: vec![
                        OtlpJsonKeyValue {
                            key: "service.name",
                            value: OtlpJsonAnyValue {
                                string_value: Some(Cow::Borrowed(self.service_name())),
                                int_value: None,
                                double_value: None,
                                bool_value: None,
                            },
                        },
                        OtlpJsonKeyValue {
                            key: "telemetry.sdk.name",
                            value: OtlpJsonAnyValue {
                                string_value: Some(Cow::Borrowed("nginora-telemetry")),
                                int_value: None,
                                double_value: None,
                                bool_value: None,
                            },
                        },
                    ],
                },
                scope_spans: vec![OtlpScopeSpans {
                    scope: OtlpInstrumentationScope {
                        name: "nginora",
                        version: env!("CARGO_PKG_VERSION"),
                    },
                    spans: otlp_spans,
                }],
            }],
        };

        Ok(serde_json::to_string(&payload)?)
    }

    /// Encodes a slice of [`FinishedSpan`]s into a compact pure-Rust Protobuf wire payload
    /// matching `opentelemetry.proto.collector.trace.v1.ExportTraceServiceRequest`.
    ///
    /// # Errors
    ///
    /// Returns [`TelemetryError::ProtobufEncode`] only on internal buffer limits.
    pub fn encode_otlp_protobuf_batch(
        &self,
        spans: &[FinishedSpan],
    ) -> Result<Vec<u8>, TelemetryError> {
        let mut resource_buf = Vec::with_capacity(128);
        encode_pb_key_value_str("service.name", self.service_name(), &mut resource_buf);
        encode_pb_key_value_str("telemetry.sdk.name", "nginora-telemetry", &mut resource_buf);

        let mut scope_buf = Vec::with_capacity(64);
        encode_pb_string_field(1, "nginora", &mut scope_buf);
        encode_pb_string_field(2, env!("CARGO_PKG_VERSION"), &mut scope_buf);

        let mut scope_spans_buf = Vec::with_capacity(256usize.saturating_mul(spans.len().max(1)));
        encode_pb_bytes_field(1, &scope_buf, &mut scope_spans_buf);

        let mut span_buf = Vec::with_capacity(256);
        let mut kv_buf = Vec::with_capacity(64);
        let mut val_buf = Vec::with_capacity(64);
        let mut status_buf = Vec::with_capacity(32);

        for span in spans {
            span_buf.clear();
            encode_pb_bytes_field(1, span.trace_id.as_bytes(), &mut span_buf);
            encode_pb_bytes_field(2, span.span_id.as_bytes(), &mut span_buf);
            if let Some(parent_id) = span.parent_span_id {
                encode_pb_bytes_field(4, parent_id.as_bytes(), &mut span_buf);
            }
            encode_pb_string_field(5, span.name.as_ref(), &mut span_buf);
            encode_pb_varint_field(6, u64::from(span.kind.otlp_code()), &mut span_buf);
            encode_pb_fixed64_field(7, span.start_unix_nano, &mut span_buf);
            encode_pb_fixed64_field(8, span.end_unix_nano, &mut span_buf);

            for attr in &span.attributes {
                kv_buf.clear();
                val_buf.clear();
                match &attr.value {
                    SpanAttributeValue::String(s) => encode_pb_string_field(1, s, &mut val_buf),
                    SpanAttributeValue::Bool(b) => {
                        encode_pb_varint_field(2, u64::from(*b), &mut val_buf);
                    }
                    SpanAttributeValue::Int(i) => {
                        encode_pb_varint_field(3, *i as u64, &mut val_buf);
                    }
                    SpanAttributeValue::Float(d) => {
                        encode_pb_fixed64_field(4, d.to_bits(), &mut val_buf);
                    }
                }
                encode_pb_string_field(1, attr.key.as_ref(), &mut kv_buf);
                encode_pb_bytes_field(2, &val_buf, &mut kv_buf);
                encode_pb_bytes_field(9, &kv_buf, &mut span_buf);
            }

            status_buf.clear();
            if let SpanStatus::Error { ref message } = span.status
                && !message.is_empty()
            {
                encode_pb_string_field(2, message, &mut status_buf);
            }
            encode_pb_varint_field(3, u64::from(span.status.otlp_code()), &mut status_buf);
            encode_pb_bytes_field(15, &status_buf, &mut span_buf);

            encode_pb_bytes_field(2, &span_buf, &mut scope_spans_buf);
        }

        let mut resource_spans_buf =
            Vec::with_capacity(resource_buf.len().saturating_add(scope_spans_buf.len()) + 16);
        encode_pb_bytes_field(1, &resource_buf, &mut resource_spans_buf);
        encode_pb_bytes_field(2, &scope_spans_buf, &mut resource_spans_buf);

        let mut request_buf = Vec::with_capacity(resource_spans_buf.len().saturating_add(16));
        encode_pb_bytes_field(1, &resource_spans_buf, &mut request_buf);
        Ok(request_buf)
    }

    /// Encodes a slice of [`FinishedSpan`]s into a 5-byte gRPC length-prefixed Protobuf frame
    /// (`[0x00, len_be_u32, protobuf_bytes...]`) ready for `Content-Type: application/grpc` POST.
    ///
    /// # Errors
    ///
    /// Returns [`TelemetryError::ProtobufEncode`] if the payload exceeds `u32::MAX` bytes.
    pub fn encode_otlp_grpc_frame(
        &self,
        spans: &[FinishedSpan],
    ) -> Result<Vec<u8>, TelemetryError> {
        let pb = self.encode_otlp_protobuf_batch(spans)?;
        wrap_grpc_frame(&pb)
    }
}

/// Encodes an unsigned 64-bit integer as a standard Protobuf base-128 varint.
#[inline]
pub fn encode_protobuf_varint(mut value: u64, out: &mut Vec<u8>) {
    loop {
        let low = (value & 0x7F) as u8;
        value >>= 7;
        if value == 0 {
            out.push(low);
            break;
        }
        out.push(low | 0x80);
    }
}

/// Wraps a serialized Protobuf message in an uncompressed 5-byte gRPC length-prefixed frame
/// (`[0, len_be_u32, protobuf_bytes...]`).
///
/// # Errors
///
/// Returns [`TelemetryError::ProtobufEncode`] if `payload.len()` exceeds `u32::MAX`.
pub fn wrap_grpc_frame(payload: &[u8]) -> Result<Vec<u8>, TelemetryError> {
    let len = u32::try_from(payload.len()).map_err(|_| {
        TelemetryError::ProtobufEncode("OTLP/gRPC payload exceeds u32::MAX frame limit".to_owned())
    })?;
    let mut framed = Vec::with_capacity(5usize.saturating_add(payload.len()));
    framed.push(0x00);
    framed.extend_from_slice(&len.to_be_bytes());
    framed.extend_from_slice(payload);
    Ok(framed)
}

#[inline]
fn encode_pb_tag(field_number: u32, wire_type: u8, out: &mut Vec<u8>) {
    let tag = (u64::from(field_number) << 3) | u64::from(wire_type & 0x07);
    encode_protobuf_varint(tag, out);
}

#[inline]
fn encode_pb_bytes_field(field_number: u32, bytes: &[u8], out: &mut Vec<u8>) {
    encode_pb_tag(field_number, 2, out);
    encode_protobuf_varint(bytes.len() as u64, out);
    out.extend_from_slice(bytes);
}

#[inline]
fn encode_pb_string_field(field_number: u32, s: &str, out: &mut Vec<u8>) {
    encode_pb_bytes_field(field_number, s.as_bytes(), out);
}

#[inline]
fn encode_pb_varint_field(field_number: u32, val: u64, out: &mut Vec<u8>) {
    encode_pb_tag(field_number, 0, out);
    encode_protobuf_varint(val, out);
}

#[inline]
fn encode_pb_fixed64_field(field_number: u32, val: u64, out: &mut Vec<u8>) {
    encode_pb_tag(field_number, 1, out);
    out.extend_from_slice(&val.to_le_bytes());
}

fn encode_pb_key_value_str(key: &str, value: &str, resource_buf: &mut Vec<u8>) {
    let mut any_val = Vec::with_capacity(value.len() + 4);
    encode_pb_string_field(1, value, &mut any_val);
    let mut kv = Vec::with_capacity(key.len() + any_val.len() + 8);
    encode_pb_string_field(1, key, &mut kv);
    encode_pb_bytes_field(2, &any_val, &mut kv);
    encode_pb_bytes_field(1, &kv, resource_buf);
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct OtlpExportTraceServiceRequest<'a> {
    resource_spans: Vec<OtlpResourceSpans<'a>>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct OtlpResourceSpans<'a> {
    resource: OtlpResource<'a>,
    scope_spans: Vec<OtlpScopeSpans<'a>>,
}

#[derive(Serialize)]
struct OtlpResource<'a> {
    attributes: Vec<OtlpJsonKeyValue<'a>>,
}

#[derive(Serialize)]
struct OtlpScopeSpans<'a> {
    scope: OtlpInstrumentationScope<'a>,
    spans: Vec<OtlpJsonSpan<'a>>,
}

#[derive(Serialize)]
struct OtlpInstrumentationScope<'a> {
    name: &'a str,
    version: &'a str,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct OtlpJsonSpan<'a> {
    trace_id: String,
    span_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    parent_span_id: Option<String>,
    name: &'a str,
    kind: u8,
    start_time_unix_nano: String,
    end_time_unix_nano: String,
    attributes: Vec<OtlpJsonKeyValue<'a>>,
    status: OtlpJsonStatus<'a>,
}

#[derive(Serialize)]
struct OtlpJsonKeyValue<'a> {
    key: &'a str,
    value: OtlpJsonAnyValue<'a>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct OtlpJsonAnyValue<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    string_value: Option<Cow<'a, str>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    int_value: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    double_value: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    bool_value: Option<bool>,
}

impl<'a> From<&'a SpanAttributeValue> for OtlpJsonAnyValue<'a> {
    fn from(val: &'a SpanAttributeValue) -> Self {
        match val {
            SpanAttributeValue::String(s) => Self {
                string_value: Some(Cow::Borrowed(s.as_str())),
                int_value: None,
                double_value: None,
                bool_value: None,
            },
            SpanAttributeValue::Int(i) => Self {
                string_value: None,
                int_value: Some(i.to_string()),
                double_value: None,
                bool_value: None,
            },
            SpanAttributeValue::Float(d) => Self {
                string_value: None,
                int_value: None,
                double_value: Some(*d),
                bool_value: None,
            },
            SpanAttributeValue::Bool(b) => Self {
                string_value: None,
                int_value: None,
                double_value: None,
                bool_value: Some(*b),
            },
        }
    }
}

#[derive(Serialize)]
struct OtlpJsonStatus<'a> {
    code: u8,
    #[serde(skip_serializing_if = "Option::is_none")]
    message: Option<&'a str>,
}

/// Boxed future returned by [`OtlpTransport::export_json`].
pub type BoxExportFuture<'a> = Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>>;

/// Pluggable async OTLP transport supporting OTLP/HTTP JSON (`:4318`) and OTLP/gRPC Protobuf
/// over HTTP/2 (`:4317`) (`NGN-SEC-061`).
pub trait OtlpTransport: Send + Sync {
    /// Ships a serialized OTLP/HTTP `v1/traces` JSON batch to `endpoint_url`.
    fn export_json<'a>(&'a self, endpoint_url: &'a str, json_body: String) -> BoxExportFuture<'a>;

    /// Ships a 5-byte gRPC length-prefixed `ExportTraceServiceRequest` Protobuf frame to
    /// `endpoint_url` with `Content-Type: application/grpc` over HTTP/2.
    fn export_grpc<'a>(
        &'a self,
        _endpoint_url: &'a str,
        _grpc_frame: Vec<u8>,
    ) -> BoxExportFuture<'a> {
        Box::pin(async {
            Err("OTLP/gRPC transport is not implemented by custom OtlpTransport".to_owned())
        })
    }
}

/// OTLP wire protocol selected for a configured `otlp_endpoint`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OtlpProtocol {
    /// OTLP/HTTP JSON (`POST .../v1/traces`, `Content-Type: application/json`).
    HttpJson,
    /// OTLP/gRPC Protobuf (`POST .../opentelemetry.proto.collector.trace.v1.TraceService/Export`,
    /// `Content-Type: application/grpc`, HTTP/2).
    GrpcProtobuf,
}

/// Normalized OTLP target URL paired with its selected [`OtlpProtocol`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedOtlpEndpoint {
    /// Selected wire protocol (`HttpJson` for `:4318` / `/v1/traces`, `GrpcProtobuf` for `:4317` / `grpc://` / `otlp_grpc`).
    pub protocol: OtlpProtocol,
    /// Normalized HTTP/HTTPS URL used for the `POST` request.
    pub url: String,
}

/// Configuration knobs for the background OTLP span batch exporter (`NGN-SEC-061`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OtlpExporterOptions {
    /// Maximum spans bundled into a single HTTP POST batch (default `512`).
    pub batch_size: usize,
    /// Periodic batch flush interval (default `2s`).
    pub flush_interval: Duration,
    /// Hard wall-clock timeout per HTTP export request (default `3s`).
    pub export_timeout: Duration,
}

impl Default for OtlpExporterOptions {
    fn default() -> Self {
        Self {
            batch_size: DEFAULT_OTLP_BATCH_SIZE,
            flush_interval: DEFAULT_OTLP_FLUSH_INTERVAL,
            export_timeout: DEFAULT_OTLP_EXPORT_TIMEOUT,
        }
    }
}

/// Production `reqwest`-backed OTLP/HTTP JSON (`:4318`) and OTLP/gRPC HTTP/2 (`:4317`) exporter
/// transport with redirects disabled, ambient proxy environment variables ignored, and strict
/// connect/request timeouts.
pub struct ReqwestOtlpTransport {
    client: reqwest::Client,
    h2c_client: reqwest::Client,
}

impl ReqwestOtlpTransport {
    /// Builds a hardened [`ReqwestOtlpTransport`] with the given `export_timeout`.
    ///
    /// # Errors
    ///
    /// Returns an error string only if TLS backend initialization in `reqwest` fails.
    pub fn new(export_timeout: Duration) -> Result<Self, String> {
        let timeout = export_timeout.max(Duration::from_millis(50));
        let connect_timeout = timeout.min(Duration::from_secs(2));
        let client = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(connect_timeout)
            .timeout(timeout)
            .pool_idle_timeout(Duration::from_secs(30))
            .build()
            .map_err(|e| e.to_string())?;
        let h2c_client = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .http2_prior_knowledge()
            .connect_timeout(connect_timeout)
            .timeout(timeout)
            .pool_idle_timeout(Duration::from_secs(30))
            .build()
            .map_err(|e| e.to_string())?;
        Ok(Self { client, h2c_client })
    }
}

impl OtlpTransport for ReqwestOtlpTransport {
    fn export_json<'a>(&'a self, endpoint_url: &'a str, json_body: String) -> BoxExportFuture<'a> {
        Box::pin(async move {
            let resp = self
                .client
                .post(endpoint_url)
                .header(reqwest::header::CONTENT_TYPE, "application/json")
                .body(json_body)
                .send()
                .await
                .map_err(|e| e.to_string())?;
            if resp.status().is_success() {
                Ok(())
            } else {
                Err(format!("OTLP collector returned HTTP {}", resp.status()))
            }
        })
    }

    fn export_grpc<'a>(
        &'a self,
        endpoint_url: &'a str,
        grpc_frame: Vec<u8>,
    ) -> BoxExportFuture<'a> {
        Box::pin(async move {
            let client = if endpoint_url.starts_with("http://") {
                &self.h2c_client
            } else {
                &self.client
            };
            let resp = client
                .post(endpoint_url)
                .header(reqwest::header::CONTENT_TYPE, "application/grpc")
                .header(reqwest::header::TE, "trailers")
                .body(grpc_frame)
                .send()
                .await
                .map_err(|e| e.to_string())?;

            let status = resp.status();
            let grpc_status = resp
                .headers()
                .get("grpc-status")
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned);
            let grpc_message = resp
                .headers()
                .get("grpc-message")
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned);
            let _ = resp.bytes().await;

            if !status.is_success() {
                return Err(format!("OTLP/gRPC collector returned HTTP {status}"));
            }
            if let Some(code) = grpc_status
                && code != "0"
            {
                let msg = grpc_message.unwrap_or_default();
                return Err(format!("OTLP/gRPC returned grpc-status {code}: {msg}"));
            }
            Ok(())
        })
    }
}

/// Normalizes an `otlp_endpoint` configuration string into an OTLP/HTTP `v1/traces` URL.
///
/// Accepts `http://` and `https://` URLs without CR/LF or whitespace; appends `/v1/traces`
/// when no explicit path (or only `/`) is present.
#[must_use]
pub fn normalize_otlp_traces_url(raw_endpoint: &str) -> Option<String> {
    let trimmed = raw_endpoint.trim();
    if trimmed.is_empty() || trimmed.bytes().any(|b| b <= 0x20 || b > 0x7E) {
        return None;
    }
    let after_scheme = trimmed
        .strip_prefix("http://")
        .or_else(|| trimmed.strip_prefix("https://"))?;
    if after_scheme.is_empty() || after_scheme.starts_with('/') {
        return None;
    }
    if let Some((authority, path_part)) = after_scheme.split_once('/') {
        if authority.is_empty() {
            return None;
        }
        if path_part.is_empty() {
            Some(format!("{trimmed}v1/traces"))
        } else {
            Some(trimmed.to_owned())
        }
    } else {
        Some(format!("{trimmed}/v1/traces"))
    }
}

fn authority_port(authority: &str) -> Option<u16> {
    if let Some((_, after_bracket)) = authority.rsplit_once(']') {
        after_bracket
            .strip_prefix(':')
            .and_then(|p| p.parse::<u16>().ok())
    } else if !authority.contains('[')
        && let Some((_, port_str)) = authority.rsplit_once(':')
    {
        port_str.parse::<u16>().ok()
    } else {
        None
    }
}

/// Resolves an `otlp_endpoint` string into its wire [`OtlpProtocol`] and normalized URL.
///
/// - Selects [`OtlpProtocol::GrpcProtobuf`] (`POST /opentelemetry.proto.collector.trace.v1.TraceService/Export`)
///   when the endpoint uses port `:4317`, `grpc://`, `grpcs://`, `otlp_grpc://`, or `otlp_grpc:`.
/// - Keeps [`OtlpProtocol::HttpJson`] (`POST .../v1/traces`) for `:4318`, explicit `/v1/traces`, and
///   general `http://` / `https://` OTLP/HTTP endpoints.
#[must_use]
pub fn resolve_otlp_endpoint(raw_endpoint: &str) -> Option<ResolvedOtlpEndpoint> {
    let trimmed = raw_endpoint.trim();
    if trimmed.is_empty() || trimmed.bytes().any(|b| b <= 0x20 || b > 0x7E) {
        return None;
    }

    let (forced_grpc, http_like): (bool, String) =
        if let Some(rest) = trimmed.strip_prefix("otlp_grpc://") {
            if rest.is_empty() || rest.starts_with('/') {
                return None;
            }
            (true, format!("http://{rest}"))
        } else if let Some(rest) = trimmed.strip_prefix("otlp_grpc:") {
            if rest.is_empty() || rest.starts_with('/') {
                return None;
            }
            let normalized = if rest.starts_with("http://") || rest.starts_with("https://") {
                rest.to_owned()
            } else {
                format!("http://{rest}")
            };
            (true, normalized)
        } else if let Some(rest) = trimmed.strip_prefix("grpc://") {
            if rest.is_empty() || rest.starts_with('/') {
                return None;
            }
            (true, format!("http://{rest}"))
        } else if let Some(rest) = trimmed.strip_prefix("grpcs://") {
            if rest.is_empty() || rest.starts_with('/') {
                return None;
            }
            (true, format!("https://{rest}"))
        } else if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
            (false, trimmed.to_owned())
        } else {
            return None;
        };

    let (scheme, after_scheme) = if let Some(rest) = http_like.strip_prefix("http://") {
        ("http://", rest)
    } else {
        ("https://", http_like.strip_prefix("https://")?)
    };

    if after_scheme.is_empty() || after_scheme.starts_with('/') {
        return None;
    }

    let (authority, path_part) = match after_scheme.split_once('/') {
        Some((auth, path)) => (auth, Some(path)),
        None => (after_scheme, None),
    };
    if authority.is_empty() {
        return None;
    }

    let has_explicit_http_json_path =
        path_part.is_some_and(|p| p == "v1/traces" || p.ends_with("/v1/traces"));
    let is_grpc = forced_grpc
        || (!has_explicit_http_json_path
            && (authority_port(authority) == Some(4317)
                || path_part.is_some_and(|p| p.contains("TraceService/Export"))));

    if is_grpc {
        let effective_authority = if authority_port(authority).is_some() {
            authority.to_owned()
        } else {
            format!("{authority}:4317")
        };
        let url = match path_part {
            Some(p) if !p.is_empty() => format!("{scheme}{effective_authority}/{p}"),
            _ => format!("{scheme}{effective_authority}{OTLP_GRPC_EXPORT_PATH}"),
        };
        Some(ResolvedOtlpEndpoint {
            protocol: OtlpProtocol::GrpcProtobuf,
            url,
        })
    } else {
        let url = normalize_otlp_traces_url(&http_like)?;
        Some(ResolvedOtlpEndpoint {
            protocol: OtlpProtocol::HttpJson,
            url,
        })
    }
}

async fn flush_otlp_batch(
    tracer: &OtelTracer,
    transport: &dyn OtlpTransport,
    endpoint: &ResolvedOtlpEndpoint,
    batch: &mut Vec<FinishedSpan>,
    export_timeout: Duration,
) {
    if batch.is_empty() {
        return;
    }
    let count = batch.len();
    let export_fut = match endpoint.protocol {
        OtlpProtocol::HttpJson => {
            let encoded = match tracer.encode_otlp_json_batch(batch) {
                Ok(json) => json,
                Err(err) => {
                    batch.clear();
                    tracer.record_export_error();
                    tracing::warn!(error = %err, "failed to serialize OTLP JSON span batch");
                    return;
                }
            };
            batch.clear();
            transport.export_json(&endpoint.url, encoded)
        }
        OtlpProtocol::GrpcProtobuf => {
            let frame = match tracer.encode_otlp_grpc_frame(batch) {
                Ok(bytes) => bytes,
                Err(err) => {
                    batch.clear();
                    tracer.record_export_error();
                    tracing::warn!(error = %err, "failed to serialize OTLP/gRPC protobuf span batch");
                    return;
                }
            };
            batch.clear();
            transport.export_grpc(&endpoint.url, frame)
        }
    };

    match tokio::time::timeout(export_timeout, export_fut).await {
        Ok(Ok(())) => {
            tracer.record_export_success(count);
        }
        Ok(Err(err)) => {
            tracer.record_export_error();
            tracing::debug!(
                endpoint = %endpoint.url,
                error = %err,
                "OTLP trace batch export failed (degrading gracefully)"
            );
        }
        Err(_) => {
            tracer.record_export_error();
            tracing::debug!(
                endpoint = %endpoint.url,
                timeout_ms = export_timeout.as_millis(),
                "OTLP trace batch export timed out (degrading gracefully)"
            );
        }
    }
}
