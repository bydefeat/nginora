//! Lock-free, zero-allocation `$request_id` generator (RFC 9562 UUIDv7 & 128-bit hex)
//! with safe trusted incoming `X-Request-ID` header preservation.

use std::cell::Cell;
use std::collections::hash_map::RandomState;
use std::fmt;
use std::hash::{BuildHasher, Hash, Hasher};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// Maximum length in bytes of an inline [`RequestId`] (supports 36-char UUIDv7, 32-char hex,
/// and preserved incoming `X-Request-ID` tokens up to 64 ASCII bytes without heap allocation).
pub const MAX_REQUEST_ID_LEN: usize = 64;

const LOWER_HEX: [u8; 16] = *b"0123456789abcdef";

/// Assigns a disjoint thread prefix once per Tokio worker or thread (zero per-request atomic
/// contention on hot request paths).
static NEXT_WORKER_ID: AtomicU64 = AtomicU64::new(1);

thread_local! {
    static LOCAL_ENTROPY_STATE: (u64, Cell<u64>) = (
        NEXT_WORKER_ID.fetch_add(1, Ordering::Relaxed),
        Cell::new(0),
    );
}

#[inline]
fn next_thread_local_seq() -> (u64, u64) {
    LOCAL_ENTROPY_STATE.with(|(worker_id, seq_cell)| {
        let seq = seq_cell.get();
        seq_cell.set(seq.wrapping_add(1));
        (*worker_id, seq)
    })
}

/// Per-process OS-seeded 128-bit random salt initialized once from `RandomState` (OS CSPRNG),
/// process ID, and startup wall-clock nanoseconds.
static PROCESS_SALT: OnceLock<(u64, u64)> = OnceLock::new();

#[inline]
fn process_salt() -> (u64, u64) {
    *PROCESS_SALT.get_or_init(|| {
        let now_nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0_u128, |d| d.as_nanos());
        let pid = u64::from(std::process::id());

        let rs_a = RandomState::new();
        let mut h_a = rs_a.build_hasher();
        h_a.write_u128(now_nanos);
        h_a.write_u64(pid);
        let salt_a = splitmix64(h_a.finish() ^ 0x9E37_79B9_7F4A_7C15);

        let rs_b = RandomState::new();
        let mut h_b = rs_b.build_hasher();
        h_b.write_u64(salt_a);
        h_b.write_u64(pid.rotate_left(17));
        let salt_b = splitmix64(h_b.finish() ^ 0xBF58_476D_1CE4_E5B9);

        (salt_a, salt_b)
    })
}

#[inline]
const fn splitmix64(mut z: u64) -> u64 {
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

/// Generates a non-zero 64-bit pseudo-random identifier suitable for W3C `SpanId` without
/// cross-thread atomic contention or wall-clock syscalls.
#[inline]
pub(crate) fn next_non_zero_u64() -> u64 {
    let (salt_a, salt_b) = process_salt();
    loop {
        let (worker_id, seq) = next_thread_local_seq();
        let candidate = splitmix64(
            seq.wrapping_mul(0x9E37_79B9_7F4A_7C15)
                ^ worker_id.wrapping_mul(0xBF58_476D_1CE4_E5B9)
                ^ salt_a
                ^ salt_b.rotate_left(23),
        );
        if candidate != 0 {
            return candidate;
        }
    }
}

/// Generates a non-zero 128-bit pseudo-random identifier suitable for W3C `TraceId` without
/// cross-thread atomic contention.
#[inline]
pub(crate) fn next_non_zero_bytes16() -> [u8; 16] {
    let hi = next_non_zero_u64();
    let (_, seq) = next_thread_local_seq();
    let lo = splitmix64(hi ^ process_salt().1 ^ seq.wrapping_mul(0x94D0_49BB_1331_11EB));
    let mut out = [0_u8; 16];
    let hi_bytes = hi.to_be_bytes();
    let lo_bytes = lo.to_be_bytes();
    if let Some(dst_hi) = out.get_mut(0..8) {
        dst_hi.copy_from_slice(&hi_bytes);
    }
    if let Some(dst_lo) = out.get_mut(8..16) {
        dst_lo.copy_from_slice(&lo_bytes);
    }
    out
}

/// Generates raw 16-byte RFC 9562 UUIDv7 bytes:
/// - 48-bit Unix epoch milliseconds (big-endian)
/// - 4-bit version `0b0111` (`7`)
/// - 12-bit monotonic sub-millisecond sequence (`rand_a`)
/// - 2-bit RFC 4122/9562 variant `0b10`
/// - 62-bit mixed sequence + OS-seeded entropy (`rand_b`)
#[inline]
#[must_use]
pub fn generate_uuid_v7_bytes() -> [u8; 16] {
    let unix_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0_u64, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
    generate_uuid_v7_bytes_at(unix_ms)
}

#[inline]
pub(crate) fn generate_uuid_v7_bytes_at(unix_ms: u64) -> [u8; 16] {
    let (salt_a, salt_b) = process_salt();
    let (worker_id, seq) = next_thread_local_seq();

    // 12-bit monotonic counter in `rand_a` preserves sub-millisecond ordering per worker.
    let rand_a = (seq & 0x0FFF) as u16;
    // Disjoint (worker_id, seq) + OS salt in `rand_b` prevents collisions across threads & cores.
    let mixed = splitmix64(
        seq.wrapping_mul(0x9E37_79B9_7F4A_7C15)
            ^ worker_id.wrapping_mul(0x94D0_49BB_1331_11EB)
            ^ salt_a
            ^ unix_ms.rotate_left(13),
    ) ^ salt_b.rotate_right((seq & 63) as u32);
    let rand_b = mixed & 0x3FFF_FFFF_FFFF_FFFF;

    let ts_be = unix_ms.to_be_bytes();
    let rb_be = rand_b.to_be_bytes();

    [
        // 48-bit big-endian Unix timestamp in ms (lower 6 bytes of `ts_be`)
        ts_be.get(2).copied().unwrap_or(0),
        ts_be.get(3).copied().unwrap_or(0),
        ts_be.get(4).copied().unwrap_or(0),
        ts_be.get(5).copied().unwrap_or(0),
        ts_be.get(6).copied().unwrap_or(0),
        ts_be.get(7).copied().unwrap_or(0),
        // 4-bit version 7 (0x70) | upper 4 bits of rand_a
        0x70 | ((rand_a >> 8) as u8 & 0x0F),
        (rand_a & 0xFF) as u8,
        // 2-bit variant 0b10 (0x80) | upper 6 bits of rand_b
        0x80 | (rb_be.first().copied().unwrap_or(0) & 0x3F),
        rb_be.get(1).copied().unwrap_or(0),
        rb_be.get(2).copied().unwrap_or(0),
        rb_be.get(3).copied().unwrap_or(0),
        rb_be.get(4).copied().unwrap_or(0),
        rb_be.get(5).copied().unwrap_or(0),
        rb_be.get(6).copied().unwrap_or(0),
        rb_be.get(7).copied().unwrap_or(0),
    ]
}

#[inline]
fn encode_hex_byte(byte: u8) -> (u8, u8) {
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

#[inline]
fn format_uuid_dashed_into(bytes: &[u8; 16], dst: &mut [u8; MAX_REQUEST_ID_LEN]) -> u8 {
    // 8-4-4-4-12 canonical lowercase UUID representation (36 ASCII bytes)
    let mut out_idx = 0_usize;
    for (byte_idx, &b) in bytes.iter().enumerate() {
        if matches!(byte_idx, 4 | 6 | 8 | 10) {
            if let Some(slot) = dst.get_mut(out_idx) {
                *slot = b'-';
            }
            out_idx += 1;
        }
        let (hi, lo) = encode_hex_byte(b);
        if let Some(slot) = dst.get_mut(out_idx) {
            *slot = hi;
        }
        if let Some(slot) = dst.get_mut(out_idx + 1) {
            *slot = lo;
        }
        out_idx += 2;
    }
    36
}

#[inline]
fn format_hex32_into(bytes: &[u8; 16], dst: &mut [u8; MAX_REQUEST_ID_LEN]) -> u8 {
    for (byte_idx, &b) in bytes.iter().enumerate() {
        let (hi, lo) = encode_hex_byte(b);
        let pos = byte_idx * 2;
        if let Some(slot) = dst.get_mut(pos) {
            *slot = hi;
        }
        if let Some(slot) = dst.get_mut(pos + 1) {
            *slot = lo;
        }
    }
    32
}

/// Output representation format for generated [`RequestId`] values.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RequestIdFormat {
    /// Canonical 36-character lowercase RFC 9562 UUIDv7 (`019b1420-8a11-7c30-a1f2-001122334455`),
    /// matching `docs/OPERATIONS_AND_DEPLOYMENT.md` §3.3.
    #[default]
    UuidV7,
    /// Compact 32-character lowercase 128-bit hex (`019b14208a117c30a1f2001122334455`),
    /// matching classic Nginx `$request_id` 32-hex format.
    Hex32,
}

/// Stack-allocated, zero-heap-allocation unique request identifier (`$request_id`).
#[derive(Clone, Copy)]
pub struct RequestId {
    buf: [u8; MAX_REQUEST_ID_LEN],
    len: u8,
}

impl RequestId {
    /// Generates a new lock-free RFC 9562 UUIDv7 [`RequestId`] (`36` lowercase ASCII bytes).
    #[must_use]
    pub fn generate() -> Self {
        Self::from_uuid_bytes(generate_uuid_v7_bytes())
    }

    /// Generates a new lock-free 128-bit lowercase hex [`RequestId`] (`32` ASCII bytes).
    #[must_use]
    pub fn generate_hex32() -> Self {
        Self::from_hex32_bytes(generate_uuid_v7_bytes())
    }

    /// Generates a [`RequestId`] using the specified [`RequestIdFormat`].
    #[must_use]
    pub fn generate_with_format(format: RequestIdFormat) -> Self {
        match format {
            RequestIdFormat::UuidV7 => Self::generate(),
            RequestIdFormat::Hex32 => Self::generate_hex32(),
        }
    }

    /// Formats a raw 16-byte UUID into a canonical dashed 36-character [`RequestId`].
    #[must_use]
    pub fn from_uuid_bytes(bytes: [u8; 16]) -> Self {
        let mut buf = [0_u8; MAX_REQUEST_ID_LEN];
        let len = format_uuid_dashed_into(&bytes, &mut buf);
        Self { buf, len }
    }

    /// Formats raw 16 bytes into a compact 32-character lowercase hex [`RequestId`].
    #[must_use]
    pub fn from_hex32_bytes(bytes: [u8; 16]) -> Self {
        let mut buf = [0_u8; MAX_REQUEST_ID_LEN];
        let len = format_hex32_into(&bytes, &mut buf);
        Self { buf, len }
    }

    /// Validates and adopts an incoming trusted `X-Request-ID` header value.
    ///
    /// Rejects empty values, values exceeding [`MAX_REQUEST_ID_LEN`] (`64`) bytes, and any value
    /// containing whitespace, quotes, backslashes, or control/CR/LF characters to prevent HTTP
    /// header smuggling and log injection.
    #[must_use]
    pub fn from_trusted_header(header_value: &str) -> Option<Self> {
        let trimmed = header_value.trim();
        if trimmed.is_empty() || trimmed.len() > MAX_REQUEST_ID_LEN {
            return None;
        }
        if !trimmed.bytes().all(is_safe_request_id_byte) {
            return None;
        }
        let mut buf = [0_u8; MAX_REQUEST_ID_LEN];
        let src = trimmed.as_bytes();
        let copy_len = src.len();
        let dst = buf.get_mut(..copy_len)?;
        dst.copy_from_slice(src);
        let len = u8::try_from(copy_len).ok()?;
        Some(Self { buf, len })
    }

    /// Resolves a [`RequestId`] for an incoming request: preserves `incoming_header` only when
    /// `trust_incoming` is `true` and the header passes strict token validation; otherwise
    /// generates a fresh ID.
    #[must_use]
    pub fn resolve(
        incoming_header: Option<&str>,
        trust_incoming: bool,
        format: RequestIdFormat,
    ) -> Self {
        if trust_incoming {
            if let Some(raw) = incoming_header {
                if let Some(valid) = Self::from_trusted_header(raw) {
                    return valid;
                }
            }
        }
        Self::generate_with_format(format)
    }

    /// Returns the active byte slice of this request ID.
    #[inline]
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        self.buf.get(..usize::from(self.len)).unwrap_or(&[])
    }

    /// Returns the UTF-8 `&str` slice of this request ID in $O(1)$ time.
    #[inline]
    #[must_use]
    pub fn as_str(&self) -> &str {
        std::str::from_utf8(self.as_bytes()).unwrap_or("")
    }

    /// Returns the character/byte length of this request ID.
    #[inline]
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len as usize
    }

    /// Returns `true` if this request ID has zero length.
    #[inline]
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }
}

#[inline]
const fn is_safe_request_id_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':')
}

impl Default for RequestId {
    fn default() -> Self {
        Self::generate()
    }
}

impl PartialEq for RequestId {
    fn eq(&self, other: &Self) -> bool {
        self.as_bytes() == other.as_bytes()
    }
}

impl Eq for RequestId {}

impl Hash for RequestId {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.as_bytes().hash(state);
    }
}

impl AsRef<str> for RequestId {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl fmt::Display for RequestId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl fmt::Debug for RequestId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "RequestId({:?})", self.as_str())
    }
}

impl Serialize for RequestId {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for RequestId {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let s = String::deserialize(deserializer)?;
        Self::from_trusted_header(&s)
            .ok_or_else(|| serde::de::Error::custom("invalid RequestId format or characters"))
    }
}

/// Configurable policy wrapper for generating or preserving per-request [`RequestId`]s.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RequestIdGenerator {
    format: RequestIdFormat,
    trust_incoming_header: bool,
}

impl RequestIdGenerator {
    /// Creates a new [`RequestIdGenerator`] with the given output format and incoming header trust policy.
    #[must_use]
    pub const fn new(format: RequestIdFormat, trust_incoming_header: bool) -> Self {
        Self {
            format,
            trust_incoming_header,
        }
    }

    /// Produces a [`RequestId`] for an incoming HTTP request, optionally preserving `incoming_header`
    /// if `trust_incoming_header` is enabled and the header is syntactically safe.
    #[inline]
    #[must_use]
    pub fn next_id(&self, incoming_header: Option<&str>) -> RequestId {
        RequestId::resolve(incoming_header, self.trust_incoming_header, self.format)
    }

    /// Always generates a fresh [`RequestId`] ignoring incoming headers.
    #[inline]
    #[must_use]
    pub fn generate(&self) -> RequestId {
        RequestId::generate_with_format(self.format)
    }

    /// Returns the configured output [`RequestIdFormat`].
    #[inline]
    #[must_use]
    pub const fn format(&self) -> RequestIdFormat {
        self.format
    }

    /// Returns whether incoming `X-Request-ID` headers are trusted when valid.
    #[inline]
    #[must_use]
    pub const fn trust_incoming_header(&self) -> bool {
        self.trust_incoming_header
    }
}

impl Default for RequestIdGenerator {
    fn default() -> Self {
        Self::new(RequestIdFormat::UuidV7, false)
    }
}
