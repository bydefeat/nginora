//! Passive TLS client fingerprinting (JA3 and JA4) from the raw `ClientHello`.
//!
//! The parser is pure, bounded and allocation-light so it can run on every downstream TLS
//! connection before the handshake. It never fails a connection: callers treat
//! [`ClientHelloScan::Invalid`] / [`ParseError`] as "no fingerprint".
//!
//! - **JA3** (Salesforce, BSD-3-Clause): `MD5("Version,Ciphers,Extensions,Groups,PointFormats")`
//!   with decimal values joined by `-`, GREASE removed, extension order preserved.
//! - **JA4** (FoxIO, BSD-3-Clause, TLS-client variant only): `a_b_c` where `a` is human readable,
//!   `b` is a truncated SHA-256 of the sorted cipher list and `c` a truncated SHA-256 of the sorted
//!   extensions (minus SNI/ALPN) plus signature algorithms in wire order. Sorting makes JA4 stable
//!   against Chrome's extension-order randomization, which breaks JA3.
//!
//! Only the TLS-client JA4 is implemented; the other JA4+ variants (JA4S/JA4H/JA4T/...) are
//! under the FoxIO License 1.1 and are intentionally out of scope.

use std::borrow::Cow;
use std::fmt::Write as _;

use md5::Md5;
use sha2::{Digest as _, Sha256};

/// TLS record content type `handshake`.
const CONTENT_TYPE_HANDSHAKE: u8 = 0x16;
/// Handshake message type `client_hello`.
const HANDSHAKE_CLIENT_HELLO: u8 = 0x01;
/// Upper bound on a reassembled `ClientHello` (post-quantum key shares are ~1.8 KiB, ECH a bit
/// more; anything this large is abuse and is simply not fingerprinted).
pub const MAX_CLIENT_HELLO_BYTES: usize = 32 * 1024;
/// RFC 8446 §5.1: a record fragment MUST NOT exceed 2^14 bytes.
const MAX_RECORD_FRAGMENT: usize = 1 << 14;

const EXT_SERVER_NAME: u16 = 0x0000;
const EXT_SUPPORTED_GROUPS: u16 = 0x000a;
const EXT_EC_POINT_FORMATS: u16 = 0x000b;
const EXT_SIGNATURE_ALGORITHMS: u16 = 0x000d;
const EXT_ALPN: u16 = 0x0010;
const EXT_SUPPORTED_VERSIONS: u16 = 0x002b;

/// Result of scanning the first bytes a client sent on a TLS listener.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClientHelloScan {
    /// More bytes are needed to reassemble the `ClientHello`.
    NeedMore,
    /// The complete `ClientHello` handshake message (type byte + 24-bit length + body).
    Complete(Vec<u8>),
    /// Not a TLS `ClientHello` (plaintext on a TLS port, PROXY protocol, SSLv2, oversized, ...).
    Invalid,
}

/// Borrow-or-owned result of scanning the first bytes of a TLS connection.
///
/// Returning [`Cow::Borrowed`] for single-record `ClientHello`s (and performing zero heap
/// allocations on [`Self::NeedMore`]) keeps pre-TLS trickle scanning $O(N)$ without transient
/// reassembly allocations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClientHelloScanRef<'a> {
    /// More bytes are needed to reassemble the `ClientHello`.
    NeedMore,
    /// The complete `ClientHello` handshake message (zero-copy for single-record hellos).
    Complete(Cow<'a, [u8]>),
    /// Not a TLS `ClientHello` (plaintext on a TLS port, PROXY protocol, SSLv2, oversized, ...).
    Invalid,
}

/// Scans the `ClientHello` handshake message from one or more TLS records at the start of `buf`,
/// borrowing directly when the message fits in a single TLS record and allocating only once
/// when reassembling multi-record `ClientHello`s.
#[must_use]
pub fn scan_client_hello_cow(buf: &[u8]) -> ClientHelloScanRef<'_> {
    let mut rest = buf;
    let mut header_bytes = [0_u8; 4];
    let mut header_len: usize = 0;
    let mut total_payload: usize = 0;
    let mut target_len: Option<usize> = None;
    let mut record_count: usize = 0;
    let mut first_fragment: &[u8] = &[];

    loop {
        let Some(header) = rest.get(..5) else {
            return ClientHelloScanRef::NeedMore;
        };
        let (content_type, major, frag_len) = match *header {
            [ct, major, _minor, hi, lo] => (ct, major, usize::from(u16::from_be_bytes([hi, lo]))),
            _ => return ClientHelloScanRef::NeedMore,
        };
        if content_type != CONTENT_TYPE_HANDSHAKE || major != 0x03 || frag_len == 0 {
            return ClientHelloScanRef::Invalid;
        }
        if frag_len > MAX_RECORD_FRAGMENT {
            return ClientHelloScanRef::Invalid;
        }
        let Some(fragment) = rest.get(5..5 + frag_len) else {
            return ClientHelloScanRef::NeedMore;
        };

        record_count = record_count.saturating_add(1);
        if record_count == 1 {
            first_fragment = fragment;
        }

        let need_hdr = 4_usize.saturating_sub(header_len);
        if need_hdr > 0 {
            let take = need_hdr.min(fragment.len());
            if let (Some(dst), Some(src)) = (
                header_bytes.get_mut(header_len..header_len + take),
                fragment.get(..take),
            ) {
                dst.copy_from_slice(src);
                header_len += take;
            }
        }
        total_payload = total_payload.saturating_add(fragment.len());

        let expected_len = match target_len {
            Some(len) => len,
            None if header_len == 4 => {
                let [msg_type, l0, l1, l2] = header_bytes;
                if msg_type != HANDSHAKE_CLIENT_HELLO {
                    return ClientHelloScanRef::Invalid;
                }
                let msg_len =
                    4 + ((usize::from(l0) << 16) | (usize::from(l1) << 8) | usize::from(l2));
                if msg_len > MAX_CLIENT_HELLO_BYTES {
                    return ClientHelloScanRef::Invalid;
                }
                target_len = Some(msg_len);
                msg_len
            }
            None => {
                rest = rest.get(5 + frag_len..).unwrap_or_default();
                continue;
            }
        };

        if total_payload >= expected_len {
            if record_count == 1 {
                if let Some(slice) = first_fragment.get(..expected_len) {
                    return ClientHelloScanRef::Complete(Cow::Borrowed(slice));
                }
                return ClientHelloScanRef::Invalid;
            }

            let mut handshake = Vec::with_capacity(expected_len);
            let mut copy_rest = buf;
            while handshake.len() < expected_len {
                let Some(hdr) = copy_rest.get(..5) else {
                    break;
                };
                let frag = match *hdr {
                    [_, _, _, hi, lo] => usize::from(u16::from_be_bytes([hi, lo])),
                    _ => break,
                };
                let Some(payload) = copy_rest.get(5..5 + frag) else {
                    break;
                };
                let remaining = expected_len.saturating_sub(handshake.len());
                let take = remaining.min(payload.len());
                if let Some(slice) = payload.get(..take) {
                    handshake.extend_from_slice(slice);
                }
                copy_rest = copy_rest.get(5 + frag..).unwrap_or_default();
            }
            return ClientHelloScanRef::Complete(Cow::Owned(handshake));
        }

        rest = rest.get(5 + frag_len..).unwrap_or_default();
    }
}

/// Reassembles the `ClientHello` handshake message from one or more TLS records at the start of
/// `buf`. Trailing bytes after the message are ignored.
#[must_use]
pub fn scan_client_hello(buf: &[u8]) -> ClientHelloScan {
    match scan_client_hello_cow(buf) {
        ClientHelloScanRef::NeedMore => ClientHelloScan::NeedMore,
        ClientHelloScanRef::Complete(msg) => ClientHelloScan::Complete(msg.into_owned()),
        ClientHelloScanRef::Invalid => ClientHelloScan::Invalid,
    }
}

/// Error returned when a `ClientHello` message is structurally malformed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("malformed TLS ClientHello")]
pub struct ParseError;

/// The `ClientHello` fields that JA3 and JA4 are computed from. All lists keep wire order and
/// still contain GREASE values; the fingerprint functions filter them.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ClientHello {
    /// `legacy_version` (`0x0303` for TLS 1.2 and 1.3 clients).
    pub legacy_version: u16,
    /// Offered cipher suites.
    pub cipher_suites: Vec<u16>,
    /// Extension types in wire order.
    pub extensions: Vec<u16>,
    /// `supported_groups` (formerly `elliptic_curves`).
    pub supported_groups: Vec<u16>,
    /// `ec_point_formats`.
    pub ec_point_formats: Vec<u8>,
    /// `signature_algorithms` in wire order.
    pub signature_algorithms: Vec<u16>,
    /// `supported_versions`.
    pub supported_versions: Vec<u16>,
    /// First protocol of the `application_layer_protocol_negotiation` extension.
    pub first_alpn: Option<Vec<u8>>,
    /// Whether the `server_name` extension is present.
    pub has_sni: bool,
}

/// Bounds-checked big-endian reader (the crate denies slice indexing).
struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], ParseError> {
        let head = self.0.get(..n).ok_or(ParseError)?;
        self.0 = self.0.get(n..).ok_or(ParseError)?;
        Ok(head)
    }
    fn u8(&mut self) -> Result<u8, ParseError> {
        self.take(1)?.first().copied().ok_or(ParseError)
    }
    fn u16(&mut self) -> Result<u16, ParseError> {
        match *self.take(2)? {
            [a, b] => Ok(u16::from_be_bytes([a, b])),
            _ => Err(ParseError),
        }
    }
    fn u24(&mut self) -> Result<usize, ParseError> {
        match *self.take(3)? {
            [a, b, c] => Ok(usize::from(a) << 16 | usize::from(b) << 8 | usize::from(c)),
            _ => Err(ParseError),
        }
    }
    fn vec_u8(&mut self) -> Result<Reader<'a>, ParseError> {
        let n = usize::from(self.u8()?);
        self.take(n).map(Reader)
    }
    fn vec_u16(&mut self) -> Result<Reader<'a>, ParseError> {
        let n = usize::from(self.u16()?);
        self.take(n).map(Reader)
    }
    fn u16_list(mut self) -> Result<Vec<u16>, ParseError> {
        if !self.0.len().is_multiple_of(2) {
            return Err(ParseError);
        }
        let mut out = Vec::with_capacity(self.0.len() / 2);
        while !self.0.is_empty() {
            out.push(self.u16()?);
        }
        Ok(out)
    }
}

/// Parses a `ClientHello` handshake message as returned by [`scan_client_hello`].
///
/// # Errors
/// Returns [`ParseError`] if any length prefix is inconsistent with the message.
pub fn parse_client_hello(msg: &[u8]) -> Result<ClientHello, ParseError> {
    let mut r = Reader(msg);
    if r.u8()? != HANDSHAKE_CLIENT_HELLO {
        return Err(ParseError);
    }
    let body_len = r.u24()?;
    let mut r = Reader(r.take(body_len)?);

    let mut hello = ClientHello {
        legacy_version: r.u16()?,
        ..ClientHello::default()
    };
    r.take(32)?; // random
    r.vec_u8()?; // legacy_session_id
    hello.cipher_suites = r.vec_u16()?.u16_list()?;
    r.vec_u8()?; // legacy_compression_methods
    if r.0.is_empty() {
        return Ok(hello); // pre-TLS 1.2 hellos may omit extensions entirely
    }

    let mut exts = r.vec_u16()?;
    while !exts.0.is_empty() {
        let ext_type = exts.u16()?;
        let mut data = exts.vec_u16()?;
        hello.extensions.push(ext_type);
        match ext_type {
            EXT_SERVER_NAME => hello.has_sni = true,
            EXT_SUPPORTED_GROUPS => hello.supported_groups = data.vec_u16()?.u16_list()?,
            EXT_EC_POINT_FORMATS => hello.ec_point_formats = data.vec_u8()?.0.to_vec(),
            EXT_SIGNATURE_ALGORITHMS => hello.signature_algorithms = data.vec_u16()?.u16_list()?,
            EXT_SUPPORTED_VERSIONS => hello.supported_versions = data.vec_u8()?.u16_list()?,
            EXT_ALPN => {
                let mut list = data.vec_u16()?;
                if !list.0.is_empty() {
                    hello.first_alpn = Some(list.vec_u8()?.0.to_vec());
                }
            }
            _ => {}
        }
    }
    Ok(hello)
}

/// RFC 8701 GREASE values (`0x0a0a`, `0x1a1a`, ..., `0xfafa`).
#[must_use]
pub const fn is_grease(v: u16) -> bool {
    v & 0x0f0f == 0x0a0a && (v >> 8) == (v & 0xff)
}

fn non_grease(values: &[u16]) -> impl Iterator<Item = u16> + '_ {
    values.iter().copied().filter(|v| !is_grease(*v))
}

/// JA3 and JA4 fingerprints of one `ClientHello`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TlsFingerprint {
    /// `$ssl_ja3`: lowercase hex MD5 of [`Self::ja3_string`].
    pub ja3: String,
    /// `$ssl_ja3_string`: the raw JA3 string.
    pub ja3_string: String,
    /// `$ssl_ja4`: e.g. `t13d1516h2_8daaf6152771_e5627efa2ab1`.
    pub ja4: String,
    /// `$ssl_ja4_r`: JA4 with the raw sorted lists instead of hashes (for debugging/allowlists).
    pub ja4_r: String,
}

impl TlsFingerprint {
    /// Computes both fingerprints. `transport` is the JA4 protocol letter (`'t'` TCP, `'q'` QUIC).
    #[must_use]
    pub fn compute(hello: &ClientHello, transport: char) -> Self {
        let ja3_string = ja3_string(hello);
        let ja3 = hex::encode(Md5::digest(ja3_string.as_bytes()));
        let (ja4, ja4_r) = ja4(hello, transport);
        Self {
            ja3,
            ja3_string,
            ja4,
            ja4_r,
        }
    }

    /// Scans, parses and fingerprints the first bytes of a TCP TLS connection.
    #[must_use]
    pub fn from_tcp_prefix(buf: &[u8]) -> Option<Self> {
        match scan_client_hello_cow(buf) {
            ClientHelloScanRef::Complete(msg) => parse_client_hello(&msg)
                .ok()
                .map(|h| Self::compute(&h, 't')),
            ClientHelloScanRef::NeedMore | ClientHelloScanRef::Invalid => None,
        }
    }
}

fn join_decimal<I: IntoIterator<Item = T>, T: std::fmt::Display>(out: &mut String, items: I) {
    for (i, v) in items.into_iter().enumerate() {
        if i > 0 {
            out.push('-');
        }
        let _ = write!(out, "{v}");
    }
}

fn ja3_string(h: &ClientHello) -> String {
    let mut s = String::with_capacity(256);
    let _ = write!(s, "{},", h.legacy_version);
    join_decimal(&mut s, non_grease(&h.cipher_suites));
    s.push(',');
    join_decimal(&mut s, non_grease(&h.extensions));
    s.push(',');
    join_decimal(&mut s, non_grease(&h.supported_groups));
    s.push(',');
    join_decimal(&mut s, h.ec_point_formats.iter());
    s
}

fn hex4_list(values: &[u16]) -> String {
    let mut s = String::with_capacity(values.len() * 5);
    for (i, v) in values.iter().enumerate() {
        if i > 0 {
            s.push(',');
        }
        let _ = write!(s, "{v:04x}");
    }
    s
}

fn sha256_12(input: &str) -> String {
    let mut h = hex::encode(Sha256::digest(input.as_bytes()));
    h.truncate(12);
    h
}

fn ja4_version(h: &ClientHello) -> &'static str {
    let v = non_grease(&h.supported_versions)
        .max()
        .unwrap_or(h.legacy_version);
    match v {
        0x0304 => "13",
        0x0303 => "12",
        0x0302 => "11",
        0x0301 => "10",
        0x0300 => "s3",
        0x0002 => "s2",
        0xfeff => "d1",
        0xfefd => "d2",
        0xfefc => "d3",
        _ => "00",
    }
}

fn ja4_alpn(h: &ClientHello) -> [char; 2] {
    let Some(alpn) = h.first_alpn.as_deref() else {
        return ['0', '0'];
    };
    let (Some(&first), Some(&last)) = (alpn.first(), alpn.last()) else {
        return ['0', '0'];
    };
    if first.is_ascii_alphanumeric() && last.is_ascii_alphanumeric() {
        return [char::from(first), char::from(last)];
    }
    // Non-alphanumeric: first char of the first byte's hex, last char of the last byte's hex.
    let hex = |nibble: u8| {
        char::from(
            b"0123456789abcdef"
                .get(usize::from(nibble))
                .copied()
                .unwrap_or(b'0'),
        )
    };
    [hex(first >> 4), hex(last & 0x0f)]
}

fn ja4(h: &ClientHello, transport: char) -> (String, String) {
    let mut ciphers: Vec<u16> = non_grease(&h.cipher_suites).collect();
    let all_exts: Vec<u16> = non_grease(&h.extensions).collect();
    let [alpn0, alpn1] = ja4_alpn(h);
    let a = format!(
        "{transport}{}{}{:02}{:02}{alpn0}{alpn1}",
        ja4_version(h),
        if h.has_sni { 'd' } else { 'i' },
        ciphers.len().min(99),
        all_exts.len().min(99),
    );

    ciphers.sort_unstable();
    let cipher_list = hex4_list(&ciphers);

    let mut exts: Vec<u16> = all_exts
        .into_iter()
        .filter(|e| *e != EXT_SERVER_NAME && *e != EXT_ALPN)
        .collect();
    exts.sort_unstable();
    let mut ext_part = hex4_list(&exts);
    // Signature algorithms keep wire order but drop GREASE, as JA4.md requires ("ignore GREASE
    // values anywhere"). Chromium now prepends a random GREASE value to this list on every
    // connection, so keeping it (as Wireshark 4.6 and FoxIO's `packet-ja4.c` still do) would make
    // Chrome's JA4 change per connection. Hellos without sigalg GREASE match those tools exactly.
    let sigs: Vec<u16> = non_grease(&h.signature_algorithms).collect();
    if !exts.is_empty() && !sigs.is_empty() {
        ext_part.push('_');
        ext_part.push_str(&hex4_list(&sigs));
    }

    let b = if ciphers.is_empty() {
        "000000000000".to_owned()
    } else {
        sha256_12(&cipher_list)
    };
    let c = if exts.is_empty() {
        "000000000000".to_owned()
    } else {
        sha256_12(&ext_part)
    };
    (
        format!("{a}_{b}_{c}"),
        format!("{a}_{cipher_list}_{ext_part}"),
    )
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]
mod tests {
    use super::*;

    /// Serializes a `ClientHello` record the way a real client would, so the test exercises the
    /// record scanner and the parser, not just the fingerprint math.
    struct HelloSpec<'a> {
        version: u16,
        ciphers: &'a [u16],
        /// (type, raw extension_data)
        extensions: Vec<(u16, Vec<u8>)>,
    }

    fn u16_vec(values: &[u16]) -> Vec<u8> {
        let mut v = ((values.len() * 2) as u16).to_be_bytes().to_vec();
        for x in values {
            v.extend_from_slice(&x.to_be_bytes());
        }
        v
    }

    fn encode(spec: &HelloSpec<'_>, record_split: Option<usize>) -> Vec<u8> {
        let mut body = spec.version.to_be_bytes().to_vec();
        body.extend_from_slice(&[0x42; 32]);
        body.push(32);
        body.extend_from_slice(&[0x07; 32]);
        body.extend(u16_vec(spec.ciphers));
        body.extend_from_slice(&[1, 0]);
        let mut exts = Vec::new();
        for (t, data) in &spec.extensions {
            exts.extend_from_slice(&t.to_be_bytes());
            exts.extend_from_slice(&(data.len() as u16).to_be_bytes());
            exts.extend_from_slice(data);
        }
        body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        body.extend(exts);

        let mut msg = vec![HANDSHAKE_CLIENT_HELLO];
        msg.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
        msg.extend(body);

        let chunks: Vec<&[u8]> = match record_split {
            Some(at) => vec![&msg[..at], &msg[at..]],
            None => vec![&msg[..]],
        };
        let mut out = Vec::new();
        for c in chunks {
            out.extend_from_slice(&[CONTENT_TYPE_HANDSHAKE, 0x03, 0x01]);
            out.extend_from_slice(&(c.len() as u16).to_be_bytes());
            out.extend_from_slice(c);
        }
        out
    }

    fn sni(host: &str) -> Vec<u8> {
        let mut entry = vec![0];
        entry.extend_from_slice(&(host.len() as u16).to_be_bytes());
        entry.extend_from_slice(host.as_bytes());
        let mut v = (entry.len() as u16).to_be_bytes().to_vec();
        v.extend(entry);
        v
    }

    fn alpn(protos: &[&[u8]]) -> Vec<u8> {
        let mut list = Vec::new();
        for p in protos {
            list.push(p.len() as u8);
            list.extend_from_slice(p);
        }
        let mut v = (list.len() as u16).to_be_bytes().to_vec();
        v.extend(list);
        v
    }

    /// Chrome-like hello matching FoxIO's published example `t13d1516h2_8daaf6152771_e5627efa2ab1`,
    /// with GREASE injected and extensions shuffled (JA4 must not care).
    fn chrome_like() -> HelloSpec<'static> {
        const CIPHERS: &[u16] = &[
            0x8a8a, 0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013,
            0xc014, 0x009c, 0x009d, 0x002f, 0x0035,
        ];
        let sigs = u16_vec(&[
            0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601,
        ]);
        let mut versions = vec![6];
        for v in [0x3a3a_u16, 0x0304, 0x0303] {
            versions.extend_from_slice(&v.to_be_bytes());
        }
        HelloSpec {
            version: 0x0303,
            ciphers: CIPHERS,
            extensions: vec![
                (0x2a2a, vec![]),
                (0x0023, vec![]),
                (0x0010, alpn(&[b"h2", b"http/1.1"])),
                (0x000d, sigs),
                (0x0000, sni("example.com")),
                (0x002b, versions),
                (0x000a, u16_vec(&[0x4a4a, 0x001d, 0x0017, 0x0018])),
                (0x000b, vec![1, 0]),
                (0x0005, vec![1, 0, 0, 0, 0]),
                (0x0012, vec![]),
                (0x0017, vec![]),
                (0x001b, vec![2, 0, 2]),
                (0x002d, vec![1, 1]),
                (0x0033, vec![0, 0]),
                (0x4469, vec![]),
                (0xff01, vec![0]),
                (0x0015, vec![0; 4]),
                (0x9a9a, vec![0]),
            ],
        }
    }

    #[test]
    fn ja4_matches_foxio_reference_vector() {
        let fp = TlsFingerprint::from_tcp_prefix(&encode(&chrome_like(), None)).unwrap();
        assert_eq!(fp.ja4, "t13d1516h2_8daaf6152771_e5627efa2ab1");
        assert_eq!(
            fp.ja4_r,
            "t13d1516h2_002f,0035,009c,009d,1301,1302,1303,c013,c014,c02b,c02c,c02f,c030,cca8,cca9_\
             0005,000a,000b,000d,0012,0015,0017,001b,0023,002b,002d,0033,4469,ff01_\
             0403,0804,0401,0503,0805,0501,0806,0601"
        );
    }

    #[test]
    fn ja4_is_stable_under_extension_shuffle_but_ja3_is_not() {
        let a = TlsFingerprint::from_tcp_prefix(&encode(&chrome_like(), None)).unwrap();
        let mut shuffled = chrome_like();
        shuffled.extensions.reverse();
        let b = TlsFingerprint::from_tcp_prefix(&encode(&shuffled, None)).unwrap();
        assert_eq!(a.ja4, b.ja4);
        assert_ne!(a.ja3, b.ja3);
    }

    #[test]
    fn ja3_matches_salesforce_reference_vector() {
        let spec = HelloSpec {
            version: 769,
            ciphers: &[47, 53, 5, 10, 49161, 49162, 49171, 49172, 50, 56, 19, 4],
            extensions: vec![
                (0, sni("example.com")),
                (10, u16_vec(&[23, 24, 25])),
                (11, vec![1, 0]),
            ],
        };
        let fp = TlsFingerprint::from_tcp_prefix(&encode(&spec, None)).unwrap();
        assert_eq!(
            fp.ja3_string,
            "769,47-53-5-10-49161-49162-49171-49172-50-56-19-4,0-10-11,23-24-25,0"
        );
        assert_eq!(fp.ja3, "ada70206e40642a3e4461f35503241d5");
        // No supported_versions / ALPN / sigalgs: legacy version, "00" ALPN, no `_sigs` suffix.
        assert!(fp.ja4.starts_with("t10d120300_"), "{}", fp.ja4);
        assert!(fp.ja4_r.ends_with("_000a,000b"), "{}", fp.ja4_r);
    }

    #[test]
    fn ja3_strips_grease_everywhere() {
        let fp = TlsFingerprint::from_tcp_prefix(&encode(&chrome_like(), None)).unwrap();
        assert!(!fp.ja3_string.contains("35466") && !fp.ja3_string.contains("10794"));
        assert!(fp.ja3_string.ends_with(",29-23-24,0"), "{}", fp.ja3_string);
    }

    #[test]
    fn hello_split_across_records_and_bytes() {
        let wire = encode(&chrome_like(), Some(37));
        let expect = TlsFingerprint::from_tcp_prefix(&encode(&chrome_like(), None)).unwrap();
        for cut in 0..wire.len() {
            assert_eq!(
                scan_client_hello(&wire[..cut]),
                ClientHelloScan::NeedMore,
                "cut={cut}"
            );
        }
        let mut with_trailing = wire.clone();
        with_trailing.extend_from_slice(&[0x17, 0x03, 0x03, 0, 1, 0]);
        assert_eq!(
            TlsFingerprint::from_tcp_prefix(&with_trailing).unwrap(),
            expect
        );
    }

    #[test]
    fn non_tls_prefixes_are_rejected_immediately() {
        for p in [
            &b"GET / HTTP/1.1\r\n"[..],
            b"PROXY TCP4 ",
            b"\r\n\r\n\0\r\nQUIT\n",
            &[0x16, 0x03, 0x01, 0, 0],
        ] {
            assert_eq!(scan_client_hello(p), ClientHelloScan::Invalid);
        }
        // Oversized record / message.
        assert_eq!(
            scan_client_hello(&[0x16, 0x03, 0x01, 0x40, 0x01]),
            ClientHelloScan::Invalid
        );
        assert_eq!(
            scan_client_hello(&[0x16, 0x03, 0x01, 0x00, 0x04, 0x01, 0xff, 0xff, 0xff]),
            ClientHelloScan::Invalid
        );
        // ServerHello / other handshake types.
        assert_eq!(
            scan_client_hello(&[0x16, 0x03, 0x03, 0x00, 0x04, 0x02, 0, 0, 0]),
            ClientHelloScan::Invalid
        );
    }

    #[test]
    fn truncated_or_inconsistent_messages_never_panic() {
        let wire = encode(&chrome_like(), None);
        let ClientHelloScan::Complete(msg) = scan_client_hello(&wire) else {
            panic!("expected complete hello");
        };
        for cut in 0..msg.len() {
            let mut m = msg[..cut].to_vec();
            if m.len() >= 4 {
                let len = (m.len() - 4) as u32;
                m[1..4].copy_from_slice(&len.to_be_bytes()[1..]);
            }
            let _ = parse_client_hello(&m);
        }
        for i in 4..msg.len() {
            let mut m = msg.clone();
            m[i] ^= 0xff;
            let _ = parse_client_hello(&m);
        }
    }

    #[test]
    fn alpn_and_sni_edge_cases() {
        let mut h = ClientHello {
            legacy_version: 0x0303,
            ..ClientHello::default()
        };
        assert_eq!(ja4_alpn(&h), ['0', '0']);
        h.first_alpn = Some(b"h".to_vec());
        assert_eq!(ja4_alpn(&h), ['h', 'h']);
        h.first_alpn = Some(vec![0xab, 0x01, 0xcd]);
        assert_eq!(ja4_alpn(&h), ['a', 'd']);
        h.first_alpn = Some(b"http/1.1".to_vec());
        assert_eq!(ja4_alpn(&h), ['h', '1']);
        let (ja4, _) = ja4(&h, 't');
        assert_eq!(ja4, "t12i0000h1_000000000000_000000000000");
    }

    /// The exact examples from FoxIO's JA4.md "ALPN Extension Value" section.
    #[test]
    fn alpn_matches_every_spec_example() {
        let cases: &[(&[u8], [char; 2])] = &[
            (&[0xab], ['a', 'b']),
            (&[0x20], ['2', '0']),
            (&[0xab, 0xcd], ['a', 'd']),
            (&[0x20, 0x61], ['2', '1']),
            (&[0x30, 0xab], ['3', 'b']),
            (&[0x61, 0x20], ['6', '0']),
            (&[0x30, 0x31, 0xab, 0xcd], ['3', 'd']),
            (&[0x30, 0xab, 0xcd, 0x31], ['0', '1']),
            (b"h2", ['h', '2']),
            (b"http/1.1", ['h', '1']),
            (b"h", ['h', 'h']),
            (b"", ['0', '0']),
        ];
        for (alpn, want) in cases {
            let h = ClientHello {
                first_alpn: Some(alpn.to_vec()),
                ..ClientHello::default()
            };
            assert_eq!(ja4_alpn(&h), *want, "{alpn:02x?}");
        }
    }

    #[test]
    fn grease_in_signature_algorithms_is_ignored() {
        let base = chrome_like();
        let plain = TlsFingerprint::from_tcp_prefix(&encode(&base, None)).unwrap();
        for g in [0x0a0a_u16, 0x7a7a, 0xfafa] {
            let mut spec = chrome_like();
            for (t, data) in &mut spec.extensions {
                if *t == 0x000d {
                    let mut sigs = vec![g];
                    sigs.extend(
                        data[2..]
                            .chunks(2)
                            .map(|c| u16::from_be_bytes([c[0], c[1]])),
                    );
                    *data = u16_vec(&sigs);
                }
            }
            let fp = TlsFingerprint::from_tcp_prefix(&encode(&spec, None)).unwrap();
            assert_eq!(fp.ja4, plain.ja4, "GREASE {g:04x} leaked into JA4");
            assert_eq!(fp.ja3, plain.ja3, "sigalgs are not part of JA3");
        }
        // A list holding only GREASE behaves like "no signature algorithms": no `_` suffix.
        let mut h = ClientHello {
            legacy_version: 0x0303,
            cipher_suites: vec![0x1301],
            extensions: vec![0x000d],
            signature_algorithms: vec![0x0a0a],
            ..ClientHello::default()
        };
        assert!(
            TlsFingerprint::compute(&h, 't')
                .ja4_r
                .ends_with("_1301_000d")
        );
        h.signature_algorithms.push(0x0403);
        assert!(
            TlsFingerprint::compute(&h, 't')
                .ja4_r
                .ends_with("_1301_000d_0403")
        );
    }

    #[test]
    fn counts_saturate_at_99_and_scsv_is_counted() {
        let h = ClientHello {
            legacy_version: 0x0303,
            cipher_suites: (0x0100..0x0100 + 150)
                .chain([0x00ff, 0x5600, 0x2a2a])
                .collect(),
            extensions: (0x1000..0x1000 + 120).collect(),
            ..ClientHello::default()
        };
        let fp = TlsFingerprint::compute(&h, 't');
        assert!(fp.ja4.starts_with("t12i999900_"), "{}", fp.ja4);
        assert!(
            fp.ja4_r.contains("00ff") && fp.ja4_r.contains("5600") && !fp.ja4_r.contains("2a2a")
        );
    }

    #[test]
    fn version_selection_follows_supported_versions() {
        let mk = |legacy: u16, sv: &[u16]| {
            let h = ClientHello {
                legacy_version: legacy,
                supported_versions: sv.to_vec(),
                ..ClientHello::default()
            };
            ja4_version(&h)
        };
        assert_eq!(mk(0x0303, &[0x0304, 0x0303]), "13");
        assert_eq!(mk(0x0303, &[0x0303, 0x0304]), "13", "highest, not first");
        assert_eq!(mk(0x0303, &[0x1a1a, 0x0304]), "13");
        assert_eq!(
            mk(0x0303, &[0x5a5a]),
            "12",
            "GREASE only: fall back to legacy_version"
        );
        assert_eq!(mk(0x0301, &[]), "10");
        assert_eq!(mk(0x0300, &[]), "s3");
        assert_eq!(mk(0xfefd, &[]), "d2");
        assert_eq!(mk(0x0303, &[0x0305]), "00", "unknown future version");
    }

    #[test]
    fn grease_detection() {
        assert!(is_grease(0x0a0a) && is_grease(0xfafa) && is_grease(0x3a3a));
        assert!(!is_grease(0x0a1a) && !is_grease(0x1301) && !is_grease(0x0000));
    }

    #[test]
    fn cow_scanner_borrows_single_record_and_reassembles_multi_record() {
        let single = encode(&chrome_like(), None);
        match scan_client_hello_cow(&single) {
            ClientHelloScanRef::Complete(Cow::Borrowed(slice)) => {
                assert_eq!(slice, &single[5..]);
            }
            other => panic!("expected borrowed single record, got {other:?}"),
        }

        // Split across 2 records (first fragment only 2 bytes so handshake header spans records).
        let split_hdr = encode(&chrome_like(), Some(2));
        assert_eq!(
            scan_client_hello_cow(&split_hdr[..7]),
            ClientHelloScanRef::NeedMore
        );
        match scan_client_hello_cow(&split_hdr) {
            ClientHelloScanRef::Complete(Cow::Owned(msg)) => {
                assert_eq!(msg, &single[5..]);
            }
            other => panic!("expected owned multi-record message, got {other:?}"),
        }
    }

    #[test]
    fn empty_extensions_ignore_signature_algorithms_consistently_for_ja4_r() {
        let h = ClientHello {
            legacy_version: 0x0303,
            cipher_suites: vec![0x1301],
            extensions: Vec::new(),
            signature_algorithms: vec![0x0403],
            ..ClientHello::default()
        };
        let fp = TlsFingerprint::compute(&h, 't');
        assert_eq!(fp.ja4, "t12i010000_0f2cb44170f4_000000000000");
        assert_eq!(fp.ja4_r, "t12i010000_1301_");
    }
}
