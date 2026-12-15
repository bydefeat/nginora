//! Downstream PROXY protocol v1/v2 (`listen ... proxy_protocol;`, `NGN-SEC-020`).
//!
//! [`read_proxy_header`] consumes exactly one header from the raw stream — never a byte past it,
//! so nothing has to be rewound. Plaintext (TCP/UDS) listeners run it from [`ProxyProtocolApp`];
//! TLS listeners run it from the pre-TLS hook [`crate::ClientHelloFingerprinter`] before the
//! `ClientHello` is fingerprinted. A missing or malformed header closes the connection, as nginx
//! does. The result reaches the HTTP layer through [`ConnectionUserData`].

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use pingora_core::apps::ServerApp;
use pingora_core::protocols::raw_connect::ProxyDigest;
use pingora_core::protocols::{Digest, GetProxyDigest, Stream};
use pingora_core::server::ShutdownWatch;
use tokio::io::{AsyncRead, AsyncReadExt};

use crate::proxy::ProxyProtocolClientMeta;

/// Longest valid v1 line, CRLF included (PROXY protocol spec §2.1).
pub const V1_MAX_LEN: usize = 107;
/// Cap on the v2 address + TLV block (the 16-bit length allows 64 KiB); longer headers are rejected.
pub const V2_MAX_PAYLOAD: usize = 4096;
/// Time allowed to receive the header (nginx `proxy_protocol_timeout` default).
pub const PROXY_PROTOCOL_TIMEOUT: Duration = Duration::from_secs(30);

const V2_SIGNATURE: [u8; 12] = *b"\r\n\r\n\0\r\nQUIT\n";

/// The single value Pingora forwards from the L4 stream to the HTTP session `Digest`
/// (`ProxyDigest::user_data`), shared by the PROXY protocol and JA3/JA4 hooks.
#[derive(Debug, Default, Clone)]
pub struct ConnectionUserData {
    /// PROXY header source address; `None` for `UNKNOWN`/`LOCAL` or listeners without `proxy_protocol`.
    pub proxy_protocol: Option<ProxyProtocolClientMeta>,
    /// JA3/JA4 fingerprint of the `ClientHello` (TLS listeners only).
    pub tls_fingerprint: Option<Arc<nginora_waf::TlsFingerprint>>,
}

impl ConnectionUserData {
    /// Reads the value back from a session [`Digest`].
    #[must_use]
    pub fn from_digest(digest: Option<&Digest>) -> Option<&Self> {
        digest?
            .proxy_digest
            .as_ref()?
            .user_data
            .as_ref()?
            .downcast_ref::<Self>()
    }

    /// Stores `self` as the stream's `ProxyDigest` (`response` is a required placeholder).
    ///
    /// # Errors
    /// Only if the placeholder response header cannot be built.
    pub fn attach(self, stream: &mut (impl GetProxyDigest + ?Sized)) -> pingora_error::Result<()> {
        let placeholder = pingora_http::ResponseHeader::build(200, Some(0))?;
        stream.set_proxy_digest(ProxyDigest::new(
            Box::new(placeholder),
            Some(Box::new(self)),
        ));
        Ok(())
    }
}

/// Reads one PROXY v1 or v2 header from `r`, consuming exactly its bytes, within
/// [`PROXY_PROTOCOL_TIMEOUT`]. Returns the source address, or `None` for `UNKNOWN`, `LOCAL` and
/// non-IP address families.
///
/// # Errors
/// `InvalidData` for a missing, malformed or oversized header; `TimedOut`; or the read error.
pub async fn read_proxy_header<R: AsyncRead + Unpin + ?Sized>(
    r: &mut R,
) -> io::Result<Option<SocketAddr>> {
    tokio::time::timeout(PROXY_PROTOCOL_TIMEOUT, read_header(r))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "PROXY protocol header timeout"))?
}

fn invalid(msg: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg)
}

async fn read_header<R: AsyncRead + Unpin + ?Sized>(r: &mut R) -> io::Result<Option<SocketAddr>> {
    // The shortest v1 line ("PROXY UNKNOWN\r\n") is 15 bytes and v2 is at least 16, so these
    // 12 bytes never belong to the payload that follows.
    let mut sig = [0_u8; 12];
    r.read_exact(&mut sig).await?;

    if sig == V2_SIGNATURE {
        let mut fixed = [0_u8; 4];
        r.read_exact(&mut fixed).await?;
        let [ver_cmd, family, len_hi, len_lo] = fixed;
        if ver_cmd >> 4 != 2 {
            return Err(invalid("PROXY v2: unsupported version"));
        }
        let len = usize::from(u16::from_be_bytes([len_hi, len_lo]));
        if len > V2_MAX_PAYLOAD {
            return Err(invalid("PROXY v2: header too long"));
        }
        let mut payload = vec![0_u8; len];
        r.read_exact(&mut payload).await?;
        return match ver_cmd & 0x0f {
            0x0 => Ok(None), // LOCAL: health check from the balancer itself
            0x1 => v2_source(family, &payload),
            _ => Err(invalid("PROXY v2: unknown command")),
        };
    }

    if !sig.starts_with(b"PROXY ") || sig.contains(&b'\n') {
        return Err(invalid("missing PROXY protocol header"));
    }
    let mut line = Vec::with_capacity(V1_MAX_LEN);
    line.extend_from_slice(&sig);
    loop {
        // Byte-wise so nothing past the CRLF is consumed; Pingora's L4 read buffer makes this cheap.
        let b = r.read_u8().await?;
        line.push(b);
        if b == b'\n' {
            break;
        }
        if line.len() >= V1_MAX_LEN {
            return Err(invalid("PROXY v1: header too long"));
        }
    }
    parse_v1(&line).ok_or_else(|| invalid("PROXY v1: malformed header"))
}

/// Parses a complete v1 line (`PROXY <TCP4|TCP6> <src> <dst> <sport> <dport>\r\n` or
/// `PROXY UNKNOWN ...\r\n`). Both addresses and ports are validated; the source is returned.
fn parse_v1(line: &[u8]) -> Option<Option<SocketAddr>> {
    let text = std::str::from_utf8(line.strip_suffix(b"\r\n")?).ok()?;
    let mut fields = text.split(' ');
    if fields.next()? != "PROXY" {
        return None;
    }
    let v6 = match fields.next()? {
        "UNKNOWN" => return Some(None),
        "TCP4" => false,
        "TCP6" => true,
        _ => return None,
    };
    let ip = |s: &str| -> Option<IpAddr> {
        if v6 {
            s.parse::<Ipv6Addr>().ok().map(IpAddr::V6)
        } else {
            s.parse::<Ipv4Addr>().ok().map(IpAddr::V4)
        }
    };
    // `u16::from_str` alone would accept a leading `+`.
    let port = |s: &str| -> Option<u16> {
        s.bytes()
            .all(|b| b.is_ascii_digit())
            .then(|| s.parse().ok())?
    };
    let src = ip(fields.next()?)?;
    ip(fields.next()?)?;
    let sport = port(fields.next()?)?;
    port(fields.next()?)?;
    if fields.next().is_some() {
        return None;
    }
    Some(Some(SocketAddr::new(src, sport)))
}

/// v2 `PROXY` command: source address of an `AF_INET`/`AF_INET6` block (TLVs ignored); other
/// families (`AF_UNSPEC`, `AF_UNIX`) carry no IP and are accepted without one, as nginx does.
fn v2_source(family: u8, payload: &[u8]) -> io::Result<Option<SocketAddr>> {
    fn src<const N: usize>(p: &[u8]) -> Option<SocketAddr>
    where
        IpAddr: From<[u8; N]>,
    {
        let (src, p) = p.split_first_chunk::<N>()?;
        let (_dst, p) = p.split_first_chunk::<N>()?;
        let (sport, p) = p.split_first_chunk::<2>()?;
        let (_dport, _tlvs) = p.split_first_chunk::<2>()?;
        Some(SocketAddr::new(
            IpAddr::from(*src),
            u16::from_be_bytes(*sport),
        ))
    }
    let addr = match family >> 4 {
        0x1 => src::<4>(payload),
        0x2 => src::<16>(payload),
        _ => return Ok(None),
    };
    addr.map(Some)
        .ok_or_else(|| invalid("PROXY v2: address block too short"))
}

/// Pingora [`ServerApp`] wrapper for plaintext (TCP/UDS) listeners. When `enabled` (the
/// listener's `proxy_protocol` flag), it consumes the PROXY header once per connection, stores it
/// as [`ConnectionUserData`], then hands the stream to `inner` (the HTTP app). Pingora 0.9.1 runs
/// `PreTlsProcess` hooks on TLS listeners only, so this is the plaintext equivalent.
pub struct ProxyProtocolApp<A> {
    inner: Arc<A>,
    enabled: bool,
}

impl<A> ProxyProtocolApp<A> {
    /// Wraps `inner`; `enabled` is the listener's `proxy_protocol` flag.
    pub fn new(inner: A, enabled: bool) -> Self {
        Self {
            inner: Arc::new(inner),
            enabled,
        }
    }
}

#[async_trait::async_trait]
impl<A: ServerApp + Send + Sync + 'static> ServerApp for ProxyProtocolApp<A> {
    async fn process_new(
        self: &Arc<Self>,
        mut stream: Stream,
        shutdown: &ShutdownWatch,
    ) -> Option<Stream> {
        // Keep-alive hands the same stream back here; its digest marks the header as consumed.
        if self.enabled && stream.get_proxy_digest().is_none() {
            let parsed = match read_proxy_header(&mut stream).await {
                Ok(addr) => ConnectionUserData {
                    proxy_protocol: addr.map(|client_addr| ProxyProtocolClientMeta { client_addr }),
                    tls_fingerprint: None,
                }
                .attach(&mut *stream)
                .map_err(|e| e.to_string()),
                Err(e) => Err(e.to_string()),
            };
            if let Err(e) = parsed {
                tracing::warn!(error = %e, "closing connection: bad PROXY protocol header");
                return None;
            }
        }
        self.inner.process_new(stream, shutdown).await
    }

    async fn cleanup(&self) {
        self.inner.cleanup().await;
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    /// Parses `wire` and returns the result plus the bytes left unread.
    async fn parse(wire: &[u8]) -> (io::Result<Option<SocketAddr>>, &[u8]) {
        let mut r = wire;
        let res = read_proxy_header(&mut r).await;
        (res, r)
    }

    fn v2(ver_cmd: u8, family: u8, payload: &[u8]) -> Vec<u8> {
        let mut out = V2_SIGNATURE.to_vec();
        out.extend_from_slice(&[ver_cmd, family]);
        out.extend_from_slice(&u16::try_from(payload.len()).unwrap().to_be_bytes());
        out.extend_from_slice(payload);
        out
    }

    fn kind(res: io::Result<Option<SocketAddr>>) -> io::ErrorKind {
        res.unwrap_err().kind()
    }

    #[tokio::test]
    async fn v1_tcp4_tcp6_unknown() {
        let (res, rest) = parse(b"PROXY TCP4 198.51.100.7 10.0.0.1 54321 443\r\nGET /").await;
        assert_eq!(res.unwrap(), Some("198.51.100.7:54321".parse().unwrap()));
        assert_eq!(rest, b"GET /");

        let (res, rest) = parse(b"PROXY TCP6 2001:db8::7 2001:db8::1 65535 443\r\n\x16").await;
        assert_eq!(res.unwrap(), Some("[2001:db8::7]:65535".parse().unwrap()));
        assert_eq!(rest, b"\x16");

        for wire in [
            &b"PROXY UNKNOWN\r\nX"[..],
            b"PROXY UNKNOWN ff::1 ff::2 1 2\r\nX",
        ] {
            let (res, rest) = parse(wire).await;
            assert_eq!(res.unwrap(), None);
            assert_eq!(rest, b"X");
        }
    }

    #[tokio::test]
    async fn v1_max_length_line_is_accepted_and_one_more_byte_is_not() {
        let ip = "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff";
        let widest = format!("PROXY TCP6 {ip} {ip} 65535 65535\r\n");
        assert!(widest.len() <= V1_MAX_LEN);
        assert!(parse(widest.as_bytes()).await.0.unwrap().is_some());

        let pad = V1_MAX_LEN - "PROXY UNKNOWN \r\n".len();
        let max = format!("PROXY UNKNOWN {}\r\n", "x".repeat(pad));
        assert_eq!(max.len(), V1_MAX_LEN);
        assert_eq!(parse(max.as_bytes()).await.0.unwrap(), None);

        let long = format!("PROXY UNKNOWN {}\r\n", "x".repeat(pad + 1));
        let (res, rest) = parse(long.as_bytes()).await;
        assert_eq!(kind(res), io::ErrorKind::InvalidData);
        assert_eq!(rest, b"\n", "stops reading at the cap");
    }

    #[tokio::test]
    async fn v1_malformed_and_garbage_are_rejected() {
        for wire in [
            &b"GET / HTTP/1.1\r\nHost: a\r\n\r\n"[..],
            b"\x16\x03\x01\x02\x00\x01\x00\x01\xfc\x03\x03\x00\x00\x00\x00\x00",
            b"PROXY TCP4 198.51.100.7 10.0.0.1 54321 443\n",
            b"PROXY TCP4 198.51.100.7  10.0.0.1 54321 443\r\n",
            b"PROXY TCP4 2001:db8::7 10.0.0.1 54321 443\r\n",
            b"PROXY TCP6 198.51.100.7 2001:db8::1 1 2\r\n",
            b"PROXY TCP4 198.51.100.7 10.0.0.1 +1 443\r\n",
            b"PROXY TCP4 198.51.100.7 10.0.0.1 65536 443\r\n",
            b"PROXY TCP4 198.51.100.7 10.0.0.1 1 2 3\r\n",
            b"PROXY TCP4 198.51.100.7 10.0.0.1 1\r\n",
            b"PROXY UDP4 198.51.100.7 10.0.0.1 1 2\r\n",
            b"PROXY X\r\nGET / HTTP/1.1\r\n",
        ] {
            let (res, _) = parse(wire).await;
            assert_eq!(kind(res), io::ErrorKind::InvalidData, "{wire:?}");
        }
    }

    #[tokio::test]
    async fn v2_proxy_tcp4_tcp6_and_tlvs() {
        let mut p4 = vec![198, 51, 100, 7, 10, 0, 0, 1];
        p4.extend_from_slice(&54321_u16.to_be_bytes());
        p4.extend_from_slice(&443_u16.to_be_bytes());
        p4.extend_from_slice(&[0x04, 0x00, 0x02, b'h', b'2']); // a TLV, ignored
        let mut wire = v2(0x21, 0x11, &p4);
        wire.extend_from_slice(b"REST");
        let (res, rest) = parse(&wire).await;
        assert_eq!(res.unwrap(), Some("198.51.100.7:54321".parse().unwrap()));
        assert_eq!(rest, b"REST");

        let src: Ipv6Addr = "2001:db8::7".parse().unwrap();
        let mut p6 = src.octets().to_vec();
        p6.extend_from_slice(&Ipv6Addr::LOCALHOST.octets());
        p6.extend_from_slice(&[0x01, 0x00, 0x01, 0xbb]);
        let (res, _) = parse(&v2(0x21, 0x21, &p6)).await;
        assert_eq!(res.unwrap(), Some("[2001:db8::7]:256".parse().unwrap()));
    }

    #[tokio::test]
    async fn v2_local_unspec_and_unix_carry_no_address() {
        for (ver_cmd, family, payload) in [
            (0x20, 0x00, &[][..]),
            (0x20, 0x11, &[1, 2, 3, 4, 5, 6, 7, 8, 0, 1, 0, 2][..]),
            (0x21, 0x00, &[][..]),
            (0x21, 0x31, &[0_u8; 216][..]),
        ] {
            let mut wire = v2(ver_cmd, family, payload);
            wire.push(b'X');
            let (res, rest) = parse(&wire).await;
            assert_eq!(res.unwrap(), None);
            assert_eq!(rest, b"X");
        }
    }

    #[tokio::test]
    async fn v2_bad_version_command_short_block_and_oversize_are_rejected() {
        let ok4 = [1, 2, 3, 4, 5, 6, 7, 8, 0, 1, 0, 2];
        for wire in [
            v2(0x11, 0x11, &ok4),
            v2(0x22, 0x11, &ok4),
            v2(0x21, 0x11, &ok4[..11]),
            v2(0x21, 0x21, &[0_u8; 35]),
            v2(0x21, 0x11, &vec![0_u8; V2_MAX_PAYLOAD + 1]),
        ] {
            let (res, _) = parse(&wire).await;
            assert_eq!(kind(res), io::ErrorKind::InvalidData);
        }
        // The oversize check happens before the payload is read or allocated.
        let mut huge = V2_SIGNATURE.to_vec();
        huge.extend_from_slice(&[0x21, 0x11, 0xff, 0xff]);
        assert_eq!(kind(parse(&huge).await.0), io::ErrorKind::InvalidData);
        assert!(
            parse(&v2(0x21, 0x11, &[0_u8; V2_MAX_PAYLOAD]))
                .await
                .0
                .is_ok()
        );
    }

    #[tokio::test]
    async fn truncated_headers_fail_with_eof() {
        let full_v1 = b"PROXY TCP4 198.51.100.7 10.0.0.1 54321 443\r\n";
        let full_v2 = v2(0x21, 0x11, &[1, 2, 3, 4, 5, 6, 7, 8, 0, 1, 0, 2]);
        for wire in [&full_v1[..], &full_v2[..]] {
            for cut in 0..wire.len() {
                let (res, _) = parse(&wire[..cut]).await;
                assert_eq!(kind(res), io::ErrorKind::UnexpectedEof, "cut={cut}");
            }
        }
    }
}
