#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

//! JA3/JA4 regression corpus: real `ClientHello`s captured from Chromium, Go `crypto/tls`, Java
//! JSSE, Node/OpenSSL, OpenSSL 3.5 `s_client` (incl. X25519MLKEM768), Python `ssl`, rustls and
//! Windows Schannel, plus synthetic edge cases.
//!
//! Every expected value was cross-checked against Wireshark 4.6.8's independent JA3/JA4
//! implementation (`tls.handshake.ja3` / `tls.handshake.ja4`). The only intentional difference:
//! Wireshark keeps GREASE inside the signature-algorithm list, JA4.md says to ignore it; Chromium
//! now randomizes a GREASE sigalg per connection, so the spec behaviour is the stable one.

use nginora_waf::tls_fingerprint::{ClientHelloScan, TlsFingerprint, scan_client_hello};

type TestResult = Result<(), Box<dyn std::error::Error>>;

/// (fixture, JA3 MD5, JA4)
const CORPUS: &[(&str, &str, &str)] = &[
    (
        "chromium_ip_no_sni.bin",
        "f9944636526bd2f47e95c328c7c63f85",
        "t13i1515h2_8daaf6152771_806a8c22fdea",
    ),
    (
        "chromium_sni_a.bin",
        "fb0f8caab9e50ae09b70389bda8cdf97",
        "t13d1516h2_8daaf6152771_806a8c22fdea",
    ),
    (
        "chromium_sni_b.bin",
        "f6cff8e5985ce56c291b903520689c4c",
        "t13d1516h2_8daaf6152771_806a8c22fdea",
    ),
    (
        "go_crypto_tls.bin",
        "03117a8ed39ef02427ebbc39f121275c",
        "t13d1312h2_f57a46bbacb6_ab7e3b40a677",
    ),
    (
        "java_jsse.bin",
        "bddb16608b241c89053080cf80771423",
        "t13d3113h2_1d947a95fc68_7b6f6acd5d0a",
    ),
    (
        "node_openssl.bin",
        "944d1e1858cd278718f8a46b65d3212f",
        "t13d521100_b262b3658495_8e6e362c5eac",
    ),
    (
        "openssl_mlkem.bin",
        "e423472435aef3b83a831006b999a013",
        "t13d301200_1d37bd780c83_ecd0401ec68b",
    ),
    (
        "openssl_no_sni.bin",
        "2617ff3a2d7f879546f0aac7afc5f15c",
        "t13i301100_1d37bd780c83_ecd0401ec68b",
    ),
    (
        "openssl_tls10.bin",
        "a3103aa8dbac204128ab34a38acc7962",
        "t10d090600_c491f621fb4c_195413a0cc0f",
    ),
    (
        "openssl_tls12.bin",
        "1c9a15ffefdbe3d51d703fde3c4086eb",
        "t12d270800_a2460661a67a_36cef8aed422",
    ),
    (
        "python_ssl_alpn.bin",
        "37f7d09ced1a845dc48872abc1a29d7b",
        "t13d1712h2_ab0a1bf427ad_8e6e362c5eac",
    ),
    (
        "rustls.bin",
        "94559750f85a316986b1a68be62b506e",
        "t13d1011h2_61a7ad8aa9b6_3a8073edd8ef",
    ),
    (
        "schannel_curl.bin",
        "2e6c64f66822fc35b6a7a128b557f1de",
        "t13d2012h1_2b729b4bf6f3_36bf25f296df",
    ),
    (
        "synthetic_110_extensions.bin",
        "20b4dc5ce4db380b898e38924f5a2d72",
        "t13d1099h2_9a30925095c0_d3e7fba63eb8",
    ),
    (
        "synthetic_120_ciphers.bin",
        "f78cd45f1ce386f2c7cdaf135a269c7c",
        "t13d9907h2_78cd3e4e4f62_d048ca1fd0d4",
    ),
    (
        "synthetic_20k_two_records.bin",
        "91d57cb163c7b23c42debfb89f983aa0",
        "t13d1008h2_9a30925095c0_302b5814ed5b",
    ),
    (
        "synthetic_alpn_non_alnum.bin",
        "fca8284a1a3b1dca83eb216131c4f5db",
        "t13d1007ad_9a30925095c0_d048ca1fd0d4",
    ),
    (
        "synthetic_grease_everywhere.bin",
        "fca8284a1a3b1dca83eb216131c4f5db",
        "t13d1007h2_9a30925095c0_d048ca1fd0d4",
    ),
    (
        "synthetic_split_3_records.bin",
        "fca8284a1a3b1dca83eb216131c4f5db",
        "t13d1007h2_9a30925095c0_d048ca1fd0d4",
    ),
    (
        "synthetic_ssl3_no_extensions.bin",
        "226d803d5768451a4acdc5e216ceb461",
        "ts3i020000_f54dd463d39b_000000000000",
    ),
];

fn fixture(name: &str) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/client_hello")
        .join(name);
    Ok(std::fs::read(path)?)
}

fn handshake_message(wire: &[u8]) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    match scan_client_hello(wire) {
        ClientHelloScan::Complete(msg) => Ok(msg),
        other => Err(format!("expected complete ClientHello, got {other:?}").into()),
    }
}

/// Re-frames a handshake message into TLS records of at most `chunk` bytes each.
fn reframe(msg: &[u8], chunk: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(msg.len() + 5 * msg.len().div_ceil(chunk));
    for part in msg.chunks(chunk) {
        out.extend_from_slice(&[0x16, 0x03, 0x01]);
        out.extend_from_slice(&u16::try_from(part.len()).unwrap_or(u16::MAX).to_be_bytes());
        out.extend_from_slice(part);
    }
    out
}

/// Deterministic xorshift64* so failures are reproducible without extra dependencies.
struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }
    fn below(&mut self, n: usize) -> usize {
        usize::try_from(self.next() % u64::try_from(n.max(1)).unwrap_or(1)).unwrap_or(0)
    }
}

#[test]
fn corpus_matches_wireshark_verified_values() -> TestResult {
    for (name, ja3, ja4) in CORPUS {
        let fp = TlsFingerprint::from_tcp_prefix(&fixture(name)?)
            .ok_or_else(|| format!("{name}: no fingerprint"))?;
        assert_eq!(fp.ja3, *ja3, "{name} JA3 ({})", fp.ja3_string);
        assert_eq!(fp.ja4, *ja4, "{name} JA4 ({})", fp.ja4_r);
        assert!(
            fp.ja4_r.starts_with(ja4.get(..10).ok_or("ja4")?),
            "{name} JA4_r prefix"
        );
    }
    Ok(())
}

#[test]
fn chromium_ja4_is_stable_while_ja3_changes_every_connection() -> TestResult {
    let a = TlsFingerprint::from_tcp_prefix(&fixture("chromium_sni_a.bin")?).ok_or("a")?;
    let b = TlsFingerprint::from_tcp_prefix(&fixture("chromium_sni_b.bin")?).ok_or("b")?;
    assert_eq!(a.ja4, b.ja4);
    assert_ne!(
        a.ja3, b.ja3,
        "Chromium shuffles extensions, JA3 must differ"
    );
    // The JA4 `c` part does not depend on SNI/ALPN, so the IP connection shares it.
    let ip = TlsFingerprint::from_tcp_prefix(&fixture("chromium_ip_no_sni.bin")?).ok_or("ip")?;
    assert_eq!(a.ja4.get(10..), ip.ja4.get(10..));
    Ok(())
}

#[test]
fn every_truncation_needs_more_and_trailing_bytes_are_ignored() -> TestResult {
    for (name, _, ja4) in CORPUS {
        let wire = fixture(name)?;
        let msg_end = wire.len();
        for cut in 0..msg_end {
            assert_eq!(
                scan_client_hello(wire.get(..cut).ok_or("cut")?),
                ClientHelloScan::NeedMore,
                "{name} cut={cut}"
            );
        }
        let mut extended = wire.clone();
        extended.extend_from_slice(&[0x17, 0x03, 0x03, 0x00, 0x02, 0xde, 0xad, 0x16, 0x03]);
        let fp = TlsFingerprint::from_tcp_prefix(&extended).ok_or("extended")?;
        assert_eq!(fp.ja4, *ja4, "{name} with trailing bytes");
    }
    Ok(())
}

#[test]
fn record_fragmentation_does_not_change_fingerprints() -> TestResult {
    for (name, ja3, ja4) in CORPUS {
        let msg = handshake_message(&fixture(name)?)?;
        for chunk in [1, 2, 3, 4, 5, 7, 64, 255, 1000, 16_384] {
            let fp = TlsFingerprint::from_tcp_prefix(&reframe(&msg, chunk))
                .ok_or_else(|| format!("{name} chunk={chunk}: no fingerprint"))?;
            assert_eq!(
                (fp.ja3.as_str(), fp.ja4.as_str()),
                (*ja3, *ja4),
                "{name} chunk={chunk}"
            );
        }
    }
    Ok(())
}

/// Rebuilds a `ClientHello` with its extensions permuted by `order`.
fn permute_extensions(msg: &[u8], rng: &mut Rng) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let mut pos = 4 + 2 + 32;
    let sid = usize::from(*msg.get(pos).ok_or("sid")?);
    pos += 1 + sid;
    let cs = usize::from(u16::from_be_bytes([
        *msg.get(pos).ok_or("cs")?,
        *msg.get(pos + 1).ok_or("cs")?,
    ]));
    pos += 2 + cs;
    let comp = usize::from(*msg.get(pos).ok_or("comp")?);
    pos += 1 + comp;
    let head = msg.get(4..pos).ok_or("head")?.to_vec();
    let mut exts_raw = msg.get(pos + 2..).ok_or("exts")?;
    let mut exts = Vec::new();
    while exts_raw.len() >= 4 {
        let len = usize::from(u16::from_be_bytes([
            *exts_raw.get(2).ok_or("l")?,
            *exts_raw.get(3).ok_or("l")?,
        ]));
        exts.push(exts_raw.get(..4 + len).ok_or("ext")?.to_vec());
        exts_raw = exts_raw.get(4 + len..).ok_or("rest")?;
    }
    for i in (1..exts.len()).rev() {
        exts.swap(i, rng.below(i + 1));
    }
    let ext_block: Vec<u8> = exts.concat();
    let mut body = head;
    body.extend_from_slice(&u16::try_from(ext_block.len())?.to_be_bytes());
    body.extend(ext_block);
    let mut out = vec![0x01];
    out.extend_from_slice(
        u32::try_from(body.len())?
            .to_be_bytes()
            .get(1..)
            .ok_or("len")?,
    );
    out.extend(body);
    Ok(out)
}

#[test]
fn ja4_is_invariant_under_extension_order_for_every_client() -> TestResult {
    let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
    for (name, _, ja4) in CORPUS.iter().filter(|(n, ..)| !n.contains("ssl3")) {
        let msg = handshake_message(&fixture(name)?)?;
        for round in 0..25 {
            let shuffled = permute_extensions(&msg, &mut rng)?;
            let fp = TlsFingerprint::from_tcp_prefix(&reframe(&shuffled, 16_384))
                .ok_or_else(|| format!("{name} round={round}"))?;
            assert_eq!(fp.ja4, *ja4, "{name} round={round}");
        }
    }
    Ok(())
}

#[test]
fn random_mutations_never_panic_and_keep_scan_invariants() -> TestResult {
    let mut rng = Rng(0xdead_beef_cafe_f00d);
    let seeds: Vec<Vec<u8>> = CORPUS
        .iter()
        .map(|(n, ..)| fixture(n))
        .collect::<Result<_, _>>()?;
    for i in 0..40_000 {
        let mut buf = seeds.get(i % seeds.len()).ok_or("seed")?.clone();
        for _ in 0..=rng.below(8) {
            let at = rng.below(buf.len());
            match rng.below(5) {
                0 => {
                    if let Some(b) = buf.get_mut(at) {
                        *b ^= 1 << rng.below(8);
                    }
                }
                1 => {
                    if let Some(b) = buf.get_mut(at) {
                        *b = u8::try_from(rng.below(256))?;
                    }
                }
                2 => buf.truncate(at),
                3 => buf.insert(at, u8::try_from(rng.below(256))?),
                _ => {
                    if at < buf.len() {
                        buf.remove(at);
                    }
                }
            }
        }
        if let ClientHelloScan::Complete(msg) = scan_client_hello(&buf) {
            let declared = match msg.get(1..4) {
                Some(&[a, b, c]) => {
                    Some((usize::from(a) << 16) | (usize::from(b) << 8) | usize::from(c))
                }
                _ => None,
            };
            assert_eq!(msg.first(), Some(&0x01));
            assert_eq!(declared.map(|d| d + 4), Some(msg.len()));
        }
        let _ = TlsFingerprint::from_tcp_prefix(&buf);
    }
    // Pure noise behind a plausible record header.
    for _ in 0..20_000 {
        let len = rng.below(600);
        let mut buf = vec![0x16, 0x03, 0x01];
        buf.extend_from_slice(&u16::try_from(len)?.to_be_bytes());
        buf.push(0x01);
        buf.extend((0..len).map(|_| u8::try_from(rng.below(256)).unwrap_or(0)));
        let _ = TlsFingerprint::from_tcp_prefix(&buf);
    }
    Ok(())
}
