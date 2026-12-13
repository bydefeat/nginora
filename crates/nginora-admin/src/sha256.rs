//! RustCrypto `sha2::Sha256` wrapper for tamper-evident audit log chaining and
//! fixed-length constant-time Bearer token digesting (`NGN-SEC-072`).

use sha2::{Digest, Sha256};

/// Computes the 32-byte SHA-256 digest of `data` using hardware-accelerated `sha2::Sha256`.
#[must_use]
pub fn digest(data: &[u8]) -> [u8; 32] {
    let hash = Sha256::digest(data);
    let mut out = [0u8; 32];
    out.copy_from_slice(&hash);
    out
}

/// Computes the lowercase hex-encoded SHA-256 digest of `data`.
#[must_use]
pub fn digest_hex(data: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let bytes = digest(data);
    let mut out = String::with_capacity(64);
    for byte in bytes {
        let hi = usize::from(byte >> 4);
        let lo = usize::from(byte & 0x0f);
        if let Some(&c) = HEX.get(hi) {
            out.push(char::from(c));
        }
        if let Some(&c) = HEX.get(lo) {
            out.push(char::from(c));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::digest_hex;

    #[test]
    fn nist_fips_180_4_vectors() {
        assert_eq!(
            digest_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            digest_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            digest_hex(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
    }
}
