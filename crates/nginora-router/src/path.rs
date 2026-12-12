//! Request target splitting, Nginx-compatible URI normalization, and path-traversal defense.
//!
//! Preserves raw `$request_uri` untouched while producing normalized `$uri` (percent-decoded,
//! optionally slash-collapsed, dot-segments resolved, traversal-above-root rejected with `400`).

use bytes::{BufMut, BytesMut};
use thiserror::Error;

/// Errors raised while parsing or normalizing an incoming HTTP request target.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum UriNormalizeError {
    /// Request target is empty or does not start with `/` (and is not `*`).
    #[error("invalid request URI: must start with '/' or be '*'")]
    InvalidStart,
    /// Malformed percent-encoding (`%ZZ`, truncated `%2`, etc.).
    #[error("malformed percent-encoding in request URI")]
    InvalidPercentEncoding,
    /// Embedded NUL byte (`\0` or `%00`) in URI path.
    #[error("embedded NUL byte in request URI")]
    EmbeddedNul,
    /// Path traversal attempting to escape root directory (`/../`, `/%2e%2e/`).
    #[error("path traversal above root rejected")]
    PathTraversal,
    /// Non-UTF-8 byte sequence after percent-decoding.
    #[error("non-UTF-8 byte sequence in request URI")]
    InvalidUtf8,
}

/// Split result of an incoming raw HTTP request target (`$request_uri`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SplitRequestTarget<'a> {
    /// Raw untouched path component before `?` (e.g. `"/api/a%2Fb/c"`).
    pub raw_path: &'a str,
    /// Raw untouched query string after `?` without the `?` (e.g. `"a=1&b=2"`), if present.
    pub raw_query: Option<&'a str>,
}

/// Splits a raw `$request_uri` into `(raw_path, raw_query)` without allocating or decoding.
#[must_use]
pub fn split_request_target(request_uri: &str) -> SplitRequestTarget<'_> {
    match request_uri.split_once('?') {
        Some((path, query)) => SplitRequestTarget {
            raw_path: path,
            raw_query: Some(query),
        },
        None => SplitRequestTarget {
            raw_path: request_uri,
            raw_query: None,
        },
    }
}

/// Normalized request URI components.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NormalizedUri {
    /// Normalized `$uri` path (percent-decoded, slashes collapsed if configured, dot-segments resolved).
    pub uri: String,
    /// Raw untouched query string (`$args`), empty string if none.
    pub args: String,
    /// Whether `?` was present in the original request target.
    pub has_query: bool,
}

/// Normalizes a raw HTTP request target into Nginx `$uri` + `$args`.
///
/// Follows `docs/ROUTING_AND_PROXY_ENGINE.md` §1.3:
/// 1. Rejects embedded NUL bytes and malformed `%XX` sequences.
/// 2. Percent-decodes all valid `%XX` octets (including `%2F` -> `/` and `%2e` -> `.`).
/// 3. Collapses consecutive slashes (`//` -> `/`) when `merge_slashes` is `true`.
/// 4. Resolves `/./` and `/../` dot-segments and rejects traversal above `/`.
pub fn normalize_request_uri(
    request_uri: &str,
    merge_slashes: bool,
) -> Result<NormalizedUri, UriNormalizeError> {
    let split = split_request_target(request_uri);
    let uri = normalize_path(split.raw_path, merge_slashes)?;
    Ok(NormalizedUri {
        uri,
        args: split.raw_query.unwrap_or_default().to_owned(),
        has_query: split.raw_query.is_some(),
    })
}

/// Normalizes only the path portion of a request target into `$uri`.
pub fn normalize_path(raw_path: &str, merge_slashes: bool) -> Result<String, UriNormalizeError> {
    if raw_path.is_empty() {
        return Err(UriNormalizeError::InvalidStart);
    }
    if raw_path == "*" {
        return Ok("*".to_owned());
    }
    if !raw_path.starts_with('/') {
        return Err(UriNormalizeError::InvalidStart);
    }

    // Fast path: check if there are no NULs, no `%`, no `//` (if merge_slashes), and no `/..` or `/.`.
    if is_already_clean(raw_path, merge_slashes) {
        return Ok(raw_path.to_owned());
    }

    // Step 1 & 2: Percent-decode all `%XX` into bytes, rejecting NULs and invalid escapes.
    let decoded = percent_decode_path(raw_path.as_bytes())?;
    let decoded_str = std::str::from_utf8(&decoded).map_err(|_| UriNormalizeError::InvalidUtf8)?;

    // Step 3 & 4: Resolve dot segments and optional slash merging.
    resolve_dot_segments(decoded_str, merge_slashes)
}

/// Zero-allocation check whether `raw_path` needs any decoding, slash collapsing, or dot-segment work.
#[must_use]
pub fn is_already_clean(raw_path: &str, merge_slashes: bool) -> bool {
    let bytes = raw_path.as_bytes();
    if bytes.first() != Some(&b'/') {
        return false;
    }

    let mut prev = 0u8;
    let mut i = 0usize;
    while let Some(&b) = bytes.get(i) {
        if b == 0 || b == b'%' {
            return false;
        }
        if merge_slashes && b == b'/' && prev == b'/' {
            return false;
        }
        if prev == b'/' && b == b'.' {
            // Check for `/.`, `/..`, `/./`, `/../`
            match bytes.get(i + 1) {
                None | Some(b'/') => return false,
                Some(b'.') => match bytes.get(i + 2) {
                    None | Some(b'/') => return false,
                    _ => {}
                },
                _ => {}
            }
        }
        prev = b;
        i += 1;
    }
    true
}

fn percent_decode_path(input: &[u8]) -> Result<Vec<u8>, UriNormalizeError> {
    let mut out = Vec::with_capacity(input.len());
    let mut i = 0usize;
    while let Some(&b) = input.get(i) {
        if b == 0 {
            return Err(UriNormalizeError::EmbeddedNul);
        }
        if b == b'%' {
            let hi = input
                .get(i + 1)
                .copied()
                .and_then(hex_nibble)
                .ok_or(UriNormalizeError::InvalidPercentEncoding)?;
            let lo = input
                .get(i + 2)
                .copied()
                .and_then(hex_nibble)
                .ok_or(UriNormalizeError::InvalidPercentEncoding)?;
            let decoded = (hi << 4) | lo;
            if decoded == 0 {
                return Err(UriNormalizeError::EmbeddedNul);
            }
            out.push(decoded);
            i += 3;
        } else {
            out.push(b);
            i += 1;
        }
    }
    Ok(out)
}

const fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn resolve_dot_segments(decoded: &str, merge_slashes: bool) -> Result<String, UriNormalizeError> {
    let trailing_slash =
        decoded.ends_with('/') || decoded.ends_with("/.") || decoded.ends_with("/..");
    let mut segments: Vec<&str> = Vec::new();

    // Skip the guaranteed leading `/` so `split('/')` yields segments cleanly.
    let rest = decoded.strip_prefix('/').unwrap_or(decoded);
    for seg in rest.split('/') {
        match seg {
            "" => {
                if !merge_slashes {
                    segments.push("");
                }
            }
            "." => {
                // Current directory; no-op.
            }
            ".." => {
                if segments.pop().is_none() {
                    return Err(UriNormalizeError::PathTraversal);
                }
            }
            other => {
                segments.push(other);
            }
        }
    }

    if !merge_slashes {
        // When `merge_slashes` is off, trailing empty segments produced by splitting a trailing
        // slash are already represented in `segments` if present. Avoid duplicating one.
        let mut out = String::with_capacity(decoded.len());
        out.push('/');
        for (idx, seg) in segments.iter().enumerate() {
            if idx > 0 {
                out.push('/');
            }
            out.push_str(seg);
        }
        return Ok(out);
    }

    if segments.is_empty() {
        return Ok("/".to_owned());
    }

    let mut out = String::with_capacity(decoded.len());
    for seg in &segments {
        out.push('/');
        out.push_str(seg);
    }
    if trailing_slash {
        out.push('/');
    }
    Ok(out)
}

/// Re-encodes a normalized URI path for upstream transmission (preserving `/` and unreserved/sub-delim
/// RFC 3986 path bytes, while percent-encoding spaces, `%`, `?`, `#`, control bytes, and non-ASCII).
pub fn encode_uri_path_into(path: &str, out: &mut BytesMut) {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    for &b in path.as_bytes() {
        if is_uri_path_safe(b) {
            out.put_u8(b);
        } else {
            out.put_u8(b'%');
            let hi = usize::from(b >> 4);
            let lo = usize::from(b & 0x0F);
            out.put_u8(HEX.get(hi).copied().unwrap_or(b'0'));
            out.put_u8(HEX.get(lo).copied().unwrap_or(b'0'));
        }
    }
}

/// Returns `true` if `b` can appear unescaped in an HTTP request-target path sent upstream.
#[must_use]
const fn is_uri_path_safe(b: u8) -> bool {
    matches!(
        b,
        b'A'..=b'Z'
            | b'a'..=b'z'
            | b'0'..=b'9'
            | b'-'
            | b'.'
            | b'_'
            | b'~'
            | b'/'
            | b'!'
            | b'$'
            | b'&'
            | b'\''
            | b'('
            | b')'
            | b'*'
            | b'+'
            | b','
            | b';'
            | b'='
            | b':'
            | b'@'
    )
}
