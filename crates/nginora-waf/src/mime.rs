//! Structured MIME body parsers for bounded pre-upstream WAF inspection.
//!
//! Extracts inspectable key, value, field-name, filename, and XML tokens from:
//! - `application/json` / `*+json` (bounded recursion depth `16`, partial/truncation tolerant)
//! - `application/x-www-form-urlencoded`
//! - `multipart/form-data` (field names, filenames, and text/nested structured parts; skips raw binary media)
//! - `application/xml` / `text/xml` / `*+xml`
//!
//! Isolating structured tokens eliminates false positives caused by JSON/XML structural
//! punctuation while ensuring malicious payloads inside keys, values, attributes, filenames, or
//! text nodes are inspected cleanly by the linear-time OWASP CRS engine.

use crate::crs::decode_json_escapes;

/// Maximum JSON container nesting depth enforced during WAF token extraction.
pub const MAX_JSON_RECURSION_DEPTH: usize = 16;

/// Maximum XML element nesting depth tracked during WAF token extraction.
pub const MAX_XML_RECURSION_DEPTH: usize = 32;

/// Maximum number of `multipart/form-data` parts inspected per request body.
pub const MAX_MULTIPART_PARTS: usize = 256;

/// Maximum total extracted tokens per body to guarantee bounded CPU/memory under adversarial inputs.
pub const MAX_EXTRACTED_TOKENS: usize = 4_096;

/// Classified body MIME family.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BodyMimeKind {
    /// `application/json` or `*+json`.
    Json,
    /// `application/x-www-form-urlencoded`.
    FormUrlEncoded,
    /// `multipart/form-data`.
    MultipartFormData,
    /// `application/xml`, `text/xml`, or `*+xml`.
    Xml,
    /// Unstructured text or fallback body.
    PlainText,
}

/// Semantic role of an extracted body token.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BodyTokenKind {
    /// JSON object key or form field key.
    Key,
    /// JSON string value, form value, or multipart text part body.
    Value,
    /// Multipart `Content-Disposition` `name="..."`.
    FieldName,
    /// Multipart `Content-Disposition` `filename="..."` / `filename*=...`.
    Filename,
    /// XML element tag name.
    XmlTag,
    /// XML attribute name.
    XmlAttrName,
    /// Decoded XML attribute value.
    XmlAttrValue,
    /// Decoded XML text node or CDATA content.
    XmlText,
}

/// Single extracted inspectable token from a structured request body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BodyToken {
    /// Semantic token role.
    pub kind: BodyTokenKind,
    /// Extracted token text.
    pub text: String,
}

/// Result of structured MIME body token extraction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedBodyTokens {
    /// Detected or declared body MIME kind.
    pub mime_kind: BodyMimeKind,
    /// Extracted tokens in document order.
    pub tokens: Vec<BodyToken>,
    /// `true` if nesting depth exceeded `MAX_JSON_RECURSION_DEPTH` (`16`) or `MAX_XML_RECURSION_DEPTH`.
    pub depth_exceeded: bool,
    /// Optional unparsed/malformed tail preserved for fallback inspection so syntax-error evasion fails.
    pub fallback_raw_tail: Option<String>,
}

/// Classifies the body MIME kind from the optional `Content-Type` header and leading body bytes.
#[must_use]
pub fn classify_body_mime(content_type: Option<&str>, body: &[u8]) -> BodyMimeKind {
    if let Some(raw_ct) = content_type {
        let base = raw_ct.split(';').next().unwrap_or(raw_ct).trim();
        if !base.is_empty() {
            if base.eq_ignore_ascii_case("application/json")
                || ends_with_ignore_ascii_case(base, "+json")
            {
                return BodyMimeKind::Json;
            }
            if base.eq_ignore_ascii_case("application/x-www-form-urlencoded") {
                return BodyMimeKind::FormUrlEncoded;
            }
            if starts_with_ignore_ascii_case(base, "multipart/form-data") {
                return BodyMimeKind::MultipartFormData;
            }
            if base.eq_ignore_ascii_case("application/xml")
                || base.eq_ignore_ascii_case("text/xml")
                || ends_with_ignore_ascii_case(base, "+xml")
            {
                return BodyMimeKind::Xml;
            }
            return BodyMimeKind::PlainText;
        }
    }

    // Heuristic classification when `Content-Type` is omitted (e.g., direct `CrsRuleSet::evaluate`).
    let trimmed = trim_ascii_start(body);
    if trimmed.first().is_some_and(|&b| b == b'{' || b == b'[') {
        return BodyMimeKind::Json;
    }
    if starts_with_ignore_ascii_case_bytes(trimmed, b"<?xml") {
        return BodyMimeKind::Xml;
    }
    if detect_multipart_boundary(None, body).is_some() {
        return BodyMimeKind::MultipartFormData;
    }
    BodyMimeKind::PlainText
}

/// Extracts structured inspectable tokens from `body` according to `content_type`.
#[must_use]
pub fn extract_body_tokens(body: &[u8], content_type: Option<&str>) -> ParsedBodyTokens {
    let mime_kind = classify_body_mime(content_type, body);
    match mime_kind {
        BodyMimeKind::Json => {
            let text = String::from_utf8_lossy(body);
            parse_json_tokens(&text, MAX_JSON_RECURSION_DEPTH)
        }
        BodyMimeKind::FormUrlEncoded => {
            let text = String::from_utf8_lossy(body);
            parse_form_urlencoded_tokens(&text)
        }
        BodyMimeKind::MultipartFormData => parse_multipart_tokens(body, content_type),
        BodyMimeKind::Xml => {
            let text = String::from_utf8_lossy(body);
            parse_xml_tokens(&text, MAX_XML_RECURSION_DEPTH)
        }
        BodyMimeKind::PlainText => {
            let text = String::from_utf8_lossy(body).into_owned();
            ParsedBodyTokens {
                mime_kind: BodyMimeKind::PlainText,
                tokens: if text.is_empty() {
                    Vec::new()
                } else {
                    vec![BodyToken {
                        kind: BodyTokenKind::Value,
                        text,
                    }]
                },
                depth_exceeded: false,
                fallback_raw_tail: None,
            }
        }
    }
}

// ============================================================================
// 1. Bounded-Depth JSON Token Extractor (Max Depth 16)
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum JsonContainer {
    ObjectExpectKeyOrEnd,
    ObjectExpectColon,
    ObjectExpectValue,
    ObjectExpectCommaOrEnd,
    ArrayExpectValueOrEnd,
    ArrayExpectCommaOrEnd,
}

/// Extracts keys and unescaped string values from `input` with nesting bounded to `max_depth` (`16`).
#[must_use]
pub fn parse_json_tokens(input: &str, max_depth: usize) -> ParsedBodyTokens {
    let bytes = input.as_bytes();
    let len = bytes.len();
    let mut pos = skip_ws(bytes, 0);
    let mut tokens = Vec::new();
    let mut stack: Vec<JsonContainer> = Vec::with_capacity(max_depth.min(32));
    let mut depth_exceeded = false;
    let mut fallback_raw_tail: Option<String> = None;

    while pos < len {
        pos = skip_ws(bytes, pos);
        let Some(&b) = bytes.get(pos) else {
            break;
        };

        let top = stack.last().copied();
        match top {
            Some(JsonContainer::ObjectExpectKeyOrEnd) => {
                if b == b'}' {
                    stack.pop();
                    pos = pos.saturating_add(1);
                    mark_container_value_complete(&mut stack);
                    continue;
                }
                if b == b'"' {
                    let (decoded, next_pos, closed) = parse_json_string(input, pos);
                    if !decoded.is_empty() && tokens.len() < MAX_EXTRACTED_TOKENS {
                        tokens.push(BodyToken {
                            kind: BodyTokenKind::Key,
                            text: decoded,
                        });
                    }
                    pos = next_pos;
                    if !closed {
                        break;
                    }
                    if let Some(last) = stack.last_mut() {
                        *last = JsonContainer::ObjectExpectColon;
                    }
                    continue;
                }
                fallback_raw_tail = input.get(pos..).map(str::to_owned);
                break;
            }
            Some(JsonContainer::ObjectExpectColon) => {
                if b == b':' {
                    pos = pos.saturating_add(1);
                    if let Some(last) = stack.last_mut() {
                        *last = JsonContainer::ObjectExpectValue;
                    }
                    continue;
                }
                fallback_raw_tail = input.get(pos..).map(str::to_owned);
                break;
            }
            Some(JsonContainer::ObjectExpectCommaOrEnd) => {
                if b == b',' {
                    pos = pos.saturating_add(1);
                    if let Some(last) = stack.last_mut() {
                        *last = JsonContainer::ObjectExpectKeyOrEnd;
                    }
                    continue;
                }
                if b == b'}' {
                    stack.pop();
                    pos = pos.saturating_add(1);
                    mark_container_value_complete(&mut stack);
                    continue;
                }
                fallback_raw_tail = input.get(pos..).map(str::to_owned);
                break;
            }
            Some(JsonContainer::ArrayExpectValueOrEnd) if b == b']' => {
                stack.pop();
                pos = pos.saturating_add(1);
                mark_container_value_complete(&mut stack);
                continue;
            }
            Some(JsonContainer::ArrayExpectCommaOrEnd) => {
                if b == b',' {
                    pos = pos.saturating_add(1);
                    if let Some(last) = stack.last_mut() {
                        *last = JsonContainer::ArrayExpectValueOrEnd;
                    }
                    continue;
                }
                if b == b']' {
                    stack.pop();
                    pos = pos.saturating_add(1);
                    mark_container_value_complete(&mut stack);
                    continue;
                }
                fallback_raw_tail = input.get(pos..).map(str::to_owned);
                break;
            }
            None
            | Some(JsonContainer::ObjectExpectValue | JsonContainer::ArrayExpectValueOrEnd) => {}
        }

        // Expect a JSON value at `pos`.
        match b {
            b'{' => {
                if stack.len() >= max_depth {
                    depth_exceeded = true;
                    break;
                }
                stack.push(JsonContainer::ObjectExpectKeyOrEnd);
                pos = pos.saturating_add(1);
            }
            b'[' => {
                if stack.len() >= max_depth {
                    depth_exceeded = true;
                    break;
                }
                stack.push(JsonContainer::ArrayExpectValueOrEnd);
                pos = pos.saturating_add(1);
            }
            b'"' => {
                let (decoded, next_pos, closed) = parse_json_string(input, pos);
                if !decoded.is_empty() && tokens.len() < MAX_EXTRACTED_TOKENS {
                    tokens.push(BodyToken {
                        kind: BodyTokenKind::Value,
                        text: decoded,
                    });
                }
                pos = next_pos;
                if !closed {
                    break;
                }
                mark_container_value_complete(&mut stack);
            }
            b't' | b'f' | b'n' => {
                if let Some(next_pos) = consume_json_keyword(bytes, pos) {
                    pos = next_pos;
                    mark_container_value_complete(&mut stack);
                } else {
                    fallback_raw_tail = input.get(pos..).map(str::to_owned);
                    break;
                }
            }
            b'-' | b'0'..=b'9' => {
                if let Some(next_pos) = consume_json_number(bytes, pos) {
                    pos = next_pos;
                    mark_container_value_complete(&mut stack);
                } else {
                    fallback_raw_tail = input.get(pos..).map(str::to_owned);
                    break;
                }
            }
            _ => {
                fallback_raw_tail = input.get(pos..).map(str::to_owned);
                break;
            }
        }
    }

    ParsedBodyTokens {
        mime_kind: BodyMimeKind::Json,
        tokens,
        depth_exceeded,
        fallback_raw_tail,
    }
}

fn mark_container_value_complete(stack: &mut [JsonContainer]) {
    if let Some(last) = stack.last_mut() {
        match last {
            JsonContainer::ObjectExpectValue => *last = JsonContainer::ObjectExpectCommaOrEnd,
            JsonContainer::ArrayExpectValueOrEnd => *last = JsonContainer::ArrayExpectCommaOrEnd,
            _ => {}
        }
    }
}

fn skip_ws(bytes: &[u8], mut pos: usize) -> usize {
    while let Some(&b) = bytes.get(pos) {
        if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
            pos = pos.saturating_add(1);
        } else {
            break;
        }
    }
    pos
}

fn parse_json_string(input: &str, open_quote_pos: usize) -> (String, usize, bool) {
    let bytes = input.as_bytes();
    let start = open_quote_pos.saturating_add(1);
    let mut cursor = start;
    let mut escaped = false;

    while let Some(&b) = bytes.get(cursor) {
        if escaped {
            escaped = false;
            cursor = cursor.saturating_add(1);
            continue;
        }
        if b == b'\\' {
            escaped = true;
            cursor = cursor.saturating_add(1);
            continue;
        }
        if b == b'"' {
            let raw = input.get(start..cursor).unwrap_or("");
            let decoded = decode_json_escapes(raw).into_owned();
            return (decoded, cursor.saturating_add(1), true);
        }
        cursor = cursor.saturating_add(1);
    }

    // Truncated JSON string (e.g. `InspectPrefix` cut mid-string): still decode extracted prefix!
    let raw = input.get(start..).unwrap_or("");
    let decoded = decode_json_escapes(raw).into_owned();
    (decoded, bytes.len(), false)
}

fn consume_json_keyword(bytes: &[u8], pos: usize) -> Option<usize> {
    let rest = bytes.get(pos..)?;
    if rest.starts_with(b"true") {
        Some(pos.saturating_add(4))
    } else if rest.starts_with(b"false") {
        Some(pos.saturating_add(5))
    } else if rest.starts_with(b"null") {
        Some(pos.saturating_add(4))
    } else {
        None
    }
}

fn consume_json_number(bytes: &[u8], mut pos: usize) -> Option<usize> {
    let start = pos;
    if bytes.get(pos) == Some(&b'-') {
        pos = pos.saturating_add(1);
    }
    let mut saw_digit = false;
    while let Some(&b) = bytes.get(pos) {
        if b.is_ascii_digit() {
            saw_digit = true;
            pos = pos.saturating_add(1);
        } else if matches!(b, b'.' | b'e' | b'E' | b'+' | b'-') && saw_digit {
            pos = pos.saturating_add(1);
        } else {
            break;
        }
    }
    if saw_digit && pos > start {
        Some(pos)
    } else {
        None
    }
}

// ============================================================================
// 2. Form-URL-Encoded Token Extractor (`application/x-www-form-urlencoded`)
// ============================================================================

/// Extracts individual key and value tokens from `application/x-www-form-urlencoded` payloads.
#[must_use]
pub fn parse_form_urlencoded_tokens(input: &str) -> ParsedBodyTokens {
    let mut tokens = Vec::new();
    for pair in input.split('&') {
        if pair.is_empty() {
            continue;
        }
        if tokens.len() >= MAX_EXTRACTED_TOKENS {
            break;
        }
        match pair.split_once('=') {
            Some((k, v)) => {
                if !k.is_empty() {
                    tokens.push(BodyToken {
                        kind: BodyTokenKind::Key,
                        text: k.to_owned(),
                    });
                }
                if !v.is_empty() && tokens.len() < MAX_EXTRACTED_TOKENS {
                    tokens.push(BodyToken {
                        kind: BodyTokenKind::Value,
                        text: v.to_owned(),
                    });
                }
            }
            None => {
                tokens.push(BodyToken {
                    kind: BodyTokenKind::Value,
                    text: pair.to_owned(),
                });
            }
        }
    }

    ParsedBodyTokens {
        mime_kind: BodyMimeKind::FormUrlEncoded,
        tokens,
        depth_exceeded: false,
        fallback_raw_tail: None,
    }
}

// ============================================================================
// 3. Multipart Form-Data Token Extractor (`multipart/form-data`)
// ============================================================================

/// Extracts field names, filenames, and inspectable text/structured parts from `multipart/form-data`.
#[must_use]
pub fn parse_multipart_tokens(body: &[u8], content_type: Option<&str>) -> ParsedBodyTokens {
    let Some(boundary) = detect_multipart_boundary(content_type, body) else {
        let text = String::from_utf8_lossy(body).into_owned();
        return ParsedBodyTokens {
            mime_kind: BodyMimeKind::MultipartFormData,
            tokens: Vec::new(),
            depth_exceeded: false,
            fallback_raw_tail: (!text.is_empty()).then_some(text),
        };
    };

    let mut delim = Vec::with_capacity(boundary.len().saturating_add(2));
    delim.extend_from_slice(b"--");
    delim.extend_from_slice(boundary.as_bytes());

    let mut tokens = Vec::new();
    let mut depth_exceeded = false;
    let mut fallback_raw_tail: Option<String> = None;

    let Some(first_pos) = find_subslice(body, &delim, 0) else {
        let text = String::from_utf8_lossy(body).into_owned();
        return ParsedBodyTokens {
            mime_kind: BodyMimeKind::MultipartFormData,
            tokens,
            depth_exceeded: false,
            fallback_raw_tail: (!text.is_empty()).then_some(text),
        };
    };

    let mut cursor = first_pos.saturating_add(delim.len());
    let mut parts_seen = 0_usize;

    while cursor < body.len()
        && parts_seen < MAX_MULTIPART_PARTS
        && tokens.len() < MAX_EXTRACTED_TOKENS
    {
        // Closing boundary `--{boundary}--` ends the multipart body.
        if body.get(cursor..cursor.saturating_add(2)) == Some(b"--".as_slice()) {
            break;
        }
        if body.get(cursor..cursor.saturating_add(2)) == Some(b"\r\n".as_slice()) {
            cursor = cursor.saturating_add(2);
        } else if body.get(cursor) == Some(&b'\n') {
            cursor = cursor.saturating_add(1);
        } else {
            break;
        }

        let next_boundary_pos = find_subslice(body, &delim, cursor);
        let part_end = next_boundary_pos.unwrap_or(body.len());
        let raw_part = body.get(cursor..part_end).unwrap_or(&[]);
        // Trim trailing CRLF / LF before the boundary marker.
        let part = raw_part
            .strip_suffix(b"\r\n")
            .or_else(|| raw_part.strip_suffix(b"\n"))
            .unwrap_or(raw_part);

        if let Some((hdr_bytes, part_body)) = split_multipart_headers(part) {
            let hdr_str = String::from_utf8_lossy(hdr_bytes);
            let meta = parse_part_headers(&hdr_str);

            if let Some(name) = meta.field_name
                && !name.is_empty()
                && tokens.len() < MAX_EXTRACTED_TOKENS
            {
                tokens.push(BodyToken {
                    kind: BodyTokenKind::FieldName,
                    text: name,
                });
            }
            if let Some(filename) = meta.filename
                && !filename.is_empty()
                && tokens.len() < MAX_EXTRACTED_TOKENS
            {
                tokens.push(BodyToken {
                    kind: BodyTokenKind::Filename,
                    text: filename,
                });
            }

            let part_ct_opt = meta.content_type.as_deref();
            if !part_body.is_empty() && !is_binary_part(part_ct_opt, meta.has_filename, part_body) {
                let nested_kind = part_ct_opt.map(|ct| classify_body_mime(Some(ct), part_body));
                match nested_kind {
                    Some(BodyMimeKind::Json | BodyMimeKind::FormUrlEncoded | BodyMimeKind::Xml) => {
                        let nested = extract_body_tokens(part_body, part_ct_opt);
                        depth_exceeded |= nested.depth_exceeded;
                        if fallback_raw_tail.is_none() {
                            fallback_raw_tail = nested.fallback_raw_tail;
                        }
                        for tok in nested.tokens {
                            if tokens.len() >= MAX_EXTRACTED_TOKENS {
                                break;
                            }
                            tokens.push(tok);
                        }
                    }
                    _ => {
                        let text = String::from_utf8_lossy(part_body).into_owned();
                        if !text.is_empty() && tokens.len() < MAX_EXTRACTED_TOKENS {
                            tokens.push(BodyToken {
                                kind: BodyTokenKind::Value,
                                text,
                            });
                        }
                    }
                }
            }
        }

        parts_seen = parts_seen.saturating_add(1);
        match next_boundary_pos {
            Some(pos) => cursor = pos.saturating_add(delim.len()),
            None => break,
        }
    }

    ParsedBodyTokens {
        mime_kind: BodyMimeKind::MultipartFormData,
        tokens,
        depth_exceeded,
        fallback_raw_tail,
    }
}

struct PartHeaderMeta {
    field_name: Option<String>,
    filename: Option<String>,
    has_filename: bool,
    content_type: Option<String>,
}

fn parse_part_headers(headers: &str) -> PartHeaderMeta {
    let mut field_name = None;
    let mut filename = None;
    let mut content_type = None;

    for line in headers.lines() {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        let hdr_name = name.trim();
        let hdr_val = value.trim();
        if hdr_name.eq_ignore_ascii_case("content-disposition") {
            if field_name.is_none() {
                field_name = extract_disposition_param(hdr_val, "name");
            }
            if filename.is_none() {
                filename = extract_disposition_param(hdr_val, "filename");
            }
        } else if hdr_name.eq_ignore_ascii_case("content-type") && content_type.is_none() {
            content_type = Some(hdr_val.to_owned());
        }
    }

    let has_filename = filename.is_some();
    PartHeaderMeta {
        field_name,
        filename,
        has_filename,
        content_type,
    }
}

fn extract_disposition_param(header_val: &str, key: &str) -> Option<String> {
    for part in header_val.split(';') {
        let trimmed = part.trim();
        let Some((k, v)) = trimmed.split_once('=') else {
            continue;
        };
        if k.trim().eq_ignore_ascii_case(key) {
            let val = v.trim();
            let unquoted = val
                .strip_prefix('"')
                .and_then(|s| s.strip_suffix('"'))
                .unwrap_or(val);
            return Some(unquoted.to_owned());
        }
    }
    None
}

fn is_binary_part(part_ct: Option<&str>, has_filename: bool, part_body: &[u8]) -> bool {
    if let Some(ct) = part_ct {
        let base = ct.split(';').next().unwrap_or(ct).trim();
        if base.eq_ignore_ascii_case("application/octet-stream")
            || starts_with_ignore_ascii_case(base, "image/")
            || starts_with_ignore_ascii_case(base, "video/")
            || starts_with_ignore_ascii_case(base, "audio/")
            || starts_with_ignore_ascii_case(base, "font/")
            || base.eq_ignore_ascii_case("application/pdf")
            || base.eq_ignore_ascii_case("application/zip")
            || base.eq_ignore_ascii_case("application/gzip")
            || base.eq_ignore_ascii_case("application/wasm")
        {
            return true;
        }
        return false;
    }

    if has_filename && looks_binary_bytes(part_body) {
        return true;
    }
    false
}

fn looks_binary_bytes(bytes: &[u8]) -> bool {
    if bytes.starts_with(b"\x89PNG\r\n\x1a\n")
        || bytes.starts_with(b"\xff\xd8\xff")
        || bytes.starts_with(b"%PDF-")
        || bytes.starts_with(b"PK\x03\x04")
        || bytes.starts_with(b"\x1f\x8b\x08")
    {
        return true;
    }
    let sample = bytes.get(..bytes.len().min(512)).unwrap_or(bytes);
    let non_text = sample
        .iter()
        .filter(|&&b| b == 0 || (b < 0x20 && !matches!(b, b'\t' | b'\r' | b'\n')))
        .count();
    non_text.saturating_mul(10) > sample.len()
}

fn split_multipart_headers(part: &[u8]) -> Option<(&[u8], &[u8])> {
    if let Some(pos) = find_subslice(part, b"\r\n\r\n", 0) {
        return Some((
            part.get(..pos).unwrap_or(&[]),
            part.get(pos.saturating_add(4)..).unwrap_or(&[]),
        ));
    }
    if let Some(pos) = find_subslice(part, b"\n\n", 0) {
        return Some((
            part.get(..pos).unwrap_or(&[]),
            part.get(pos.saturating_add(2)..).unwrap_or(&[]),
        ));
    }
    None
}

fn detect_multipart_boundary(content_type: Option<&str>, body: &[u8]) -> Option<String> {
    if let Some(ct) = content_type {
        for param in ct.split(';').skip(1) {
            let trimmed = param.trim();
            if let Some((k, v)) = trimmed.split_once('=')
                && k.trim().eq_ignore_ascii_case("boundary")
            {
                let unquoted = v
                    .trim()
                    .strip_prefix('"')
                    .and_then(|s| s.strip_suffix('"'))
                    .unwrap_or(v.trim());
                if !unquoted.is_empty() && unquoted.len() <= 128 {
                    return Some(unquoted.to_owned());
                }
            }
        }
    }

    // Fallback when Content-Type wasn't passed: detect leading `--<boundary>\r\n` if the body
    // actually has multipart headers immediately after it.
    let trimmed = trim_ascii_start(body);
    let after_dashes = trimmed.strip_prefix(b"--")?;
    let line_end = after_dashes.iter().position(|&b| b == b'\n')?;
    let line = after_dashes
        .get(..line_end)
        .unwrap_or(&[])
        .strip_suffix(b"\r")
        .unwrap_or(after_dashes.get(..line_end).unwrap_or(&[]));
    if line.is_empty() || line.len() > 70 || line.ends_with(b"--") {
        return None;
    }
    let after_line = after_dashes
        .get(line_end.saturating_add(1)..)
        .unwrap_or(&[]);
    if !starts_with_ignore_ascii_case_bytes(after_line, b"content-disposition:")
        && !starts_with_ignore_ascii_case_bytes(after_line, b"content-type:")
    {
        return None;
    }
    std::str::from_utf8(line)
        .ok()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

// ============================================================================
// 4. Linear-Time XML Token Extractor (`application/xml` / `text/xml`)
// ============================================================================

/// Extracts tag names, attribute names/values, text nodes, and CDATA sections from XML payloads.
#[must_use]
pub fn parse_xml_tokens(input: &str, max_depth: usize) -> ParsedBodyTokens {
    let bytes = input.as_bytes();
    let len = bytes.len();
    let mut pos = 0_usize;
    let mut tokens = Vec::new();
    let mut depth = 0_usize;
    let mut depth_exceeded = false;

    while pos < len && tokens.len() < MAX_EXTRACTED_TOKENS {
        let Some(lt_rel) = bytes
            .get(pos..)
            .and_then(|s| s.iter().position(|&b| b == b'<'))
        else {
            if let Some(text) = input.get(pos..) {
                let trimmed = text.trim();
                if !trimmed.is_empty() {
                    tokens.push(BodyToken {
                        kind: BodyTokenKind::XmlText,
                        text: trimmed.to_owned(),
                    });
                }
            }
            break;
        };

        let lt_pos = pos.saturating_add(lt_rel);
        if lt_pos > pos
            && let Some(text) = input.get(pos..lt_pos)
        {
            let trimmed = text.trim();
            if !trimmed.is_empty() && tokens.len() < MAX_EXTRACTED_TOKENS {
                tokens.push(BodyToken {
                    kind: BodyTokenKind::XmlText,
                    text: trimmed.to_owned(),
                });
            }
        }

        let rest = input.get(lt_pos..).unwrap_or("");
        if rest.starts_with("<![CDATA[") {
            let cdata_start = lt_pos.saturating_add(9);
            if let Some(end_rel) = input.get(cdata_start..).and_then(|s| s.find("]]>")) {
                let cdata_end = cdata_start.saturating_add(end_rel);
                if let Some(cdata) = input.get(cdata_start..cdata_end)
                    && !cdata.trim().is_empty()
                    && tokens.len() < MAX_EXTRACTED_TOKENS
                {
                    tokens.push(BodyToken {
                        kind: BodyTokenKind::XmlText,
                        text: cdata.to_owned(),
                    });
                }
                pos = cdata_end.saturating_add(3);
                continue;
            }
            // Unclosed CDATA: inspect tail.
            if let Some(tail) = input.get(cdata_start..)
                && !tail.is_empty()
            {
                tokens.push(BodyToken {
                    kind: BodyTokenKind::XmlText,
                    text: tail.to_owned(),
                });
            }
            break;
        }

        if rest.starts_with("<!--") {
            let comment_start = lt_pos.saturating_add(4);
            if let Some(end_rel) = input.get(comment_start..).and_then(|s| s.find("-->")) {
                pos = comment_start.saturating_add(end_rel).saturating_add(3);
                continue;
            }
            break;
        }

        if rest.starts_with("<?") {
            let pi_start = lt_pos.saturating_add(2);
            if let Some(end_rel) = input.get(pi_start..).and_then(|s| s.find("?>")) {
                pos = pi_start.saturating_add(end_rel).saturating_add(2);
                continue;
            }
            break;
        }

        if rest.starts_with("<!") {
            // DOCTYPE / ENTITY declaration (surface for XXE custom/CRS rules).
            if let Some(gt_rel) = find_xml_tag_end(bytes, lt_pos) {
                let tag_end = lt_pos.saturating_add(gt_rel).saturating_add(1);
                if let Some(decl) = input.get(lt_pos..tag_end)
                    && tokens.len() < MAX_EXTRACTED_TOKENS
                {
                    tokens.push(BodyToken {
                        kind: BodyTokenKind::XmlText,
                        text: decl.to_owned(),
                    });
                }
                pos = tag_end;
                continue;
            }
            break;
        }

        let Some(gt_rel) = find_xml_tag_end(bytes, lt_pos) else {
            if let Some(tail) = input.get(lt_pos..)
                && !tail.is_empty()
            {
                tokens.push(BodyToken {
                    kind: BodyTokenKind::XmlText,
                    text: tail.to_owned(),
                });
            }
            break;
        };

        let tag_end = lt_pos.saturating_add(gt_rel).saturating_add(1);
        let inside = input
            .get(lt_pos.saturating_add(1)..lt_pos.saturating_add(gt_rel))
            .unwrap_or("")
            .trim();

        if let Some(closing_name) = inside.strip_prefix('/') {
            depth = depth.saturating_sub(1);
            let name = closing_name.trim();
            if is_dangerous_html_tag(name) && tokens.len() < MAX_EXTRACTED_TOKENS {
                tokens.push(BodyToken {
                    kind: BodyTokenKind::XmlText,
                    text: format!("</{name}>"),
                });
            }
            pos = tag_end;
            continue;
        }

        let self_closing = inside.ends_with('/');
        let tag_body = inside.strip_suffix('/').unwrap_or(inside).trim();
        if !self_closing {
            depth = depth.saturating_add(1);
            if depth > max_depth {
                depth_exceeded = true;
            }
        }

        let (tag_name, attr_slice) = split_xml_tag_and_attrs(tag_body);
        if !tag_name.is_empty() && tokens.len() < MAX_EXTRACTED_TOKENS {
            tokens.push(BodyToken {
                kind: BodyTokenKind::XmlTag,
                text: tag_name.to_owned(),
            });
        }

        // Preserve dangerous embedded HTML/XHTML tags (e.g. `<script>`, `<svg>`, `<iframe ...>`)
        // verbatim so XSS rules catch active HTML injection inside XML payloads.
        if is_dangerous_html_tag(tag_name) && tokens.len() < MAX_EXTRACTED_TOKENS {
            if let Some(raw_tag) = input.get(lt_pos..tag_end) {
                tokens.push(BodyToken {
                    kind: BodyTokenKind::XmlText,
                    text: raw_tag.to_owned(),
                });
            }
        }

        extract_xml_attributes(attr_slice, &mut tokens);
        pos = tag_end;
    }

    ParsedBodyTokens {
        mime_kind: BodyMimeKind::Xml,
        tokens,
        depth_exceeded,
        fallback_raw_tail: None,
    }
}

fn find_xml_tag_end(bytes: &[u8], lt_pos: usize) -> Option<usize> {
    let slice = bytes.get(lt_pos..)?;
    let mut quote: Option<u8> = None;
    for (idx, &b) in slice.iter().enumerate() {
        match quote {
            Some(q) if b == q => quote = None,
            Some(_) => {}
            None if b == b'"' || b == b'\'' => quote = Some(b),
            None if b == b'>' => return Some(idx),
            None => {}
        }
    }
    None
}

fn split_xml_tag_and_attrs(tag_body: &str) -> (&str, &str) {
    match tag_body.find(|c: char| c.is_ascii_whitespace()) {
        Some(idx) => (
            tag_body.get(..idx).unwrap_or(tag_body),
            tag_body.get(idx..).unwrap_or("").trim_start(),
        ),
        None => (tag_body, ""),
    }
}

fn extract_xml_attributes(mut attrs: &str, tokens: &mut Vec<BodyToken>) {
    while !attrs.is_empty() && tokens.len() < MAX_EXTRACTED_TOKENS {
        attrs = attrs.trim_start();
        if attrs.is_empty() {
            break;
        }
        let Some(eq_idx) = attrs.find('=') else {
            break;
        };
        let attr_name = attrs.get(..eq_idx).unwrap_or("").trim();
        let after_eq = attrs
            .get(eq_idx.saturating_add(1)..)
            .unwrap_or("")
            .trim_start();
        let Some(quote_char) = after_eq.chars().next().filter(|&c| c == '"' || c == '\'') else {
            break;
        };
        let val_start = quote_char.len_utf8();
        let rest_after_open = after_eq.get(val_start..).unwrap_or("");
        let (attr_val, next_attrs) = match rest_after_open.find(quote_char) {
            Some(close_idx) => (
                rest_after_open.get(..close_idx).unwrap_or(""),
                rest_after_open
                    .get(close_idx.saturating_add(quote_char.len_utf8())..)
                    .unwrap_or(""),
            ),
            None => (rest_after_open, ""),
        };

        if !attr_name.is_empty() && tokens.len() < MAX_EXTRACTED_TOKENS {
            tokens.push(BodyToken {
                kind: BodyTokenKind::XmlAttrName,
                text: attr_name.to_owned(),
            });
        }
        if !attr_val.is_empty() && tokens.len() < MAX_EXTRACTED_TOKENS {
            tokens.push(BodyToken {
                kind: BodyTokenKind::XmlAttrValue,
                text: attr_val.to_owned(),
            });
        }
        if attr_name
            .as_bytes()
            .get(..2)
            .is_some_and(|p| p.eq_ignore_ascii_case(b"on"))
            && tokens.len() < MAX_EXTRACTED_TOKENS
        {
            tokens.push(BodyToken {
                kind: BodyTokenKind::XmlText,
                text: format!("{attr_name}={attr_val}"),
            });
        }

        attrs = next_attrs;
    }
}

fn is_dangerous_html_tag(name: &str) -> bool {
    let local = name.rsplit(':').next().unwrap_or(name);
    local.eq_ignore_ascii_case("script")
        || local.eq_ignore_ascii_case("svg")
        || local.eq_ignore_ascii_case("iframe")
        || local.eq_ignore_ascii_case("object")
        || local.eq_ignore_ascii_case("embed")
        || local.eq_ignore_ascii_case("img")
        || local.eq_ignore_ascii_case("body")
        || local.eq_ignore_ascii_case("style")
        || local.eq_ignore_ascii_case("meta")
        || local.eq_ignore_ascii_case("base")
        || local.eq_ignore_ascii_case("form")
}

// ============================================================================
// Byte Helpers (Zero indexing_slicing)
// ============================================================================

#[inline]
fn find_subslice(haystack: &[u8], needle: &[u8], start: usize) -> Option<usize> {
    if needle.is_empty() {
        return Some(start);
    }
    let slice = haystack.get(start..)?;
    if slice.len() < needle.len() {
        return None;
    }
    let max_off = slice.len().saturating_sub(needle.len());
    let mut off = 0_usize;
    while off <= max_off {
        if slice.get(off..off.saturating_add(needle.len())) == Some(needle) {
            return Some(start.saturating_add(off));
        }
        off = off.saturating_add(1);
    }
    None
}

#[inline]
fn trim_ascii_start(mut bytes: &[u8]) -> &[u8] {
    while let Some((&first, rest)) = bytes.split_first() {
        if matches!(first, b' ' | b'\t' | b'\r' | b'\n') {
            bytes = rest;
        } else {
            break;
        }
    }
    bytes
}

#[inline]
fn starts_with_ignore_ascii_case(s: &str, prefix: &str) -> bool {
    s.as_bytes()
        .get(..prefix.len())
        .is_some_and(|head| head.eq_ignore_ascii_case(prefix.as_bytes()))
}

#[inline]
fn starts_with_ignore_ascii_case_bytes(bytes: &[u8], prefix: &[u8]) -> bool {
    bytes
        .get(..prefix.len())
        .is_some_and(|head| head.eq_ignore_ascii_case(prefix))
}

#[inline]
fn ends_with_ignore_ascii_case(s: &str, suffix: &str) -> bool {
    s.len()
        .checked_sub(suffix.len())
        .and_then(|idx| s.as_bytes().get(idx..))
        .is_some_and(|tail| tail.eq_ignore_ascii_case(suffix.as_bytes()))
}
