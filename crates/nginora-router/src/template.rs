//! Zero-allocation variable references, compiled string templates, and pre-classified
//! static vs. dynamic HTTP header templates.
//!
//! Per `docs/ROUTING_AND_PROXY_ENGINE.md` §6 and `AGENTS.md`:
//! - Static headers compile once into `HeaderTemplate::Static { name, value: HeaderValue, .. }`
//!   (`Bytes`-backed O(1) ref-count clone, 0 heap allocations on hot path).
//! - Dynamic headers compile into `HeaderTemplate::Dynamic { name, template, .. }` rendered into
//!   a reusable per-request `BytesMut` scratch buffer.

use bytes::{BufMut, BytesMut};
use http::header::{HeaderName, HeaderValue};
use nginora_config::HeaderDirective;

use crate::RouterError;

/// Dense built-in Nginx/Nginora variable identifier compiled at config load time.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u16)]
pub enum VarId {
    /// `$request`
    Request = 0,
    /// `$request_method`
    RequestMethod,
    /// `$scheme`
    Scheme,
    /// `$host`
    Host,
    /// `$http_host`
    HttpHost,
    /// `$uri`
    Uri,
    /// `$request_uri`
    RequestUri,
    /// `$args`
    Args,
    /// `$query_string` (alias of `$args`)
    QueryString,
    /// `$is_args` (`"?"` if `$args` non-empty, else `""`)
    IsArgs,
    /// `$server_protocol`
    ServerProtocol,
    /// `$content_type`
    ContentType,
    /// `$content_length`
    ContentLength,
    /// `$request_length`
    RequestLength,
    /// `$request_time`
    RequestTime,
    /// `$time_local`
    TimeLocal,
    /// `$time_iso8601`
    TimeIso8601,
    /// `$msec` (epoch seconds with millisecond `.xxx`)
    Msec,
    /// `$https` (`"on"` when TLS, `""` otherwise)
    Https,
    /// `$remote_user`
    RemoteUser,
    /// `$request_id`
    RequestId,
    /// `$remote_addr`
    RemoteAddr,
    /// `$binary_remote_addr`
    BinaryRemoteAddr,
    /// `$remote_port`
    RemotePort,
    /// `$realip_remote_addr`
    RealipRemoteAddr,
    /// `$server_addr`
    ServerAddr,
    /// `$server_port`
    ServerPort,
    /// `$server_name`
    ServerName,
    /// `$proxy_add_x_forwarded_for`
    ProxyAddXForwardedFor,
    /// `$proxy_protocol_addr`
    ProxyProtocolAddr,
    /// `$proxy_protocol_port`
    ProxyProtocolPort,
    /// `$geoip_country_code`
    GeoipCountryCode,
    /// `$geoip_country_name`
    GeoipCountryName,
    /// `$geoip_asn`
    GeoipAsn,
    /// `$geoip_org`
    GeoipOrg,
    /// `$ssl_protocol`
    SslProtocol,
    /// `$ssl_cipher`
    SslCipher,
    /// `$ssl_ja3` (MD5 hex of the JA3 string)
    SslJa3,
    /// `$ssl_ja3_string`
    SslJa3String,
    /// `$ssl_ja4`
    SslJa4,
    /// `$ssl_ja4_r` (JA4 with raw sorted lists)
    SslJa4R,
    /// `$ssl_server_name`
    SslServerName,
    /// `$ssl_preread_server_name`
    SslPrereadServerName,
    /// `$ssl_session_reused`
    SslSessionReused,
    /// `$ssl_client_verify`
    SslClientVerify,
    /// `$ssl_client_s_dn`
    SslClientSDn,
    /// `$ssl_client_i_dn`
    SslClientIDn,
    /// `$ssl_client_serial`
    SslClientSerial,
    /// `$upstream_addr`
    UpstreamAddr,
    /// `$upstream_status`
    UpstreamStatus,
    /// `$upstream_response_time`
    UpstreamResponseTime,
    /// `$upstream_connect_time`
    UpstreamConnectTime,
    /// `$upstream_header_time`
    UpstreamHeaderTime,
    /// `$upstream_cache_status`
    UpstreamCacheStatus,
    /// `$status`
    Status,
    /// `$body_bytes_sent`
    BodyBytesSent,
    /// `$bytes_sent`
    BytesSent,
    /// `$document_root`
    DocumentRoot,
    /// `$realpath_root`
    RealpathRoot,
    /// `$fastcgi_script_name`
    FastcgiScriptName,
    /// `$fastcgi_path_info`
    FastcgiPathInfo,
    /// `$nginora_waf_action`
    NginoraWafAction,
    /// `$nginora_waf_score`
    NginoraWafScore,
    /// `$invalid_referer` (`"1"` if referer rejected by `valid_referers`, `""` otherwise)
    InvalidReferer,
}

impl VarId {
    /// Looks up a built-in variable name (without leading `$`).
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "request" => Some(Self::Request),
            "request_method" => Some(Self::RequestMethod),
            "scheme" => Some(Self::Scheme),
            "host" => Some(Self::Host),
            "http_host" => Some(Self::HttpHost),
            "uri" => Some(Self::Uri),
            "request_uri" => Some(Self::RequestUri),
            "args" => Some(Self::Args),
            "query_string" => Some(Self::QueryString),
            "is_args" => Some(Self::IsArgs),
            "server_protocol" => Some(Self::ServerProtocol),
            "content_type" => Some(Self::ContentType),
            "content_length" => Some(Self::ContentLength),
            "request_length" => Some(Self::RequestLength),
            "request_time" => Some(Self::RequestTime),
            "time_local" => Some(Self::TimeLocal),
            "time_iso8601" => Some(Self::TimeIso8601),
            "msec" => Some(Self::Msec),
            "https" => Some(Self::Https),
            "remote_user" => Some(Self::RemoteUser),
            "request_id" => Some(Self::RequestId),
            "remote_addr" => Some(Self::RemoteAddr),
            "binary_remote_addr" => Some(Self::BinaryRemoteAddr),
            "remote_port" => Some(Self::RemotePort),
            "realip_remote_addr" => Some(Self::RealipRemoteAddr),
            "server_addr" => Some(Self::ServerAddr),
            "server_port" => Some(Self::ServerPort),
            "server_name" => Some(Self::ServerName),
            "proxy_add_x_forwarded_for" => Some(Self::ProxyAddXForwardedFor),
            "proxy_protocol_addr" => Some(Self::ProxyProtocolAddr),
            "proxy_protocol_port" => Some(Self::ProxyProtocolPort),
            "geoip_country_code" => Some(Self::GeoipCountryCode),
            "geoip_country_name" => Some(Self::GeoipCountryName),
            "geoip_asn" => Some(Self::GeoipAsn),
            "geoip_org" => Some(Self::GeoipOrg),
            "ssl_protocol" => Some(Self::SslProtocol),
            "ssl_cipher" => Some(Self::SslCipher),
            "ssl_ja3" => Some(Self::SslJa3),
            "ssl_ja3_string" => Some(Self::SslJa3String),
            "ssl_ja4" => Some(Self::SslJa4),
            "ssl_ja4_r" => Some(Self::SslJa4R),
            "ssl_server_name" => Some(Self::SslServerName),
            "ssl_preread_server_name" => Some(Self::SslPrereadServerName),
            "ssl_session_reused" => Some(Self::SslSessionReused),
            "ssl_client_verify" => Some(Self::SslClientVerify),
            "ssl_client_s_dn" => Some(Self::SslClientSDn),
            "ssl_client_i_dn" => Some(Self::SslClientIDn),
            "ssl_client_serial" => Some(Self::SslClientSerial),
            "upstream_addr" => Some(Self::UpstreamAddr),
            "upstream_status" => Some(Self::UpstreamStatus),
            "upstream_response_time" => Some(Self::UpstreamResponseTime),
            "upstream_connect_time" => Some(Self::UpstreamConnectTime),
            "upstream_header_time" => Some(Self::UpstreamHeaderTime),
            "upstream_cache_status" => Some(Self::UpstreamCacheStatus),
            "status" => Some(Self::Status),
            "body_bytes_sent" => Some(Self::BodyBytesSent),
            "bytes_sent" => Some(Self::BytesSent),
            "document_root" => Some(Self::DocumentRoot),
            "realpath_root" => Some(Self::RealpathRoot),
            "fastcgi_script_name" => Some(Self::FastcgiScriptName),
            "fastcgi_path_info" => Some(Self::FastcgiPathInfo),
            "nginora_waf_action" => Some(Self::NginoraWafAction),
            "nginora_waf_score" => Some(Self::NginoraWafScore),
            "invalid_referer" => Some(Self::InvalidReferer),
            _ => None,
        }
    }
}

/// Pre-parsed variable reference compiled from `$name` or `${name}`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum VarRef {
    /// Known built-in Nginx/Nginora variable (`$uri`, `$host`, `$request_uri`, etc.).
    Builtin(VarId),
    /// Request header lookup (`$http_x_forwarded_for` -> `"x-forwarded-for"`).
    HttpHeader(Box<str>),
    /// Sent response header lookup (`$sent_http_content_type` -> `"content-type"`).
    SentHttpHeader(Box<str>),
    /// Upstream response header lookup (`$upstream_http_etag` -> `"etag"`).
    UpstreamHttpHeader(Box<str>),
    /// Query parameter lookup (`$arg_token` -> `"token"`).
    Arg(Box<str>),
    /// Cookie lookup (`$cookie_session` -> `"session"`).
    Cookie(Box<str>),
    /// Numbered regex capture (`$1`..`$9`).
    Capture(u8),
    /// Parameterized `matchit` route capture (`$route_param_tenant_id` -> `"tenant_id"`).
    RouteParam(Box<str>),
    /// Verified JWT claim lookup (`$jwt_claim_sub` -> `"sub"`).
    JwtClaim(Box<str>),
    /// Custom variable (`set`, `map`, `geo`, `split_clients`, named regex capture).
    Custom(Box<str>),
}

impl VarRef {
    /// Returns `true` when resolving this variable requires scanning incoming HTTP headers.
    #[must_use]
    pub const fn needs_req_headers(&self) -> bool {
        matches!(
            self,
            Self::HttpHeader(_)
                | Self::Cookie(_)
                | Self::Builtin(VarId::ProxyAddXForwardedFor)
                | Self::Custom(_)
        )
    }

    /// Parses a variable name (`$name`, `${name}`, or `name`) into a pre-classified [`VarRef`].
    #[must_use]
    pub fn parse(raw_name: &str) -> Self {
        let name = if let Some(braced) = raw_name
            .strip_prefix("${")
            .and_then(|s| s.strip_suffix('}'))
            .filter(|s| !s.is_empty())
        {
            braced
        } else {
            raw_name.strip_prefix('$').unwrap_or(raw_name)
        };
        if name.len() == 1 {
            if let Some(&b) = name.as_bytes().first() {
                if b.is_ascii_digit() && b != b'0' {
                    return Self::Capture(b - b'0');
                }
            }
        }
        if let Some(id) = VarId::from_name(name) {
            return Self::Builtin(id);
        }
        if let Some(hdr) = name.strip_prefix("http_") {
            return Self::HttpHeader(normalize_header_var_name(hdr));
        }
        if let Some(hdr) = name.strip_prefix("sent_http_") {
            return Self::SentHttpHeader(normalize_header_var_name(hdr));
        }
        if let Some(hdr) = name.strip_prefix("upstream_http_") {
            return Self::UpstreamHttpHeader(normalize_header_var_name(hdr));
        }
        if let Some(arg) = name.strip_prefix("arg_") {
            return Self::Arg(arg.into());
        }
        if let Some(cookie) = name.strip_prefix("cookie_") {
            return Self::Cookie(cookie.into());
        }
        if let Some(param) = name.strip_prefix("route_param_") {
            return Self::RouteParam(param.into());
        }
        if let Some(claim) = name.strip_prefix("jwt_claim_") {
            return Self::JwtClaim(claim.into());
        }
        Self::Custom(name.into())
    }
}

fn normalize_header_var_name(raw: &str) -> Box<str> {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        if ch == '_' {
            out.push('-');
        } else {
            out.push(ch.to_ascii_lowercase());
        }
    }
    out.into_boxed_str()
}

/// Single segment inside a compiled [`TemplateString`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TemplatePart {
    /// Static literal text.
    Literal(Box<str>),
    /// Pre-parsed variable reference.
    Var(VarRef),
}

/// Pre-compiled string template supporting `$var`, `${var}`, and `\$` literal escaping.
///
/// Compiled once during config lowering/compilation—never re-scanned per request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TemplateString {
    parts: Box<[TemplatePart]>,
    has_vars: bool,
}

impl TemplateString {
    /// Compiles a raw template string into literal and variable segments.
    #[must_use]
    pub fn compile(raw: &str) -> Self {
        let mut parts: Vec<TemplatePart> = Vec::new();
        let mut lit = String::new();
        let mut has_vars = false;

        let bytes = raw.as_bytes();
        let mut i = 0usize;

        while let Some(&b) = bytes.get(i) {
            if b == b'\\' && bytes.get(i + 1) == Some(&b'$') {
                lit.push('$');
                i += 2;
                continue;
            }

            if b == b'$' {
                // Braced form: `${ident}`
                if bytes.get(i + 1) == Some(&b'{') {
                    if let Some((var_name, end_idx)) = parse_braced_var(raw, i + 2) {
                        if !lit.is_empty() {
                            parts.push(TemplatePart::Literal(
                                std::mem::take(&mut lit).into_boxed_str(),
                            ));
                        }
                        parts.push(TemplatePart::Var(VarRef::parse(var_name)));
                        has_vars = true;
                        i = end_idx;
                        continue;
                    }
                }

                // Single-digit capture: `$1`..`$9`
                if let Some(&next) = bytes.get(i + 1) {
                    if next.is_ascii_digit() && next != b'0' {
                        if !lit.is_empty() {
                            parts.push(TemplatePart::Literal(
                                std::mem::take(&mut lit).into_boxed_str(),
                            ));
                        }
                        parts.push(TemplatePart::Var(VarRef::Capture(next - b'0')));
                        has_vars = true;
                        i += 2;
                        continue;
                    }

                    // Bare identifier: `$[A-Za-z_][A-Za-z0-9_]*`
                    if next.is_ascii_alphabetic() || next == b'_' {
                        let start = i + 1;
                        let mut end = start + 1;
                        while let Some(&c) = bytes.get(end) {
                            if c.is_ascii_alphanumeric() || c == b'_' {
                                end += 1;
                            } else {
                                break;
                            }
                        }
                        if let Some(var_name) = raw.get(start..end) {
                            if !lit.is_empty() {
                                parts.push(TemplatePart::Literal(
                                    std::mem::take(&mut lit).into_boxed_str(),
                                ));
                            }
                            parts.push(TemplatePart::Var(VarRef::parse(var_name)));
                            has_vars = true;
                            i = end;
                            continue;
                        }
                    }
                }
            }

            // Advance by one UTF-8 character safely.
            if let Some(ch) = raw.get(i..).and_then(|s| s.chars().next()) {
                lit.push(ch);
                i += ch.len_utf8();
            } else {
                break;
            }
        }

        if !lit.is_empty() {
            parts.push(TemplatePart::Literal(lit.into_boxed_str()));
        }

        Self {
            parts: parts.into_boxed_slice(),
            has_vars,
        }
    }

    /// Creates a purely static [`TemplateString`] without scanning for `$`.
    #[must_use]
    pub fn literal(value: &str) -> Self {
        if value.is_empty() {
            Self {
                parts: Box::new([]),
                has_vars: false,
            }
        } else {
            Self {
                parts: Box::new([TemplatePart::Literal(value.into())]),
                has_vars: false,
            }
        }
    }

    /// Returns `true` if this template contains no variable references.
    #[must_use]
    pub const fn is_static(&self) -> bool {
        !self.has_vars
    }

    /// Returns `true` if this template contains at least one variable reference.
    #[must_use]
    pub const fn has_variables(&self) -> bool {
        self.has_vars
    }

    /// Returns the static string slice if the template has no variables.
    #[must_use]
    pub fn as_static(&self) -> Option<&str> {
        if self.has_vars {
            return None;
        }
        match self.parts.first() {
            Some(TemplatePart::Literal(s)) => Some(s),
            None => Some(""),
            Some(TemplatePart::Var(_)) => None,
        }
    }

    /// Returns the compiled template parts.
    #[must_use]
    pub fn parts(&self) -> &[TemplatePart] {
        &self.parts
    }

    /// Returns `true` when rendering this template may inspect incoming HTTP request headers.
    #[must_use]
    pub fn needs_req_headers(&self) -> bool {
        self.parts
            .iter()
            .any(|p| matches!(p, TemplatePart::Var(v) if v.needs_req_headers()))
    }

    /// Appends the evaluated template output into `out` using a variable resolver callback.
    pub fn render_with_into<F>(&self, out: &mut BytesMut, mut resolve: F)
    where
        F: FnMut(&VarRef, &mut BytesMut),
    {
        for part in &self.parts {
            match part {
                TemplatePart::Literal(s) => out.put_slice(s.as_bytes()),
                TemplatePart::Var(var) => resolve(var, out),
            }
        }
    }

    /// Renders the template into a fresh `String` using a variable resolver callback.
    #[must_use]
    pub fn render_with_string<F>(&self, resolve: F) -> String
    where
        F: FnMut(&VarRef, &mut BytesMut),
    {
        if let Some(static_str) = self.as_static() {
            return static_str.to_owned();
        }
        let mut buf = BytesMut::with_capacity(64);
        self.render_with_into(&mut buf, resolve);
        String::from_utf8_lossy(&buf).into_owned()
    }
}

fn parse_braced_var(raw: &str, start: usize) -> Option<(&str, usize)> {
    let rest = raw.get(start..)?;
    let close_rel = rest.find('}')?;
    let name = rest.get(..close_rel)?;
    if name.is_empty() {
        return None;
    }
    let valid = name
        .as_bytes()
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || *b == b'_');
    if !valid {
        return None;
    }
    Some((name, start + close_rel + 1))
}

/// Pre-classified HTTP header template for zero-allocation static `add_header` / `proxy_set_header`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HeaderTemplate {
    /// Static header value pre-validated into a `Bytes`-backed [`HeaderValue`] (0 heap allocs per request).
    Static {
        /// Validated lowercase HTTP header name.
        name: HeaderName,
        /// Pre-validated `Bytes`-backed HTTP header value.
        value: HeaderValue,
        /// For `add_header`: emit regardless of HTTP response status code (`always`).
        always: bool,
        /// For Nginora `inherit`: merge with inherited parent headers rather than replacing.
        inherit: bool,
    },
    /// Dynamic header value containing at least one `$var` template reference.
    Dynamic {
        /// Validated lowercase HTTP header name.
        name: HeaderName,
        /// Pre-parsed variable template rendered into a per-request scratch `BytesMut`.
        template: TemplateString,
        /// For `add_header`: emit regardless of HTTP response status code (`always`).
        always: bool,
        /// For Nginora `inherit`: merge with inherited parent headers rather than replacing.
        inherit: bool,
    },
}

/// Outcome of evaluating a [`HeaderTemplate`] against request variables.
///
/// Explicitly distinguishes empty values (suppressed per Nginx semantics) from invalid
/// HTTP header bytes (e.g., `\r`, `\n`, `\0`, CTLs) so callers fail closed (`400 Bad Request`)
/// instead of silently skipping header overwrites (`NGN-SEC-056`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResolvedHeaderValue {
    /// Valid non-empty HTTP header value ready to attach.
    Value(HeaderValue),
    /// Evaluated to an empty string (Nginx semantics: omit/suppress the header).
    Empty,
    /// Evaluated to bytes invalid in an HTTP header value (e.g., `\r`, `\n`, `\0`, CTLs).
    InvalidBytes,
}

impl HeaderTemplate {
    /// Compiles a [`HeaderDirective`] into a pre-classified [`HeaderTemplate`].
    pub fn compile(directive: &HeaderDirective) -> Result<Self, RouterError> {
        let name = HeaderName::from_bytes(directive.name.as_bytes()).map_err(|_| {
            RouterError::InvalidHeaderName {
                name: directive.name.clone(),
            }
        })?;

        let template = TemplateString::compile(&directive.value);
        if let Some(static_val) = template.as_static() {
            let value =
                HeaderValue::from_str(static_val).map_err(|_| RouterError::InvalidHeaderValue {
                    name: directive.name.clone(),
                    value: directive.value.clone(),
                })?;
            Ok(Self::Static {
                name,
                value,
                always: directive.always,
                inherit: directive.inherit,
            })
        } else {
            Ok(Self::Dynamic {
                name,
                template,
                always: directive.always,
                inherit: directive.inherit,
            })
        }
    }

    /// Returns the pre-validated HTTP header name.
    #[must_use]
    pub const fn name(&self) -> &HeaderName {
        match self {
            Self::Static { name, .. } | Self::Dynamic { name, .. } => name,
        }
    }

    /// Returns `true` if this template was pre-classified as [`HeaderTemplate::Static`].
    #[must_use]
    pub const fn is_static(&self) -> bool {
        matches!(self, Self::Static { .. })
    }

    /// Returns the `always` flag (`add_header ... always`).
    #[must_use]
    pub const fn always(&self) -> bool {
        match self {
            Self::Static { always, .. } | Self::Dynamic { always, .. } => *always,
        }
    }

    /// Returns the `inherit` flag (`add_header ... inherit`).
    #[must_use]
    pub const fn inherit(&self) -> bool {
        match self {
            Self::Static { inherit, .. } | Self::Dynamic { inherit, .. } => *inherit,
        }
    }

    /// Returns `true` when evaluating this header template may read incoming HTTP request headers.
    #[must_use]
    pub fn needs_req_headers(&self) -> bool {
        match self {
            Self::Static { .. } => false,
            Self::Dynamic { template, .. } => template.needs_req_headers(),
        }
    }

    /// Resolves this header into a [`ResolvedHeaderValue`]:
    /// - For [`HeaderTemplate::Static`], clones the `Bytes`-backed `HeaderValue` in O(1) with **0 heap allocations**.
    /// - For [`HeaderTemplate::Dynamic`], renders into `scratch` (clearing it first) and validates
    ///   as an HTTP header value, returning [`ResolvedHeaderValue::InvalidBytes`] on `\r`/`\n`/CTL bytes
    ///   distinct from [`ResolvedHeaderValue::Empty`].
    pub fn resolve_value<F>(&self, scratch: &mut BytesMut, resolve: F) -> ResolvedHeaderValue
    where
        F: FnMut(&VarRef, &mut BytesMut),
    {
        match self {
            Self::Static { value, .. } => {
                if value.is_empty() {
                    ResolvedHeaderValue::Empty
                } else {
                    ResolvedHeaderValue::Value(value.clone())
                }
            }
            Self::Dynamic { template, .. } => {
                scratch.clear();
                template.render_with_into(scratch, resolve);
                if scratch.is_empty() {
                    return ResolvedHeaderValue::Empty;
                }
                match HeaderValue::from_maybe_shared(scratch.split().freeze()) {
                    Ok(val) => ResolvedHeaderValue::Value(val),
                    Err(_) => ResolvedHeaderValue::InvalidBytes,
                }
            }
        }
    }
}

/// Compiles a slice of [`HeaderDirective`]s into pre-classified [`HeaderTemplate`]s.
pub fn compile_header_templates(
    directives: &[HeaderDirective],
) -> Result<Box<[HeaderTemplate]>, RouterError> {
    let mut out = Vec::with_capacity(directives.len());
    for dir in directives {
        out.push(HeaderTemplate::compile(dir)?);
    }
    Ok(out.into_boxed_slice())
}
