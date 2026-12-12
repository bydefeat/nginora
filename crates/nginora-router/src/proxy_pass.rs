//! 16-case normative Nginx `proxy_pass` URI rewriter (`ProxyPassRewriter`).
//!
//! Implements all 16 cases defined in `docs/CONFIG_SYNTAX_AND_NGINX_COMPAT.md` §4.4:
//! - Cases 1–9: Static `proxy_pass` (no URI verbatim raw `$request_uri` vs URI prefix substitution
//!   on normalized `$uri` with `%2F` decoded and re-encoded).
//! - Cases 10–11: Compile-time rejection (`NGN-E0120` / `NGN-E0121`) for static URI in regex or
//!   `@named` location.
//! - Case 12: When `rewrite ... break;` modified the URI inside the location, static `proxy_pass`
//!   URI component is ignored and the rewritten URI is forwarded.
//! - Cases 13–16: Variable-based `proxy_pass` (no URI forwards raw `$request_uri`; with URI
//!   replaces ENTIRE URI with evaluated template; allowed in regex locations; dynamic host flag).

use bytes::{BufMut, Bytes, BytesMut};
use nginora_config::LocationModifier;

use crate::RouterError;
use crate::path::encode_uri_path_into;
use crate::template::TemplateString;
use crate::vars::VarEngine;

/// Upstream transport protocol parsed from a `proxy_pass` or `grpc_pass` directive.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ProxyScheme {
    /// `http://`
    Http,
    /// `https://`
    Https,
    /// `grpc://`
    Grpc,
    /// `grpcs://`
    Grpcs,
}

impl ProxyScheme {
    /// Returns the lowercase scheme string without `://`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Http => "http",
            Self::Https => "https",
            Self::Grpc => "grpc",
            Self::Grpcs => "grpcs",
        }
    }

    /// Returns `true` if TLS is required to connect to the upstream.
    #[must_use]
    pub const fn is_tls(self) -> bool {
        matches!(self, Self::Https | Self::Grpcs)
    }
}

/// Resolved upstream target and URI emitted by [`ProxyPassRewriter::rewrite`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedProxyPass {
    /// Upstream protocol scheme (`http`, `https`, `grpc`, `grpcs`).
    pub scheme: ProxyScheme,
    /// Upstream cluster name or `host[:port]` (or `unix:/path`).
    pub authority: String,
    /// Final upstream HTTP request-target URI (path + optional `?query`) ready to send upstream.
    pub upstream_uri: Bytes,
    /// `true` when `authority` came from a variable template (Case 16: check `upstreams` map first,
    /// otherwise resolve dynamically via `dns_resolver` with `upstream_deny_cidrs` SSRF guard).
    pub is_dynamic_host: bool,
}

/// Compiled `proxy_pass` target rule attached to a compiled location.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CompiledProxyPass {
    /// Static `proxy_pass` containing zero variables (Cases 1–12).
    Static {
        /// Upstream scheme.
        scheme: ProxyScheme,
        /// Static authority (`up`, `127.0.0.1:8080`, `unix:/path`).
        authority: Box<str>,
        /// Optional static URI component (e.g. `"/"`, `"/v2/"`, `"/v2"`, `"/status"`).
        uri_part: Option<Box<str>>,
        /// Matched location modifier (for exact vs prefix replacement rules).
        location_modifier: LocationModifier,
        /// Matched location pattern prefix (e.g. `"/api/"`, `"/api"`, `"/health"`).
        location_pattern: Box<str>,
    },
    /// Variable `proxy_pass` containing one or more `$var` references (Cases 13–16).
    Dynamic {
        /// Static scheme or dynamic scheme template (usually static `http://`/`https://`).
        scheme: ProxyScheme,
        /// Authority template (e.g. `"$backend"` or `"$host_var:8080"`).
        authority: TemplateString,
        /// Optional URI template (e.g. `"/fixed"`, `"/$1$is_args$args"`).
        /// When `Some`, replaces the **ENTIRE** request URI (Cases 14–15).
        /// When `None`, forwards untouched raw `$request_uri` verbatim (Case 13 & 16).
        uri_template: Option<TemplateString>,
    },
}

/// Stateless rewriter encapsulating all 16 normative Nginx `proxy_pass` cases.
pub struct ProxyPassRewriter;

impl ProxyPassRewriter {
    /// Compiles a `proxy_pass` directive value against its enclosing `location` modifier & pattern.
    ///
    /// Enforces:
    /// - Case 10 (`NGN-E0120`): Static URI in `proxy_pass` inside a regex location (`~` / `~*`).
    /// - Case 11 (`NGN-E0121`): Static URI in `proxy_pass` inside a `@named` location.
    pub fn compile(
        raw_target: &str,
        location_modifier: LocationModifier,
        location_pattern: &str,
    ) -> Result<CompiledProxyPass, RouterError> {
        let trimmed = raw_target.trim();
        let (scheme, after_scheme) =
            parse_scheme(trimmed).ok_or_else(|| RouterError::InvalidProxyPass {
                target: raw_target.to_owned(),
                reason: "expected scheme http://, https://, grpc://, or grpcs://".to_owned(),
            })?;

        if after_scheme.is_empty() {
            return Err(RouterError::InvalidProxyPass {
                target: raw_target.to_owned(),
                reason: "missing upstream authority after scheme".to_owned(),
            });
        }

        let full_template = TemplateString::compile(after_scheme);
        let (authority_str, uri_opt) = split_authority_and_uri(after_scheme);

        if authority_str.is_empty() {
            return Err(RouterError::InvalidProxyPass {
                target: raw_target.to_owned(),
                reason: "empty upstream authority".to_owned(),
            });
        }

        if full_template.is_static() {
            // Static proxy_pass: enforce Nginx Cases 10 & 11.
            if uri_opt.is_some() {
                match location_modifier {
                    LocationModifier::RegexCaseSensitive
                    | LocationModifier::RegexCaseInsensitive => {
                        return Err(RouterError::ProxyPassUriInRegexLocation {
                            target: raw_target.to_owned(),
                            location: location_pattern.to_owned(),
                        });
                    }
                    LocationModifier::Named => {
                        return Err(RouterError::ProxyPassUriInNamedLocation {
                            target: raw_target.to_owned(),
                            location: location_pattern.to_owned(),
                        });
                    }
                    _ => {}
                }
            }

            Ok(CompiledProxyPass::Static {
                scheme,
                authority: authority_str.into(),
                uri_part: uri_opt.map(Into::into),
                location_modifier,
                location_pattern: location_pattern.into(),
            })
        } else {
            // Variable-based proxy_pass (Cases 13–16): allowed even in regex locations!
            let authority_tpl = TemplateString::compile(authority_str);
            let uri_tpl = uri_opt.map(TemplateString::compile);
            Ok(CompiledProxyPass::Dynamic {
                scheme,
                authority: authority_tpl,
                uri_template: uri_tpl,
            })
        }
    }

    /// Computes the upstream authority and URI for a single request.
    ///
    /// Parameters:
    /// - `compiled`: The compiled [`CompiledProxyPass`] rule for the matched location.
    /// - `raw_request_uri`: The untouched raw `$request_uri` (path + optional `?query`).
    /// - `vars`: The active [`VarEngine`] (providing current `$uri`, `$args`, captures, and variables).
    /// - `uri_rewritten_by_break`: `true` if `rewrite ... break;` (or another internal rewrite)
    ///   modified `$uri` inside the location (triggers Case 12!).
    #[must_use]
    pub fn rewrite(
        compiled: &CompiledProxyPass,
        raw_request_uri: &str,
        vars: &mut VarEngine<'_>,
        uri_rewritten_by_break: bool,
    ) -> ResolvedProxyPass {
        match compiled {
            CompiledProxyPass::Static {
                scheme,
                authority,
                uri_part,
                location_modifier,
                location_pattern,
            } => {
                let upstream_uri = rewrite_static_uri(
                    uri_part.as_deref(),
                    *location_modifier,
                    location_pattern,
                    raw_request_uri,
                    vars.current_uri(),
                    vars.current_args(),
                    uri_rewritten_by_break,
                );
                ResolvedProxyPass {
                    scheme: *scheme,
                    authority: authority.to_string(),
                    upstream_uri,
                    is_dynamic_host: false,
                }
            }
            CompiledProxyPass::Dynamic {
                scheme,
                authority,
                uri_template,
            } => {
                let resolved_authority = vars.render_string(authority);
                let is_dynamic_host = authority.has_variables();
                let upstream_uri = match uri_template {
                    None => {
                        // Cases 13 & 16: Variable host with NO URI -> forward untouched raw
                        // `$request_uri` verbatim (unless rewritten internally by `rewrite`).
                        if uri_rewritten_by_break {
                            build_encoded_uri_with_args(vars.current_uri(), vars.current_args())
                        } else {
                            Bytes::copy_from_slice(raw_request_uri.as_bytes())
                        }
                    }
                    Some(tpl) => {
                        // Cases 14 & 15: Variable host WITH URI -> replaces ENTIRE request URI
                        // with the evaluated template (NOT prefix substitution!).
                        let mut buf = BytesMut::with_capacity(64);
                        vars.render_into(tpl, &mut buf);
                        if buf.is_empty() {
                            buf.put_u8(b'/');
                        }
                        buf.freeze()
                    }
                };
                ResolvedProxyPass {
                    scheme: *scheme,
                    authority: resolved_authority,
                    upstream_uri,
                    is_dynamic_host,
                }
            }
        }
    }
}

fn rewrite_static_uri(
    uri_part: Option<&str>,
    location_modifier: LocationModifier,
    location_pattern: &str,
    raw_request_uri: &str,
    normalized_uri: &str,
    args: &str,
    uri_rewritten_by_break: bool,
) -> Bytes {
    // Case 12: When `rewrite ... break` modified URI inside the location, static `proxy_pass`
    // URI component is ignored and the rewritten URI + query is forwarded!
    if uri_rewritten_by_break {
        return build_encoded_uri_with_args(normalized_uri, args);
    }

    // Cases 1, 7, 9: No URI in `proxy_pass` -> forward raw untouched `$request_uri` verbatim
    // (preserving `%2F`, `%20`, and raw query string).
    let Some(replacement_uri) = uri_part else {
        return Bytes::copy_from_slice(raw_request_uri.as_bytes());
    };

    // Cases 2, 3, 4, 5, 6, 8: Has static URI -> operate on normalized `$uri` (where `%2F` is
    // already decoded to `/`), apply exact/prefix substitution, re-encode unsafe bytes, and append
    // `?$args` if present.
    let mut buf =
        BytesMut::with_capacity(replacement_uri.len() + normalized_uri.len() + args.len() + 2);

    match location_modifier {
        LocationModifier::Exact => {
            // Case 6: `location = /health` + `proxy_pass http://up/status;` -> `/status`
            buf.put_slice(replacement_uri.as_bytes());
        }
        LocationModifier::Prefix | LocationModifier::PreferentialPrefix => {
            // Cases 2, 3, 4, 5, 8: strip matched `location_pattern` prefix from normalized `$uri`
            // and concatenate directly after `replacement_uri` (exact Nginx concat semantics!).
            let remainder = normalized_uri
                .strip_prefix(location_pattern)
                .unwrap_or(normalized_uri);
            buf.put_slice(replacement_uri.as_bytes());
            encode_uri_path_into(remainder, &mut buf);
        }
        _ => {
            // Fallback for Matchit or other non-prefix static targets with URI.
            buf.put_slice(replacement_uri.as_bytes());
        }
    }

    if !args.is_empty() {
        buf.put_u8(b'?');
        buf.put_slice(args.as_bytes());
    }

    buf.freeze()
}

fn build_encoded_uri_with_args(uri: &str, args: &str) -> Bytes {
    let mut buf = BytesMut::with_capacity(uri.len() + args.len() + 2);
    encode_uri_path_into(uri, &mut buf);
    if !args.is_empty() {
        buf.put_u8(b'?');
        buf.put_slice(args.as_bytes());
    }
    buf.freeze()
}

fn parse_scheme(target: &str) -> Option<(ProxyScheme, &str)> {
    if let Some(rest) = target.strip_prefix("http://") {
        Some((ProxyScheme::Http, rest))
    } else if let Some(rest) = target.strip_prefix("https://") {
        Some((ProxyScheme::Https, rest))
    } else if let Some(rest) = target.strip_prefix("grpc://") {
        Some((ProxyScheme::Grpc, rest))
    } else if let Some(rest) = target.strip_prefix("grpcs://") {
        Some((ProxyScheme::Grpcs, rest))
    } else {
        None
    }
}

/// Splits `<authority>[/<uri>]`, handling Unix sockets (`unix:/path:/uri` or `unix:/path:`)
/// and IPv6 literals (`[::1]:8080/uri`).
fn split_authority_and_uri(after_scheme: &str) -> (&str, Option<&str>) {
    if let Some(rest) = after_scheme.strip_prefix("unix:") {
        // Nginx UDS syntax: `http://unix:/tmp/backend.socket:/uri` or `http://unix:/tmp/backend.socket`
        if let Some(colon_pos) = rest.find(':') {
            let auth_end = "unix:".len() + colon_pos;
            let auth = after_scheme.get(..auth_end).unwrap_or(after_scheme);
            let after_colon = after_scheme.get(auth_end + 1..).unwrap_or("");
            if after_colon.is_empty() {
                return (auth, None);
            }
            return (auth, Some(after_colon));
        }
        return (after_scheme, None);
    }

    // Standard host[:port][/uri] or [ipv6][:port][/uri]
    match after_scheme.find('/') {
        Some(slash_pos) => {
            let auth = after_scheme.get(..slash_pos).unwrap_or(after_scheme);
            let uri = after_scheme.get(slash_pos..);
            (auth, uri)
        }
        None => (after_scheme, None),
    }
}
