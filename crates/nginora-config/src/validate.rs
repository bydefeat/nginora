//! Cross-cutting semantic validation (`NGN-E0110`..`NGN-E0145`) and Nginx compatibility &
//! security linting (`NGN-W0205`..`NGN-W0215`).

use std::collections::{BTreeMap, BTreeSet};

use nginora_ast::SourceSpan;

use crate::lower::ValidationMeta;
use crate::units::{
    extract_listen_port, extract_var_references, is_loopback_listen_addr, parse_proxy_pass_target,
};
use crate::{AcmeChallenge, Diagnostic, DiagnosticCode, LocationModifier, NginoraConfig};

/// Runs all cross-cutting semantic validations and lint checks over a lowered [`NginoraConfig`].
pub(crate) fn validate_and_lint(
    config: &NginoraConfig,
    meta: &ValidationMeta,
    diagnostics: &mut Vec<Diagnostic>,
) {
    check_duplicate_default_servers(meta, diagnostics);
    check_proxy_pass_rules(meta, diagnostics);
    check_variable_cycles(config, meta, diagnostics);
    check_admin_api_security(config, meta, diagnostics);
    check_acme_requirements(config, meta, diagnostics);
    check_zone_references(config, meta, diagnostics);
    check_weak_tls_protocols(meta, diagnostics);
    check_shadowed_regex_locations(meta, diagnostics);
}

/// `NGN-E0110`: Duplicate `default_server` on two or more `server` blocks for the same `(ip, port)`.
fn check_duplicate_default_servers(meta: &ValidationMeta, diagnostics: &mut Vec<Diagnostic>) {
    let mut seen: BTreeMap<&str, SourceSpan> = BTreeMap::new();
    for (addr, span) in &meta.default_server_spans {
        if seen.contains_key(addr.as_str()) {
            diagnostics.push(Diagnostic::error(
                DiagnosticCode::E0110,
                format!("duplicate 'default_server' specified for listener '{addr}'"),
                Some(*span),
                Some(
                    "only one 'server' block may declare 'default_server' for a given IP:port"
                        .to_owned(),
                ),
            ));
        } else {
            seen.insert(addr.as_str(), *span);
        }
    }
}

/// `NGN-E0120`, `NGN-E0121`, `NGN-E0103`, and `NGN-W0205` on `proxy_pass` targets.
fn check_proxy_pass_rules(meta: &ValidationMeta, diagnostics: &mut Vec<Diagnostic>) {
    for loc in &meta.location_checks {
        let Some((target, span)) = &loc.proxy_pass else {
            continue;
        };

        let parsed = match parse_proxy_pass_target(target) {
            Ok(p) => p,
            Err(msg) => {
                diagnostics.push(Diagnostic::error(
                    DiagnosticCode::E0103,
                    msg,
                    Some(*span),
                    Some("use 'proxy_pass http://upstream_or_host[:port][/uri];'".to_owned()),
                ));
                continue;
            }
        };

        // Case 10: Regex location MUST NOT specify a static URI in `proxy_pass`
        if matches!(
            loc.modifier,
            LocationModifier::RegexCaseSensitive | LocationModifier::RegexCaseInsensitive
        ) && parsed.uri.is_some()
            && !parsed.has_variables
        {
            diagnostics.push(Diagnostic::error(
                DiagnosticCode::E0120,
                format!(
                    "'proxy_pass' cannot have a static URI component ('{}') inside regex location '{}'",
                    parsed.uri.unwrap_or_default(),
                    loc.pattern
                ),
                Some(*span),
                Some(
                    "omit the URI path ('proxy_pass http://upstream;') or use a variable expression ('proxy_pass http://upstream/$1;')"
                        .to_owned(),
                ),
            ));
            continue;
        }

        // Case 11: Named `@location` MUST NOT specify a static URI in `proxy_pass`
        if loc.modifier == LocationModifier::Named && parsed.uri.is_some() && !parsed.has_variables
        {
            diagnostics.push(Diagnostic::error(
                DiagnosticCode::E0121,
                format!(
                    "'proxy_pass' cannot have a URI component ('{}') inside named location '{}'",
                    parsed.uri.unwrap_or_default(),
                    loc.pattern
                ),
                Some(*span),
                Some(
                    "remove the URI suffix so the original URI is forwarded ('proxy_pass http://upstream;')"
                        .to_owned(),
                ),
            ));
            continue;
        }

        // Lint `NGN-W0205`: Trailing-slash mismatch on static prefix substitution
        if matches!(
            loc.modifier,
            LocationModifier::Prefix | LocationModifier::PreferentialPrefix
        ) && !parsed.has_variables
        {
            if let Some(uri) = parsed.uri {
                let loc_trailing = loc.pattern.ends_with('/');
                let uri_trailing = uri.ends_with('/');
                if loc.pattern != "/" && loc_trailing && !uri_trailing {
                    diagnostics.push(Diagnostic::warning(
                        DiagnosticCode::W0205,
                        format!(
                            "trailing-slash mismatch between 'location {}' and 'proxy_pass {target}' will concatenate paths without '/'",
                            loc.pattern
                        ),
                        Some(*span),
                        Some(format!(
                            "add a trailing slash to proxy_pass ('{target}/') or remove it from location"
                        )),
                    ));
                } else if !loc_trailing && uri_trailing && uri != "/" {
                    diagnostics.push(Diagnostic::warning(
                        DiagnosticCode::W0205,
                        format!(
                            "trailing-slash mismatch between 'location {}' and 'proxy_pass {target}' may produce double slashes '//'",
                            loc.pattern
                        ),
                        Some(*span),
                        Some(format!(
                            "add a trailing slash to 'location {}/' to match 'proxy_pass {target}'",
                            loc.pattern
                        )),
                    ));
                }
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum VisitState {
    Visiting,
    Visited,
}

/// `NGN-E0135`: Compile-time cycle detection across `map`, `geo`, and `split_clients` variables.
fn check_variable_cycles(
    config: &NginoraConfig,
    meta: &ValidationMeta,
    diagnostics: &mut Vec<Diagnostic>,
) {
    let mut graph: BTreeMap<String, (Vec<String>, Option<SourceSpan>)> = BTreeMap::new();

    for (idx, m) in config.http.maps.iter().enumerate() {
        let mut deps = extract_var_references(&m.source);
        if let Some(def_val) = &m.default_value {
            deps.extend(extract_var_references(def_val));
        }
        for (_, val) in &m.entries {
            deps.extend(extract_var_references(val));
        }
        let sp = meta.map_spans.get(idx).copied();
        let entry = graph
            .entry(m.target.clone())
            .or_insert_with(|| (Vec::new(), sp));
        entry.0.extend(deps);
    }

    for (idx, g) in config.http.geos.iter().enumerate() {
        let mut deps = Vec::new();
        if let Some(src) = &g.source {
            deps.extend(extract_var_references(src));
        }
        let sp = meta.geo_spans.get(idx).copied();
        let entry = graph
            .entry(g.target.clone())
            .or_insert_with(|| (Vec::new(), sp));
        entry.0.extend(deps);
    }

    for (idx, sc) in config.http.split_clients.iter().enumerate() {
        let deps = extract_var_references(&sc.key);
        let sp = meta.split_clients_spans.get(idx).copied();
        let entry = graph
            .entry(sc.target.clone())
            .or_insert_with(|| (Vec::new(), sp));
        entry.0.extend(deps);
    }

    let mut states: BTreeMap<String, VisitState> = BTreeMap::new();
    let mut stack: Vec<String> = Vec::new();
    let mut reported_cycles: BTreeSet<String> = BTreeSet::new();

    let vars: Vec<String> = graph.keys().cloned().collect();
    for var in &vars {
        if !states.contains_key(var) {
            dfs_cycle(
                var,
                &graph,
                &mut states,
                &mut stack,
                &mut reported_cycles,
                diagnostics,
            );
        }
    }
}

fn dfs_cycle(
    node: &str,
    graph: &BTreeMap<String, (Vec<String>, Option<SourceSpan>)>,
    states: &mut BTreeMap<String, VisitState>,
    stack: &mut Vec<String>,
    reported: &mut BTreeSet<String>,
    diagnostics: &mut Vec<Diagnostic>,
) {
    states.insert(node.to_owned(), VisitState::Visiting);
    stack.push(node.to_owned());

    if let Some((deps, span)) = graph.get(node) {
        for dep in deps {
            if !graph.contains_key(dep) {
                continue;
            }
            match states.get(dep) {
                Some(VisitState::Visiting) => {
                    let start_pos = stack.iter().position(|v| v == dep).unwrap_or(0);
                    let mut chain: Vec<String> = stack
                        .iter()
                        .skip(start_pos)
                        .map(|v| format!("${v}"))
                        .collect();
                    chain.push(format!("${dep}"));
                    let cycle_desc = chain.join(" -> ");
                    if reported.insert(cycle_desc.clone()) {
                        let cycle_span = graph.get(dep).and_then(|(_, sp)| *sp).or(*span);
                        diagnostics.push(Diagnostic::error(
                            DiagnosticCode::E0135,
                            format!(
                                "circular map/geo/split_clients variable dependency detected: {cycle_desc}"
                            ),
                            cycle_span,
                            Some("remove the recursive variable reference between lookup blocks".to_owned()),
                        ));
                    }
                }
                Some(VisitState::Visited) => {}
                None => {
                    dfs_cycle(dep, graph, states, stack, reported, diagnostics);
                }
            }
        }
    }

    let _ = stack.pop();
    states.insert(node.to_owned(), VisitState::Visited);
}

/// `NGN-E0140`: Reject plaintext non-loopback TCP `admin_api` listeners or unauthenticated remote TCP.
fn check_admin_api_security(
    config: &NginoraConfig,
    meta: &ValidationMeta,
    diagnostics: &mut Vec<Diagnostic>,
) {
    let Some(admin) = &config.admin_api else {
        return;
    };
    if admin.listen.starts_with("unix:") {
        return;
    }

    if admin.ssl && (admin.ssl_certificate.is_none() || admin.ssl_certificate_key.is_none()) {
        diagnostics.push(Diagnostic::error(
            DiagnosticCode::E0103,
            "admin_api with 'ssl' enabled requires both 'ssl_certificate' and 'ssl_certificate_key'",
            meta.admin_api_span,
            None,
        ));
    }

    if !is_loopback_listen_addr(&admin.listen) {
        if !admin.ssl {
            diagnostics.push(Diagnostic::error(
                DiagnosticCode::E0140,
                format!(
                    "plaintext non-loopback admin_api listener '{}' is forbidden",
                    admin.listen
                ),
                meta.admin_api_span,
                Some(
                    "bind admin_api to a Unix Domain Socket ('unix:/run/nginora/admin.sock'), loopback ('127.0.0.1'), or enable TLS ('ssl') with mTLS or bearer_token"
                        .to_owned(),
                ),
            ));
        } else if !admin.ssl_verify_client && admin.bearer_tokens.is_empty() {
            diagnostics.push(Diagnostic::error(
                DiagnosticCode::E0140,
                format!(
                    "non-loopback TLS admin_api listener '{}' requires mTLS ('ssl_verify_client on;') or at least one 'bearer_token'",
                    admin.listen
                ),
                meta.admin_api_span,
                Some("configure 'ssl_verify_client on;' + 'ssl_client_certificate' or add 'bearer_token'".to_owned()),
            ));
        }
    }
}

/// `NGN-E0145`: ACME `challenge http-01` requires at least one plaintext port-80 listener.
fn check_acme_requirements(
    config: &NginoraConfig,
    meta: &ValidationMeta,
    diagnostics: &mut Vec<Diagnostic>,
) {
    if config.acme.is_none() {
        for sp in &meta.server_acme_spans {
            diagnostics.push(Diagnostic::error(
                DiagnosticCode::E0103,
                "'acme on;' enabled in server block without a top-level 'acme {}' configuration block",
                Some(*sp),
                Some("define an 'acme { email ...; challenge ...; }' block in main context".to_owned()),
            ));
        }
        return;
    }

    let Some(acme) = &config.acme else {
        return;
    };

    if acme.challenge == AcmeChallenge::Http01
        && (!config.http.servers.is_empty() || !meta.server_acme_spans.is_empty())
    {
        let has_plaintext_http01_listener = config.http.servers.iter().any(|srv| {
            srv.listens.iter().any(|l| {
                !l.ssl
                    && (extract_listen_port(&l.addr) == Some(80)
                        || is_loopback_listen_addr(&l.addr))
            })
        });

        if !has_plaintext_http01_listener {
            diagnostics.push(Diagnostic::error(
                DiagnosticCode::E0145,
                "ACME 'challenge http-01' is configured without any plaintext port-80 (or loopback) 'listen' directive",
                meta.acme_span,
                Some(
                    "add a 'server { listen 80; ... }' block or switch ACME challenge to 'tls-alpn-01' or 'dns-01'"
                        .to_owned(),
                ),
            ));
        }
    }
}

/// Verifies every `limit_req`, `limit_conn`, and `proxy_cache` references a declared zone.
fn check_zone_references(
    config: &NginoraConfig,
    meta: &ValidationMeta,
    diagnostics: &mut Vec<Diagnostic>,
) {
    for (zone, span) in &meta.limit_req_refs {
        if !config.http.limit_req_zones.contains_key(zone) {
            diagnostics.push(Diagnostic::error(
                DiagnosticCode::E0103,
                format!("limit_req references undeclared limit_req_zone '{zone}'"),
                Some(*span),
                Some(format!(
                    "declare 'limit_req_zone $binary_remote_addr zone={zone}:10m rate=10r/s;' in http"
                )),
            ));
        }
    }

    for (zone, span) in &meta.limit_conn_refs {
        if !config.http.limit_conn_zones.contains_key(zone) {
            diagnostics.push(Diagnostic::error(
                DiagnosticCode::E0103,
                format!("limit_conn references undeclared limit_conn_zone '{zone}'"),
                Some(*span),
                Some(format!(
                    "declare 'limit_conn_zone $binary_remote_addr zone={zone}:10m;' in http"
                )),
            ));
        }
    }

    for (zone, span) in &meta.proxy_cache_refs {
        if !config.http.cache_zones.contains_key(zone) {
            diagnostics.push(Diagnostic::error(
                DiagnosticCode::E0103,
                format!("proxy_cache references undeclared cache_zone '{zone}'"),
                Some(*span),
                Some(format!(
                    "declare 'cache_zone {zone} {{ memory_size 64m; }}' or 'proxy_cache_path ... keys_zone={zone}:10m;' in http"
                )),
            ));
        }
    }
}

/// `NGN-W0210`: Warn when `ssl_protocols` includes deprecated TLS < 1.2.
fn check_weak_tls_protocols(meta: &ValidationMeta, diagnostics: &mut Vec<Diagnostic>) {
    for (proto, span) in &meta.ssl_protocol_tokens {
        if matches!(proto.as_str(), "SSLv2" | "SSLv3" | "TLSv1" | "TLSv1.1") {
            diagnostics.push(Diagnostic::warning(
                DiagnosticCode::W0210,
                format!("ssl_protocols includes deprecated protocol '{proto}' (TLS < 1.2)"),
                Some(*span),
                Some("restrict ssl_protocols to 'TLSv1.2 TLSv1.3'".to_owned()),
            ));
        }
    }
}

/// `NGN-W0215`: Detect duplicate unreachable regex locations or regex locations shadowed by `^~`.
fn check_shadowed_regex_locations(meta: &ValidationMeta, diagnostics: &mut Vec<Diagnostic>) {
    for group in &meta.sibling_location_groups {
        let pref_prefixes: Vec<&str> = group
            .iter()
            .filter(|(m, _, _)| *m == LocationModifier::PreferentialPrefix)
            .map(|(_, pat, _)| pat.as_str())
            .collect();

        let mut seen_regexes: BTreeSet<(bool, &str)> = BTreeSet::new();

        for (modifier, pattern, span) in group {
            let is_regex = matches!(
                modifier,
                LocationModifier::RegexCaseSensitive | LocationModifier::RegexCaseInsensitive
            );
            if !is_regex {
                continue;
            }
            let ci = *modifier == LocationModifier::RegexCaseInsensitive;
            if !seen_regexes.insert((ci, pattern.as_str())) {
                diagnostics.push(Diagnostic::warning(
                    DiagnosticCode::W0215,
                    format!(
                        "unreachable duplicate regex location '{pattern}': an identical earlier regex location always matches first"
                    ),
                    Some(*span),
                    Some("remove or reorder the duplicate regex location".to_owned()),
                ));
                continue;
            }

            // Check if anchored literal prefix `^/foo/...` is completely shadowed by `location ^~ /foo/`
            if !ci {
                if let Some(anchored_lit) = extract_anchored_literal_prefix(pattern) {
                    if let Some(shadowing) = pref_prefixes
                        .iter()
                        .find(|&&pref| anchored_lit.starts_with(pref))
                    {
                        diagnostics.push(Diagnostic::warning(
                            DiagnosticCode::W0215,
                            format!(
                                "regex location '{pattern}' is shadowed by preferential prefix 'location ^~ {shadowing}'"
                            ),
                            Some(*span),
                            Some(
                                "'^~' stops location matching before regex evaluation; use a regular prefix or move the route under '^~'"
                                    .to_owned(),
                            ),
                        ));
                    }
                }
            }
        }
    }
}

/// Extracts a guaranteed literal URI prefix from an anchored regex like `^/static/.*` -> `Some("/static/")`.
#[must_use]
fn extract_anchored_literal_prefix(regex_pat: &str) -> Option<String> {
    let rest = regex_pat.strip_prefix('^')?;
    if !rest.starts_with('/') {
        return None;
    }
    let mut out = String::new();
    let mut chars = rest.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            let escaped = chars.next()?;
            if matches!(escaped, '.' | '/' | '-' | '_') {
                out.push(escaped);
                continue;
            }
            break;
        }
        if matches!(
            ch,
            '.' | '*' | '+' | '?' | '(' | ')' | '[' | ']' | '{' | '}' | '|' | '$'
        ) {
            // Note: if the IMMEDIATELY preceding char is quantified by `?` or `*`, pop it!
            if matches!(ch, '?' | '*') {
                let _ = out.pop();
            }
            break;
        }
        out.push(ch);
    }
    if out.len() > 1 { Some(out) } else { None }
}
