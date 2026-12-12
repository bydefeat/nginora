//! Comprehensive unit, conformance, and property tests for `nginora-router`.

use bytes::BytesMut;
use nginora_config::{
    GeoConfig, HeaderDirective, HttpConfig, IfBlockConfig, IfCondition, ListenConfig,
    LocationConfig, LocationModifier, MapConfig, ReturnDirective, RewriteFlag, RewriteRule,
    ServerConfig, SplitClientsConfig, WafMode,
};
use nginora_router::{
    HeaderTemplate, HostMatchTier, HttpRouter, LazyVarBag, LocationId, LocationMatchTier,
    LocationRouter, ProxyPassRewriter, ProxyScheme, RequestVarContext, RouterError, ServerId,
    TemplateString, UriNormalizeError, VarEngine, VarTables, VirtualHostEntry, VirtualHostRouter,
    compile_header_templates, normalize_host, normalize_path, normalize_request_uri,
    resolve_inherited_headers,
};
use proptest::prelude::*;

type TestResult = Result<(), Box<dyn std::error::Error>>;

// ============================================================================
// 1. 5-Tier `server_name` VirtualHostRouter Tests
// ============================================================================

#[test]
fn vhost_five_tier_precedence_and_normalization() -> TestResult {
    let s0_names = vec!["_".to_owned()];
    let s1_names = vec!["api.example.com".to_owned()];
    let s2_names = vec!["*.example.com".to_owned()];
    let s3_names = vec!["*.api.example.com".to_owned()];
    let s4_names = vec!["www.example.*".to_owned()];
    let s5_names = vec!["www.*".to_owned()];
    let s6_names = vec![r"~^(?<tenant>[a-z0-9-]+)\.saas\.org$".to_owned()];
    let s7_names = vec![r"~^.*\.saas\.org$".to_owned()];
    let s8_names = vec![".dotshorthand.io".to_owned()];

    let entries = vec![
        VirtualHostEntry {
            server_id: ServerId(0),
            server_names: &s0_names,
            default_server: true,
        },
        VirtualHostEntry {
            server_id: ServerId(1),
            server_names: &s1_names,
            default_server: false,
        },
        VirtualHostEntry {
            server_id: ServerId(2),
            server_names: &s2_names,
            default_server: false,
        },
        VirtualHostEntry {
            server_id: ServerId(3),
            server_names: &s3_names,
            default_server: false,
        },
        VirtualHostEntry {
            server_id: ServerId(4),
            server_names: &s4_names,
            default_server: false,
        },
        VirtualHostEntry {
            server_id: ServerId(5),
            server_names: &s5_names,
            default_server: false,
        },
        VirtualHostEntry {
            server_id: ServerId(6),
            server_names: &s6_names,
            default_server: false,
        },
        VirtualHostEntry {
            server_id: ServerId(7),
            server_names: &s7_names,
            default_server: false,
        },
        VirtualHostEntry {
            server_id: ServerId(8),
            server_names: &s8_names,
            default_server: false,
        },
    ];

    let router = VirtualHostRouter::compile(&entries)?;

    // Tier 1: Exact match beats leading wildcard (case-insensitive, port & trailing dot stripped)
    let m1 = router.match_host("API.Example.COM:443");
    assert_eq!(m1.server_id, ServerId(1));
    assert_eq!(m1.tier, HostMatchTier::Exact);

    let m1_dot = router.match_host("api.example.com.");
    assert_eq!(m1_dot.server_id, ServerId(1));
    assert_eq!(m1_dot.tier, HostMatchTier::Exact);

    // Tier 2: Longest leading wildcard (`*.api.example.com` beats `*.example.com`, multi-level)
    let m2_long = router.match_host("v1.v2.api.example.com");
    assert_eq!(m2_long.server_id, ServerId(3));
    assert_eq!(m2_long.tier, HostMatchTier::LeadingWildcard);

    let m2_short = router.match_host("a.b.example.com");
    assert_eq!(m2_short.server_id, ServerId(2));
    assert_eq!(m2_short.tier, HostMatchTier::LeadingWildcard);

    // Leading wildcard `*.example.com` MUST NOT match bare `example.com`
    let m2_bare = router.match_host("example.com");
    assert_eq!(m2_bare.server_id, ServerId(0));
    assert_eq!(m2_bare.tier, HostMatchTier::DefaultServer);

    // Leading wildcard beats trailing wildcard (Tier 2 > Tier 3)
    let m2_vs_3 = router.match_host("www.example.com");
    assert_eq!(m2_vs_3.server_id, ServerId(2));
    assert_eq!(m2_vs_3.tier, HostMatchTier::LeadingWildcard);

    // `.dotshorthand.io` matches BOTH exact (Tier 1) and subdomains (Tier 2)
    let m_dot_exact = router.match_host("dotshorthand.io");
    assert_eq!(m_dot_exact.server_id, ServerId(8));
    assert_eq!(m_dot_exact.tier, HostMatchTier::Exact);

    let m_dot_sub = router.match_host("x.y.dotshorthand.io");
    assert_eq!(m_dot_sub.server_id, ServerId(8));
    assert_eq!(m_dot_sub.tier, HostMatchTier::LeadingWildcard);

    // Tier 3: Longest trailing wildcard (`www.example.*` beats `www.*`)
    let m3_long = router.match_host("www.example.co.uk");
    assert_eq!(m3_long.server_id, ServerId(4));
    assert_eq!(m3_long.tier, HostMatchTier::TrailingWildcard);

    let m3_short = router.match_host("www.other.net");
    assert_eq!(m3_short.server_id, ServerId(5));
    assert_eq!(m3_short.tier, HostMatchTier::TrailingWildcard);

    // Tier 4: Regex in strict declaration order + named capture extraction
    let m4 = router.match_host("acme-corp.saas.org:8443");
    assert_eq!(m4.server_id, ServerId(6));
    assert_eq!(m4.tier, HostMatchTier::Regex);
    assert_eq!(m4.captures.first().map(Box::as_ref), Some("acme-corp"));
    assert_eq!(
        m4.named_captures
            .first()
            .map(|(k, v)| (k.as_ref(), v.as_ref())),
        Some(("tenant", "acme-corp"))
    );

    // Multi-level subdomain falls through first regex to second regex in order
    let m4_second = router.match_host("a.b.saas.org");
    assert_eq!(m4_second.server_id, ServerId(7));
    assert_eq!(m4_second.tier, HostMatchTier::Regex);

    // Tier 5: Default server fallback + fast path
    let m5 = router.match_host_fast("unknown.invalid");
    assert_eq!(m5.server_id, ServerId(0));
    assert_eq!(m5.tier, HostMatchTier::DefaultServer);

    // IPv6 host normalization
    assert_eq!(normalize_host("[::1]:8080"), "[::1]");
    assert_eq!(normalize_host("Example.ORG:80"), "example.org");
    Ok(())
}

#[test]
fn vhost_rejects_duplicate_default_server() {
    let names = vec!["a.example.com".to_owned()];
    let entries = vec![
        VirtualHostEntry {
            server_id: ServerId(0),
            server_names: &names,
            default_server: true,
        },
        VirtualHostEntry {
            server_id: ServerId(1),
            server_names: &names,
            default_server: true,
        },
    ];
    let err = VirtualHostRouter::compile(&entries);
    assert_eq!(err.err(), Some(RouterError::DuplicateDefaultServer));
}

// ============================================================================
// 2. 5-Tier Hybrid `location` Router + `matchit` + Nested + `@named`
// ============================================================================

fn loc(modifier: LocationModifier, pattern: &str) -> LocationConfig {
    LocationConfig {
        modifier,
        pattern: pattern.to_owned(),
        ..LocationConfig::default()
    }
}

#[test]
fn location_five_tier_precedence_matchit_nested_and_named() -> TestResult {
    let mut nested_parent = loc(LocationModifier::Prefix, "/admin/");
    nested_parent.nested_locations = vec![
        loc(LocationModifier::Exact, "/admin/ping"),
        loc(
            LocationModifier::RegexCaseSensitive,
            r"^/admin/users/(\d+)$",
        ),
    ];

    let locations = vec![
        loc(LocationModifier::Prefix, "/"),                           // 0
        loc(LocationModifier::Exact, "/health"),                      // 1
        loc(LocationModifier::Prefix, "/api/"),                       // 2
        loc(LocationModifier::PreferentialPrefix, "/static/"),        // 3
        loc(LocationModifier::RegexCaseInsensitive, r"\.(png|jpg)$"), // 4
        loc(LocationModifier::RegexCaseSensitive, r"^/api/v(\d+)/(.+)$"), // 5
        loc(
            LocationModifier::Matchit,
            "/v1/tenants/{tenant_id}/items/{*rest}",
        ), // 6
        loc(LocationModifier::Named, "@fallback"),                    // 7
        nested_parent,                                                // 8 (children 9, 10)
    ];

    let router = LocationRouter::compile(&locations)?;

    // Step 1: Exact `=` beats everything
    let m_exact = router
        .match_location("/health")
        .ok_or("expected exact match")?;
    assert_eq!(m_exact.location_id, LocationId(1));
    assert_eq!(m_exact.tier, LocationMatchTier::Exact);

    // Step 3: Preferential prefix `^~` skips regexes (even `.png`!)
    let m_pref = router
        .match_location("/static/logo.png")
        .ok_or("expected ^~ match")?;
    assert_eq!(m_pref.location_id, LocationId(3));
    assert_eq!(m_pref.tier, LocationMatchTier::PreferentialPrefix);

    // Step 3.5: Parameterized `~matchit` route extracts `$route_param_*`
    let m_matchit = router
        .match_location("/v1/tenants/t42/items/books/rust")
        .ok_or("expected matchit match")?;
    assert_eq!(m_matchit.location_id, LocationId(6));
    assert_eq!(m_matchit.tier, LocationMatchTier::Matchit);
    assert!(
        m_matchit
            .route_params
            .iter()
            .any(|(k, v)| k.as_ref() == "tenant_id" && v.as_ref() == "t42")
    );
    assert!(
        m_matchit
            .route_params
            .iter()
            .any(|(k, v)| k.as_ref() == "rest" && v.as_ref() == "books/rust")
    );

    // Step 4: Declaration-ordered `~*` (4) beats later `~` (5) when both match!
    let m_regex_first = router
        .match_location("/api/v2/photo.PNG")
        .ok_or("expected case-insensitive regex match")?;
    assert_eq!(m_regex_first.location_id, LocationId(4));
    assert_eq!(m_regex_first.tier, LocationMatchTier::Regex);
    assert_eq!(m_regex_first.captures.first().map(Box::as_ref), Some("PNG"));

    // Step 4: Second regex matches non-image `/api/v2/orders` and extracts `$1`, `$2`
    let m_regex_second = router
        .match_location("/api/v2/orders")
        .ok_or("expected regex 5 match")?;
    assert_eq!(m_regex_second.location_id, LocationId(5));
    assert_eq!(m_regex_second.tier, LocationMatchTier::Regex);
    assert_eq!(m_regex_second.captures.first().map(Box::as_ref), Some("2"));
    assert_eq!(
        m_regex_second.captures.get(1).map(Box::as_ref),
        Some("orders")
    );

    // Step 5: Longest prefix fallback (`/api/` beats `/`)
    let m_prefix = router
        .match_location("/api/status")
        .ok_or("expected /api/ prefix")?;
    assert_eq!(m_prefix.location_id, LocationId(2));
    assert_eq!(m_prefix.tier, LocationMatchTier::Prefix);

    // Nested location recursion inside `/admin/`
    let m_nested_exact = router
        .match_location("/admin/ping")
        .ok_or("expected nested exact")?;
    assert_eq!(m_nested_exact.location_id, LocationId(9));
    assert_eq!(m_nested_exact.tier, LocationMatchTier::Exact);

    let m_nested_re = router
        .match_location("/admin/users/99")
        .ok_or("expected nested regex")?;
    assert_eq!(m_nested_re.location_id, LocationId(10));
    assert_eq!(m_nested_re.captures.first().map(Box::as_ref), Some("99"));

    // Unmatched child inside `/admin/` falls back to parent `/admin/`
    let m_nested_parent = router
        .match_location("/admin/dashboard")
        .ok_or("expected parent /admin/")?;
    assert_eq!(m_nested_parent.location_id, LocationId(8));
    assert_eq!(m_nested_parent.tier, LocationMatchTier::Prefix);

    // `@named` location lookup
    let m_named = router
        .match_named("@fallback")
        .ok_or("expected @fallback")?;
    assert_eq!(m_named.location_id, LocationId(7));
    assert_eq!(m_named.tier, LocationMatchTier::Named);

    Ok(())
}

// ============================================================================
// 3. ALL 16 Normative `proxy_pass` URI Rewriting Cases
// ============================================================================

fn run_proxy_pass_case(
    modifier: LocationModifier,
    loc_pattern: &str,
    proxy_pass: &str,
    raw_request_uri: &str,
    extra_vars: &[(&str, &str)],
    captures: &[&str],
    uri_rewritten_by_break: Option<&str>,
) -> Result<(String, String, bool), RouterError> {
    let compiled = ProxyPassRewriter::compile(proxy_pass, modifier, loc_pattern)?;
    let normalized = normalize_request_uri(raw_request_uri, true)?;
    let tables = VarTables::default();
    let ctx = RequestVarContext {
        method: "GET",
        scheme: "http",
        host: "example.com",
        http_host: "example.com",
        uri: &normalized.uri,
        request_uri: raw_request_uri,
        args: &normalized.args,
        server_protocol: "HTTP/1.1",
        ..RequestVarContext::default()
    };
    let mut bag = LazyVarBag::new();
    for (k, v) in extra_vars {
        bag.set_var(k, *v);
    }
    if !captures.is_empty() {
        bag.set_captures(captures.iter().map(|s| (*s).into()).collect());
    }
    let was_break = if let Some(new_uri) = uri_rewritten_by_break {
        bag.set_uri(new_uri.to_owned());
        true
    } else {
        false
    };
    let mut engine = VarEngine::new(&tables, &ctx, &mut bag);
    let resolved = ProxyPassRewriter::rewrite(&compiled, raw_request_uri, &mut engine, was_break);
    let uri_str = String::from_utf8_lossy(&resolved.upstream_uri).into_owned();
    Ok((resolved.authority, uri_str, resolved.is_dynamic_host))
}

#[test]
fn proxy_pass_all_16_normative_cases() -> TestResult {
    // Case 1: `location /api/` + `proxy_pass http://up;` + `GET /api/v1/users?a=1` -> `/api/v1/users?a=1`
    let (auth, uri, dyn_host) = run_proxy_pass_case(
        LocationModifier::Prefix,
        "/api/",
        "http://up",
        "/api/v1/users?a=1",
        &[],
        &[],
        None,
    )?;
    assert_eq!(
        (auth.as_str(), uri.as_str(), dyn_host),
        ("up", "/api/v1/users?a=1", false)
    );

    // Case 2: `location /api/` + `proxy_pass http://up/;` + `GET /api/v1/users?a=1` -> `/v1/users?a=1`
    let (_, uri, _) = run_proxy_pass_case(
        LocationModifier::Prefix,
        "/api/",
        "http://up/",
        "/api/v1/users?a=1",
        &[],
        &[],
        None,
    )?;
    assert_eq!(uri, "/v1/users?a=1");

    // Case 3: `location /api/` + `proxy_pass http://up/v2/;` + `GET /api/users` -> `/v2/users`
    let (_, uri, _) = run_proxy_pass_case(
        LocationModifier::Prefix,
        "/api/",
        "http://up/v2/",
        "/api/users",
        &[],
        &[],
        None,
    )?;
    assert_eq!(uri, "/v2/users");

    // Case 4: `location /api` + `proxy_pass http://up/v2/;` + `GET /api/users` -> `/v2//users`
    let (_, uri, _) = run_proxy_pass_case(
        LocationModifier::Prefix,
        "/api",
        "http://up/v2/",
        "/api/users",
        &[],
        &[],
        None,
    )?;
    assert_eq!(uri, "/v2//users");

    // Case 5: `location /api/` + `proxy_pass http://up/v2;` + `GET /api/users` -> `/v2users`
    let (_, uri, _) = run_proxy_pass_case(
        LocationModifier::Prefix,
        "/api/",
        "http://up/v2",
        "/api/users",
        &[],
        &[],
        None,
    )?;
    assert_eq!(uri, "/v2users");

    // Case 6: `location = /health` + `proxy_pass http://up/status;` + `GET /health` -> `/status`
    let (_, uri, _) = run_proxy_pass_case(
        LocationModifier::Exact,
        "/health",
        "http://up/status",
        "/health",
        &[],
        &[],
        None,
    )?;
    assert_eq!(uri, "/status");

    // Case 7: `location /api/` + `proxy_pass http://up;` + `GET /api/a%2Fb/c` -> `/api/a%2Fb/c` (raw preserved!)
    let (_, uri, _) = run_proxy_pass_case(
        LocationModifier::Prefix,
        "/api/",
        "http://up",
        "/api/a%2Fb/c",
        &[],
        &[],
        None,
    )?;
    assert_eq!(uri, "/api/a%2Fb/c");

    // Case 8: `location /api/` + `proxy_pass http://up/;` + `GET /api/a%2Fb/c` -> `/a/b/c` (decoded!)
    let (_, uri, _) = run_proxy_pass_case(
        LocationModifier::Prefix,
        "/api/",
        "http://up/",
        "/api/a%2Fb/c",
        &[],
        &[],
        None,
    )?;
    assert_eq!(uri, "/a/b/c");

    // Case 9: `location ~ ^/api/(.*)$` + `proxy_pass http://up;` + `GET /api/foo` -> `/api/foo`
    let (_, uri, _) = run_proxy_pass_case(
        LocationModifier::RegexCaseSensitive,
        r"^/api/(.*)$",
        "http://up",
        "/api/foo",
        &[],
        &["foo"],
        None,
    )?;
    assert_eq!(uri, "/api/foo");

    // Case 10: `location ~ ^/api/(.*)$` + `proxy_pass http://up/bar;` -> Compile Error (NGN-E0120)
    let err10 = ProxyPassRewriter::compile(
        "http://up/bar",
        LocationModifier::RegexCaseSensitive,
        r"^/api/(.*)$",
    );
    assert!(matches!(
        err10,
        Err(RouterError::ProxyPassUriInRegexLocation { .. })
    ));

    // Case 11: `location @fallback` + `proxy_pass http://up/bar;` -> Compile Error (NGN-E0121)
    let err11 = ProxyPassRewriter::compile("http://up/bar", LocationModifier::Named, "@fallback");
    assert!(matches!(
        err11,
        Err(RouterError::ProxyPassUriInNamedLocation { .. })
    ));

    // Case 12: `location /api/` with `rewrite ^/api/(.*) /$1 break;` + `proxy_pass http://up/ignored/;`
    // + `GET /api/foo` -> `/foo`
    let (_, uri, _) = run_proxy_pass_case(
        LocationModifier::Prefix,
        "/api/",
        "http://up/ignored/",
        "/api/foo",
        &[],
        &[],
        Some("/foo"),
    )?;
    assert_eq!(uri, "/foo");

    // Case 13: `location /api/` + `proxy_pass http://$backend;` + `GET /api/v1/users?a=1` -> `/api/v1/users?a=1`
    let (auth, uri, dyn_host) = run_proxy_pass_case(
        LocationModifier::Prefix,
        "/api/",
        "http://$backend",
        "/api/v1/users?a=1",
        &[("backend", "pool_a")],
        &[],
        None,
    )?;
    assert_eq!(
        (auth.as_str(), uri.as_str(), dyn_host),
        ("pool_a", "/api/v1/users?a=1", true)
    );

    // Case 14: `location /api/` + `proxy_pass http://$backend/fixed;` + `GET /api/v1/users?a=1` -> `/fixed`
    let (auth, uri, dyn_host) = run_proxy_pass_case(
        LocationModifier::Prefix,
        "/api/",
        "http://$backend/fixed",
        "/api/v1/users?a=1",
        &[("backend", "pool_a")],
        &[],
        None,
    )?;
    assert_eq!(
        (auth.as_str(), uri.as_str(), dyn_host),
        ("pool_a", "/fixed", true)
    );

    // Case 15: `location ~ ^/v1/(.*)$` + `proxy_pass http://$backend/$1$is_args$args;` + `GET /v1/orders?id=9` -> `/orders?id=9`
    let (auth, uri, dyn_host) = run_proxy_pass_case(
        LocationModifier::RegexCaseSensitive,
        r"^/v1/(.*)$",
        "http://$backend/$1$is_args$args",
        "/v1/orders?id=9",
        &[("backend", "orders_svc")],
        &["orders"],
        None,
    )?;
    assert_eq!(
        (auth.as_str(), uri.as_str(), dyn_host),
        ("orders_svc", "/orders?id=9", true)
    );

    // Case 16: `location /dyn/` + `proxy_pass http://$host_var;` + `GET /dyn/ping` -> dynamic host flagged
    let (auth, uri, dyn_host) = run_proxy_pass_case(
        LocationModifier::Prefix,
        "/dyn/",
        "http://$host_var",
        "/dyn/ping",
        &[("host_var", "10.20.30.40:9000")],
        &[],
        None,
    )?;
    assert_eq!(
        (auth.as_str(), uri.as_str(), dyn_host),
        ("10.20.30.40:9000", "/dyn/ping", true)
    );

    // Bonus: gRPC scheme parsing
    let grpc = ProxyPassRewriter::compile("grpcs://grpc_cluster", LocationModifier::Prefix, "/")?;
    match grpc {
        nginora_router::CompiledProxyPass::Static { scheme, .. } => {
            assert_eq!(scheme, ProxyScheme::Grpcs);
            assert!(scheme.is_tls());
        }
        nginora_router::CompiledProxyPass::Dynamic { .. } => {
            return Err("expected static grpc_pass".into());
        }
    }

    Ok(())
}

// ============================================================================
// 4. `HeaderTemplate::Static` vs `Dynamic` + `add_header` Inheritance
// ============================================================================

#[test]
fn header_template_static_vs_dynamic_and_inheritance() -> TestResult {
    let parent = vec![
        HeaderDirective {
            name: "X-Content-Type-Options".to_owned(),
            value: "nosniff".to_owned(),
            always: true,
            inherit: false,
        },
        HeaderDirective {
            name: "X-Frame-Options".to_owned(),
            value: "DENY".to_owned(),
            always: true,
            inherit: false,
        },
    ];

    // Standard Nginx child without `inherit` replaces parent completely.
    let child_replace = vec![HeaderDirective {
        name: "X-Cache-Status".to_owned(),
        value: "$upstream_cache_status".to_owned(),
        always: true,
        inherit: false,
    }];
    let eff_replace = resolve_inherited_headers(&parent, &child_replace);
    assert_eq!(eff_replace.len(), 1);

    // Nginora `inherit` merges parent + child.
    let child_inherit = vec![HeaderDirective {
        name: "X-Cache-Status".to_owned(),
        value: "$upstream_cache_status".to_owned(),
        always: true,
        inherit: true,
    }];
    let eff_inherit = resolve_inherited_headers(&parent, &child_inherit);
    assert_eq!(eff_inherit.len(), 3);

    let compiled = compile_header_templates(&eff_inherit)?;
    let static_hdr = compiled.first().ok_or("missing hdr 0")?;
    let dynamic_hdr = compiled.get(2).ok_or("missing hdr 2")?;

    assert!(static_hdr.is_static());
    assert!(matches!(static_hdr, HeaderTemplate::Static { .. }));
    assert!(!dynamic_hdr.is_static());
    assert!(matches!(dynamic_hdr, HeaderTemplate::Dynamic { .. }));

    let tables = VarTables::default();
    let ctx = RequestVarContext {
        upstream_cache_status: "HIT",
        ..RequestVarContext::default()
    };
    let mut bag = LazyVarBag::new();
    let mut engine = VarEngine::new(&tables, &ctx, &mut bag);
    let mut scratch = BytesMut::with_capacity(64);

    let v_static = static_hdr
        .resolve_value(&mut scratch, |var, out| engine.resolve_into(var, out))
        .ok_or("expected static header value")?;
    assert_eq!(v_static.to_str()?, "nosniff");

    let v_dyn = dynamic_hdr
        .resolve_value(&mut scratch, |var, out| engine.resolve_into(var, out))
        .ok_or("expected dynamic header value")?;
    assert_eq!(v_dyn.to_str()?, "HIT");

    Ok(())
}

// ============================================================================
// 5. Lazy Memoized `VarEngine`: Built-ins, `map`, `geo`, `split_clients`
// ============================================================================

#[test]
fn var_engine_lazy_memoized_map_geo_split_clients_and_builtins() -> TestResult {
    let maps = vec![
        MapConfig {
            source: "$http_upgrade".to_owned(),
            target: "connection_upgrade".to_owned(),
            default_value: Some("upgrade".to_owned()),
            hostnames: false,
            entries: vec![("".to_owned(), "close".to_owned())],
        },
        MapConfig {
            source: "$host".to_owned(),
            target: "env_tier".to_owned(),
            default_value: Some("prod".to_owned()),
            hostnames: true,
            entries: vec![
                ("*.staging.example.com".to_owned(), "staging".to_owned()),
                ("~^dev-([a-z]+)\\.".to_owned(), "dev-$1".to_owned()),
            ],
        },
    ];

    let geos = vec![GeoConfig {
        source: None,
        target: "net_zone".to_owned(),
        default_value: Some("public".to_owned()),
        entries: vec![
            ("10.0.0.0/8".to_owned(), "corp".to_owned()),
            ("10.1.2.0/24".to_owned(), "corp-admin".to_owned()),
            ("2001:db8::/32".to_owned(), "v6-lab".to_owned()),
        ],
    }];

    let splits = vec![SplitClientsConfig {
        key: "${remote_addr}AAA".to_owned(),
        target: "canary_bucket".to_owned(),
        buckets: vec![
            (Some(20.0), "canary".to_owned()),
            (None, "stable".to_owned()),
        ],
    }];

    let tables = VarTables::compile(&maps, &geos, &splits)?;
    let req_headers = vec![
        ("upgrade".to_owned(), "websocket".to_owned()),
        ("x-custom-id".to_owned(), "req-77".to_owned()),
        ("x-forwarded-for".to_owned(), "203.0.113.5".to_owned()),
        ("cookie".to_owned(), "theme=dark; session=abc123".to_owned()),
    ];
    let ctx = RequestVarContext {
        method: "GET",
        scheme: "https",
        host: "dev-alpha.example.com",
        http_host: "dev-alpha.example.com:443",
        uri: "/v1/items",
        request_uri: "/v1/items?page=3&sort=desc",
        args: "page=3&sort=desc",
        server_protocol: "HTTP/2.0",
        remote_addr: "10.1.2.55",
        request_headers: &req_headers,
        ..RequestVarContext::default()
    };

    let mut bag = LazyVarBag::new();
    let mut engine = VarEngine::new(&tables, &ctx, &mut bag);

    // Unused lazy tables MUST NOT be evaluated eagerly!
    assert_eq!(engine.bag().lazy_eval_count(), 0);

    // Built-ins & dynamic lookups
    assert_eq!(engine.get("$request_uri"), "/v1/items?page=3&sort=desc");
    assert_eq!(engine.get("$uri"), "/v1/items");
    assert_eq!(engine.get("$args"), "page=3&sort=desc");
    assert_eq!(engine.get("$is_args"), "?");
    assert_eq!(engine.get("$host"), "dev-alpha.example.com");
    assert_eq!(engine.get("$arg_page"), "3");
    assert_eq!(engine.get("$arg_sort"), "desc");
    assert_eq!(engine.get("$http_x_custom_id"), "req-77");
    assert_eq!(engine.get("$cookie_session"), "abc123");
    assert_eq!(
        engine.get("$proxy_add_x_forwarded_for"),
        "203.0.113.5, 10.1.2.55"
    );
    assert_eq!(engine.bag().lazy_eval_count(), 0);

    // First read of `map $connection_upgrade` evaluates lazily ONCE and memoizes.
    assert_eq!(engine.get("$connection_upgrade"), "upgrade");
    assert_eq!(engine.bag().lazy_eval_count(), 1);
    assert_eq!(engine.get("$connection_upgrade"), "upgrade");
    assert_eq!(engine.bag().lazy_eval_count(), 1);

    // Regex map with capture `$1`
    assert_eq!(engine.get("$env_tier"), "dev-alpha");
    assert_eq!(engine.bag().lazy_eval_count(), 2);

    // `geo` longest-prefix CIDR match (`10.1.2.0/24` beats `10.0.0.0/8`)
    assert_eq!(engine.get("$net_zone"), "corp-admin");
    assert_eq!(engine.bag().lazy_eval_count(), 3);
    assert_eq!(engine.get("$net_zone"), "corp-admin");
    assert_eq!(engine.bag().lazy_eval_count(), 3);

    // `split_clients` deterministic bucketing
    let bucket1 = engine.get("$canary_bucket");
    assert!(bucket1 == "canary" || bucket1 == "stable");
    assert_eq!(engine.bag().lazy_eval_count(), 4);
    assert_eq!(engine.get("$canary_bucket"), bucket1);
    assert_eq!(engine.bag().lazy_eval_count(), 4);

    // Verify statistical distribution of `split_clients` across 1,000 keys (~20% canary)
    let mut canary_count = 0usize;
    for i in 0..1000u32 {
        let ip = format!("192.0.2.{}", i % 256);
        let key_ip = format!("{ip}-{i}");
        let c = RequestVarContext {
            remote_addr: &key_ip,
            ..RequestVarContext::default()
        };
        let mut b = LazyVarBag::new();
        let mut e = VarEngine::new(&tables, &c, &mut b);
        if e.get("$canary_bucket") == "canary" {
            canary_count += 1;
        }
    }
    assert!(
        (140..=260).contains(&canary_count),
        "expected ~200 canary hits out of 1000, got {canary_count}"
    );

    // Escaped `\$` in template string stays literal
    let escaped = TemplateString::compile(r"cost=\$100 for $host");
    assert_eq!(
        engine.render_string(&escaped),
        "cost=$100 for dev-alpha.example.com"
    );

    Ok(())
}

// ============================================================================
// 6. `rewrite`, `return`, Safe `if`, Loop Guard, and `HttpRouter::explain_route`
// ============================================================================

#[test]
fn http_router_rewrite_return_safe_if_and_explain_route() -> TestResult {
    let mut http = HttpConfig::default();
    http.servers.push(ServerConfig {
        listens: vec![ListenConfig {
            addr: "0.0.0.0:80".to_owned(),
            default_server: true,
            ..ListenConfig::default()
        }],
        server_names: vec!["shop.example.com".to_owned()],
        locations: vec![
            // Rewrite `last` -> internal redirect to `/v2/...`
            LocationConfig {
                modifier: LocationModifier::Prefix,
                pattern: "/old/".to_owned(),
                rewrites: vec![RewriteRule {
                    pattern: r"^/old/(.*)$".to_owned(),
                    replacement: "/v2/$1".to_owned(),
                    flag: RewriteFlag::Last,
                }],
                ..LocationConfig::default()
            },
            // Target of internal redirect with safe `if` + `proxy_pass`
            LocationConfig {
                modifier: LocationModifier::Prefix,
                pattern: "/v2/".to_owned(),
                if_blocks: vec![IfBlockConfig {
                    condition: IfCondition::Equals {
                        var: "$arg_block".to_owned(),
                        value: "1".to_owned(),
                    },
                    return_directive: Some(ReturnDirective {
                        status: 403,
                        body_or_url: Some("blocked".to_owned()),
                    }),
                    rewrites: Vec::new(),
                    set_vars: Vec::new(),
                    add_headers: Vec::new(),
                    proxy_set_headers: Vec::new(),
                    waf_mode: Some(WafMode::Block),
                }],
                proxy_pass: Some("http://shop_up/".to_owned()),
                ..LocationConfig::default()
            },
            // Infinite rewrite loop location -> must stop at 10 hops with 500
            LocationConfig {
                modifier: LocationModifier::Prefix,
                pattern: "/loop".to_owned(),
                rewrites: vec![RewriteRule {
                    pattern: r"^/loop(.*)$".to_owned(),
                    replacement: "/loop$1".to_owned(),
                    flag: RewriteFlag::Last,
                }],
                ..LocationConfig::default()
            },
            // Permanent redirect
            LocationConfig {
                modifier: LocationModifier::Exact,
                pattern: "/moved".to_owned(),
                return_directive: Some(ReturnDirective {
                    status: 301,
                    body_or_url: Some("https://$host/new-home".to_owned()),
                }),
                ..LocationConfig::default()
            },
        ],
        ..ServerConfig::default()
    });

    let router = HttpRouter::compile(&http)?;

    // 1. `rewrite ... last` -> matches `/v2/` -> `proxy_pass http://shop_up/` strips `/v2/`?
    // Wait: Case 12 applies when `rewrite ... break` ran inside the location; for `rewrite ... last`,
    // the new location `/v2/` did NOT run `rewrite ... break`, so `/v2/cart?k=1` -> `/cart?k=1`!
    let ex1 = router.explain_route("0.0.0.0:80", "shop.example.com", "/old/cart?k=1", "GET")?;
    assert_eq!(ex1.internal_redirects, 1);
    assert_eq!(ex1.matched_location_pattern.as_deref(), Some("/v2/"));
    assert_eq!(ex1.upstream_authority.as_deref(), Some("shop_up"));
    assert_eq!(ex1.upstream_uri.as_deref(), Some("/cart?k=1"));

    // 2. Safe `if` short-circuit with 403 when `?block=1`
    let ex2 = router.explain_route("0.0.0.0:80", "shop.example.com", "/v2/cart?block=1", "GET")?;
    assert_eq!(ex2.short_circuit_status, Some(403));

    // 3. `return 301 https://$host/new-home;`
    let ex3 = router.explain_route("0.0.0.0:80", "shop.example.com", "/moved", "GET")?;
    assert_eq!(ex3.short_circuit_status, Some(301));
    assert_eq!(
        ex3.redirect_location.as_deref(),
        Some("https://shop.example.com/new-home")
    );

    // 4. Infinite rewrite loop stops cleanly at 10 internal redirects -> 500
    let ex4 = router.explain_route("0.0.0.0:80", "shop.example.com", "/loop/x", "GET")?;
    assert_eq!(ex4.internal_redirects, 10);
    assert_eq!(ex4.short_circuit_status, Some(500));

    Ok(())
}

// ============================================================================
// 7. URI Normalization & Security Tests + Property Tests
// ============================================================================

#[test]
fn uri_normalization_and_traversal_defense() -> TestResult {
    assert_eq!(normalize_path("/api/v1/users", true)?, "/api/v1/users");
    assert_eq!(normalize_path("/api//v1///users", true)?, "/api/v1/users");
    assert_eq!(normalize_path("/api//v1", false)?, "/api//v1");
    assert_eq!(
        normalize_path("/api/./v1/../v2/items", true)?,
        "/api/v2/items"
    );
    assert_eq!(normalize_path("/api/a%2Fb/c", true)?, "/api/a/b/c");
    assert_eq!(normalize_path("/a/b/..", true)?, "/a/");

    assert_eq!(
        normalize_path("/../../etc/passwd", true),
        Err(UriNormalizeError::PathTraversal)
    );
    assert_eq!(
        normalize_path("/%2e%2e/%2e%2e/etc/passwd", true),
        Err(UriNormalizeError::PathTraversal)
    );
    assert_eq!(
        normalize_path("/api/%00admin", true),
        Err(UriNormalizeError::EmbeddedNul)
    );
    assert_eq!(
        normalize_path("/api/%ZZ", true),
        Err(UriNormalizeError::InvalidPercentEncoding)
    );
    assert_eq!(
        normalize_path("/api/%2", true),
        Err(UriNormalizeError::InvalidPercentEncoding)
    );
    assert_eq!(
        normalize_path("relative/path", true),
        Err(UriNormalizeError::InvalidStart)
    );
    Ok(())
}

proptest! {
    #[test]
    fn prop_normalize_path_never_panics_and_output_starts_with_slash_or_star(s in ".*") {
        if let Ok(norm) = normalize_path(&s, true) {
            prop_assert!(norm == "*" || norm.starts_with('/'));
            prop_assert!(!norm.contains('\0'));
            prop_assert!(!norm.contains("//"));
            prop_assert!(!norm.contains("/../"));
            prop_assert!(!norm.ends_with("/.."));
        }
    }

    #[test]
    fn prop_prefix_trie_matches_longest_prefix_linear_oracle(
        prefixes in prop::collection::vec("/[a-z/]{0,12}", 1..15),
        uri in "/[a-z/]{0,16}"
    ) {
        let mut unique = Vec::new();
        for p in prefixes {
            if !unique.contains(&p) {
                unique.push(p);
            }
        }
        let locs: Vec<LocationConfig> = unique
            .iter()
            .map(|p| loc(LocationModifier::Prefix, p))
            .collect();
        if let Ok(router) = LocationRouter::compile(&locs) {
            let expected = unique
                .iter()
                .enumerate()
                .filter(|(_, p)| uri.starts_with(p.as_str()))
                .max_by_key(|(_, p)| p.len())
                .map(|(i, _)| LocationId(i as u32));
            let actual = router.match_location(&uri).map(|m| m.location_id);
            prop_assert_eq!(actual, expected);
        }
    }
}
