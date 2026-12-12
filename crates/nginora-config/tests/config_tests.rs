#![forbid(unsafe_code)]

use std::path::Path;

use ipnet::IpNet;
use nginora_config::units::normalize_listen_addr;
use nginora_config::{
    AccessRule, AcmeChallenge, CompileOptions, ConfigDiff, DiagnosticCode, DurationSpec,
    DynamicUpstreamServer, IfCondition, IpBanEntry, LbAlgorithm, LocationModifier, OnBodyLimit,
    RateSpec, ReloadTier, RuntimeOverlay, SecretString, ServerOverrideState, Severity, SizeBytes,
    UpstreamServerOverride, WafMode, WafRuleset, WorkerProcesses, audit_file, audit_str,
    compile_from_str, compile_from_str_with_options, validate_file, validate_file_with_options,
};
use proptest::prelude::*;
use tempfile::TempDir;

type TestResult = Result<(), String>;

#[test]
fn reference_nginora_conf_compiles_and_passes_strict_audit() -> TestResult {
    let manifest_dir = env!("CARGO_MANIFEST_DIR");
    let conf_path = Path::new(manifest_dir).join("../../examples/nginora.conf");

    let report = validate_file_with_options(
        &conf_path,
        &CompileOptions {
            strict: true,
            ..CompileOptions::default()
        },
    )
    .map_err(|f| f.render_miette())?;

    let cfg = &report.output.config;
    assert_eq!(cfg.schema_version, "1.0");
    assert_eq!(cfg.main.worker_processes, WorkerProcesses::Auto);
    assert_eq!(cfg.main.user.as_deref(), Some("nginora"));
    assert_eq!(cfg.main.grace_period_seconds, 30);
    assert_eq!(cfg.main.graceful_shutdown_timeout_seconds, 300);
    assert_eq!(cfg.events.worker_connections, 65_536);

    let admin = cfg.admin_api.as_ref().ok_or("admin_api block missing")?;
    assert_eq!(admin.listen, "unix:/run/nginora/admin.sock");
    assert_eq!(admin.mode, Some(0o660));
    assert_eq!(admin.group.as_deref(), Some("nginora-admin"));
    assert_eq!(admin.rollback_history_size, 10);

    let acme = cfg.acme.as_ref().ok_or("acme block missing")?;
    assert_eq!(acme.email, "ops@example.com");
    assert_eq!(acme.challenge, AcmeChallenge::Http01);
    assert_eq!(acme.renew_before, DurationSpec::from_secs(30 * 86_400));

    let metrics = cfg.metrics.as_ref().ok_or("metrics block missing")?;
    assert_eq!(metrics.listen, "127.0.0.1:9100");
    assert_eq!(metrics.path, "/metrics");

    let tracing = cfg.tracing.as_ref().ok_or("tracing block missing")?;
    assert!((tracing.sample_ratio - 0.1).abs() < f64::EPSILON);

    let api_up = cfg
        .http
        .upstreams
        .get("api_cluster")
        .ok_or("api_cluster upstream missing")?;
    assert_eq!(api_up.lb, LbAlgorithm::LeastConn);
    assert_eq!(api_up.servers.len(), 3);
    assert!(api_up.servers.get(2).ok_or("backup peer missing")?.backup);
    assert_eq!(api_up.keepalive, Some(256));
    let hc = api_up.health_check.as_ref().ok_or("health_check missing")?;
    assert_eq!(hc.expect_status, Some((200, 299)));

    // Verify `add_header ... inherit;` on `/v1/catalog/` preserved the 3 global security headers
    let https_srv = cfg.http.servers.get(1).ok_or("https server missing")?;
    assert!(https_srv.acme_enabled);
    let catalog_loc = https_srv
        .locations
        .iter()
        .find(|l| l.pattern == "/v1/catalog/")
        .ok_or("catalog location missing")?;
    assert_eq!(catalog_loc.modifier, LocationModifier::PreferentialPrefix);
    assert_eq!(catalog_loc.add_headers.len(), 4);

    // Verify `waf {}` in `/portal/` inherited `js_challenge` from `http.waf`
    let portal_loc = https_srv
        .locations
        .iter()
        .find(|l| l.pattern == "/portal/")
        .ok_or("portal location missing")?;
    let portal_waf = portal_loc.waf.as_ref().ok_or("portal waf missing")?;
    assert_eq!(portal_waf.mode, WafMode::Challenge);
    assert_eq!(portal_waf.ruleset, WafRuleset::CrsCore);
    assert_eq!(
        portal_waf
            .js_challenge
            .as_ref()
            .ok_or("inherited js_challenge missing")?
            .difficulty,
        16
    );

    // Verify `~matchit` parameterized location
    let matchit_loc = https_srv
        .locations
        .iter()
        .find(|l| l.modifier == LocationModifier::Matchit)
        .ok_or("matchit location missing")?;
    assert_eq!(
        matchit_loc.pattern,
        "/v1/tenants/{tenant_id}/items/{item_id}"
    );
    Ok(())
}

#[test]
fn reference_nginx_dropin_conf_compiles_with_tier3_compat_notices() -> TestResult {
    let manifest_dir = env!("CARGO_MANIFEST_DIR");
    let conf_path = Path::new(manifest_dir).join("../../examples/nginx-dropin.conf");

    let out = validate_file(&conf_path).map_err(|e| format!("{e:?}"))?;
    assert!(
        out.diagnostics
            .iter()
            .any(|d| d.code == DiagnosticCode::I0301 && d.severity == Severity::Info),
        "expected Tier-3 informational notices for multi_accept/sendfile/tcp_nopush/tcp_nodelay"
    );
    assert!(
        audit_file(&conf_path, true).is_ok(),
        "examples/nginx-dropin.conf must pass strict audit cleanly"
    );

    let cfg = &out.config;
    assert_eq!(cfg.http.keepalive_timeout, DurationSpec::from_secs(65));
    assert!(cfg.http.log_formats.contains_key("main"));
    let srv = cfg.http.servers.first().ok_or("server missing")?;
    assert_eq!(srv.if_blocks.len(), 1);
    assert_eq!(
        srv.if_blocks.first().ok_or("if_block missing")?.condition,
        IfCondition::Equals {
            var: "$host".to_owned(),
            value: "www.example.com".to_owned(),
        }
    );
    assert!(
        srv.locations
            .iter()
            .any(|l| l.modifier == LocationModifier::Named && l.pattern == "@app_fallback")
    );
    Ok(())
}

#[test]
fn include_glob_sorting_diamond_reuse_and_cycle_detection() -> TestResult {
    let dir = TempDir::new().map_err(|e| e.to_string())?;
    let conf_d = dir.path().join("conf.d");
    let snippets = dir.path().join("snippets");
    std::fs::create_dir_all(&conf_d).map_err(|e| e.to_string())?;
    std::fs::create_dir_all(&snippets).map_err(|e| e.to_string())?;

    // Shared snippet included twice (diamond include, NOT a cycle!)
    std::fs::write(
        snippets.join("common.conf"),
        "proxy_set_header X-Common 1;\n",
    )
    .map_err(|e| e.to_string())?;

    // Deliberately write out of alphabetical order to verify BTreeSet sorting
    std::fs::write(
        conf_d.join("20-beta.conf"),
        "server { listen 8080; server_name beta.local; location / { include ../snippets/common.conf; proxy_pass http://127.0.0.1:9002; } }\n",
    )
    .map_err(|e| e.to_string())?;
    std::fs::write(
        conf_d.join("10-alpha.conf"),
        "server { listen 8080; server_name alpha.local; location / { include ../snippets/common.conf; proxy_pass http://127.0.0.1:9001; } }\n",
    )
    .map_err(|e| e.to_string())?;

    let root_conf = dir.path().join("nginora.conf");
    std::fs::write(
        &root_conf,
        "http {\n    include conf.d/*.conf;\n    include empty.d/*.conf;\n}\n",
    )
    .map_err(|e| e.to_string())?;

    let out = validate_file(&root_conf).map_err(|e| format!("{e:?}"))?;
    assert_eq!(out.config.http.servers.len(), 2);
    let srv0 = out.config.http.servers.first().ok_or("srv0")?;
    let srv1 = out.config.http.servers.get(1).ok_or("srv1")?;
    assert_eq!(srv0.server_names, vec!["alpha.local"]);
    assert_eq!(srv1.server_names, vec!["beta.local"]);
    let loc0 = srv0.locations.first().ok_or("loc0")?;
    let hdr0 = loc0.proxy_set_headers.first().ok_or("hdr0")?;
    assert_eq!(hdr0.name, "X-Common");

    // Circular include `a.conf -> b.conf -> a.conf` must emit `NGN-E0005` with span
    let cycle_a = dir.path().join("cycle_a.conf");
    let cycle_b = dir.path().join("cycle_b.conf");
    std::fs::write(&cycle_a, "include cycle_b.conf;\n").map_err(|e| e.to_string())?;
    std::fs::write(&cycle_b, "include cycle_a.conf;\n").map_err(|e| e.to_string())?;

    let Err(fail) = validate_file_with_options(&cycle_a, &CompileOptions::default()) else {
        return Err("circular include should have failed".to_owned());
    };
    assert!(fail.diagnostics.iter().any(|d| {
        d.code == DiagnosticCode::E0005
            && d.message
                .contains("cycle_a.conf -> cycle_b.conf -> cycle_a.conf")
            && d.span.is_some()
    }));
    let rendered = fail.render_miette();
    assert!(rendered.contains("NGN-E0005"));

    // Missing literal include must emit `NGN-E0004`
    let missing_conf = dir.path().join("missing_root.conf");
    std::fs::write(&missing_conf, "http { include does_not_exist.conf; }\n")
        .map_err(|e| e.to_string())?;
    let Err(errs) = validate_file(&missing_conf) else {
        return Err("missing literal file should have failed".to_owned());
    };
    assert!(errs.iter().any(|d| d.code == DiagnosticCode::E0004));
    Ok(())
}

#[test]
fn include_max_depth_limit_enforced() -> TestResult {
    let dir = TempDir::new().map_err(|e| e.to_string())?;
    // Build chain of 18 nested files (`level_0.conf` -> ... -> `level_17.conf`, depth 17 > 16)
    for i in 0..17_usize {
        let next = format!("include level_{}.conf;\n", i + 1);
        std::fs::write(dir.path().join(format!("level_{i}.conf")), next)
            .map_err(|e| e.to_string())?;
    }
    std::fs::write(dir.path().join("level_17.conf"), "worker_processes 2;\n")
        .map_err(|e| e.to_string())?;

    let Err(errs) = validate_file(&dir.path().join("level_0.conf")) else {
        return Err("include chain deeper than 16 should have failed".to_owned());
    };
    assert!(errs.iter().any(|d| d.code == DiagnosticCode::E0006));
    Ok(())
}

#[test]
fn secret_string_redacts_debug_display_json_yaml_and_expanded_conf() -> TestResult {
    let raw_secret = "super-secret-private-token-9999";
    let secret = SecretString::new(raw_secret);
    assert_eq!(secret.expose(), raw_secret);
    assert_eq!(format!("{secret:?}"), "[REDACTED]");
    assert_eq!(format!("{secret}"), "[REDACTED]");
    assert_eq!(
        serde_json::to_string(&secret).map_err(|e| e.to_string())?,
        "\"[REDACTED]\""
    );

    let conf = format!(
        r#"
        admin_api {{
            listen 127.0.0.1:9443 ssl;
            ssl_certificate /etc/nginora/admin.crt;
            ssl_certificate_key /etc/nginora/{raw_secret}.key;
            bearer_token {raw_secret};
        }}
        acme {{
            email sec@example.com;
            challenge dns-01 cloudflare;
            dns_token {raw_secret};
        }}
        http {{
            rate_limit_backend redis://:{raw_secret}@127.0.0.1:6379/0;
            waf {{
                mode challenge;
                on_body_limit reject_413;
                js_challenge {{
                    secret {raw_secret};
                }}
            }}
            server {{
                listen 443 ssl;
                ssl_certificate /etc/nginora/srv.crt;
                ssl_certificate_key /etc/nginora/{raw_secret}-srv.key;
                location / {{
                    proxy_pass https://127.0.0.1:8443;
                    proxy_ssl_certificate /etc/nginora/client.crt;
                    proxy_ssl_certificate_key /etc/nginora/{raw_secret}-client.key;
                }}
            }}
        }}
        "#
    );

    let report = compile_from_str_with_options(&conf, &CompileOptions::default())
        .map_err(|f| f.render_miette())?;
    let json = report
        .output
        .config
        .to_json_pretty()
        .map_err(|e| e.to_string())?;
    let yaml = report.output.config.to_yaml().map_err(|e| e.to_string())?;

    assert!(!json.contains(raw_secret), "JSON leaked raw secret");
    assert!(json.contains("[REDACTED]"));
    assert!(!yaml.contains(raw_secret), "YAML leaked raw secret");
    assert!(yaml.contains("[REDACTED]"));
    assert!(
        !report.expanded_conf.contains(raw_secret),
        "-T expanded_conf leaked raw secret"
    );
    assert!(
        report
            .expanded_conf
            .contains("# configuration file <inline.conf>:")
    );
    assert!(report.expanded_conf.contains("\"[REDACTED]\""));
    assert_eq!(
        report
            .output
            .config
            .http
            .waf
            .as_ref()
            .ok_or("waf missing")?
            .on_body_limit,
        OnBodyLimit::Reject413
    );
    Ok(())
}

#[test]
fn add_header_inheritance_warning_strict_mode_and_inherit_opt_in() -> TestResult {
    let wiping_conf = r#"
        http {
            add_header X-Frame-Options DENY always;
            server {
                listen 80;
                location / {
                    add_header X-Child 1;
                    return 200 "ok";
                }
            }
        }
    "#;

    // Non-strict mode succeeds (preserving Nginx replacement semantics) and emits NGN-W0201
    let out = audit_str(wiping_conf, false).map_err(|e| format!("{e:?}"))?;
    assert!(
        out.diagnostics
            .iter()
            .any(|d| d.code == DiagnosticCode::W0201)
    );
    let srv = out.config.http.servers.first().ok_or("srv")?;
    assert_eq!(srv.add_headers.len(), 1);
    let loc = srv.locations.first().ok_or("loc")?;
    assert_eq!(loc.add_headers.len(), 1);
    assert_eq!(loc.add_headers.first().ok_or("hdr")?.name, "X-Child");

    // Strict mode promotes NGN-W0201 to fatal error
    let Err(strict_errs) = audit_str(wiping_conf, true) else {
        return Err("strict audit should fail on NGN-W0201".to_owned());
    };
    assert!(
        strict_errs
            .iter()
            .any(|d| d.code == DiagnosticCode::W0201 && d.severity == Severity::Error)
    );

    // `inherit` keyword merges parent headers and eliminates NGN-W0201
    let inherit_conf = r#"
        http {
            add_header X-Frame-Options DENY always;
            server {
                listen 80;
                location / {
                    add_header X-Child 1 always inherit;
                    return 200 "ok";
                }
            }
        }
    "#;
    let clean = audit_str(inherit_conf, true).map_err(|e| format!("{e:?}"))?;
    let clean_srv = clean.config.http.servers.first().ok_or("srv")?;
    let clean_loc = clean_srv.locations.first().ok_or("loc")?;
    assert_eq!(clean_loc.add_headers.len(), 2);
    assert_eq!(
        clean_loc.add_headers.first().ok_or("h0")?.name,
        "X-Frame-Options"
    );
    assert_eq!(clean_loc.add_headers.get(1).ok_or("h1")?.name, "X-Child");
    Ok(())
}

#[test]
fn semantic_validator_catches_all_error_and_warning_codes() -> TestResult {
    let expect_err_code = |src: &str, code: DiagnosticCode| -> TestResult {
        let Err(diags) = compile_from_str(src) else {
            return Err(format!("expected error {code} for: {src}"));
        };
        if diags.iter().any(|d| d.code == code) {
            Ok(())
        } else {
            Err(format!("expected {code}, got {diags:?}"))
        }
    };

    // NGN-E0101: Directive in wrong context
    expect_err_code("proxy_pass http://127.0.0.1:8080;", DiagnosticCode::E0101)?;

    // NGN-E0104: Unknown directive (and --ignore-unknown-directives downgrade)
    expect_err_code("totally_made_up_directive foo;", DiagnosticCode::E0104)?;
    let tolerated = compile_from_str_with_options(
        "totally_made_up_directive foo;",
        &CompileOptions {
            ignore_unknown_directives: true,
            ..CompileOptions::default()
        },
    )
    .map_err(|f| f.render_miette())?;
    assert!(
        tolerated
            .output
            .diagnostics
            .iter()
            .any(|d| d.code == DiagnosticCode::E0104 && d.severity == Severity::Warning)
    );

    // NGN-E0110: Duplicate default_server on same listener
    expect_err_code(
        "http { server { listen 80 default_server; } server { listen 0.0.0.0:80 default_server; } }",
        DiagnosticCode::E0110,
    )?;

    // NGN-E0120: Static URI in proxy_pass inside regex location (while variable URI is allowed)
    expect_err_code(
        "http { server { listen 80; location ~ ^/api/(.*)$ { proxy_pass http://127.0.0.1:8080/v1; } } }",
        DiagnosticCode::E0120,
    )?;
    assert!(
        compile_from_str(
            "http { server { listen 80; location ~ ^/api/(.*)$ { proxy_pass http://127.0.0.1:8080/$1; } } }",
        )
        .is_ok(),
        "variable proxy_pass in regex location is allowed (Case 15)"
    );

    // NGN-E0121: Static URI in proxy_pass inside @named location
    expect_err_code(
        "http { server { listen 80; location @fallback { proxy_pass http://127.0.0.1:8080/sub; } } }",
        DiagnosticCode::E0121,
    )?;

    // NGN-E0130: Unsupported directive inside safe `if`
    expect_err_code(
        "http { server { listen 80; location / { if ($arg_x) { proxy_pass http://127.0.0.1:8080; } } } }",
        DiagnosticCode::E0130,
    )?;

    // NGN-E0135: Circular map variable dependency
    expect_err_code(
        r#"
        http {
            map $var_b $var_a { default 1; }
            map $var_a $var_b { default 2; }
        }
        "#,
        DiagnosticCode::E0135,
    )?;

    // NGN-E0140: Plaintext non-loopback admin_api
    expect_err_code("admin_api { listen 0.0.0.0:9443; }", DiagnosticCode::E0140)?;

    // NGN-E0145: ACME http-01 without port-80 (or plaintext loopback) listener
    expect_err_code(
        "acme { email a@b.com; challenge http-01; } http { server { listen 443 ssl; acme on; } }",
        DiagnosticCode::E0145,
    )?;
    expect_err_code(
        "acme { email a@b.com; challenge http-01; } http { server { listen 0.0.0.0:8080; acme on; } }",
        DiagnosticCode::E0145,
    )?;
    let loopback_acme = compile_from_str(
        "acme { email a@b.com; challenge http-01; } http { server { listen 127.0.0.1:18080; return 301 https://$host$request_uri; } }",
    )
    .map_err(|e| format!("{e:?}"))?;
    assert_eq!(
        loopback_acme.config.http.default_type, "text/plain",
        "omitted default_type must match official nginx 'text/plain'"
    );

    // NGN-E0199: Unsupported C module / OpenResty directive
    expect_err_code(
        "load_module modules/ngx_http_geoip_module.so;",
        DiagnosticCode::E0199,
    )?;

    // NGN-W0205, NGN-W0210, NGN-W0215 lints
    let lint_out = compile_from_str(
        r#"
        http {
            server {
                listen 443 ssl;
                ssl_protocols TLSv1.1 TLSv1.2;
                location /api/ {
                    proxy_pass http://127.0.0.1:8080/v2;
                }
                location ^~ /static/ {
                    return 200 "static";
                }
                location ~ ^/static/secret\.txt$ {
                    return 403;
                }
            }
        }
        "#,
    )
    .map_err(|e| format!("{e:?}"))?;
    assert!(
        lint_out
            .diagnostics
            .iter()
            .any(|d| d.code == DiagnosticCode::W0205)
    );
    assert!(
        lint_out
            .diagnostics
            .iter()
            .any(|d| d.code == DiagnosticCode::W0210)
    );
    assert!(
        lint_out
            .diagnostics
            .iter()
            .any(|d| d.code == DiagnosticCode::W0215)
    );
    Ok(())
}

#[test]
fn config_diff_classifies_tier1_soft_vs_tier2_upgrade_and_upstream_reuse() -> TestResult {
    let base = compile_from_str(
        r#"
        worker_processes 4;
        http {
            upstream unchanged_up { server 10.0.0.1:8080; }
            upstream modified_up  { server 10.0.0.2:8080 weight=1; }
            server {
                listen 80;
                location / { proxy_pass http://unchanged_up; }
            }
        }
        "#,
    )
    .map_err(|e| format!("{e:?}"))?
    .config;

    let soft_modified = compile_from_str(
        r#"
        worker_processes 4;
        http {
            upstream unchanged_up { server 10.0.0.1:8080; }
            upstream modified_up  { server 10.0.0.2:8080 weight=5; server 10.0.0.3:8080; }
            waf { mode block; }
            server {
                listen 80;
                location / { proxy_pass http://modified_up; }
                location /new { return 200 "new"; }
            }
        }
        "#,
    )
    .map_err(|e| format!("{e:?}"))?
    .config;

    let diff_soft = ConfigDiff::classify(&base, &soft_modified);
    assert_eq!(diff_soft.tier, ReloadTier::Tier1Soft);
    assert!(diff_soft.is_tier1());
    assert!(!diff_soft.listeners_changed);
    assert_eq!(diff_soft.unchanged_upstreams, vec!["unchanged_up"]);
    assert_eq!(diff_soft.changed_upstreams, vec!["modified_up"]);

    // Changing listener port -> Tier-2
    let mut port_changed = soft_modified.clone();
    port_changed
        .http
        .servers
        .first_mut()
        .ok_or("srv")?
        .listens
        .first_mut()
        .ok_or("listen")?
        .addr = "0.0.0.0:8080".to_owned();
    let diff_port = ConfigDiff::classify(&base, &port_changed);
    assert_eq!(diff_port.tier, ReloadTier::Tier2Upgrade);
    assert!(diff_port.is_tier2());
    assert!(diff_port.listeners_changed);

    // Changing worker_processes -> Tier-2
    let mut workers_changed = base.clone();
    workers_changed.main.worker_processes = WorkerProcesses::Auto;
    let diff_workers = ConfigDiff::classify(&base, &workers_changed);
    assert_eq!(diff_workers.tier, ReloadTier::Tier2Upgrade);
    Ok(())
}

#[test]
fn runtime_overlay_deterministic_merge_expiry_and_atomic_0600_persistence() -> TestResult {
    let base = compile_from_str(
        r#"
        http {
            allow 10.0.0.0/8;
            waf { mode detect_only; }
            upstream api {
                server 10.0.1.1:8080 weight=2;
            }
            server {
                listen 80;
                server_name api.example.com;
                location /login {
                    proxy_pass http://api;
                }
            }
        }
        "#,
    )
    .map_err(|e| format!("{e:?}"))?
    .config;

    let mut overlay = RuntimeOverlay::default();
    assert!(overlay.is_empty());

    // Active ban (expires at 2000) + expired ban (expired at 500)
    overlay.upsert_ip_ban(IpBanEntry {
        cidr: "198.51.100.0/24"
            .parse::<IpNet>()
            .map_err(|e| e.to_string())?,
        expires_at_unix: Some(2_000),
        reason: "credential stuffing".to_owned(),
        created_by: "uid:0".to_owned(),
    });
    overlay.upsert_ip_ban(IpBanEntry {
        cidr: "203.0.113.9/32"
            .parse::<IpNet>()
            .map_err(|e| e.to_string())?,
        expires_at_unix: Some(500),
        reason: "old ban".to_owned(),
        created_by: "uid:0".to_owned(),
    });

    overlay.add_dynamic_server(
        "api",
        DynamicUpstreamServer {
            addr: "10.0.1.2:8080".to_owned(),
            weight: 4,
            backup: false,
        },
    );
    overlay.set_server_override(
        "api",
        "10.0.1.1:8080",
        UpstreamServerOverride {
            weight: Some(1),
            state: ServerOverrideState::Down,
        },
    );
    overlay.set_waf_mode_override("server:api.example.com:location:/login", WafMode::Block);

    let effective = overlay.apply(&base, 1_000);
    assert_eq!(
        effective.http.access_rules,
        vec![
            AccessRule::Deny("198.51.100.0/24".to_owned()),
            AccessRule::Allow("10.0.0.0/8".to_owned()),
        ]
    );
    let up = effective
        .http
        .upstreams
        .get("api")
        .ok_or("api upstream missing")?;
    assert_eq!(up.servers.len(), 2);
    let s0 = up.servers.first().ok_or("s0")?;
    let s1 = up.servers.get(1).ok_or("s1")?;
    assert!(s0.down);
    assert_eq!(s0.weight, 1);
    assert_eq!(s1.addr, "10.0.1.2:8080");
    let srv0 = effective.http.servers.first().ok_or("srv0")?;
    let loc0 = srv0.locations.first().ok_or("loc0")?;
    assert_eq!(loc0.waf.as_ref().ok_or("waf")?.mode, WafMode::Block);

    assert_eq!(overlay.prune_expired(1_000), 1);
    assert_eq!(overlay.ip_bans.len(), 1);

    // Atomic 0600 persistence roundtrip
    let dir = TempDir::new().map_err(|e| e.to_string())?;
    let overlay_path = dir.path().join("overlay.json");
    overlay
        .save_atomic(&overlay_path)
        .map_err(|e| e.to_string())?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&overlay_path)
            .map_err(|e| e.to_string())?
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(
            mode, 0o600,
            "overlay state file must enforce 0600 permissions"
        );
    }

    let loaded = RuntimeOverlay::load_from_file(&overlay_path).map_err(|e| e.to_string())?;
    assert_eq!(loaded, overlay);
    Ok(())
}

#[test]
fn all_benchmark_configs_validate_cleanly() -> TestResult {
    let manifest_dir = env!("CARGO_MANIFEST_DIR");
    let root = Path::new(manifest_dir).join("../..");

    let conf_paths = [
        "examples/production/api-gateway.conf",
        "examples/production/grpc-websocket.conf",
        "examples/production/multi-tenant-acme.conf",
        "examples/production/waf-strict.conf",
        "benches/configs/nginora-http1.conf",
        "benches/configs/nginx-http1.conf",
        "benches/configs/nginora-h2-tls.conf",
        "benches/configs/nginx-h2-tls.conf",
        "benches/configs/nginora-waf.conf",
        "benches/configs/nginx-waf.conf",
        "benches/configs/nginora-reload.conf",
        "benches/configs/nginx-reload.conf",
    ];

    let mut failures = Vec::new();
    for rel in conf_paths {
        let p = root.join(rel);
        if p.exists() {
            if let Err(fail) = validate_file_with_options(&p, &CompileOptions::default()) {
                failures.push(format!("{rel} failed:\n{}", fail.render_miette()));
            }
        }
    }
    if !failures.is_empty() {
        return Err(failures.join("\n---\n"));
    }
    Ok(())
}

#[test]
fn cli_global_directives_prefix_geo_split_clients_and_nested_locations() -> TestResult {
    let src = r#"
        daemon off;
        http {
            proxy_cache_path /var/cache/nginora levels=1:2 keys_zone=disk_cache:32m max_size=2g;
            proxy_set_header X-Global 1;

            geo $internal_net {
                default 0;
                10.0.0.0/8 1;
                192.168.0.0/16 1;
            }

            split_clients "${remote_addr}canary" $variant {
                10.5% canary;
                *     stable;
            }

            server {
                listen 8080;
                proxy_intercept_errors on;
                location /app/ {
                    proxy_cache disk_cache;
                    proxy_cache_valid 200 302 10m;
                    proxy_set_header X-App 1 inherit;
                    location /app/admin/ {
                        internal;
                        proxy_intercept_errors off;
                        if ($internal_net != 1) {
                            return 403;
                        }
                        proxy_pass http://unix:/run/app.sock:/admin/;
                    }
                }
            }
        }
    "#;

    let report = compile_from_str_with_options(
        src,
        &CompileOptions {
            strict: true,
            global_directives: Some("daemon on; worker_processes 8;".to_owned()),
            ..CompileOptions::default()
        },
    )
    .map_err(|f| f.render_miette())?;

    let cfg = &report.output.config;
    assert!(cfg.main.daemon);
    assert_eq!(cfg.main.worker_processes, WorkerProcesses::Count(8));
    assert!(cfg.http.cache_zones.contains_key("disk_cache"));
    assert_eq!(cfg.http.geos.len(), 1);
    assert_eq!(cfg.http.split_clients.len(), 1);
    let srv = cfg.http.servers.first().ok_or("srv")?;
    let loc = srv.locations.first().ok_or("loc")?;
    assert!(loc.proxy_intercept_errors);
    assert_eq!(loc.proxy_set_headers.len(), 2);
    let nested = loc.nested_locations.first().ok_or("nested")?;
    assert!(nested.internal);
    assert!(!nested.proxy_intercept_errors);
    assert_eq!(nested.proxy_set_headers.len(), 2);
    Ok(())
}

proptest! {
    #[test]
    fn proptest_unit_parsers_and_compiler_never_panic(
        raw in "\\PC{0,64}",
        n in 1_u64..10_000_u64,
        port in 1_u16..=65_535_u16,
    ) {
        // Arbitrary random Unicode strings must never panic any unit parser or full compiler
        let _ = SizeBytes::parse(&raw);
        let _ = DurationSpec::parse(&raw);
        let _ = RateSpec::parse(&raw);
        let _ = normalize_listen_addr(&raw);
        let _ = compile_from_str(&raw);

        // Structured valid values must parse deterministically
        prop_assert_eq!(SizeBytes::parse(&format!("{n}k")), Ok(SizeBytes(n * 1024)));
        prop_assert_eq!(SizeBytes::parse(&format!("{n}M")), Ok(SizeBytes(n * 1024 * 1024)));
        prop_assert_eq!(DurationSpec::parse(&format!("{n}ms")), Ok(DurationSpec::from_millis(n)));
        prop_assert_eq!(DurationSpec::parse(&format!("{n}s")), Ok(DurationSpec::from_secs(n)));
        prop_assert_eq!(
            RateSpec::parse(&format!("{n}r/s")),
            Ok(RateSpec { requests: n, period: DurationSpec::from_secs(1) })
        );
        prop_assert_eq!(
            normalize_listen_addr(&format!("*:{port}")),
            Ok(format!("0.0.0.0:{port}"))
        );
    }
}
