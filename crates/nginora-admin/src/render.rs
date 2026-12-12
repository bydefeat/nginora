//! Deterministic, secret-redacting `.conf` renderer for `GET /v1/config?format=conf`.

use std::fmt::Write;

use nginora_config::{
    AcmeChallenge, LbAlgorithm, LocationModifier, NginoraConfig, ShutdownSignalMode, WafMode,
    WafRuleset, WorkerProcesses,
};

/// Renders a canonical [`NginoraConfig`] into human-readable `.conf` text.
///
/// Every [`nginora_config::SecretString`] field is formatted through its `Display` impl,
/// which unconditionally emits `"[REDACTED]"`.
#[must_use]
pub fn render_config_as_conf(cfg: &NginoraConfig) -> String {
    let mut out = String::with_capacity(1024);

    let workers = match cfg.main.worker_processes {
        WorkerProcesses::Auto => "auto".to_owned(),
        WorkerProcesses::Count(n) => n.to_string(),
    };
    let _ = writeln!(out, "worker_processes {workers};");
    if let Some(user) = &cfg.main.user {
        match &cfg.main.group {
            Some(group) => {
                let _ = writeln!(out, "user {user} {group};");
            }
            None => {
                let _ = writeln!(out, "user {user};");
            }
        }
    }
    let _ = writeln!(out, "pid {};", cfg.main.pid);
    let _ = writeln!(
        out,
        "daemon {};",
        if cfg.main.daemon { "on" } else { "off" }
    );
    let _ = writeln!(
        out,
        "error_log {} {};",
        cfg.main.error_log.target, cfg.main.error_log.level
    );
    let _ = writeln!(out, "upgrade_sock {};", cfg.main.upgrade_sock);
    let _ = writeln!(
        out,
        "grace_period_seconds {};",
        cfg.main.grace_period_seconds
    );
    let _ = writeln!(
        out,
        "graceful_shutdown_timeout_seconds {};",
        cfg.main.graceful_shutdown_timeout_seconds
    );
    let _ = writeln!(
        out,
        "shutdown_on_sigterm {};",
        match cfg.main.shutdown_on_sigterm {
            ShutdownSignalMode::Fast => "fast",
            ShutdownSignalMode::Graceful => "graceful",
        }
    );
    let _ = writeln!(out);

    let _ = writeln!(out, "events {{");
    let _ = writeln!(
        out,
        "    worker_connections {};",
        cfg.events.worker_connections
    );
    let _ = writeln!(out, "}}");

    if let Some(admin) = &cfg.admin_api {
        let _ = writeln!(out);
        let _ = writeln!(out, "admin_api {{");
        let _ = writeln!(out, "    listen {};", admin.listen);
        if let Some(mode) = admin.mode {
            let _ = writeln!(out, "    mode {mode:04o};");
        }
        if let Some(cert) = &admin.ssl_certificate {
            let _ = writeln!(out, "    ssl_certificate {cert};");
        }
        if let Some(key) = &admin.ssl_certificate_key {
            let _ = writeln!(out, "    ssl_certificate_key {key};");
        }
        if !admin.bearer_tokens.is_empty() {
            for token in &admin.bearer_tokens {
                let _ = writeln!(out, "    bearer_token {token};");
            }
        }
        let _ = writeln!(
            out,
            "    allow_api_config_push {};",
            if admin.allow_api_config_push {
                "on"
            } else {
                "off"
            }
        );
        if let Some(audit) = &admin.audit_log {
            let _ = writeln!(out, "    audit_log {audit};");
        }
        let _ = writeln!(out, "}}");
    }

    if let Some(acme) = &cfg.acme {
        let _ = writeln!(out);
        let _ = writeln!(out, "acme {{");
        if !acme.email.is_empty() {
            let _ = writeln!(out, "    email {};", acme.email);
        }
        let _ = writeln!(out, "    directory {};", acme.directory);
        let _ = writeln!(out, "    storage {};", acme.storage);
        match &acme.challenge {
            AcmeChallenge::Http01 => {
                let _ = writeln!(out, "    challenge http-01;");
            }
            AcmeChallenge::TlsAlpn01 => {
                let _ = writeln!(out, "    challenge tls-alpn-01;");
            }
            AcmeChallenge::Dns01 { provider } => {
                let _ = writeln!(out, "    challenge dns-01 {provider};");
            }
        }
        if let Some(token) = &acme.dns_token {
            let _ = writeln!(out, "    dns_token {token};");
        }
        let _ = writeln!(out, "}}");
    }

    let _ = writeln!(out);
    let _ = writeln!(out, "http {{");
    let _ = writeln!(out, "    default_type {};", cfg.http.default_type);
    let _ = writeln!(
        out,
        "    server_tokens {};",
        if cfg.http.server_tokens { "on" } else { "off" }
    );
    let _ = writeln!(
        out,
        "    client_max_body_size {};",
        cfg.http.client_max_body_size.as_u64()
    );

    if let Some(backend) = &cfg.http.rate_limit_backend {
        let _ = writeln!(out, "    rate_limit_backend {};", backend.url);
    }

    if let Some(waf) = &cfg.http.waf {
        let _ = writeln!(out, "    waf {{");
        let _ = writeln!(out, "        mode {};", waf_mode_str(waf.mode));
        let _ = writeln!(out, "        ruleset {};", waf_ruleset_str(&waf.ruleset));
        let _ = writeln!(out, "        anomaly_threshold {};", waf.anomaly_threshold);
        let _ = writeln!(out, "    }}");
    }

    for (name, upstream) in &cfg.http.upstreams {
        let _ = writeln!(out);
        let _ = writeln!(out, "    upstream {name} {{");
        match &upstream.lb {
            LbAlgorithm::WeightedRoundRobin => {}
            LbAlgorithm::LeastConn => {
                let _ = writeln!(out, "        least_conn;");
            }
            LbAlgorithm::IpHash => {
                let _ = writeln!(out, "        ip_hash;");
            }
            LbAlgorithm::Hash { key, consistent } => {
                if *consistent {
                    let _ = writeln!(out, "        hash {key} consistent;");
                } else {
                    let _ = writeln!(out, "        hash {key};");
                }
            }
            LbAlgorithm::Random { two, least_conn } => {
                let suffix = match (*two, *least_conn) {
                    (true, true) => " two least_conn",
                    (true, false) => " two",
                    _ => "",
                };
                let _ = writeln!(out, "        random{suffix};");
            }
        }
        for srv in &upstream.servers {
            let _ = write!(out, "        server {}", srv.addr);
            if srv.weight != 1 {
                let _ = write!(out, " weight={}", srv.weight);
            }
            if srv.backup {
                let _ = write!(out, " backup");
            }
            if srv.down {
                let _ = write!(out, " down");
            }
            let _ = writeln!(out, ";");
        }
        let _ = writeln!(out, "    }}");
    }

    for server in &cfg.http.servers {
        let _ = writeln!(out);
        let _ = writeln!(out, "    server {{");
        for listen in &server.listens {
            let _ = write!(out, "        listen {}", listen.addr);
            if listen.ssl {
                let _ = write!(out, " ssl");
            }
            if listen.http2 {
                let _ = write!(out, " http2");
            }
            if listen.default_server {
                let _ = write!(out, " default_server");
            }
            let _ = writeln!(out, ";");
        }
        if !server.server_names.is_empty() {
            let _ = writeln!(
                out,
                "        server_name {};",
                server.server_names.join(" ")
            );
        }
        if let Some(cert) = &server.ssl.certificate {
            let _ = writeln!(out, "        ssl_certificate {cert};");
        }
        if let Some(key) = &server.ssl.certificate_key {
            let _ = writeln!(out, "        ssl_certificate_key {key};");
        }
        for loc in &server.locations {
            let modifier = match loc.modifier {
                LocationModifier::Exact => "= ",
                LocationModifier::PreferentialPrefix => "^~ ",
                LocationModifier::Prefix | LocationModifier::Named => "",
                LocationModifier::RegexCaseSensitive => "~ ",
                LocationModifier::RegexCaseInsensitive => "~* ",
                LocationModifier::Matchit => "~matchit ",
            };
            let _ = writeln!(out, "        location {modifier}{} {{", loc.pattern);
            if let Some(proxy_pass) = &loc.proxy_pass {
                let _ = writeln!(out, "            proxy_pass {proxy_pass};");
            }
            if let Some(ret) = &loc.return_directive {
                match &ret.body_or_url {
                    Some(v) => {
                        let _ = writeln!(out, "            return {} {};", ret.status, v);
                    }
                    None => {
                        let _ = writeln!(out, "            return {};", ret.status);
                    }
                }
            }
            let _ = writeln!(out, "        }}");
        }
        let _ = writeln!(out, "    }}");
    }

    let _ = writeln!(out, "}}");
    out
}

const fn waf_mode_str(mode: WafMode) -> &'static str {
    match mode {
        WafMode::Off => "off",
        WafMode::DetectOnly => "detect_only",
        WafMode::Block => "block",
        WafMode::Challenge => "challenge",
    }
}

fn waf_ruleset_str(ruleset: &WafRuleset) -> String {
    match ruleset {
        WafRuleset::CrsCore => "crs_core".to_owned(),
        WafRuleset::CrsStrict => "crs_strict".to_owned(),
        WafRuleset::Custom(s) => s.clone(),
    }
}
