#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

//! Nginora Data-Plane & Control-Plane Microbenchmark Suite (`harness = false`).
//!
//! Zero-external-dependency statistical microbenchmark runner built on monotonic
//! [`std::time::Instant`] and [`std::hint::black_box`]. Exercises and verifies the
//! quantitative latency & scaling SLOs from `SPECS.md` §3 and `docs/TESTING_STRATEGY.md`:
//! 1. `.conf` Lexing, Recursive-Descent AST Parsing, and Full IR Validation/Compilation
//!    (`nginora-ast` + `nginora-config`, including 1,000-vhost cold startup SLO `< 250 ms`).
//! 2. 5-Tier `server_name` Matching, Hybrid 5-Tier Nginx/Radix/`matchit` `location` Lookup,
//!    10,000-vhost × 10-location (`100,000` routes) Scaling SLO (`< 2 µs` P99), and
//!    Normative 16-Case `proxy_pass` URI Rewriting (`nginora-router`).
//! 3. Fixed-Capacity Sharded `CachePadded` 4-Way Set-Associative Exact GCRA Rate Limiting
//!    and OWASP CRS Linear-Time `aho-corasick` + `regex` Inspection (`nginora-waf`,
//!    including `< 200 µs` P99 WAF overhead SLO and 64 KiB ReDoS linear-time bound `< 5 ms`).

use std::error::Error;
use std::fmt::Write as _;
use std::hint::black_box;
use std::net::{IpAddr, Ipv4Addr};
use std::time::{Duration, Instant};

use nginora_ast::FileId;
use nginora_config::{
    AccessRule, DurationSpec, HttpConfig, LimitReqDirective, LimitReqZoneConfig, ListenConfig,
    LocationConfig, LocationModifier, RateSpec, ServerConfig, SizeBytes, WafConfig, WafMode,
    WafRuleset,
};
use nginora_router::{
    HttpRouter, LazyVarBag, LocationRouter, ProxyPassRewriter, RequestVarContext, ServerId,
    VarEngine, VarTables, VirtualHostEntry, VirtualHostRouter, normalize_request_uri,
};
use nginora_waf::{
    AccessControlList, CrsRuleSet, GcraTable, RealIpResolver, RequestInspectionInput,
    inspect_body_gate,
};

const NGINX_DROPIN_CONF: &str = include_str!("../examples/nginx-dropin.conf");
const NGINORA_PROD_CONF: &str = include_str!("../examples/nginora.conf");

/// CLI options parsed without external dependencies (compatible with `cargo bench` & `cargo test --benches`).
#[derive(Debug, Clone, Default)]
struct BenchCliOptions {
    filter: Option<String>,
    quick: bool,
    json: bool,
}

impl BenchCliOptions {
    fn from_env_args() -> Self {
        let mut opts = Self::default();
        for arg in std::env::args().skip(1) {
            match arg.as_str() {
                "--bench" | "--nocapture" | "--exact" | "--quiet" | "-q" => {}
                "--quick" => opts.quick = true,
                "--json" => opts.json = true,
                other if !other.starts_with('-') && opts.filter.is_none() => {
                    opts.filter = Some(other.to_owned());
                }
                _ => {}
            }
        }
        opts
    }

    fn matches(&self, name: &str) -> bool {
        match &self.filter {
            Some(pattern) => name.contains(pattern.as_str()),
            None => true,
        }
    }
}

/// Summary statistics for a single microbenchmark scenario.
#[derive(Debug, Clone)]
struct BenchResult {
    category: &'static str,
    name: &'static str,
    samples: usize,
    iters_per_sample: u64,
    min_ns: f64,
    mean_ns: f64,
    p50_ns: f64,
    p95_ns: f64,
    p99_ns: f64,
    max_ns: f64,
    ops_per_sec: f64,
    slo_budget_ns: Option<f64>,
    slo_label: Option<&'static str>,
}

impl BenchResult {
    fn slo_passed(&self) -> Option<bool> {
        self.slo_budget_ns.map(|budget| self.p99_ns <= budget)
    }
}

/// Sampling configuration for a benchmark case.
#[derive(Debug, Clone, Copy)]
struct SamplePlan {
    warmup_iters: u64,
    samples: usize,
    iters_per_sample: u64,
    slo_budget_ns: Option<f64>,
    slo_label: Option<&'static str>,
}

impl SamplePlan {
    const fn hot_ns(
        warmup_iters: u64,
        samples: usize,
        iters_per_sample: u64,
        slo_budget_ns: Option<f64>,
        slo_label: Option<&'static str>,
    ) -> Self {
        Self {
            warmup_iters,
            samples,
            iters_per_sample,
            slo_budget_ns,
            slo_label,
        }
    }

    fn adjusted(self, quick: bool) -> Self {
        if !quick {
            return self;
        }
        Self {
            warmup_iters: (self.warmup_iters / 4).max(1),
            samples: (self.samples / 3).max(7),
            iters_per_sample: (self.iters_per_sample / 4).max(1),
            slo_budget_ns: self.slo_budget_ns,
            slo_label: self.slo_label,
        }
    }
}

/// Runs a synchronous closure under `SamplePlan` and computes exact sample percentiles.
fn run_bench<F>(
    category: &'static str,
    name: &'static str,
    plan: SamplePlan,
    mut op: F,
) -> BenchResult
where
    F: FnMut(u64),
{
    let mut step: u64 = 0;
    for _ in 0..plan.warmup_iters {
        op(step);
        step = step.wrapping_add(1);
    }

    let sample_count = plan.samples.max(1);
    let iters = plan.iters_per_sample.max(1);
    let mut per_op_ns: Vec<f64> = Vec::with_capacity(sample_count);
    let mut total_elapsed_ns: f64 = 0.0;

    for _ in 0..sample_count {
        let start = Instant::now();
        for _ in 0..iters {
            op(step);
            step = step.wrapping_add(1);
        }
        let elapsed_ns = start.elapsed().as_secs_f64() * 1_000_000_000.0;
        total_elapsed_ns += elapsed_ns;
        per_op_ns.push(elapsed_ns / (iters as f64));
    }

    per_op_ns.sort_by(f64::total_cmp);

    let total_ops = (sample_count as f64) * (iters as f64);
    let mean_ns = total_elapsed_ns / total_ops;
    let min_ns = per_op_ns.first().copied().unwrap_or(mean_ns);
    let max_ns = per_op_ns.last().copied().unwrap_or(mean_ns);
    let p50_ns = percentile_sorted(&per_op_ns, 0.50);
    let p95_ns = percentile_sorted(&per_op_ns, 0.95);
    let p99_ns = percentile_sorted(&per_op_ns, 0.99);
    let ops_per_sec = if mean_ns > 0.0 {
        1_000_000_000.0 / mean_ns
    } else {
        0.0
    };

    BenchResult {
        category,
        name,
        samples: sample_count,
        iters_per_sample: iters,
        min_ns,
        mean_ns,
        p50_ns,
        p95_ns,
        p99_ns,
        max_ns,
        ops_per_sec,
        slo_budget_ns: plan.slo_budget_ns,
        slo_label: plan.slo_label,
    }
}

fn percentile_sorted(sorted: &[f64], quantile: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let max_idx = sorted.len().saturating_sub(1);
    let raw = ((max_idx as f64) * quantile.clamp(0.0, 1.0)).ceil() as usize;
    let clamped = raw.min(max_idx);
    sorted.get(clamped).copied().unwrap_or(0.0)
}

fn format_duration_ns(ns: f64) -> String {
    if ns < 1_000.0 {
        format!("{ns:>7.1} ns")
    } else if ns < 1_000_000.0 {
        format!("{:>7.2} us", ns / 1_000.0)
    } else {
        format!("{:>7.2} ms", ns / 1_000_000.0)
    }
}

fn format_ops(ops_per_sec: f64) -> String {
    if ops_per_sec >= 1_000_000.0 {
        format!("{:>7.2} Mop/s", ops_per_sec / 1_000_000.0)
    } else if ops_per_sec >= 1_000.0 {
        format!("{:>7.2} Kop/s", ops_per_sec / 1_000.0)
    } else {
        format!("{ops_per_sec:>7.1}  op/s")
    }
}

// ============================================================================
// Fixture Builders
// ============================================================================

/// Generates a realistic `.conf` containing `vhost_count` virtual hosts (each with 4 locations:
/// exact `=`, preferential `^~`, regex `~`, and `/` fallback) to benchmark `SPECS.md` §3 startup SLO.
fn build_synthetic_multi_vhost_conf(vhost_count: usize) -> String {
    let mut conf = String::with_capacity(vhost_count.saturating_mul(360).saturating_add(512));
    conf.push_str(
        "worker_processes auto;\n\
         events { worker_connections 16384; }\n\
         http {\n\
             keepalive_timeout 65s;\n\
             upstream edge_pool {\n\
                 least_conn;\n\
                 server 127.0.0.1:8081 weight=2;\n\
                 server 127.0.0.1:8082 weight=2;\n\
                 keepalive 128;\n\
             }\n",
    );

    for i in 0..vhost_count {
        let default_flag = if i == 0 { " default_server" } else { "" };
        let _ = writeln!(
            conf,
            "    server {{\n\
                     listen 8080{default_flag};\n\
                     server_name tenant-{i:04}.edge.example.com *.tenant-{i:04}.edge.example.com;\n\
                     location = /healthz {{ return 200 \"ok\"; }}\n\
                     location ^~ /static/ {{ root /var/www/static; }}\n\
                     location ~ ^/v1/items/[0-9]+$ {{ proxy_pass http://edge_pool; }}\n\
                     location /api/ {{ proxy_pass http://edge_pool/; }}\n\
                 }}"
        );
    }
    conf.push_str("}\n");
    conf
}

/// Builds a `HttpConfig` with `10,000` `server` blocks × `10` `location` blocks = `100,000` routes
/// (`SPECS.md` §3 & `docs/TESTING_STRATEGY.md` B3 scaling benchmark).
fn build_100k_route_http_config(server_count: usize) -> HttpConfig {
    let mut servers = Vec::with_capacity(server_count);
    for idx in 0..server_count {
        let listen = ListenConfig {
            addr: "0.0.0.0:8080".to_owned(),
            default_server: idx == 0,
            ..ListenConfig::default()
        };
        let server_names = match idx % 20 {
            19 => vec![
                format!("exact-{idx:05}.bench.example.com"),
                format!("*.wild-{idx:05}.bench.example.com"),
                format!("portal-{idx:05}.bench.*"),
            ],
            _ => vec![
                format!("exact-{idx:05}.bench.example.com"),
                format!("*.wild-{idx:05}.bench.example.com"),
            ],
        };

        let locations = vec![
            LocationConfig {
                modifier: LocationModifier::Exact,
                pattern: "/healthz".to_owned(),
                ..LocationConfig::default()
            },
            LocationConfig {
                modifier: LocationModifier::Exact,
                pattern: "/readyz".to_owned(),
                ..LocationConfig::default()
            },
            LocationConfig {
                modifier: LocationModifier::PreferentialPrefix,
                pattern: "/assets/".to_owned(),
                ..LocationConfig::default()
            },
            LocationConfig {
                modifier: LocationModifier::PreferentialPrefix,
                pattern: "/v1/catalog/".to_owned(),
                ..LocationConfig::default()
            },
            LocationConfig {
                modifier: LocationModifier::Prefix,
                pattern: "/".to_owned(),
                proxy_pass: Some("http://edge_pool".to_owned()),
                ..LocationConfig::default()
            },
            LocationConfig {
                modifier: LocationModifier::Prefix,
                pattern: "/api/".to_owned(),
                proxy_pass: Some("http://edge_pool/".to_owned()),
                ..LocationConfig::default()
            },
            LocationConfig {
                modifier: LocationModifier::Prefix,
                pattern: "/api/v2/orders/".to_owned(),
                proxy_pass: Some("http://edge_pool/v2/".to_owned()),
                ..LocationConfig::default()
            },
            LocationConfig {
                modifier: LocationModifier::Matchit,
                pattern: "/v1/users/{user_id}/orders/{order_id}".to_owned(),
                proxy_pass: Some("http://edge_pool".to_owned()),
                ..LocationConfig::default()
            },
            LocationConfig {
                modifier: LocationModifier::RegexCaseInsensitive,
                pattern: r"\.(png|jpg|webp|svg)$".to_owned(),
                ..LocationConfig::default()
            },
            LocationConfig {
                modifier: LocationModifier::RegexCaseSensitive,
                pattern: r"^/legacy/v[0-9]+/items/[0-9]+$".to_owned(),
                proxy_pass: Some("http://edge_pool".to_owned()),
                ..LocationConfig::default()
            },
        ];

        servers.push(ServerConfig {
            listens: vec![listen],
            server_names,
            locations,
            ..ServerConfig::default()
        });
    }

    HttpConfig {
        servers,
        ..HttpConfig::default()
    }
}

// ============================================================================
// Suite 1: `.conf` Parsing & IR Compilation (`nginora-ast` + `nginora-config`)
// ============================================================================

fn bench_suite_conf_parsing(
    opts: &BenchCliOptions,
    results: &mut Vec<BenchResult>,
) -> Result<(), Box<dyn Error>> {
    let cat = "1. conf_parse_compile";

    // Sanity check fixtures once upfront.
    let dropin_ast = nginora_ast::parse_str(FileId(0), NGINX_DROPIN_CONF)?;
    black_box(&dropin_ast);
    let prod_compiled = nginora_config::compile_from_str(NGINORA_PROD_CONF)
        .map_err(|diags| format!("examples/nginora.conf failed compile: {diags:?}"))?;
    black_box(&prod_compiled);

    if opts.matches("ast_parse_nginx_dropin") {
        let plan = SamplePlan::hot_ns(50, 40, 200, None, None).adjusted(opts.quick);
        let res = run_bench(cat, "ast_parse_nginx_dropin", plan, |_| {
            let parsed = nginora_ast::parse_str(FileId(0), black_box(NGINX_DROPIN_CONF));
            let _ = black_box(parsed);
        });
        results.push(res);
    }

    if opts.matches("ast_parse_nginora_prod") {
        let plan = SamplePlan::hot_ns(40, 40, 100, None, None).adjusted(opts.quick);
        let res = run_bench(cat, "ast_parse_nginora_prod", plan, |_| {
            let parsed = nginora_ast::parse_str(FileId(0), black_box(NGINORA_PROD_CONF));
            let _ = black_box(parsed);
        });
        results.push(res);
    }

    if opts.matches("ast_format_roundtrip_prod") {
        let plan = SamplePlan::hot_ns(30, 35, 80, None, None).adjusted(opts.quick);
        let res = run_bench(cat, "ast_format_roundtrip_prod", plan, |_| {
            let formatted = nginora_ast::format_config(&dropin_ast);
            let _ = black_box(formatted);
        });
        results.push(res);
    }

    if opts.matches("config_compile_nginx_dropin") {
        let plan = SamplePlan::hot_ns(30, 40, 80, None, None).adjusted(opts.quick);
        let res = run_bench(cat, "config_compile_nginx_dropin", plan, |_| {
            let out = nginora_config::compile_from_str(black_box(NGINX_DROPIN_CONF));
            let _ = black_box(out);
        });
        results.push(res);
    }

    if opts.matches("config_compile_nginora_prod") {
        let plan = SamplePlan::hot_ns(25, 40, 50, None, None).adjusted(opts.quick);
        let res = run_bench(cat, "config_compile_nginora_prod", plan, |_| {
            let out = nginora_config::compile_from_str(black_box(NGINORA_PROD_CONF));
            let _ = black_box(out);
        });
        results.push(res);
    }

    if opts.matches("config_compile_1000_vhosts_slo") {
        let thousand_vhost_conf = build_synthetic_multi_vhost_conf(1_000);
        // Verify clean parse + IR compile + HttpRouter compile once before timing.
        let initial = nginora_config::compile_from_str(&thousand_vhost_conf)
            .map_err(|d| format!("1000-vhost synthetic config failed: {d:?}"))?;
        let router = HttpRouter::compile(&initial.config.http)?;
        black_box(&router);

        // SPECS.md §3 SLO: Startup Time (1,000 virtual hosts) < 250 ms cold parse, validate, compile.
        let slo_250ms_ns = 250_000_000.0;
        let plan = SamplePlan::hot_ns(
            2,
            11,
            1,
            Some(slo_250ms_ns),
            Some("SPECS §3 < 250 ms (1k vhosts)"),
        )
        .adjusted(opts.quick);
        let res = run_bench(cat, "config_compile_1000_vhosts_slo", plan, |_| {
            if let Ok(compiled) = nginora_config::compile_from_str(black_box(&thousand_vhost_conf))
            {
                let built = HttpRouter::compile(&compiled.config.http);
                let _ = black_box(built);
            }
        });
        results.push(res);
    }

    Ok(())
}

// ============================================================================
// Suite 2: 5-Tier `server_name` + Hybrid `location` + `proxy_pass` (`nginora-router`)
// ============================================================================

fn bench_suite_router(
    opts: &BenchCliOptions,
    results: &mut Vec<BenchResult>,
) -> Result<(), Box<dyn Error>> {
    let cat = "2. router_lookup_rewrite";

    // Build a multi-tier VirtualHostRouter covering all 5 Nginx `server_name` tiers.
    let s0 = vec!["_".to_owned()];
    let s1 = vec![
        "api.example.com".to_owned(),
        "gateway.example.com".to_owned(),
    ];
    let s2 = vec!["*.example.com".to_owned()];
    let s3 = vec!["*.us-east.api.example.com".to_owned()];
    let s4 = vec!["www.partner.*".to_owned()];
    let s5 = vec![r"~^tenant-(?<id>[0-9]+)\.saas\.example\.org$".to_owned()];

    let vhost_entries = vec![
        VirtualHostEntry {
            server_id: ServerId(0),
            server_names: &s0,
            default_server: true,
        },
        VirtualHostEntry {
            server_id: ServerId(1),
            server_names: &s1,
            default_server: false,
        },
        VirtualHostEntry {
            server_id: ServerId(2),
            server_names: &s2,
            default_server: false,
        },
        VirtualHostEntry {
            server_id: ServerId(3),
            server_names: &s3,
            default_server: false,
        },
        VirtualHostEntry {
            server_id: ServerId(4),
            server_names: &s4,
            default_server: false,
        },
        VirtualHostEntry {
            server_id: ServerId(5),
            server_names: &s5,
            default_server: false,
        },
    ];
    let vhost_router = VirtualHostRouter::compile(&vhost_entries)?;

    if opts.matches("vhost_5tier_exact_fast") {
        let plan = SamplePlan::hot_ns(2_000, 50, 5_000, None, None).adjusted(opts.quick);
        let res = run_bench(cat, "vhost_5tier_exact_fast", plan, |_| {
            let m = vhost_router.match_host_fast(black_box("api.example.com"));
            black_box(m);
        });
        results.push(res);
    }

    if opts.matches("vhost_5tier_leading_wildcard") {
        let plan = SamplePlan::hot_ns(2_000, 50, 5_000, None, None).adjusted(opts.quick);
        let res = run_bench(cat, "vhost_5tier_leading_wildcard", plan, |_| {
            let m = vhost_router.match_host_fast(black_box("edge-01.us-east.api.example.com"));
            black_box(m);
        });
        results.push(res);
    }

    if opts.matches("vhost_5tier_trailing_wildcard") {
        let plan = SamplePlan::hot_ns(2_000, 50, 5_000, None, None).adjusted(opts.quick);
        let res = run_bench(cat, "vhost_5tier_trailing_wildcard", plan, |_| {
            let m = vhost_router.match_host_fast(black_box("www.partner.co.uk"));
            black_box(m);
        });
        results.push(res);
    }

    if opts.matches("vhost_5tier_regex_captures") {
        let plan = SamplePlan::hot_ns(1_000, 50, 2_000, None, None).adjusted(opts.quick);
        let res = run_bench(cat, "vhost_5tier_regex_captures", plan, |_| {
            let m = vhost_router.match_host(black_box("tenant-4096.saas.example.org"));
            black_box(m);
        });
        results.push(res);
    }

    // Hybrid 5-tier LocationRouter (`=`, `^~`, compressed Radix prefix, `~matchit`, `~`/`~*` RegexSet).
    let loc_configs = vec![
        LocationConfig {
            modifier: LocationModifier::Prefix,
            pattern: "/".to_owned(),
            ..LocationConfig::default()
        },
        LocationConfig {
            modifier: LocationModifier::Exact,
            pattern: "/edge-health".to_owned(),
            ..LocationConfig::default()
        },
        LocationConfig {
            modifier: LocationModifier::PreferentialPrefix,
            pattern: "/v1/catalog/".to_owned(),
            ..LocationConfig::default()
        },
        LocationConfig {
            modifier: LocationModifier::Prefix,
            pattern: "/api/v1/".to_owned(),
            ..LocationConfig::default()
        },
        LocationConfig {
            modifier: LocationModifier::Prefix,
            pattern: "/api/v1/payments/settlements/".to_owned(),
            ..LocationConfig::default()
        },
        LocationConfig {
            modifier: LocationModifier::Matchit,
            pattern: "/v2/tenants/{tenant_id}/invoices/{invoice_id}".to_owned(),
            ..LocationConfig::default()
        },
        LocationConfig {
            modifier: LocationModifier::RegexCaseInsensitive,
            pattern: r"\.(css|js|png|webp|woff2)$".to_owned(),
            ..LocationConfig::default()
        },
        LocationConfig {
            modifier: LocationModifier::RegexCaseSensitive,
            pattern: r"^/legacy/orders/([0-9]{4,10})/receipt$".to_owned(),
            ..LocationConfig::default()
        },
    ];
    let loc_router = LocationRouter::compile(&loc_configs)?;

    if opts.matches("location_tier1_exact_fast") {
        let plan = SamplePlan::hot_ns(2_000, 50, 5_000, None, None).adjusted(opts.quick);
        let res = run_bench(cat, "location_tier1_exact_fast", plan, |_| {
            let m = loc_router.match_location_fast(black_box("/edge-health"));
            black_box(m);
        });
        results.push(res);
    }

    if opts.matches("location_tier3_preferential_prefix") {
        let plan = SamplePlan::hot_ns(2_000, 50, 5_000, None, None).adjusted(opts.quick);
        let res = run_bench(cat, "location_tier3_preferential_prefix", plan, |_| {
            let m = loc_router.match_location_fast(black_box("/v1/catalog/electronics/sku-91.png"));
            black_box(m);
        });
        results.push(res);
    }

    if opts.matches("location_radix_longest_prefix") {
        let plan = SamplePlan::hot_ns(2_000, 50, 5_000, None, None).adjusted(opts.quick);
        let res = run_bench(cat, "location_radix_longest_prefix", plan, |_| {
            let m = loc_router
                .match_location_fast(black_box("/api/v1/payments/settlements/2026/batch-42"));
            black_box(m);
        });
        results.push(res);
    }

    if opts.matches("location_matchit_param_extract") {
        let plan = SamplePlan::hot_ns(1_000, 50, 2_500, None, None).adjusted(opts.quick);
        let res = run_bench(cat, "location_matchit_param_extract", plan, |_| {
            let m = loc_router.match_location(black_box("/v2/tenants/acme-prod/invoices/inv-8891"));
            black_box(m);
        });
        results.push(res);
    }

    if opts.matches("location_tier4_regex_captures") {
        let plan = SamplePlan::hot_ns(1_000, 50, 2_000, None, None).adjusted(opts.quick);
        let res = run_bench(cat, "location_tier4_regex_captures", plan, |_| {
            let m = loc_router.match_location(black_box("/legacy/orders/984512/receipt"));
            black_box(m);
        });
        results.push(res);
    }

    // 10,000 Virtual Hosts × 10 Locations = 100,000 Routes Scaling SLO (`SPECS.md` §3: < 2 µs P99).
    if opts.matches("router_100k_routes_lookup_slo") {
        let big_http = build_100k_route_http_config(10_000);
        let big_router = HttpRouter::compile(&big_http)?;
        let big_vhost = big_router
            .virtual_host_router("0.0.0.0:8080")
            .ok_or("missing 0.0.0.0:8080 listener in 100k router")?;

        let sample_hosts: [&str; 8] = [
            "exact-00007.bench.example.com",
            "api.wild-01420.bench.example.com",
            "exact-04999.bench.example.com",
            "edge.wild-07321.bench.example.com",
            "portal-03999.bench.co.uk",
            "exact-09998.bench.example.com",
            "sub.wild-08888.bench.example.com",
            "unknown-fallback.bench.example.com",
        ];
        let sample_uris: [&str; 8] = [
            "/healthz",
            "/v1/catalog/books/rust",
            "/api/v2/orders/list",
            "/assets/app.bundle.webp",
            "/api/status",
            "/readyz",
            "/photo/banner.png",
            "/index.html",
        ];

        // SPECS.md §3 SLO: < 2 µs (2,000 ns) P99 lookup across 10,000 servers × 10 locations.
        let slo_2us_ns = 2_000.0;
        let plan = SamplePlan::hot_ns(
            2_000,
            60,
            2_000,
            Some(slo_2us_ns),
            Some("SPECS §3 < 2 us P99 (100k routes)"),
        )
        .adjusted(opts.quick);
        let res = run_bench(cat, "router_100k_routes_lookup_slo", plan, |step| {
            let idx = (step as usize) & 7;
            let host = sample_hosts.get(idx).copied().unwrap_or("localhost");
            let uri = sample_uris.get(idx).copied().unwrap_or("/");
            let hm = big_vhost.match_host_fast(black_box(host));
            if let Some(srv) = big_router.server(hm.server_id) {
                let lm = srv.location_router.match_location_fast(black_box(uri));
                black_box(lm);
            }
        });
        results.push(res);
    }

    // `proxy_pass` URI Rewriting (Static Raw, Static Prefix Replace + Decode, Dynamic `$var`).
    let pp_raw =
        ProxyPassRewriter::compile("http://api_cluster", LocationModifier::Prefix, "/api/")?;
    let pp_prefix =
        ProxyPassRewriter::compile("http://api_cluster/v2/", LocationModifier::Prefix, "/api/")?;
    let pp_dynamic = ProxyPassRewriter::compile(
        "http://$backend_pool/internal$uri$is_args$args",
        LocationModifier::Prefix,
        "/api/",
    )?;
    let var_tables = VarTables::default();

    if opts.matches("proxy_pass_static_raw_preserve") {
        let raw_target = "/api/v1/users/a%2Fb?limit=25&cursor=xyz";
        let norm = normalize_request_uri(raw_target, true)?;
        let plan = SamplePlan::hot_ns(2_000, 50, 4_000, None, None).adjusted(opts.quick);
        let res = run_bench(cat, "proxy_pass_static_raw_preserve", plan, |_| {
            let ctx = RequestVarContext {
                method: "GET",
                scheme: "https",
                host: "api.example.com",
                http_host: "api.example.com",
                uri: &norm.uri,
                request_uri: raw_target,
                args: &norm.args,
                server_protocol: "HTTP/1.1",
                ..RequestVarContext::default()
            };
            let mut bag = LazyVarBag::new();
            let mut engine = VarEngine::new(&var_tables, &ctx, &mut bag);
            let out =
                ProxyPassRewriter::rewrite(&pp_raw, black_box(raw_target), &mut engine, false);
            let _ = black_box(out);
        });
        results.push(res);
    }

    if opts.matches("proxy_pass_static_prefix_rewrite") {
        let raw_target = "/api/orders/2026%2F04/summary?expand=items";
        let plan = SamplePlan::hot_ns(2_000, 50, 3_000, None, None).adjusted(opts.quick);
        let res = run_bench(cat, "proxy_pass_static_prefix_rewrite", plan, |_| {
            if let Ok(norm) = normalize_request_uri(black_box(raw_target), true) {
                let ctx = RequestVarContext {
                    method: "GET",
                    scheme: "https",
                    host: "api.example.com",
                    http_host: "api.example.com",
                    uri: &norm.uri,
                    request_uri: raw_target,
                    args: &norm.args,
                    server_protocol: "HTTP/2.0",
                    ..RequestVarContext::default()
                };
                let mut bag = LazyVarBag::new();
                let mut engine = VarEngine::new(&var_tables, &ctx, &mut bag);
                let out = ProxyPassRewriter::rewrite(&pp_prefix, raw_target, &mut engine, false);
                let _ = black_box(out);
            }
        });
        results.push(res);
    }

    if opts.matches("proxy_pass_dynamic_var_template") {
        let raw_target = "/api/checkout?currency=USD";
        let norm = normalize_request_uri(raw_target, true)?;
        let plan = SamplePlan::hot_ns(1_500, 50, 2_500, None, None).adjusted(opts.quick);
        let res = run_bench(cat, "proxy_pass_dynamic_var_template", plan, |_| {
            let ctx = RequestVarContext {
                method: "POST",
                scheme: "https",
                host: "api.example.com",
                http_host: "api.example.com",
                uri: &norm.uri,
                request_uri: raw_target,
                args: &norm.args,
                server_protocol: "HTTP/2.0",
                ..RequestVarContext::default()
            };
            let mut bag = LazyVarBag::new();
            bag.set_var("backend_pool", "payments_blue:8080");
            let mut engine = VarEngine::new(&var_tables, &ctx, &mut bag);
            let out =
                ProxyPassRewriter::rewrite(&pp_dynamic, black_box(raw_target), &mut engine, false);
            let _ = black_box(out);
        });
        results.push(res);
    }

    Ok(())
}

// ============================================================================
// Suite 3: Sharded GCRA Rate Limiter + OWASP CRS Linear WAF (`nginora-waf`)
// ============================================================================

fn bench_suite_waf(
    opts: &BenchCliOptions,
    results: &mut Vec<BenchResult>,
) -> Result<(), Box<dyn Error>> {
    let cat = "3. waf_gcra_owasp_crs";

    let t0 = Instant::now();
    let gcra_zone = LimitReqZoneConfig {
        name: "edge_api_rl".to_owned(),
        key: "$binary_remote_addr".to_owned(),
        memory_size: SizeBytes(4 * 1024 * 1024), // 4 MiB -> 65,536 64-byte buckets (262,144 ways)
        rate: RateSpec {
            requests: 100_000,
            period: DurationSpec::from_secs(1),
        },
    };
    let gcra_table = GcraTable::new_at(&gcra_zone, t0);
    let gcra_directive = LimitReqDirective {
        zone: "edge_api_rl".to_owned(),
        burst: 500,
        nodelay: true,
        delay: None,
        dry_run: false,
    };

    if opts.matches("waf_gcra_hot_key_check") {
        let plan = SamplePlan::hot_ns(2_000, 50, 5_000, None, None).adjusted(opts.quick);
        let res = run_bench(cat, "waf_gcra_hot_key_check", plan, |step| {
            let now = t0 + Duration::from_micros(step.saturating_mul(20));
            let dec = gcra_table.check_at(black_box("203.0.113.42"), &gcra_directive, 429, now);
            black_box(dec);
        });
        results.push(res);
    }

    if opts.matches("waf_gcra_spoofed_64k_ips") {
        // Pre-format 4,096 rotating IPs so benchmark measures GCRA shard/bucket lookup & CAS,
        // not `Ipv4Addr::to_string` formatting overhead.
        let mut ip_ring: Vec<String> = Vec::with_capacity(4_096);
        for i in 0..4_096_u32 {
            ip_ring.push(Ipv4Addr::from(0xc633_0000_u32.saturating_add(i)).to_string());
        }
        let plan = SamplePlan::hot_ns(2_000, 50, 5_000, None, None).adjusted(opts.quick);
        let res = run_bench(cat, "waf_gcra_spoofed_64k_ips", plan, |step| {
            let key = ip_ring
                .get((step as usize) & 4_095)
                .map_or("198.51.100.1", String::as_str);
            let now = t0 + Duration::from_nanos(step.saturating_mul(500));
            let dec = gcra_table.check_at(black_box(key), &gcra_directive, 429, now);
            black_box(dec);
        });
        results.push(res);
    }

    let crs_core = CrsRuleSet::compile(&WafRuleset::CrsCore, &[], &[])?;
    let crs_strict = CrsRuleSet::compile(&WafRuleset::CrsStrict, &[], &[])?;

    if opts.matches("waf_crs_clean_get_fast_path") {
        let clean_get = RequestInspectionInput {
            method: "GET",
            uri: "/v1/catalog/products/sku-98412",
            query: Some("currency=USD&locale=en-US&limit=20"),
            host: Some("api.example.com"),
            user_agent: Some("Mozilla/5.0 (Macintosh; Intel Mac OS X 14_5) AppleWebKit/537.36"),
            cookies: Some("theme=dark; locale=en_US"),
            extra_headers: &[
                ("Accept", "application/json"),
                ("Accept-Encoding", "br, zstd, gzip"),
            ],
            content_length: None,
            body: None,
            body_truncated: false,
        };
        let plan = SamplePlan::hot_ns(1_000, 50, 2_000, None, None).adjusted(opts.quick);
        let res = run_bench(cat, "waf_crs_clean_get_fast_path", plan, |_| {
            let eval = crs_core.evaluate(black_box(&clean_get), 5);
            black_box(eval);
        });
        results.push(res);
    }

    let clean_json_body: &[u8] = br#"{"order_id":"ord_01J8Z5K7M9","customer":"alice@example.com","items":[{"sku":"SKU-1042","qty":2,"price_cents":4999},{"sku":"SKU-8810","qty":1,"price_cents":12900}],"shipping":{"city":"San Francisco","country":"US","note":"please select front-door dropoff window"}}"#;

    if opts.matches("waf_crs_clean_post_json_1kb") {
        let waf_cfg = WafConfig {
            mode: WafMode::Block,
            ruleset: WafRuleset::CrsCore,
            ..WafConfig::default()
        };
        let clean_post = RequestInspectionInput {
            method: "POST",
            uri: "/v1/orders/checkout",
            query: Some("idempotency_key=9b1deb4d-3b7d-4bad-9bdd-2b0d7b3dcb6d"),
            host: Some("api.example.com"),
            user_agent: Some("NginoraSDK/1.4.0 (+https://example.com)"),
            cookies: Some("__Host-sess=eyJhbGciOiJFZERTQSJ9.payload"),
            extra_headers: &[("Content-Type", "application/json; charset=utf-8")],
            content_length: Some(clean_json_body.len() as u64),
            body: Some(clean_json_body),
            body_truncated: false,
        };
        let plan = SamplePlan::hot_ns(1_000, 50, 1_500, None, None).adjusted(opts.quick);
        let res = run_bench(cat, "waf_crs_clean_post_json_1kb", plan, |_| {
            let gate = inspect_body_gate(
                &waf_cfg,
                "POST",
                Some("application/json; charset=utf-8"),
                None,
                Some(clean_json_body.len() as u64),
            );
            black_box(gate);
            let eval = crs_core.evaluate(black_box(&clean_post), 5);
            black_box(eval);
        });
        results.push(res);
    }

    if opts.matches("waf_crs_attack_sqli_xss_lfi") {
        let attack_req = RequestInspectionInput {
            method: "POST",
            uri: "/download/%252e%252e%252fetc/passwd",
            query: Some(
                "id=1%27+UN%2f%2a%2a%2fION+SEL%2f%2a%2a%2fECT+username,password+FROM+users--",
            ),
            host: Some("api.example.com"),
            user_agent: Some("sqlmap/1.8.2"),
            cookies: None,
            extra_headers: &[("Content-Type", "application/json")],
            content_length: Some(64),
            body: Some(br#"{"comment":"<script>alert(document.cookie)</script>"}"#),
            body_truncated: false,
        };
        let plan = SamplePlan::hot_ns(500, 45, 800, None, None).adjusted(opts.quick);
        let res = run_bench(cat, "waf_crs_attack_sqli_xss_lfi", plan, |_| {
            let eval = crs_core.evaluate(black_box(&attack_req), 5);
            black_box(eval);
        });
        results.push(res);
    }

    if opts.matches("waf_crs_redos_64k_linear_slo") {
        // 64 KiB pathological near-match buffer (repeated quotes, whitespace, nested tags, and
        // partial SQL/HTML tokens without closing delimiters that trigger catastrophic exponential
        // backtracking in PCRE engines, but execute in strict O(n) in Rust's `aho-corasick` + `regex`).
        let chunk = b"select_column_value='aaaaaaaaaaaaaaaaaaaaaaaaaaaa' <div attr=\"bbbbbbbbbbbbbbbbbbbb\" ";
        let mut adversarial_64k = Vec::with_capacity(65_536);
        while adversarial_64k.len().saturating_add(chunk.len()) <= 65_536 {
            adversarial_64k.extend_from_slice(chunk);
        }
        let redos_input = RequestInspectionInput {
            method: "POST",
            uri: "/v1/documents/import",
            query: Some("format=raw&validate=true"),
            host: Some("api.example.com"),
            user_agent: Some("Mozilla/5.0"),
            cookies: None,
            extra_headers: &[("Content-Type", "text/plain")],
            content_length: Some(adversarial_64k.len() as u64),
            body: Some(&adversarial_64k),
            body_truncated: false,
        };

        // docs/TESTING_STRATEGY.md §2.3: < 5 ms worst-case on 64 KiB adversarial input.
        let slo_5ms_ns = 5_000_000.0;
        let plan = SamplePlan::hot_ns(
            15,
            25,
            5,
            Some(slo_5ms_ns),
            Some("TESTING_STRATEGY §2.3 < 5 ms (64 KiB)"),
        )
        .adjusted(opts.quick);
        let res = run_bench(cat, "waf_crs_redos_64k_linear_slo", plan, |_| {
            let eval = crs_strict.evaluate(black_box(&redos_input), 5);
            black_box(eval);
        });
        results.push(res);
    }

    if opts.matches("waf_combined_overhead_slo") {
        // SPECS.md §3 SLO: WAF Core Ruleset Overhead (CRS core + rate limiting + real_ip + CIDR ACL) < 0.20 ms (200 µs) P99.
        let real_ip = RealIpResolver::compile(
            &["10.0.0.0/8".to_owned(), "172.16.0.0/12".to_owned()],
            Some("X-Forwarded-For"),
            true,
        )?;
        let acl = AccessControlList::compile(&[
            AccessRule::Deny("198.51.100.0/24".to_owned()),
            AccessRule::Deny("2001:db8:dead::/48".to_owned()),
            AccessRule::Allow("all".to_owned()),
        ])?;
        let peer_ip: IpAddr = "10.0.4.12".parse()?;
        let clean_req = RequestInspectionInput {
            method: "POST",
            uri: "/v1/orders/checkout",
            query: Some("client=web"),
            host: Some("api.example.com"),
            user_agent: Some("Mozilla/5.0 (X11; Linux x86_64) Gecko/20100101 Firefox/128.0"),
            cookies: Some("sid=0192f8a1b4c27d009123abcdef012345"),
            extra_headers: &[("Content-Type", "application/json")],
            content_length: Some(clean_json_body.len() as u64),
            body: Some(clean_json_body),
            body_truncated: false,
        };

        let slo_200us_ns = 200_000.0;
        let plan = SamplePlan::hot_ns(
            1_000,
            60,
            1_000,
            Some(slo_200us_ns),
            Some("SPECS §3 < 200 us P99 (WAF + GCRA)"),
        )
        .adjusted(opts.quick);
        let res = run_bench(cat, "waf_combined_overhead_slo", plan, |step| {
            let client_ip = real_ip.resolve(
                peer_ip,
                false,
                None,
                black_box(Some("203.0.113.77, 10.0.1.9")),
            );
            let acl_dec = acl.check(client_ip);
            let now = t0 + Duration::from_micros(step.saturating_mul(20));
            let rl_dec = gcra_table.check_at("203.0.113.77", &gcra_directive, 429, now);
            let crs_dec = crs_core.evaluate(black_box(&clean_req), 5);
            black_box((acl_dec, rl_dec, crs_dec));
        });
        results.push(res);
    }

    Ok(())
}

// ============================================================================
// Reporting & Entrypoint
// ============================================================================

fn print_human_report(results: &[BenchResult]) {
    println!(
        "======================================================================================================================="
    );
    println!(" Nginora Microbenchmark Suite (std::time::Instant, zero external benchmark deps)");
    println!(
        "======================================================================================================================="
    );
    println!(
        "{:<24} {:<34} {:>10} {:>10} {:>10} {:>13}  SLO Gate",
        "Category", "Benchmark", "P50", "P99", "Mean", "Throughput"
    );
    println!(
        "-----------------------------------------------------------------------------------------------------------------------"
    );

    for r in results {
        let slo_col = match (r.slo_passed(), r.slo_label) {
            (Some(true), Some(lbl)) => format!("PASS ({lbl})"),
            (Some(false), Some(lbl)) => format!("WARN ({lbl})"),
            _ => "-".to_owned(),
        };
        println!(
            "{:<24} {:<34} {:>10} {:>10} {:>10} {:>13}  {}",
            r.category,
            r.name,
            format_duration_ns(r.p50_ns),
            format_duration_ns(r.p99_ns),
            format_duration_ns(r.mean_ns),
            format_ops(r.ops_per_sec),
            slo_col
        );
    }
    println!(
        "======================================================================================================================="
    );
}

fn print_json_report(results: &[BenchResult]) {
    println!("[");
    for (idx, r) in results.iter().enumerate() {
        let comma = if idx + 1 < results.len() { "," } else { "" };
        let slo_status = match r.slo_passed() {
            Some(true) => "\"pass\"",
            Some(false) => "\"fail\"",
            None => "null",
        };
        println!(
            "  {{\"category\":\"{}\",\"name\":\"{}\",\"samples\":{},\"iters_per_sample\":{},\"min_ns\":{:.2},\"p50_ns\":{:.2},\"p95_ns\":{:.2},\"p99_ns\":{:.2},\"max_ns\":{:.2},\"mean_ns\":{:.2},\"ops_per_sec\":{:.2},\"slo_status\":{}}}{}",
            r.category,
            r.name,
            r.samples,
            r.iters_per_sample,
            r.min_ns,
            r.p50_ns,
            r.p95_ns,
            r.p99_ns,
            r.max_ns,
            r.mean_ns,
            r.ops_per_sec,
            slo_status,
            comma
        );
    }
    println!("]");
}

fn main() -> Result<(), Box<dyn Error>> {
    let opts = BenchCliOptions::from_env_args();
    let mut results = Vec::with_capacity(24);

    bench_suite_conf_parsing(&opts, &mut results)?;
    bench_suite_router(&opts, &mut results)?;
    bench_suite_waf(&opts, &mut results)?;

    if opts.json {
        print_json_report(&results);
    } else {
        print_human_report(&results);
    }

    Ok(())
}
