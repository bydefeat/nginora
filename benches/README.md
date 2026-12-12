# Nginora Benchmark Suite (`benches/`)

This directory contains Nginora's **Layer-6 Performance, Scale & SLO Verification Suite** (defined in [`SPECS.md`](../SPECS.md#3-quantitative-service-level-objectives-slos--targets) §3 and [`docs/TESTING_STRATEGY.md`](../docs/TESTING_STRATEGY.md#6-layer-6--performance-scale--24-hour-soak-benchmarks) §6), organized into two complementary harnesses:

1. **In-Process Rust Microbenchmarks ([`benches/micro_benchmarks.rs`](micro_benchmarks.rs))**:
   Zero-external-dependency statistical microbenchmark runner (`harness = false`, `#![forbid(unsafe_code)]`) built on monotonic `std::time::Instant` and `std::hint::black_box`. Measures pure data-plane and control-plane hot paths in nanoseconds/microseconds without loopback socket noise:
   - **Suite 1 (`.conf` Parse & IR Compile)**: `nginora-ast` lexing/parsing/formatting and `nginora-config` include/inheritance/validation lowering, including the **1,000-virtual-host cold startup compile SLO (`< 250 ms`)**.
   - **Suite 2 (5-Tier Router & `proxy_pass` URI Rewrite)**: `nginora-router` 5-tier `server_name` (`AHashMap`, `ReversedDomainTrie`, `ForwardDomainTrie`, linear `RegexSet`), hybrid 5-tier `location` (`=`, `^~`, compressed `PrefixRadixTrie`, `matchit`, `RegexSet`), **`10,000` `server` × `10` `location` (`100,000` routes) lookup scaling SLO (`< 2 µs` P99)**, and 16-case `proxy_pass` URI rewriting.
   - **Suite 3 (Sharded GCRA Rate Limiter & OWASP CRS Linear WAF)**: `nginora-waf` fixed-capacity `CachePadded` 4-way set-associative exact GCRA rate checks (hot key + 64k spoofed-IP DDoS rotation), OWASP CRS `aho-corasick` + linear-time `regex` inspection (`crs_core` & `crs_strict` PL4), **64 KiB adversarial ReDoS bound (`< 5 ms`)**, and **combined WAF + GCRA P99 overhead SLO (`< 200 µs`)**.

2. **End-to-End Load & `nginx:stable` Comparison Harness ([`benches/scripts/`](scripts/) & [`benches/configs/`](configs/))**:
   Executable `wrk2` / `oha` / `h2load` scripts and matched `.conf` configurations comparing `nginora` head-to-head against official `nginx` across HTTP/1.1 keepalive proxying (`B1`), HTTP/2 + TLS 1.3 multiplexing (`B2`), mixed clean/attack WAF traffic (`B4`), and zero-drop Tier-1 `SIGHUP` reload memory/latency (`B5`).

---

## 1. Running In-Process Microbenchmarks (`micro_benchmarks.rs`)

### Standard Invocation

```bash
cargo bench --bench micro_benchmarks
```

### Offline macOS ARM64 Invocation (Homebrew OpenSSL 3)

```bash
OPENSSL_DIR=/opt/homebrew/opt/openssl@3 \
OPENSSL_NO_VENDOR=1 \
cargo bench --bench micro_benchmarks --offline
```

### Filtering, Quick Smoke Mode & JSON Output

`benches/micro_benchmarks.rs` accepts optional CLI flags after `--`:

```bash
# Run only benchmarks matching a substring (e.g., "slo", "router", "gcra", "crs")
cargo bench --bench micro_benchmarks -- slo

# Fast CI smoke run (reduced warmup & sample iterations)
cargo bench --bench micro_benchmarks -- --quick

# Emit machine-readable JSON array for CI regression tracking
cargo bench --bench micro_benchmarks -- --json > /tmp/nginora-microbench.json
```

---

## 2. Quantitative SLO Summary (`SPECS.md` §3 & `TESTING_STRATEGY.md`)

| SLO Gate | Benchmark ID | Target Budget | Measured P50 | Measured P99 | Headroom | Status |
| :--- | :--- | :--- | ---: | ---: | ---: | :---: |
| **1,000 Virtual Hosts Cold Parse + Validate + Compile** | `config_compile_1000_vhosts_slo` | `< 250.00 ms` | `150.86 ms` | `228.68 ms` | `1.09x` (`1.65x` P50) | **PASS** |
| **100,000 Routes Lookup (`10,000` `server` × `10` `location`)** | `router_100k_routes_lookup_slo` | `< 2.00 µs` P99 | `162.3 ns` | `197.6 ns` | **`10.1x` faster** | **PASS** |
| **WAF Core Ruleset + GCRA + Real-IP + CIDR Overhead** | `waf_combined_overhead_slo` | `< 200.00 µs` P99 | `3.21 µs` | `4.04 µs` | **`49.5x` faster** | **PASS** |
| **64 KiB Adversarial ReDoS Payload (`crs_strict` PL4)** | `waf_crs_redos_64k_linear_slo` | `< 5.00 ms` P99 | `451.62 µs` | `540.00 µs` | **`9.3x` faster** | **PASS** |

---

## 3. Recorded Baseline Numbers

- **Reference Host**: Apple M1 Pro (`aarch64-apple-darwin`, 10 CPU cores, 32 GiB unified RAM)
- **Toolchain & Profile**: Rust Edition 2024 (`rustc 1.99.1`), Cargo `bench` / `release` profile (`opt-level = 3`, `lto = "thin"`, `codegen-units = 1`, `#![forbid(unsafe_code)]`)
- **Methodology**: Per-case warmup iterations followed by 11–60 timed batches (`std::time::Instant` + `std::hint::black_box`), sorting batch per-op latencies to report exact `P50`, `P99`, arithmetic `Mean`, and sustained single-core `Throughput`.

### Suite 1 — `.conf` Lexing, AST Parsing, Formatting & IR Compilation (`nginora-ast` + `nginora-config`)

| Benchmark | Workload Description | P50 | P99 | Mean | Throughput |
| :--- | :--- | ---: | ---: | ---: | ---: |
| `ast_parse_nginx_dropin` | `nginora_ast::parse_str` on [`examples/nginx-dropin.conf`](../examples/nginx-dropin.conf) (96 lines) | `73.90 µs` | `121.42 µs` | `76.13 µs` | `13.13 Kop/s` |
| `ast_parse_nginora_prod` | `nginora_ast::parse_str` on [`examples/nginora.conf`](../examples/nginora.conf) (248 lines) | `194.30 µs` | `217.74 µs` | `194.94 µs` | `5.13 Kop/s` |
| `ast_format_roundtrip_prod` | `nginora_ast::format_config` lossless AST-to-`.conf` formatting | `1.85 µs` | `2.28 µs` | `1.88 µs` | `533.13 Kop/s` |
| `config_compile_nginx_dropin` | `nginora_config::compile_from_str` (AST + lowering + lints) on `nginx-dropin.conf` | `272.38 µs` | `303.05 µs` | `271.82 µs` | `3.68 Kop/s` |
| `config_compile_nginora_prod` | `nginora_config::compile_from_str` (full WAF/ACME/Admin/LB IR) on `nginora.conf` | `458.11 µs` | `1.07 ms` | `476.93 µs` | `2.10 Kop/s` |
| `config_compile_1000_vhosts_slo` | Cold parse + IR validate + `HttpRouter::compile` across **1,000 virtual hosts** (4,000 locations) | `150.86 ms` | `228.68 ms` | `157.82 ms` | `6.3 op/s` |

### Suite 2 — 5-Tier `server_name`, Hybrid 5-Tier `location` & `proxy_pass` Rewrite (`nginora-router`)

| Benchmark | Workload Description | P50 | P99 | Mean | Throughput |
| :--- | :--- | ---: | ---: | ---: | ---: |
| `vhost_5tier_exact_fast` | Tier-1 exact `server_name` `AHashMap` lookup (`match_host_fast`, 0 allocs) | `34.2 ns` | `102.1 ns` | `41.8 ns` | `23.93 Mop/s` |
| `vhost_5tier_leading_wildcard` | Tier-2 `*.us-east.api.example.com` `ReversedDomainTrie` lookup (0 allocs) | `108.0 ns` | `407.9 ns` | `133.0 ns` | `7.52 Mop/s` |
| `vhost_5tier_trailing_wildcard` | Tier-3 `www.partner.*` `ForwardDomainTrie` lookup (0 allocs) | `59.5 ns` | `125.5 ns` | `66.1 ns` | `15.13 Mop/s` |
| `vhost_5tier_regex_captures` | Tier-4 declaration-ordered `RegexSet` + named capture extraction (`match_host`) | `323.4 ns` | `1.88 µs` | `433.2 ns` | `2.31 Mop/s` |
| `location_tier1_exact_fast` | Step-1 `location = /edge-health` `AHashMap` short-circuit (`match_location_fast`, 0 allocs) | `7.1 ns` | `96.5 ns` | `14.4 ns` | `69.53 Mop/s` |
| `location_tier3_preferential_prefix` | Step-3 `location ^~ /v1/catalog/` radix match skipping regex phase (0 allocs) | `17.7 ns` | `66.2 ns` | `20.6 ns` | `48.50 Mop/s` |
| `location_radix_longest_prefix` | Step-5 compressed `PrefixRadixTrie` longest-prefix fallback after `RegexSet` check | `133.1 ns` | `4.71 µs` | `254.6 ns` | `3.93 Mop/s` |
| `location_matchit_param_extract` | Parameterized `location ~matchit /v2/tenants/{tenant_id}/invoices/{invoice_id}` | `179.9 ns` | `735.9 ns` | `223.6 ns` | `4.47 Mop/s` |
| `location_tier4_regex_captures` | Step-4 `location ~ ^/legacy/orders/([0-9]{4,10})/receipt$` with `$1` capture | `299.0 ns` | `3.21 µs` | `450.8 ns` | `2.22 Mop/s` |
| `router_100k_routes_lookup_slo` | End-to-end vhost + location lookup across **10,000 servers × 10 locations = 100,000 routes** | `162.3 ns` | `197.6 ns` | `164.8 ns` | `6.07 Mop/s` |
| `proxy_pass_static_raw_preserve` | Case 1/7 `proxy_pass http://api_cluster;` preserving raw `%2F` & query string | `68.7 ns` | `88.8 ns` | `69.6 ns` | `14.38 Mop/s` |
| `proxy_pass_static_prefix_rewrite` | Case 2/8 `normalize_request_uri` + `proxy_pass http://api_cluster/v2/;` prefix substitution | `316.8 ns` | `358.7 ns` | `319.6 ns` | `3.13 Mop/s` |
| `proxy_pass_dynamic_var_template` | Case 15 variable `proxy_pass http://$backend_pool/internal$uri$is_args$args;` via lazy `VarEngine` | `186.3 ns` | `198.4 ns` | `186.2 ns` | `5.37 Mop/s` |

### Suite 3 — Fixed-Capacity Sharded GCRA Rate Limiter & OWASP CRS Linear WAF (`nginora-waf`)

| Benchmark | Workload Description | P50 | P99 | Mean | Throughput |
| :--- | :--- | ---: | ---: | ---: | ---: |
| `waf_gcra_hot_key_check` | `GcraTable::check_at` single hot client IP (`CachePadded` 64-byte 4-way atomic CAS, 0 allocs) | `10.0 ns` | `10.9 ns` | `10.2 ns` | `98.39 Mop/s` |
| `waf_gcra_spoofed_64k_ips` | `GcraTable::check_at` rotating across spoofed botnet IPs ($O(1)$ set-associative eviction, flat RSS) | `12.2 ns` | `17.5 ns` | `12.4 ns` | `80.82 Mop/s` |
| `waf_crs_clean_get_fast_path` | OWASP `crs_core` `CrsRuleSet::evaluate` on clean `GET` REST request (Aho-Corasick pre-filter) | `1.64 µs` | `2.09 µs` | `1.65 µs` | `607.25 Kop/s` |
| `waf_crs_clean_post_json_1kb` | `inspect_body_gate` + OWASP `crs_core` scan on clean `POST` JSON body containing `"select"` | `3.49 µs` | `4.37 µs` | `3.52 µs` | `283.94 Kop/s` |
| `waf_crs_attack_sqli_xss_lfi` | OWASP `crs_core` multi-vector detection (`UN/**/ION` SQLi + `<script>` XSS + `%252e%252e%252f` LFI + `sqlmap`) | `2.30 µs` | `2.46 µs` | `2.31 µs` | `433.08 Kop/s` |
| `waf_crs_redos_64k_linear_slo` | OWASP `crs_strict` (Paranoia Level 4) on **64 KiB pathological near-match ReDoS payload** | `451.62 µs` | `540.00 µs` | `459.25 µs` | `2.18 Kop/s` |
| `waf_combined_overhead_slo` | Combined `RealIpResolver` + IPv4/IPv6 `AccessControlList` + `GcraTable` + OWASP `crs_core` (`POST` JSON) | `3.21 µs` | `4.04 µs` | `3.24 µs` | `308.66 Kop/s` |

---

## 4. End-to-End Load & `nginx:stable` Comparison Scripts (`benches/scripts/`)

For full socket-level throughput, tail latency (`wrk2` / `oha` / `h2load`), and RSS memory comparisons against official `nginx:stable`, use the orchestrator under [`benches/scripts/`](scripts/):

```bash
# Dry-run config & certificate validation against local nginx and nginora binaries
NGINX_BIN=/opt/homebrew/bin/nginx \
NGINORA_BIN=target/release/nginora \
./benches/scripts/run_comparison.sh --dry-run

# Run full HTTP/1.1, HTTP/2+TLS, mixed WAF+GCRA, and Tier-1 SIGHUP reload comparison
NGINX_BIN=/opt/homebrew/bin/nginx \
NGINORA_BIN=target/release/nginora \
./benches/scripts/run_comparison.sh --scenarios http1,h2,waf,reload
```

Reports are written to `/tmp/nginora-bench/results/{summary.json,comparison.md}` (or `--output-dir <dir>`).
