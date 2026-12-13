# Nginora Benchmark Suite (`benches/`)

This directory contains Nginora's **Layer-6 Performance, Scale & SLO Verification Suite** (defined in [`SPECS.md`](../SPECS.md#3-quantitative-service-level-objectives-slos--targets) §3 and [`docs/TESTING_STRATEGY.md`](../docs/TESTING_STRATEGY.md#6-layer-6--performance-scale--24-hour-soak-benchmarks) §6), organized into two complementary harnesses:

1. **In-Process Rust Microbenchmarks ([`benches/micro_benchmarks.rs`](micro_benchmarks.rs))**:
   Zero-external-dependency statistical microbenchmark runner (`harness = false`, `#![forbid(unsafe_code)]`) built on monotonic `std::time::Instant` and `std::hint::black_box`. Measures pure data-plane and control-plane hot paths in nanoseconds/microseconds without loopback socket noise:
   - **Suite 1 (`.conf` Parse & IR Compile)**: `nginora-ast` lexing/parsing/iterative-formatting (`<= 128` depth) and `nginora-config` include/inheritance/validation lowering, including the **1,000-virtual-host cold startup compile SLO (`< 250 ms`)**.
   - **Suite 2 (5-Tier Router & `proxy_pass` URI Rewrite)**: `nginora-router` 5-tier `server_name` (`AHashMap`, `ReversedDomainTrie`, `ForwardDomainTrie`, linear `RegexSet`), hybrid 5-tier `location` (`=`, `^~`, compressed `PrefixRadixTrie`, `matchit`, `RegexSet`), **`10,000` `server` × `10` `location` (`100,000` routes) lookup scaling SLO (`< 2 µs` P99)**, and hardened 16-case `proxy_pass` URI rewriting.
   - **Suite 3 (Sharded GCRA Rate Limiter & OWASP CRS Linear WAF)**: `nginora-waf` fixed-capacity OS-CSPRNG-seeded `CachePadded` 4-way set-associative exact GCRA rate checks (hot key + 64k spoofed-IP DDoS rotation with `EVICTING_SENTINEL` lock-free eviction), dual-view $O(n)$ OWASP CRS `aho-corasick` + linear-time `regex` inspection (MySQL `/*!...*/` unwrap, JSON `\uXXXX` decode, header-name & multi-Cookie scanning across `crs_core` & `crs_strict` PL4), **64 KiB adversarial ReDoS bound (`< 5 ms`)**, and **combined WAF + GCRA P99 overhead SLO (`< 200 µs`)**.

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

## 2. Post-Security-Remediation Quantitative SLO Summary (`SPECS.md` §3 & `TESTING_STRATEGY.md`)

All metrics below reflect the **post-Wave-3 security-hardened workspace** (including dual-view $O(n)$ CRS normalization, JSON `\uXXXX` + MySQL `/*!...*/` unwrapping, OS-CSPRNG sentinel GCRA, `/64` IPv6 prefix canonicalization, and dynamic `proxy_pass` encoding validation):

| SLO Gate | Benchmark ID | Target Budget | Measured P50 | Measured P99 | Headroom | Status |
| :--- | :--- | :--- | ---: | ---: | ---: | :---: |
| **1,000 Virtual Hosts Cold Parse + Validate + Compile** | `config_compile_1000_vhosts_slo` | `< 250.00 ms` | `176.00 ms` | `208.12 ms` | **`1.20x` (`1.42x` P50)** | **PASS** |
| **100,000 Routes Lookup (`10,000` `server` × `10` `location`)** | `router_100k_routes_lookup_slo` | `< 2.00 µs` P99 | `174.5 ns` | `500.5 ns` | **`4.0x` faster (`11.5x` P50)** | **PASS** |
| **WAF Core Ruleset + GCRA + Real-IP + CIDR Overhead** | `waf_combined_overhead_slo` | `< 200.00 µs` P99 | `5.20 µs` | `11.42 µs` | **`17.5x` faster (`38.5x` P50)** | **PASS** |
| **64 KiB Adversarial ReDoS Payload (`crs_strict` PL4)** | `waf_crs_redos_64k_linear_slo` | `< 5.00 ms` P99 | `715.07 µs` | `778.98 µs` | **`6.4x` faster (`7.0x` P50)** | **PASS** |

---

## 3. Recorded Post-Remediation Baseline Numbers

- **Reference Host**: Apple M1 Pro (`aarch64-apple-darwin`, 10 CPU cores, 32 GiB unified RAM)
- **Toolchain & Profile**: Rust Edition 2024 (`rustc 1.99.1`), Cargo `bench` / `release` profile (`opt-level = 3`, `lto = "thin"`, `codegen-units = 1`, `#![forbid(unsafe_code)]`)
- **Methodology**: Per-case warmup iterations followed by 11–60 timed batches (`std::time::Instant` + `std::hint::black_box`), sorting batch per-op latencies to report exact `P50`, `P99`, arithmetic `Mean`, and sustained single-core `Throughput`.

### Suite 1 — `.conf` Lexing, AST Parsing, Formatting & IR Compilation (`nginora-ast` + `nginora-config`)

| Benchmark | Workload Description | P50 | P99 | Mean | Throughput |
| :--- | :--- | ---: | ---: | ---: | ---: |
| `ast_parse_nginx_dropin` | `nginora_ast::parse_str` on [`examples/nginx-dropin.conf`](../examples/nginx-dropin.conf) (96 lines) | `77.39 µs` | `84.94 µs` | `77.98 µs` | `12.82 Kop/s` |
| `ast_parse_nginora_prod` | `nginora_ast::parse_str` on [`examples/nginora.conf`](../examples/nginora.conf) (248 lines) | `209.72 µs` | `229.87 µs` | `208.08 µs` | `4.81 Kop/s` |
| `ast_format_roundtrip_prod` | `nginora_ast::format_config` iterative AST-to-`.conf` formatting | `1.95 µs` | `3.05 µs` | `2.07 µs` | `483.71 Kop/s` |
| `config_compile_nginx_dropin` | `nginora_config::compile_from_str` (AST + lowering + lints) on `nginx-dropin.conf` | `350.44 µs` | `454.33 µs` | `358.95 µs` | `2.79 Kop/s` |
| `config_compile_nginora_prod` | `nginora_config::compile_from_str` (full WAF/ACME/Admin/LB IR) on `nginora.conf` | `640.10 µs` | `988.92 µs` | `663.60 µs` | `1.51 Kop/s` |
| `config_compile_1000_vhosts_slo` | Cold parse + IR validate + `HttpRouter::compile` across **1,000 virtual hosts** (4,000 locations) | `176.00 ms` | `208.12 ms` | `178.80 ms` | `5.6 op/s` |

### Suite 2 — 5-Tier `server_name`, Hybrid 5-Tier `location` & `proxy_pass` Rewrite (`nginora-router`)

| Benchmark | Workload Description | P50 | P99 | Mean | Throughput |
| :--- | :--- | ---: | ---: | ---: | ---: |
| `vhost_5tier_exact_fast` | Tier-1 exact `server_name` `AHashMap` lookup (`match_host_fast`, 0 allocs) | `31.3 ns` | `87.6 ns` | `33.2 ns` | `30.15 Mop/s` |
| `vhost_5tier_leading_wildcard` | Tier-2 `*.us-east.api.example.com` `ReversedDomainTrie` lookup (0 allocs) | `105.8 ns` | `174.5 ns` | `108.8 ns` | `9.19 Mop/s` |
| `vhost_5tier_trailing_wildcard` | Tier-3 `www.partner.*` `ForwardDomainTrie` lookup (0 allocs) | `60.6 ns` | `118.3 ns` | `65.2 ns` | `15.33 Mop/s` |
| `vhost_5tier_regex_captures` | Tier-4 declaration-ordered `RegexSet` + named capture extraction (`match_host`) | `309.9 ns` | `551.9 ns` | `328.2 ns` | `3.05 Mop/s` |
| `location_tier1_exact_fast` | Step-1 `location = /edge-health` `AHashMap` short-circuit (`match_location_fast`, 0 allocs) | `7.4 ns` | `93.7 ns` | `15.0 ns` | `66.54 Mop/s` |
| `location_tier3_preferential_prefix` | Step-3 `location ^~ /v1/catalog/` radix match skipping regex phase (0 allocs) | `17.9 ns` | `131.3 ns` | `22.4 ns` | `44.59 Mop/s` |
| `location_radix_longest_prefix` | Step-5 compressed `PrefixRadixTrie` longest-prefix fallback after `RegexSet` check | `159.8 ns` | `457.9 ns` | `181.3 ns` | `5.52 Mop/s` |
| `location_matchit_param_extract` | Parameterized `location ~matchit /v2/tenants/{tenant_id}/invoices/{invoice_id}` | `161.9 ns` | `551.0 ns` | `216.6 ns` | `4.62 Mop/s` |
| `location_tier4_regex_captures` | Step-4 `location ~ ^/legacy/orders/([0-9]{4,10})/receipt$` with `$1` capture | `314.9 ns` | `1.39 µs` | `436.9 ns` | `2.29 Mop/s` |
| `router_100k_routes_lookup_slo` | End-to-end vhost + location lookup across **10,000 servers × 10 locations = 100,000 routes** | `174.5 ns` | `500.5 ns` | `189.3 ns` | `5.28 Mop/s` |
| `proxy_pass_static_raw_preserve` | Case 1/7 `proxy_pass http://api_cluster;` preserving raw `%2F` & query string | `125.6 ns` | `259.9 ns` | `136.9 ns` | `7.30 Mop/s` |
| `proxy_pass_static_prefix_rewrite` | Case 2/8 `normalize_request_uri` + `proxy_pass http://api_cluster/v2/;` prefix substitution | `413.0 ns` | `650.3 ns` | `443.7 ns` | `2.25 Mop/s` |
| `proxy_pass_dynamic_var_template` | Case 15 variable `proxy_pass http://$backend_pool/internal$uri$is_args$args;` via lazy `VarEngine` | `287.0 ns` | `383.3 ns` | `294.8 ns` | `3.39 Mop/s` |

### Suite 3 — Fixed-Capacity Sharded GCRA Rate Limiter & OWASP CRS Linear WAF (`nginora-waf`)

| Benchmark | Workload Description | P50 | P99 | Mean | Throughput |
| :--- | :--- | ---: | ---: | ---: | ---: |
| `waf_gcra_hot_key_check` | `GcraTable::check_at` single hot client IP (`CachePadded` 64-byte 4-way atomic CAS, 0 allocs) | `14.8 ns` | `35.6 ns` | `15.7 ns` | `63.86 Mop/s` |
| `waf_gcra_spoofed_64k_ips` | `GcraTable::check_at` rotating across spoofed botnet IPs ($O(1)$ sentinel eviction, flat RSS) | `19.2 ns` | `36.5 ns` | `20.3 ns` | `49.22 Mop/s` |
| `waf_crs_clean_get_fast_path` | OWASP `crs_core` dual-view `CrsRuleSet::evaluate` on clean `GET` REST request | `3.35 µs` | `7.29 µs` | `3.71 µs` | `269.59 Kop/s` |
| `waf_crs_clean_post_json_1kb` | `inspect_body_gate` + OWASP `crs_core` dual-view scan on clean `POST` JSON body (`"select"`) | `7.12 µs` | `49.16 µs` | `9.34 µs` | `107.05 Kop/s` |
| `waf_crs_attack_sqli_xss_lfi` | OWASP `crs_core` multi-vector detection (`UN/**/ION` SQLi + `<script>` XSS + `%252e%252e%252f` LFI + `sqlmap`) | `4.32 µs` | `6.18 µs` | `4.38 µs` | `228.07 Kop/s` |
| `waf_crs_redos_64k_linear_slo` | OWASP `crs_strict` (Paranoia Level 4) on **64 KiB pathological near-match ReDoS payload** | `715.07 µs` | `778.98 µs` | `717.24 µs` | `1.39 Kop/s` |
| `waf_combined_overhead_slo` | Combined `RealIpResolver` + IPv4/IPv6 `AccessControlList` + `GcraTable` + OWASP `crs_core` (`POST` JSON) | `5.20 µs` | `11.42 µs` | `5.39 µs` | `185.62 Kop/s` |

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
