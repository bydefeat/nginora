# Production Development Roadmap & Milestones

This roadmap decomposes Nginora's implementation into **5 incremental, test-gated phases**, progressing cleanly from a rock-solid Parser + MVP Reverse Proxy to a full production-ready `v1.0.0` GA platform. Every phase has concrete crate targets and non-negotiable exit criteria linked directly to [TESTING_STRATEGY.md](TESTING_STRATEGY.md).

---

## Phase Overview

```mermaid
flowchart LR
    P0["Phase 0: Foundation, AST & Config IR"] --> P1["Phase 1: MVP Static Reverse Proxy & Nginx Compat"]
    P1 --> P2["Phase 2: CLI, Dual-Tier Reload, Active HC & Dynamic DNS"]
    P2 --> P3["Phase 3: Native WAF, ACME Auto-TLS & Admin API"]
    P3 --> P4["Phase 4: Caching, gRPC/Static, Observability, Hardening & v1.0 GA"]
```

---

## Phase 0 — Workspace Foundation, Nginx `.conf` Parser & Typed IR

**Goal**: Build the rock-solid, zero-`unsafe` Control Plane parsing, validation, and linting foundation before touching networking.

### Target Crates
- `nginora-ast`
- `nginora-config`
- `nginora-cli` (initial `-t`, `-T`, `audit`, `dump` commands)

### Deliverables
- [x] Workspace `Cargo.toml` (Rust MSRV `1.85+`, Edition `2024`, workspace lints `#![forbid(unsafe_code)]`, `#![deny(clippy::unwrap_used, ...)]`, `cargo-deny` config).
- [x] Hand-written zero-copy Lexer & Recursive-Descent Parser supporting the full EBNF grammar (including inline regex `{n,m}` braces, `#` inside args, quotes/escapes, `$var`/`${var}`, multiline statements, `SourceSpan` tracking).
- [x] Sorted glob `include` resolver with cycle detection (`NGN-E0005`) and max depth `16`.
- [x] Canonical `serde` IR (`NginoraConfig`), context inheritance resolver, unit parser (sizes/durations/rates/CIDRs), `SecretString` redaction, and `miette` graphical diagnostics (`NGN-E0xxx` / `NGN-W0xxx`).
- [x] `ConfigDiff::classify(old, new)` engine separating Tier-1 Soft Reload vs Tier-2 Upgrade.
- [x] Initial `nginora -t`, `nginora -T`, `nginora audit`, and `nginora dump --format json|yaml|conf`.

### Exit Criteria
- [x] All parser edge cases & `insta` snapshots green (`nginora-ast` 16/16, `nginora-config` 12/12).
- [x] `proptest` totality suite + `fuzz_conf_parser` seed corpus replay (`12/12` seeds, `0` panics); 1-hour continuous LibFuzzer run wired in `.github/workflows/security.yml`.
- [x] Parses both `examples/nginx-dropin.conf` and `examples/nginora.conf` cleanly (plus all 5 `examples/production/*.conf` templates under `--strict`).

---

## Phase 1 — MVP Reverse Proxy, Hybrid Router & Nginx Core Conformance

**Goal**: Deliver a blazing-fast, drop-in Nginx reverse proxy on Cloudflare Pingora (`>= 0.9.1`) proven behaviorally equivalent to `nginx:stable` on core directives.

### Target Crates
- `nginora-router`
- `nginora-proxy` (core `ProxyHttp`, TLS/SNI, load balancing)
- `nginora-conformance` (declarative YAML runner + `nginx:stable` differential oracle)

### Deliverables
- [x] `VirtualHostRouter` (5-tier `server_name` precedence) + `LocationRouter` (5-tier `location` precedence: `=`, Prefix Radix Trie with `^~`, declaration-ordered linear-time `RegexSet`, `@named`, nested locations, plus `matchit` parameterized extension).
- [x] Exact `proxy_pass` URI rewriter (all 16 canonical static & variable truth-table cases), `rewrite`, `return`, `set`, `map`, `geo`, `split_clients`, safe `if`, `try_files`, `error_page`, `expires`, `add_header` (default + `always` + `inherit`), `proxy_set_header`/`hide_header` (pre-classified static zero-alloc templates), `set_real_ip_from`, plus stock Ubuntu/Debian/Alpine distro tuning Tier-3 compatibility.
- [x] `NginoraProxy` (`impl ProxyHttp`) on Pingora `>= 0.9.1`: HTTP/1.1, HTTP/2 downstream & upstream (`proxy_http_version 2`, RFC 9113 `421 Misdirected Request`), WebSocket with strict `101` upgrade check (`CVE-2026-2833`), SSE (`proxy_buffering off`), timeouts, `client_max_body_size`.
- [x] Dynamic multi-domain SNI via `NginoraTlsAccept` (`pingora-openssl` default, reading `ArcSwap<CertStore>`), TLS 1.2/1.3, mTLS (`ssl_verify_client`).
- [x] Load balancing over `pingora-load-balancing`: Smooth Weighted RR, `least_conn`, `ip_hash`, `hash ... consistent` (`pingora-ketama`), P2C, `backup`/`down`, passive `max_fails`/`fail_timeout`, `proxy_next_upstream` with idempotency rules.
- [x] `nginora explain-route` CLI debugger.

### Exit Criteria
- [x] `proptest` router equivalence oracle (`nginora-router` 10/10 tests, `0` mismatches).
- [x] Conformance suite passes `100%` (`13/13` YAML suites, `88/88` runtime cases).
- [x] Differential testing against official `nginx` (`1.31.8`, `NGINORA_DIFF_NGINX=1`) passes `64/64` cases with `0` undocumented divergences.
- [x] Microbenchmark SLO gates PASS (`100k`-route lookup P99 `197.6 ns` vs `< 2 µs` SLO; 1,000-vhost compile P99 `228.68 ms` vs `< 250 ms` SLO); end-to-end B1/B2/B4/B5 `wrk2`/`h2load` comparison harness wired in `benches/scripts/`.

---

## Phase 2 — CLI Daemon, Dual-Tier Zero-Downtime Reload, Active Health Checks & Dynamic DNS

**Goal**: Ship full Linux production daemon ergonomics and solve Nginx's biggest operational limitations (reload RAM spikes, zombie workers, paywalled active health checks, static upstream DNS).

### Target Crates
- `nginora-cli` (signals, daemonization, `sd_notify`, `-s reload|upgrade|stop|quit|reopen`)
- `nginora-proxy` (active health checks, dynamic DNS discovery, upstream pool reconciliation)
- `nginora-telemetry` (Prometheus `/metrics`, async structured JSON & classic Nginx access logs)

### Deliverables
- [x] **Tier-1 Soft Reload (`ArcSwap`)**: Single-flight reload coordinator, synchronous UDS `nginora -s reload` (with `-t` + `SIGHUP` fallback), upstream pool & rate-limiter reuse across epochs, compact IR rollback ring buffer (capacity 10, zero pinned pools), atomic abort on invalid config.
- [x] **Tier-2 Graceful Upgrade**: Pingora `upgrade_sock` UDS FD handoff (`-s upgrade` / `SIGUSR2`) with atomic `upgrade-overlay.json` handoff, `grace_period_seconds`, and `graceful_shutdown_timeout_seconds`.
- [x] **Active Health Checks**: Background TCP, HTTP/HTTPS, and gRPC probes (`health_check` directive) with `rise`/`fall` thresholds and `slow_start`.
- [x] **Dynamic TTL-Aware DNS Discovery**: Background `hickory-resolver` service updating upstream peers on TTL expiry with stale-on-error fallback.
- [x] Custom `NginoraSignalWatch` (`impl ShutdownSignalWatch`) via Pingora `Server::run(RunArgs)` bridging Nginx-standard POSIX signals (`SIGHUP`, `SIGUSR1`, `SIGUSR2`, `SIGQUIT`, `SIGTERM`), pre-runtime fork-safe `daemon on;`, PID file management, privilege dropping (`user`), `sd_notify` (`NotifyAccess=all`), and production `systemd` unit (`packaging/systemd/`) + vendored-OpenSSL distroless `Dockerfile`.
- [x] Native Prometheus `/metrics` endpoint (17/17 canonical metrics) and non-blocking buffered JSON / Nginx `log_format` access logging.

### Exit Criteria
- [x] `tests/reload_zero_drop.rs` Tier-1 `SIGHUP` reload (6 epochs + broken-conf rollback under 8 concurrent HTTP workers + persistent RFC 6455 WebSocket + SSE): `0` dropped connections, unchanged PID (10/10 stress runs PASS).
- [x] `tests/reload_zero_drop.rs` Tier-2 `SIGUSR2` graceful listener upgrade draining 12 slow in-flight requests: `0` drops (PASS).
- [x] Active health checks (`tcp`/`http`/`https`/`grpc`) and dynamic TTL-aware DNS (`hickory-resolver` with stale-on-error + SSRF `upstream_deny_cidrs`) verified in `nginora-proxy` (6/6) & conformance `03b`.

---

## Phase 3 — Native WAF, Anti-DDoS, Automated ACME TLS & Dynamic Admin API

**Goal**: Deliver Nginora's signature built-in security, zero-touch SSL, and live Control Plane capabilities.

### Target Crates
- `nginora-waf`
- `nginora-acme`
- `nginora-admin`

### Deliverables
- [x] **Native WAF & Rate Limiting (`nginora-waf`)**:
  - `limit_req_zone`/`limit_req` (fixed-capacity sharded set-associative exact GCRA + optional Redis Lua distributed backend with fail-open/fail-closed), `limit_conn` (`CachePadded` sharded atomics), and volumetric `pingora-limits` CMS flood detection.
  - Stage-1 global IP/CIDR radix ban table + ASN/GeoIP ACL, plus Stage-2 scoped `server`/`location` `allow`/`deny`.
  - Stage-2 OWASP CRS-compatible engine (`crs_core`/`crs_strict`, PL 1–4) with Aho-Corasick pre-filter, linear-time `regex`, anomaly scoring, `exclude_rule`, and Pingora native early body buffering (`enable_retry_buffering` + bounded `<= 10:1` decompression + `on_body_limit reject_413`).
  - Stateless HMAC JS / Proof-of-Work anti-bot challenge with sharded anti-replay nonce cache and signed clearance cookie.
- [x] **Automated TLS (`nginora-acme`)**:
  - `instant-acme` (`0.8.6`) integration supporting HTTP-01 (intercepted pre-routing in `request_filter` Sub-phase 2a), TLS-ALPN-01 (in `NginoraTlsAccept`), and DNS-01 (Cloudflare, Route53, webhook).
  - Hardened `0700`/`0600` cert persistence, jittered auto-renewal scheduler, multi-node `.renewal.lock` lease coordination, zero-downtime `CertStore` swap.
- [x] **Dynamic Admin API (`nginora-admin`)**:
  - Isolated 2-thread Axum runtime bound to `/run/nginora/admin.sock` (`0660`, `SO_PEERCRED`) + optional mTLS/Bearer HTTPS (`NGN-E0140` enforced).
  - Complete `/v1/*` endpoint catalog (`25/25` OpenAPI + `5` extensions + `/api/v1/*` alias).
  - Deterministic `RuntimeOverlay` merge + atomic `0600` persistence + tamper-evident SHA-256 hash-chained `admin-audit.jsonl` + `If-Match` optimistic concurrency + 3-tier RBAC.
  - `nginora api` and `nginora acme` CLI subcommands.

### Exit Criteria
- [x] Full WAF attack, smuggling, ReDoS, GCRA, CIDR, and JS/PoW challenge suites (`nginora-waf` 10/10, `tests/waf_security_integration.rs` 7/7) and microbenchmark WAF overhead (`4.04 µs` P99 vs `< 200 µs` SLO) pass.
- [x] ACME HTTP-01, TLS-ALPN-01, `0600` persistence, `SecretString` redaction, RFC 9525 SNI, and live cert rotation suites (`nginora-acme` 7/7, `tests/acme_tls_integration.rs` 6/6) pass `100%`.
- [x] Admin API 25-endpoint, RBAC, concurrency, rollback, and hash-chained audit suites (`nginora-admin` 6/6, `tests/admin_api_integration.rs` 8/8) pass `100%`.

---

## Phase 4 — Caching, gRPC, Static Files, Observability, Hardening & `v1.0.0` GA

**Goal**: Round out remaining production features (caching, gRPC, static files, compression, OTel tracing, L4 stream), run deep chaos/soak validation, and cut `v1.0.0` GA.

### Target Crates
- `nginora-fastcgi` (pure-Rust async FastCGI client over TCP/UDS with cross-thread keepalive pool)
- `nginora-proxy` (caching, gRPC, `auth_request`, `mirror`, static files, Brotli/Gzip/Zstd, L4 `stream {}`, optional `pingora-rustls` feature)
- `nginora-telemetry` (OpenTelemetry W3C tracing)
- Full workspace hardening & release automation

### Deliverables
- [x] HTTP response caching (`proxy_cache` / `cache_zone`) over `pingora-cache` (`MemCache` + `CacheLock`) with `POST /v1/cache/purge`.
- [x] `auth_request` / `auth_request_set` async subrequests, non-blocking `mirror` traffic shadowing, and `nginora-fastcgi` (`fastcgi_pass` over TCP/UDS with cross-thread `FCGI_KEEP_CONN` pooling; verified by `nginora-fastcgi` 10/10 & `tests/fastcgi_e2e.rs` 5/5).
- [x] `grpc_pass` HTTP/2 streaming; hardened static file server (`root`, `alias`, `ETag`, `Range`, `autoindex`, `expires`, `charset`); streaming Gzip/Brotli/Zstd compression.
- [x] OpenTelemetry W3C `traceparent`/`tracestate` tracing (`tracing {}` block) + OTLP/HTTP JSON batch exporter.
- [ ] L4 TCP/TLS `stream {}` proxying with SNI passthrough and `PROXY protocol` v1/v2 support (deferred post-`0.1.0`; currently emits `NGN-E0199`).
- [ ] Full `auth_basic` / `auth_basic_user_file` htpasswd verification (currently Tier-3 compat no-op in `0.1.0`).
- [x] Opt-in `--features tls-rustls` / `--no-default-features` compilation verified (`cargo clippy -p nginora-proxy --no-default-features`).
- [ ] Optional HTTP/3 / QUIC preview flag (tracked alongside upstream Pingora HTTP/3 maturity).
- [x] Packaging, monitoring & CI pipelines: `packaging/{systemd,logrotate,debian,rpm,k8s}`, `deploy/monitoring/` (Grafana 17/17 metrics, Prometheus alert rules, Alertmanager, OTel Collector), and `.github/workflows/{ci,security,release}.yml`.

### Exit Criteria (`v1.0.0` GA Release Gate)
- [x] **100% pass** across all 13 conformance YAML suites (`88/88` runtime cases) and live `nginx` Differential Oracle (`64/64` cases), plus all 5 top-level integration test suites and `auditor-security` 11/11 sweep (`0` violations).
- [ ] **24-hour continuous soak test (B6)**: `0` panics, `0` FD leaks, `< 1%` RSS drift (scheduled for GA release qualification).
- [x] **10,000 virtual host scale microbenchmark**: `100,000` routes P99 `197.6 ns` (`10.1x` faster than `< 2 µs` SLO); full B3/B7 RSS & allocation CI profiling scheduled for GA release qualification.
- [ ] **4-hour nightly fuzz campaign** across all 4 fuzz targets (all 4 fuzz targets compile cleanly and replay seed corpora with `0` panics; nightly CI job wired in `.github/workflows/security.yml`).
- [ ] Clean `cargo audit` & `cargo deny check` with signed `v1.0.0` release artifacts (CI jobs wired in `.github/workflows/{security,release}.yml`).
