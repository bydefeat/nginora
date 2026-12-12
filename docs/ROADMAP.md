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
- Workspace `Cargo.toml` (Rust MSRV `1.85+`, Edition `2024`, workspace lints `#![forbid(unsafe_code)]`, `#![deny(clippy::unwrap_used, ...)]`, `cargo-deny` config).
- Hand-written zero-copy Lexer & Recursive-Descent Parser supporting the full EBNF grammar (including inline regex `{n,m}` braces, `#` inside args, quotes/escapes, `$var`/`${var}`, multiline statements, `SourceSpan` tracking).
- Sorted glob `include` resolver with cycle detection (`NGN-E0005`) and max depth `16`.
- Canonical `serde` IR (`NginoraConfig`), context inheritance resolver, unit parser (sizes/durations/rates/CIDRs), `SecretString` redaction, and `miette` graphical diagnostics (`NGN-E0xxx` / `NGN-W0xxx`).
- `ConfigDiff::classify(old, new)` engine separating Tier-1 Soft Reload vs Tier-2 Upgrade.
- Initial `nginora -t`, `nginora -T`, `nginora audit`, and `nginora dump --format json|yaml|conf`.

### Exit Criteria
- `>= 90%` line coverage on `nginora-ast` and `nginora-config`.
- All parser edge cases & `insta` snapshots green.
- `proptest` totality suite (50k generated inputs) + 1-hour initial `fuzz_conf_parser` run: `0` panics.
- Parses both `examples/nginx-dropin.conf` and `examples/nginora.conf` cleanly.

---

## Phase 1 — MVP Reverse Proxy, Hybrid Router & Nginx Core Conformance

**Goal**: Deliver a blazing-fast, drop-in Nginx reverse proxy on Cloudflare Pingora (`>= 0.9.1`) proven behaviorally equivalent to `nginx:stable` on core directives.

### Target Crates
- `nginora-router`
- `nginora-proxy` (core `ProxyHttp`, TLS/SNI, load balancing)
- `nginora-conformance` (declarative YAML runner + `nginx:stable` differential oracle)

### Deliverables
- `VirtualHostRouter` (5-tier `server_name` precedence) + `LocationRouter` (5-tier `location` precedence: `=`, Prefix Radix Trie with `^~`, declaration-ordered linear-time `RegexSet`, `@named`, nested locations, plus `matchit` parameterized extension).
- Exact `proxy_pass` URI rewriter (all 16 canonical static & variable truth-table cases), `rewrite`, `return`, `set`, `map`, `geo`, `split_clients`, safe `if`, `try_files`, `error_page`, `expires`, `add_header` (default + `always` + `inherit`), `proxy_set_header`/`hide_header` (pre-classified static zero-alloc templates), `set_real_ip_from`, plus stock Ubuntu/Debian/Alpine distro tuning Tier-3 compatibility.
- `NginoraProxy` (`impl ProxyHttp`) on Pingora `>= 0.9.1`: HTTP/1.1, HTTP/2 downstream & upstream (`proxy_http_version 2`, RFC 9113 `421 Misdirected Request`), WebSocket with strict `101` upgrade check (`CVE-2026-2833`), SSE (`proxy_buffering off`), timeouts, `client_max_body_size`.
- Dynamic multi-domain SNI via `NginoraTlsAccept` (`pingora-openssl` default, reading `ArcSwap<CertStore>`), TLS 1.2/1.3, mTLS (`ssl_verify_client`).
- Load balancing over `pingora-load-balancing`: Smooth Weighted RR, `least_conn`, `ip_hash`, `hash ... consistent` (`pingora-ketama`), P2C, `backup`/`down`, passive `max_fails`/`fail_timeout`, `proxy_next_upstream` with idempotency rules.
- `nginora explain-route` CLI debugger.

### Exit Criteria
- `proptest` router equivalence oracle: 50,000 cases, `0` mismatches.
- Conformance categories 1–10 pass `100%`.
- Differential testing against official `nginx:stable` passes with `0` undocumented divergences.
- Benchmark B1 meets `< 0.30 ms` P99 proxy overhead SLO and Benchmark B7 verifies `0` allocs in router/static headers & `<= 4` small Nginora allocs/req total.

---

## Phase 2 — CLI Daemon, Dual-Tier Zero-Downtime Reload, Active Health Checks & Dynamic DNS

**Goal**: Ship full Linux production daemon ergonomics and solve Nginx's biggest operational limitations (reload RAM spikes, zombie workers, paywalled active health checks, static upstream DNS).

### Target Crates
- `nginora-cli` (signals, daemonization, `sd_notify`, `-s reload|upgrade|stop|quit|reopen`)
- `nginora-proxy` (active health checks, dynamic DNS discovery, upstream pool reconciliation)
- `nginora-telemetry` (Prometheus `/metrics`, async structured JSON & classic Nginx access logs)

### Deliverables
- **Tier-1 Soft Reload (`ArcSwap`)**: Single-flight reload coordinator, synchronous UDS `nginora -s reload` (with `-t` + `SIGHUP` fallback), upstream pool & rate-limiter reuse across epochs, compact IR rollback ring buffer (capacity 10, zero pinned pools), atomic abort on invalid config.
- **Tier-2 Graceful Upgrade**: Pingora `upgrade_sock` UDS FD handoff (`-s upgrade` / `SIGUSR2`) with atomic `upgrade-overlay.json` handoff, `grace_period_seconds`, and `graceful_shutdown_timeout_seconds`.
- **Active Health Checks**: Background TCP, HTTP/HTTPS, and gRPC probes (`health_check` directive) with `rise`/`fall` thresholds and `slow_start`.
- **Dynamic TTL-Aware DNS Discovery**: Background `hickory-resolver` service updating upstream peers on TTL expiry with stale-on-error fallback.
- Custom `NginoraSignalWatch` (`impl ShutdownSignalWatch`) via Pingora `Server::run(RunArgs)` bridging Nginx-standard POSIX signals (`SIGHUP`, `SIGUSR1`, `SIGUSR2`, `SIGQUIT`, `SIGTERM`), pre-runtime fork-safe `daemon on;`, PID file management, privilege dropping (`user`), `sd_notify` (`NotifyAccess=all`), and production `systemd` unit + vendored-OpenSSL distroless `Dockerfile`.
- Native Prometheus `/metrics` endpoint and non-blocking buffered JSON / Nginx `log_format` access logging.

### Exit Criteria
- `test_reload_tier1_zero_drop`: 10 consecutive reloads under 10k RPS + 500 WebSocket + 100 SSE streams → `0` dropped connections, unchanged PID, `< 5%` RSS delta.
- `test_upgrade_tier2_fd_handoff` on Linux → `0` `ECONNREFUSED`, `0` dropped slow requests.
- `test_active_health_check` (TCP/HTTP/gRPC) and `test_dynamic_dns_ttl` (including `SERVFAIL` resilience) pass `100%`.

---

## Phase 3 — Native WAF, Anti-DDoS, Automated ACME TLS & Dynamic Admin API

**Goal**: Deliver Nginora's signature built-in security, zero-touch SSL, and live Control Plane capabilities.

### Target Crates
- `nginora-waf`
- `nginora-acme`
- `nginora-admin`

### Deliverables
- **Native WAF & Rate Limiting (`nginora-waf`)**:
  - `limit_req_zone`/`limit_req` (fixed-capacity sharded set-associative exact GCRA + optional Redis Lua distributed backend with fail-open/fail-closed), `limit_conn` (`CachePadded` sharded atomics), and volumetric `pingora-limits` CMS flood detection.
  - Stage-1 global IP/CIDR radix ban table + optional MaxMind GeoIP/ASN, plus Stage-2 scoped `server`/`location` `allow`/`deny`.
  - Stage-2 OWASP CRS-compatible engine (`crs_core`/`crs_strict`) with Aho-Corasick pre-filter, linear-time `regex`, anomaly scoring, `exclude_rule`, and Pingora native early body buffering (`inspect_body_limit` + bounded decompression + `on_body_limit reject_413`).
  - Stateless HMAC JS / Proof-of-Work anti-bot challenge with anti-replay nonce cache and signed clearance cookie.
- **Automated TLS (`nginora-acme`)**:
  - `instant-acme` integration supporting HTTP-01 (intercepted pre-routing in `request_filter` Sub-phase 2a), TLS-ALPN-01 (in `TlsAccept`), and DNS-01 (Cloudflare, Route53, webhook).
  - Hardened `0600` cert persistence, jittered auto-renewal scheduler, optional multi-node coordination lock, zero-downtime `CertStore` swap, OCSP stapling.
- **Dynamic Admin API (`nginora-admin`)**:
  - Isolated 2-thread Axum runtime bound to `/run/nginora/admin.sock` (`0660`, `SO_PEERCRED`) + optional mTLS HTTPS.
  - Complete `/v1/*` endpoint catalog (config validate/reload/rollback, upstream add/weight/drain, live IP bans with TTL, cert list/upload/renew, route explain, metrics).
  - Deterministic `RuntimeOverlay` merge + optional persistence + immutable `admin-audit.jsonl` + `If-Match` optimistic concurrency.
  - `nginora api` and `nginora acme` CLI subcommands.

### Exit Criteria
- Full WAF attack suite, smuggling suite, false-positive regression (`< 0.1%`), Redis distributed rate-limit test, and Benchmark B4 (`< 0.20 ms` P99 WAF overhead) pass.
- End-to-end Pebble ACME suite (HTTP-01, TLS-ALPN-01, DNS-01 wildcard, zero-drop renewal) passes `100%`.
- Admin API concurrency, authz, rollback, and responsiveness-under-100%-Data-Plane-CPU tests pass.

---

## Phase 4 — Caching, gRPC, Static Files, Observability, Hardening & `v1.0.0` GA

**Goal**: Round out remaining production features (caching, gRPC, static files, compression, OTel tracing, L4 stream), run deep chaos/soak validation, and cut `v1.0.0` GA.

### Target Crates
- `nginora-fastcgi` (pure-Rust async FastCGI client over TCP/UDS with cross-thread keepalive pool)
- `nginora-proxy` (caching, gRPC, `auth_request`, `mirror`, static files, Brotli/Gzip/Zstd, L4 `stream {}`, optional `pingora-rustls` feature)
- `nginora-telemetry` (OpenTelemetry W3C tracing)
- Full workspace hardening & release automation

### Deliverables
- HTTP response caching (`proxy_cache` / `cache_zone`) over `pingora-cache` + `TinyUFO` with stampede lock (`proxy_cache_lock`), `proxy_cache_use_stale`, and `POST /v1/cache/purge`.
- `auth_request` / `auth_request_set` async subrequests, non-blocking `mirror` traffic shadowing, and `nginora-fastcgi` (`fastcgi_pass` for PHP-FPM / WordPress / Laravel drop-in hosting).
- `grpc_pass` bidirectional streaming + trailers; hardened static file server (`root`, `alias`, `ETag`, `Range`, `autoindex`, `expires`, `charset`); streaming Gzip/Brotli/Zstd compression.
- OpenTelemetry W3C `traceparent` tracing (`tracing {}` block).
- L4 TCP/TLS `stream {}` proxying with SNI passthrough and `PROXY protocol` v1/v2 support.
- Opt-in `--features tls-rustls` provider verification.
- Optional HTTP/3 / QUIC preview flag (tracked alongside upstream Pingora HTTP/3 maturity).
- Packaging pipelines (see [BUILD_AND_RELEASE.md](BUILD_AND_RELEASE.md)): Debian/Ubuntu `.deb`, RPM, static Linux musl/glibc tarballs, signed multi-arch container images, CycloneDX SBOM, and Grafana dashboard JSON templates.

### Exit Criteria (`v1.0.0` GA Release Gate)
- **100% pass** across all 14 Nginx Conformance categories (including stock Ubuntu/Debian/Alpine distro drop-in corpus & FastCGI) and the `nginx:stable` Differential Oracle.
- **24-hour continuous soak test (B6)**: `0` panics, `0` FD leaks, `< 1%` RSS drift.
- **10,000 virtual host scale test (B3)** meets `< 2 µs` P99 routing and `< 50%` Nginx RSS SLOs; **Benchmark B7** verifies `0` allocs in router/clean WAF/static headers & `<= 4` small Nginora allocs/req total + linear multi-core scaling.
- **4-hour nightly fuzz campaign** across all 4 fuzz targets reports `0` crashes/hangs.
- Clean `cargo audit` & `cargo deny check` with signed release artifacts.
