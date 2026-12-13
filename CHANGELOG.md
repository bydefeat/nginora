# Changelog

All notable changes to **Nginora** will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html)
as defined in [docs/BUILD_AND_RELEASE.md](docs/BUILD_AND_RELEASE.md#9-versioning-support-window--deprecation-policy).

---

## [Unreleased]

### Planned
- Phase 4 L4 TCP/TLS `stream {}` proxying with SNI passthrough and `PROXY protocol` v1/v2.
- Native `auth_basic` / `auth_basic_user_file` htpasswd verification (currently accepted as Tier-3 compat no-op `NGN-I0301`).
- 24-hour continuous soak (B6) and 4-hour nightly LibFuzzer release qualification toward `v1.0.0` GA.

---

## [0.1.0] - 2026-12-13

### Added
- **11-Crate Acyclic Rust Workspace** (Rust `1.85+`, Edition 2024, **Cloudflare Pingora `0.9.1`**):
  - `nginora-ast` (Layer 0): Zero-copy Nginx `.conf` lexer, recursive-descent parser, lossless spanned AST, and idempotent `.conf` formatter (`16/16` tests).
  - `nginora-config` (Layer 1): Deterministic sorted glob `include` resolver (cycle `NGN-E0005` / depth-16 `NGN-E0006`), AST-to-IR lowering, context inheritance (`add_header ... inherit;` & `NGN-W0201`/`NGN-W0202`), all 26 `DiagnosticCode` variants with `miette` caret rendering, `SecretString` (`ZeroizeOnDrop` + `"[REDACTED]"`), `ConfigDiff::classify()`, and `RuntimeOverlay` (`12/12` tests).
  - `nginora-router` (Layer 2): 5-tier `server_name`, 5-tier hybrid `location` + `matchit` parameterized routes, all 16 static & variable `proxy_pass` URI rewrite rules, pre-classified static zero-alloc `HeaderTemplate`, and lazy memoized `VarEngine` (`54` built-in `VarId`s + `map`/`geo`/`split_clients`) (`10/10` tests).
  - `nginora-waf` (Layer 2): `IpRadixTrie` CIDR/ASN ACLs, anti-spoofing `RealIpResolver`, fixed-capacity `CachePadded` sharded 4-way exact GCRA `limit_req` + Redis Lua client, atomic `ConnLimiter`, `pingora-limits` CMS flood detector, linear-time `aho-corasick` + `regex` OWASP CRS (`crs_core`/`crs_strict`, PL 1–4), bounded `<= 10:1` decompression guard, and stateless HMAC WebCrypto SHA-256 JS/PoW challenge (`10/10` tests).
  - `nginora-acme` (Layer 2): `instant-acme` `0.8.6` HTTP-01, RFC 8737 TLS-ALPN-01 (`id-pe-acmeIdentifier`), and DNS-01 (Cloudflare, Route53, webhook), atomic `0700`/`0600` persistence (`spawn_blocking`), HA renewal leases, and jittered renewal scheduler (`7/7` tests).
  - `nginora-fastcgi` (Layer 2): Pure-Rust async FastCGI v1.0 client over TCP/UDS with cross-thread `FCGI_KEEP_CONN` pooling and stale-socket recovery (`10/10` tests).
  - `nginora-telemetry` (Layer 2): All 17/17 canonical `nginora_*` Prometheus metrics, strict W3C `traceparent`/`tracestate` + OTLP/HTTP JSON exporter, 20-field structured JSON + Nginx `log_format` non-blocking access logging with `SIGUSR1` atomic reopen, and RFC 9562 UUIDv7 `RequestId` (`7/7` tests).
  - `nginora-proxy` (Layer 3): Immutable `RuntimeSnapshot` + `SnapshotCompiler` (`ArcSwap::load_full()` pinned once per request), `NginoraProxy` (`impl ProxyHttp`), `LocalResponseWriter`, Pingora native `enable_retry_buffering()` pre-upstream WAF body inspection, strict post-`101` WebSocket `Upgrade` gating (`CVE-2026-2833`), dynamic SNI `NginoraTlsAccept`, all 5 LB algorithms, active TCP/HTTP/HTTPS/gRPC health checks, dynamic TTL-aware `hickory-resolver` DNS + SSRF `upstream_deny_cidrs`, `MemCache` + `CacheLock` caching, `auth_request`, `mirror`, streaming `zstd`/`br`/`gzip`, and path-traversal-hardened static file serving (`6/6` tests).
  - `nginora-admin` (Layer 4): Isolated 2-thread Axum `0.8` Control Plane exposing all 25/25 OpenAPI 3.1 `/v1/*` endpoints (+ 5 extensions & `/api/v1/*` alias), UDS `0660` `SO_PEERCRED` + mTLS + constant-time `subtle` Bearer auth, 3-tier RBAC, `If-Match` concurrency, compact IR rollback ring buffer, and tamper-evident SHA-256 hash-chained `admin-audit.jsonl` (`6/6` tests).
  - `nginora-cli` (Layer 5): Drop-in Nginx CLI (`-c`, `-p`, `-t`, `-T`, `-q`, `-s reload|stop|quit|reopen|upgrade`, `-g`, `-v`, `-V`, `-u`, `-d`) + `fmt`/`lint`/`audit`/`diff`/`dump`/`reload`/`upgrade`/`acme`/`explain-route`/`api` subcommands, custom `NginoraSignalWatch` (`ShutdownSignalWatch`), pre-Tokio `ServerConf::daemon`, and `sd_notify` (`15/15` tests).
  - `nginora-conformance`: Declarative YAML conformance runner + wire-exact HTTP/1.1/WS/SSE/FastCGI mock upstreams + live `nginx` differential oracle (`NGINORA_DIFF_NGINX=1`) (`4/4` tests).
- **End-to-End Verification, Conformance, Benchmarks & Fuzzing**:
  - **13/13** conformance YAML suites (`88/88` runtime cases) and **64/64** live differential parity cases against official `nginx 1.31.8` passing with `0` undocumented divergences.
  - **5 top-level integration suites**: `tests/reload_zero_drop.rs` (`3/3`, 10/10 stress runs with `0` dropped HTTP/WS/SSE connections on Tier-1 `SIGHUP` & Tier-2 `SIGUSR2`), `tests/waf_security_integration.rs` (`7/7`), `tests/acme_tls_integration.rs` (`6/6`), `tests/admin_api_integration.rs` (`8/8`), and `tests/fastcgi_e2e.rs` (`5/5`).
  - **Security & Invariant Audit**: `11/11` crates verified `#![forbid(unsafe_code)]`, `#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]`, `0` `#[allow]` bypasses, `0` hot-path `Mutex`/`RwLock`/`DashMap`/`fancy-regex`.
  - **26 Microbenchmarks (`benches/micro_benchmarks.rs`)** + matched Nginora-vs-Nginx benchmark scripts (`benches/scripts/`): all `4/4` SLO gates passing (`100k`-route lookup P99 `197.6 ns`, combined WAF overhead P99 `4.04 µs`, 64 KiB ReDoS P99 `540 µs`, 1,000-vhost compile P99 `228.68 ms`).
  - **4 Fuzz Targets (`fuzz/Cargo.toml`)**: `conf_parser`, `uri_proxy_pass`, `waf_engine`, `var_expansion` (`8/8` offline seed-corpus replay tests, `0` panics).
- **Operations, Packaging, Examples & CI/CD**:
  - 5 turnkey production `.conf` templates under `examples/production/` (all passing `nginora -t --strict` & `nginora audit`).
  - Complete Linux/Kubernetes deployment manifests under `packaging/{systemd,logrotate,debian,rpm,k8s}/`.
  - Observability stack under `deploy/monitoring/` (Grafana dashboard wiring all 17/17 `nginora_*` metrics, Prometheus SLO/security/TLS alert rules, Alertmanager, OTel Collector).
  - Production GitHub Actions pipelines under `.github/workflows/{ci,security,release}.yml`.
  - Code-verified implementation report at [docs/COMPATIBILITY_REPORT.md](docs/COMPATIBILITY_REPORT.md).

### Architecture & Blueprint Baseline
- Complete production architecture and specification blueprint (`v1.0-spec`) targeting **Cloudflare Pingora (`>= 0.9.1`)** and Rust `1.85+` (Edition 2024):
  - Master specification ([SPECS.md](SPECS.md)) covering `FR-001`–`FR-095`, `NFR-001`–`NFR-018`, quantitative SLOs, and 10 explicit Nginx OSS pain-point resolutions (`G1`–`G10`).
  - AI Agent & Contributor Operating Manual ([AGENTS.md](AGENTS.md)) and Contribution Guidelines ([CONTRIBUTING.md](CONTRIBUTING.md)).
  - Control Plane / Data Plane architecture ([docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)): 11-crate acyclic Cargo workspace, Pingora `ProxyHttp` lifecycle, `LocalResponseWriter`, compact IR rollback ring buffer, and hot-path allocation/cache-line budget.
  - Formal `.conf` EBNF grammar, 16-case static + variable `proxy_pass` truth table, stock Ubuntu/Debian/Alpine distro compatibility matrix, `auth_request`, `mirror`, `split_clients`, `nginora-fastcgi`, and `NGN-E/W/I` diagnostic code registry ([docs/CONFIG_SYNTAX_AND_NGINX_COMPAT.md](docs/CONFIG_SYNTAX_AND_NGINX_COMPAT.md)).
  - Hybrid $O(k)$ Nginx-exact / `matchit` router, load balancing, active health checks, dynamic TTL-aware DNS, HTTP/2 (`421 Misdirected Request`), WebSocket (`CVE-2026-2833` strict `101` gating), gRPC, SSE, static files, and `pingora-cache` / `TinyUFO` ([docs/ROUTING_AND_PROXY_ENGINE.md](docs/ROUTING_AND_PROXY_ENGINE.md)).
  - Dual-Tier Zero-Downtime Reload (`ArcSwap` + Pingora `upgrade_sock` FD handoff), synchronous UDS `nginora -s reload`, custom `ShutdownSignalWatch` bridging, and POSIX fork-safety ([docs/HOT_RELOAD_AND_LIFECYCLE.md](docs/HOT_RELOAD_AND_LIFECYCLE.md)).
  - Native in-process WAF (fixed-capacity set-associative exact GCRA + `pingora-limits` CMS + Redis Lua GCRA, OWASP CRS, Pingora early body buffering with anti-evasion guards, stateless HMAC JS/PoW challenge), `instant-acme` automated TLS, and Dynamic Control Plane Admin API ([docs/WAF_ACME_AND_ADMIN_API.md](docs/WAF_ACME_AND_ADMIN_API.md), [docs/api/openapi-admin-v1.yaml](docs/api/openapi-admin-v1.yaml)).
  - 6-layer testing strategy including 14-category Nginx Conformance Suite, `nginx:stable` Differential Oracle, Pebble ACME E2E, reload chaos, fuzzing, and `B1`–`B7` benchmarks ([docs/TESTING_STRATEGY.md](docs/TESTING_STRATEGY.md)).
  - Security threat model ([SECURITY.md](SECURITY.md), [docs/SECURITY.md](docs/SECURITY.md)), Linux operations & SRE runbooks ([docs/OPERATIONS_AND_DEPLOYMENT.md](docs/OPERATIONS_AND_DEPLOYMENT.md)), build/packaging/release lifecycle ([docs/BUILD_AND_RELEASE.md](docs/BUILD_AND_RELEASE.md)), 5-phase delivery roadmap ([docs/ROADMAP.md](docs/ROADMAP.md)), 5 ADRs (`docs/adr/`), and reference configs/fixtures (`examples/`).
- Adopted [Apache License 2.0](LICENSE) matching Cloudflare Pingora.
