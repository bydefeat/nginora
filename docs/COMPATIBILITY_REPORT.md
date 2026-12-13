# Nginora v0.1.0 Implementation & Nginx Compatibility Report

> **Verification Baseline**: Audited directly against the implemented 11-crate Rust workspace (`v0.1.0`, Rust Edition 2024, Pingora `0.9.1`), verified by `@verifier-core` (Layers 0–2 + 4/4 fuzz targets), `@auditor-security` (11/11 crates, `0` invariant violations), and `@verifier-e2e` (Layers 3–5, 13/13 conformance YAML suites, `88/88` runtime cases, `64/64` live differential parity cases against `/opt/homebrew/bin/nginx` 1.31.8, and `tests/reload_zero_drop.rs` 3/3 across 10/10 consecutive stress runs).

---

## 1. Executive Summary

| Verification Dimension | Target / Spec | Verified `0.1.0` Status | Source of Truth |
| :--- | :---: | :---: | :--- |
| Workspace Crates (Acyclic Layers 0–5) | 11 | **11 / 11 Implemented & Verified** | `crates/nginora-*/src/**` |
| Memory Safety (`#![forbid(unsafe_code)]`) | 11 / 11 | **11 / 11 Enforced** (`0` `#[allow]` bypasses) | All crate roots (`lib.rs` / `main.rs`) |
| Pingora Security Floor (`>= 0.9.1`) | `>= 0.9.1` | **`0.9.1` Verified** (`CVE-2025-4366`, `CVE-2026-2833`) | `Cargo.lock`, `nginora-proxy/src/proxy.rs` |
| Conformance Suite (`tests/conformance/` + `examples/conformance/`) | 13 YAML suites | **13 / 13 Suites (`88 / 88` cases PASS)** | `crates/nginora-conformance` |
| Differential Oracle vs Official `nginx` (`NGINORA_DIFF_NGINX=1`) | 8 `diff_nginx: true` suites | **8 / 8 Suites (`64 / 64` cases PASS, `0` undocumented divergences)** | `nginora-conformance`, `nginx 1.31.8` |
| Zero-Drop Reload & Upgrade (`tests/reload_zero_drop.rs`) | Tier-1 `SIGHUP` + Tier-2 `SIGUSR2` | **3 / 3 PASS** (10/10 stress runs, `0` drops) | `tests/reload_zero_drop.rs` |
| `NGN-*` Diagnostic & Control Plane Codes | 26 Config + 6 Admin HTTP | **32 / 32 Implemented & Tested** | `nginora-config/src/lib.rs`, `nginora-admin/src/error.rs` |
| Canonical `nginora_*` Prometheus Metrics | 17 | **17 / 17 Implemented & Wired to Grafana** | `nginora-telemetry/src/metrics.rs`, `deploy/monitoring/` |
| OpenAPI 3.1 Admin API Endpoints (`/v1/*`) | 25 OpenAPI | **25 / 25 OpenAPI + 5 Extensions + `/api/v1/*` Alias** | `nginora-admin/src/routes.rs`, `docs/api/openapi-admin-v1.yaml` |
| Built-in Nginx/Nginora Variables (`VarId`) | 54 static + 8 dynamic families | **54 / 54 Static + 8 / 8 Dynamic Families** | `nginora-router/src/template.rs` |
| Microbenchmark SLO Gates (`benches/micro_benchmarks.rs`) | 4 SLO gates (26 benchmarks) | **4 / 4 SLO Gates PASS** (`197.6 ns` 100k-route P99, `4.04 µs` WAF P99) | `benches/micro_benchmarks.rs`, `benches/README.md` |
| Fuzz Targets (`fuzz/Cargo.toml`) | 4 targets | **4 / 4 Build, Clippy Clean & Seed Replay PASS** | `fuzz/fuzz_targets/*.rs` |

---

## 2. Nginx Directive & Nginora Extension Audit

Status legend:
- **Implemented**: Parsed in `nginora-ast`, lowered into typed IR in `nginora-config`, compiled into `RuntimeSnapshot`, and executed in the Data Plane / Control Plane.
- **Compat No-Op (Tier 3)**: Accepted cleanly in `nginora-config` with `NGN-I0301` info notice so stock Ubuntu/Debian/Alpine and drop-in Nginx configs pass `nginora -t` without edits; managed automatically by Pingora/Tokio.
- **Partial**: Core directive(s) implemented while select sub-directives or legacy syntax variants currently map to Tier-3 compat no-ops or remain scoped for post-`0.1.0`.
- **Unsupported (`NGN-E0199`)**: Explicitly rejected at config validation with `NGN-E0199` and an actionable migration hint.
- **Planned**: Scheduled for a subsequent milestone (see [ROADMAP.md](ROADMAP.md)).

### 2.1 Core Nginx Directives by Context

| Context | Directives | Spec Tier | `0.1.0` Status | Implementation Notes |
| :--- | :--- | :-: | :-: | :--- |
| `main` | `worker_processes`, `user`, `pid`, `error_log`, `include`, `daemon` | Tier 1 | **Implemented** | Pre-Tokio `ServerConf::daemon`, sorted glob `include` with cycle (`NGN-E0005`) & depth-16 (`NGN-E0006`) checks, `nix::unistd` privilege drop |
| `main` | `worker_rlimit_nofile`, `pcre_jit`, `timer_resolution`, `working_directory`, `env`, `thread_pool`, `lock_file`, `master_process`, `worker_priority`, `worker_cpu_affinity`, `worker_shutdown_timeout`, `ssl_engine` | Tier 3 | **Compat No-Op** | Emits `NGN-I0301`; Tokio/Pingora manages OS runtime resources |
| `main` | `load_module`, `mail`, `*_by_lua_*`, `perl*` | Unsupported | **Unsupported (`NGN-E0199`)** | Rejected cleanly with native Nginora migration guidance |
| `main` | `stream {}` (L4 TCP/TLS SNI passthrough) | Planned (Phase 4) | **Planned (`NGN-E0199`)** | Currently emits `NGN-E0199` ("Phase-4 L4 `stream {}` proxying is not yet enabled in v1.0 IR") |
| `events` | `worker_connections` | Tier 1 | **Implemented** | Maps to downstream connection budget |
| `events` | `use`, `multi_accept`, `accept_mutex`, `accept_mutex_delay`, `worker_aio_requests`, `debug_connection` | Tier 3 | **Compat No-Op** | Emits `NGN-I0301`; Tokio epoll/kqueue handles natively |
| `http` | `default_type`, `types {}`, `charset` | Tier 1 | **Implemented** | Defaults to `text/plain` with C Nginx `ngx_http_core_default_types` (`html`/`htm`/`shtml`/`gif`/`jpg`) parity |
| `http` | `log_format`, `access_log` | Tier 2 | **Implemented** | Classic `$var` templates + 20-field `format=json` non-blocking MPSC pipeline + `SIGUSR1` atomic reopen |
| `http` | `keepalive_timeout`, `keepalive_requests`, `client_max_body_size`, `client_header_timeout`, `client_body_timeout`, `merge_slashes` | Tier 1 | **Implemented** | Enforced in Data Plane (`nginora-proxy` & `nginora-router`) |
| `http` | `large_client_header_buffers`, `client_header_buffer_size`, `client_body_buffer_size`, `http2_max_concurrent_streams`, `absolute_redirect`, `port_in_redirect`, `server_name_in_redirect` | Tier 1 (spec) | **Partial (Compat No-Op)** | Accepted cleanly via `NGN-I0301` in `0.1.0`; Pingora manages framing/buffers natively |
| `http` | `gzip`, `gzip_types`, `gzip_min_length`, `gzip_comp_level`, `gzip_vary`, `brotli`, `zstd` | Tier 2 | **Implemented** | Streaming `zstd`/`br`/`gzip` negotiation in `response_body_filter` (`gzip_proxied`/`gzip_http_version`/`gzip_buffers`/`gzip_disable` accepted as Tier-3 `NGN-I0301`) |
| `http` | `map`, `geo`, `split_clients` | Tier 1 | **Implemented** | Lazy memoized `VarEngine` with exact/wildcard/regex `map`, longest-prefix IPv4/IPv6 CIDR `geo`, MurmurHash3 `split_clients`, and compile-time cycle check (`NGN-E0135`) |
| `http` | `limit_req_zone`, `limit_req`, `limit_req_status`, `limit_req_dry_run`, `limit_conn_zone`, `limit_conn`, `limit_conn_status` | Tier 1/2 | **Implemented** | Fixed-capacity `CachePadded` sharded 4-way set-associative exact GCRA + Redis Lua client (`fail_open`/`fail_closed`) + atomic `ConnLimiter` (`ConnGuard`) |
| `http` | `resolver`, `resolver_timeout` | Tier 2 | **Implemented** | Powers background TTL-aware `hickory-resolver` dynamic upstream DNS with stale-on-error fallback |
| `http` | `set_real_ip_from`, `real_ip_header`, `real_ip_recursive` | Tier 1 | **Implemented** | Trusted-proxy recursive XFF/header extraction with anti-spoofing verified in `waf_security_integration` |
| `http` | `proxy_cache_path`, `proxy_cache`, `proxy_cache_key`, `proxy_cache_valid` | Tier 2 | **Implemented** | Backed by `nginora-proxy/src/cache.rs` (`MemCache` + `CacheLock` + generation/prefix purge). Per-location `proxy_cache_lock`/`proxy_cache_use_stale`/`proxy_cache_bypass`/`proxy_no_cache` directives are currently Tier-3 compat no-ops (configured via `cache_zone {}` block) |
| `http` | `ssl_session_cache`, `ssl_session_timeout`, `ssl_session_tickets`, `ssl_dhparam`, `ssl_ecdh_curve`, `ssl_stapling_verify`, `ssl_trusted_certificate`, `ssl_buffer_size` | Tier 1 (spec) | **Partial (Compat No-Op)** | Accepted cleanly via `NGN-I0301` in `0.1.0`; OpenSSL/Pingora manages TLS session resumption |
| `http` | Stock Ubuntu/Debian/Alpine distro tuning (`sendfile`, `tcp_nopush`, `tcp_nodelay`, `*_hash_*`, `proxy_buffers*`, `open_file_cache*`, `lingering_*`, `aio`, `directio`, etc. — 30+ directives) | Tier 3 | **Compat No-Op** | Accepted with `NGN-I0301` so stock distro `/etc/nginx/nginx.conf` files pass `nginora -t` |
| `upstream` | `server` (`weight`, `max_fails`, `fail_timeout`, `max_conns`, `backup`, `down`, `slow_start`, `resolve`), `least_conn`, `ip_hash`, `hash ... [consistent]`, `random [two [least_conn]]`, `keepalive`, `keepalive_timeout`, `keepalive_requests` | Tier 1/2 | **Implemented** | All 5 LB algorithms (`SWRR`, `least_conn`, `ip_hash`, `pingora-ketama` consistent hash, `P2C`), passive health, shared cross-thread pools; `zone` accepted as Tier-3 `NGN-I0301` |
| `server` | `listen` (`ssl`, `http2`, `default_server`, `proxy_protocol`, `reuseport`, `backlog`), `server_name`, `http2 on\|off` | Tier 1 | **Implemented** | Full 5-tier `server_name` precedence (verified differentially), duplicate `default_server` rejected (`NGN-E0110`), RFC 9113 HTTP/2 `421 Misdirected Request` |
| `server` | `ssl_certificate`, `ssl_certificate_key`, `ssl_protocols`, `ssl_ciphers`, `ssl_prefer_server_ciphers`, `ssl_client_certificate`, `ssl_verify_client`, `ssl_verify_depth`, `ssl_stapling`, `ssl_reject_handshake` | Tier 1 | **Implemented** | Dynamic SNI (`ArcSwap<CertStore>`), exact + RFC 9525 single-label wildcard, `NGN-W0210` weak TLS lint, live rotation verified in `acme_tls_integration` |
| `server` / `location` | `location` (`=`, `^~`, `~`, `~*`, prefix, `@named`, nested, `~matchit`) | Tier 2 | **Implemented** | Exact 5-tier Nginx precedence + `matchit` `{param}`/`{*rest}` (`$route_param_*`) |
| `server` / `location` | `proxy_pass`, `proxy_http_version`, `proxy_set_header`, `proxy_hide_header`, `proxy_pass_header`, `proxy_redirect`, `proxy_buffering`, `proxy_intercept_errors`, `proxy_connect_timeout`, `proxy_read_timeout`, `proxy_send_timeout`, `proxy_next_upstream`, `proxy_next_upstream_tries`, `proxy_next_upstream_timeout` | Tier 2 | **Implemented** | All 16 static & variable `proxy_pass` truth-table cases verified differentially (`NGN-E0120`/`NGN-E0121`/`NGN-W0205`), HTTP/2 upstream, strict `101` WebSocket gating (`CVE-2026-2833`). `proxy_ignore_client_abort`/`proxy_pass_request_body`/`proxy_pass_request_headers` accepted as Tier-3 `NGN-I0301` |
| `server` / `location` | `proxy_ssl_verify`, `proxy_ssl_trusted_certificate`, `proxy_ssl_server_name`, `proxy_ssl_name`, `proxy_ssl_certificate`, `proxy_ssl_certificate_key` | Tier 1 | **Implemented** | Upstream TLS & mTLS lowered and wired in `nginora-proxy` |
| `server` / `location` | `grpc_pass`, `grpc_set_header`, `grpc_read_timeout`, `grpc_send_timeout` | Tier 1 | **Implemented** | HTTP/2 upstream gRPC (`grpc://`, `grpcs://`) + `type=grpc` active health checks |
| `server` / `location` | `fastcgi_pass`, `fastcgi_param`, `fastcgi_index`, `fastcgi_split_path_info`, `fastcgi_read_timeout`, `fastcgi_send_timeout`, `fastcgi_keep_conn` | Tier 2 | **Implemented** | Pure-Rust `nginora-fastcgi` over TCP/UDS with cross-thread `FCGI_KEEP_CONN` pooling; verified by `tests/fastcgi_e2e.rs` (5/5) & conformance `07` |
| `server` / `location` | `auth_request`, `auth_request_set`, `mirror`, `mirror_request_body` | Tier 1 | **Implemented** | Async auth subrequests & bounded fire-and-forget traffic shadowing (`nginora_mirror_dropped_total`) |
| `server` / `location` | `rewrite`, `return`, `set`, `if`, `error_page`, `try_files`, `internal`, `expires`, `add_header` (default + `always` + `inherit`) | Tier 2 | **Implemented** | Safe `if` (`NGN-E0130`), 10-hop internal redirect guard, `add_header` wipe (`NGN-W0201`) vs `inherit;`, all local responses via `LocalResponseWriter` |
| `server` / `location` | `root`, `alias`, `index`, `autoindex`, `etag` | Tier 1 | **Implemented** | Path-traversal-hardened (`spawn_blocking` canonicalize + `starts_with` root check), `ETag`/`304`, `Range` `206`/`416`, `autoindex` |
| `server` / `location` | `allow`, `deny`, `limit_except`, `server_tokens` | Tier 1 | **Implemented** | First-match-wins IPv4/IPv6/IPv4-mapped CIDR ACLs, method filtering, `Server` token control |
| `server` / `location` | `auth_basic`, `auth_basic_user_file`, `disable_symlinks` | Tier 1 (spec) | **Partial (Compat No-Op)** | Accepted via `NGN-I0301` in `0.1.0` (note: static server enforces canonical root-escape protection unconditionally; htpasswd `auth_basic` enforcement is tracked for post-`0.1.0`) |
| `server` / `location` | `uwsgi_pass`, `scgi_pass` | Unsupported | **Unsupported (`NGN-E0199`)** | Deferred post-v1.0; emits `NGN-E0199` recommending `proxy_pass` |

### 2.2 Nginora First-Class Extensions

| Context | Extension Block / Directive | `0.1.0` Status | Verified By |
| :--- | :--- | :-: | :--- |
| `main` | `upgrade_sock`, `grace_period_seconds`, `graceful_shutdown_timeout_seconds`, `auto_upgrade_on_listener_change`, `shutdown_on_sigterm` | **Implemented** | `nginora-cli` (15/15), `tests/reload_zero_drop.rs` (3/3) |
| `main` | `admin_api {}` (`listen`, `ssl_*`, `allow_api_config_push`, `overlay_state_file`, `audit_log`, `rollback_history_size`, `bearer_token`) | **Implemented** | `nginora-admin` (6/6), `tests/admin_api_integration.rs` (8/8) |
| `main` / `server` | `acme {}` (`email`, `directory`, `storage`, `challenge`, `renew_before`, `key_type`, DNS-01 providers) + `acme on\|off;` | **Implemented** | `nginora-acme` (7/7), `tests/acme_tls_integration.rs` (6/6), conformance `07b` |
| `main` | `metrics {}` (`listen`, `path`) | **Implemented** | `nginora-telemetry` (7/7) |
| `main` | `tracing {}` (`otlp_endpoint`, `service_name`, `sample_ratio`) | **Implemented** | `nginora-telemetry` (7/7), W3C `traceparent`/`tracestate` |
| `http` | `dns_resolver`, `upstream_deny_cidrs`, `rate_limit_backend`, `cache_zone {}` | **Implemented** | `nginora-config` (12/12), `nginora-proxy` (6/6), conformance `03b` |
| `upstream` | `health_check` (`interval`, `timeout`, `rise`, `fall`, `type=tcp\|http\|https\|grpc`, `uri`, `expect_status`, `expect_body`) | **Implemented** | `nginora-config` (12/12), `nginora-proxy` (6/6) |
| `http` / `server` / `location` | `waf {}` (`mode`, `ruleset`, `anomaly_threshold`, `inspect_body_limit`, `on_body_limit`, `allow_compressed_request_body`, `exclude_rule`, `js_challenge {}`), `waf_mode` | **Implemented** | `nginora-waf` (10/10), `tests/waf_security_integration.rs` (7/7), conformance `06` |
| `server` / `location` | `location ~matchit /path/{param}/{*rest}`, `add_header ... inherit;` | **Implemented** | `nginora-router` (10/10), conformance `02b` & `04b` |

---

## 3. Diagnostic Code Registry Audit (`NGN-*`)

All **32 concrete `NGN-*` codes** implemented across `nginora-ast`, `nginora-config`, `nginora-router`, `nginora-acme`, `nginora-admin`, and `nginora-cli`:

### 3.1 Configuration, Validation, Lint & Lifecycle Codes (`nginora-config::DiagnosticCode` — 26 codes)

| Code | Severity | Meaning | Source Location |
| :--- | :-: | :--- | :--- |
| `NGN-E0001` | Error | Unterminated string literal | `nginora-ast/src/error.rs`, `nginora-config/src/diagnostics.rs` |
| `NGN-E0002` | Error | Missing semicolon `;` or unexpected token | `nginora-ast/src/error.rs`, `nginora-config/src/diagnostics.rs` |
| `NGN-E0003` | Error | Unclosed block `{` | `nginora-ast/src/error.rs`, `nginora-config/src/diagnostics.rs` |
| `NGN-E0004` | Error | Included literal file not found | `nginora-config/src/include.rs` |
| `NGN-E0005` | Error | Circular `include` detected (with full chain) | `nginora-config/src/include.rs` |
| `NGN-E0006` | Error | Include nesting depth exceeds limit (`16`) | `nginora-config/src/include.rs` |
| `NGN-E0101` | Error | Directive not allowed in this context | `nginora-config/src/lower.rs` |
| `NGN-E0102` | Error | Invalid argument count for directive | `nginora-config/src/lower.rs` |
| `NGN-E0103` | Error | Invalid argument value (size, duration, rate, CIDR, regex, port) | `nginora-config/src/lower.rs`, `validate.rs`, `units.rs` |
| `NGN-E0104` | Error | Unknown directive (downgradable via `--ignore-unknown-directives`) | `nginora-config/src/lower.rs` |
| `NGN-E0110` | Error | Duplicate `default_server` for the same `(ip, port)` listener | `nginora-config/src/validate.rs`, `nginora-router/src/lib.rs` |
| `NGN-E0120` | Error | Static URI in `proxy_pass` forbidden inside regex location | `nginora-config/src/validate.rs`, `nginora-router/src/proxy_pass.rs` |
| `NGN-E0121` | Error | Static URI in `proxy_pass` forbidden inside `@named` location | `nginora-config/src/validate.rs`, `nginora-router/src/proxy_pass.rs` |
| `NGN-E0130` | Error | Unsupported directive inside safe `if` block | `nginora-config/src/lower.rs` |
| `NGN-E0135` | Error | Circular `map`/`geo`/`split_clients` variable dependency cycle | `nginora-config/src/validate.rs` |
| `NGN-E0140` | Error | Plaintext non-loopback `admin_api` listener forbidden | `nginora-config/src/validate.rs`, `nginora-admin/src/server.rs` |
| `NGN-E0145` | Error | ACME `challenge http-01` enabled without plaintext port-80 (or loopback) listener | `nginora-config/src/validate.rs`, `nginora-acme/src/manager.rs` |
| `NGN-E0199` | Error | Unsupported Nginx directive (with migration guidance) | `nginora-config/src/lower.rs` |
| `NGN-W0201` | Warning | Child `add_header` wipes inherited parent headers (suggest `inherit`) | `nginora-config/src/lower.rs` |
| `NGN-W0202` | Warning | Child `proxy_set_header` wipes inherited parent headers | `nginora-config/src/lower.rs` |
| `NGN-W0205` | Warning | `proxy_pass` trailing-slash mismatch may corrupt upstream paths | `nginora-config/src/validate.rs` |
| `NGN-W0210` | Warning | `ssl_protocols` includes deprecated TLS < 1.2 | `nginora-config/src/validate.rs` |
| `NGN-W0215` | Warning | Unreachable or shadowed regex `location` | `nginora-config/src/validate.rs` |
| `NGN-I0301` | Info | Tier-3 Nginx compatibility directive accepted as Pingora-managed no-op | `nginora-config/src/lower.rs` |
| `NGN-E0401` | Error | Listener/process binding changed during Tier-1 `SIGHUP` reload (requires Tier-2 upgrade) | `nginora-config/src/lib.rs`, `nginora-cli/src/signal.rs`, `nginora-admin/src/coordinator.rs` |
| `NGN-E0402` | Error | Tier-2 `upgrade_sock` FD handoff failed (old process preserved) | `nginora-config/src/lib.rs`, `nginora-cli/src/signal.rs` |

### 3.2 Control Plane Admin API HTTP Error Envelope Codes (`nginora-admin/src/error.rs` — 6 additional codes)

| Code | HTTP Status | Meaning | Source Location |
| :--- | :-: | :--- | :--- |
| `NGN-E0400` | `400 Bad Request` | Malformed Admin API query, header, or JSON payload | `nginora-admin/src/error.rs` |
| `NGN-E0401` *(shared)* | `401 Unauthorized` | Missing or invalid Bearer/mTLS/peer credentials | `nginora-admin/src/error.rs`, `auth.rs` |
| `NGN-E0403` | `403 Forbidden` | Caller lacks required RBAC role or `allow_api_config_push off` | `nginora-admin/src/auth.rs`, `coordinator.rs` |
| `NGN-E0404` | `404 Not Found` | Target upstream, server, ban, cert, cache zone, or rollback epoch not found | `nginora-admin/src/error.rs` |
| `NGN-E0409` | `409 Conflict` | Optimistic concurrency `If-Match` snapshot epoch mismatch | `nginora-admin/src/error.rs` |
| `NGN-E0422` | `422 Unprocessable Entity` | Audit log or Control Plane payload validation failure | `nginora-admin/src/audit.rs`, `error.rs` |
| `NGN-E0500` | `500 Internal Server Error` | Sanitized internal Control Plane failure (never leaks secrets/traces) | `nginora-admin/src/error.rs` |

---

## 4. Prometheus Metrics Parity Audit (`17 / 17`)

Every canonical metric in [docs/OPERATIONS_AND_DEPLOYMENT.md](OPERATIONS_AND_DEPLOYMENT.md#31-prometheus-metrics-catalog-get-metrics--get-v1metrics) is implemented in `crates/nginora-telemetry/src/metrics.rs` and wired into `deploy/monitoring/grafana-nginora-overview.json` & `deploy/monitoring/prometheus-rules.yaml`:

| # | Metric Name | Type | Labels | Status |
| :-: | :--- | :-: | :--- | :-: |
| 1 | `nginora_http_requests_total` | Counter | `server`, `location`, `method`, `status_class` | **Verified** |
| 2 | `nginora_http_request_duration_seconds` | Histogram | `server`, `location` | **Verified** |
| 3 | `nginora_upstream_request_duration_seconds` | Histogram | `upstream`, `server` | **Verified** |
| 4 | `nginora_upstream_health_status` | Gauge | `upstream`, `server` (`1` / `0.5` / `0`) | **Verified** |
| 5 | `nginora_upstream_active_connections` | Gauge | `upstream` | **Verified** |
| 6 | `nginora_connections_active` | Gauge | `listener` | **Verified** |
| 7 | `nginora_config_reload_total` | Counter | `tier`, `result` | **Verified** |
| 8 | `nginora_config_snapshot_epoch` | Gauge | — | **Verified** |
| 9 | `nginora_waf_events_total` | Counter | `action`, `rule_id`, `category` | **Verified** |
| 10 | `nginora_waf_body_truncated_total` | Counter | `server`, `location` | **Verified** |
| 11 | `nginora_ratelimit_rejections_total` | Counter | `zone` | **Verified** |
| 12 | `nginora_tls_cert_expiry_timestamp_seconds` | Gauge | `domain` | **Verified** |
| 13 | `nginora_acme_renewal_errors_total` | Counter | `domain`, `challenge` | **Verified** |
| 14 | `nginora_cache_requests_total` | Counter | `zone`, `status` | **Verified** |
| 15 | `nginora_dns_lookup_errors_total` | Counter | `upstream` | **Verified** |
| 16 | `nginora_access_log_dropped_total` | Counter | — | **Verified** |
| 17 | `nginora_mirror_dropped_total` | Counter | `mirror` | **Verified** |

---

## 5. Admin API Endpoint Parity Audit (`25 / 25` OpenAPI + `5` Extensions)

Audited against [docs/api/openapi-admin-v1.yaml](api/openapi-admin-v1.yaml) and `crates/nginora-admin/src/routes.rs` (also mounted under `/api/v1/*` alias and verified end-to-end in `tests/admin_api_integration.rs`):

| # | Method & Path | `operationId` | Min RBAC Role | Status |
| :-: | :--- | :--- | :-: | :-: |
| 1 | `GET /v1/health` | `getHealth` | `viewer` | **Verified** |
| 2 | `GET /v1/status` | `getStatus` | `viewer` | **Verified** |
| 3 | `GET /v1/metrics` | `getMetrics` | `viewer` | **Verified** |
| 4 | `GET /v1/config` | `getConfig` | `viewer` | **Verified** |
| 5 | `POST /v1/config/validate` | `validateConfig` | `viewer` | **Verified** |
| 6 | `POST /v1/config/reload` | `reloadConfig` | `admin` | **Verified** |
| 7 | `POST /v1/config/rollback` | `rollbackConfig` | `admin` | **Verified** |
| 8 | `GET /v1/upstreams` | `listUpstreams` | `viewer` | **Verified** |
| 9 | `GET /v1/upstreams/{name}` | `getUpstream` | `viewer` | **Verified** |
| 10 | `POST /v1/upstreams/{name}/servers` | `addUpstreamServer` | `operator` | **Verified** |
| 11 | `PATCH /v1/upstreams/{name}/servers` (`?addr=`) | `patchUpstreamServerByQuery` | `operator` | **Verified** |
| 12 | `DELETE /v1/upstreams/{name}/servers` (`?addr=`) | `deleteUpstreamServerByQuery` | `operator` | **Verified** |
| 13 | `PATCH /v1/upstreams/{name}/servers/{addr}` | `patchUpstreamServerByPath` | `operator` | **Verified** |
| 14 | `DELETE /v1/upstreams/{name}/servers/{addr}` | `deleteUpstreamServerByPath` | `operator` | **Verified** |
| 15 | `GET /v1/waf/status` | `getWafStatus` | `viewer` | **Verified** |
| 16 | `GET /v1/waf/bans` | `listWafBans` | `viewer` | **Verified** |
| 17 | `POST /v1/waf/bans` | `createWafBan` | `operator` | **Verified** |
| 18 | `DELETE /v1/waf/bans` (`?cidr=`) | `deleteWafBanByQuery` | `operator` | **Verified** |
| 19 | `DELETE /v1/waf/bans/{cidr}` | `deleteWafBanByPath` | `operator` | **Verified** |
| 20 | `POST /v1/waf/rules/reload` | `reloadWafRules` | `operator` | **Verified** |
| 21 | `GET /v1/certs` | `listCerts` | `viewer` | **Verified** |
| 22 | `POST /v1/certs/upload` | `uploadCert` | `admin` | **Verified** |
| 23 | `POST /v1/certs/{domain}/renew` | `renewAcmeCert` | `operator` | **Verified** |
| 24 | `POST /v1/cache/purge` | `purgeCache` | `operator` | **Verified** |
| 25 | `POST /v1/routes/explain` | `explainRoute` | `viewer` | **Verified** |

**Implemented Control Plane Extensions (beyond OpenAPI v1 baseline)**:
- `POST /v1/config/diff` — Dry-run Tier-1 vs Tier-2 `ConfigDiff` classification
- `PATCH /v1/waf/mode` — Live scoped WAF mode override (`http` / `server:<name>`)
- `GET /v1/waf/ratelimits` — Live rate-limit zone status inspection
- `GET /v1/overlay` — Inspect active `RuntimeOverlay` entries
- `GET /v1/audit` — Query tamper-evident SHA-256 hash-chained `admin-audit.jsonl`

---

## 6. Known Gaps & Post-`0.1.0` Backlog

1. **L4 `stream {}` TCP/TLS Proxying**: Deferred to post-`0.1.0` (`NGN-E0199` emitted on `stream {}` blocks).
2. **`auth_basic` / `auth_basic_user_file` Enforcement**: Currently accepted as Tier-3 compat no-ops (`NGN-I0301`); full htpasswd verification planned post-`0.1.0`.
3. **24-Hour Continuous Soak (B6) & 4-Hour Nightly LibFuzzer Campaigns**: Offline seed replay across all 4 fuzz targets and all 26 microbenchmarks pass; multi-hour soak & live `nginx:stable` CI matrix are wired in `.github/workflows/{ci,security}.yml` for release qualification toward `v1.0.0` GA.
