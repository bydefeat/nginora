# Architecture Specification — Control Plane & Data Plane

This document defines Nginora's internal system architecture, crate dependency graph, Cloudflare Pingora (`>= 0.9.1`) integration lifecycle, lock-free `ArcSwap` state model, dynamic TLS/SNI architecture, and threading boundaries.

---

## 1. Architectural Philosophy: Strict Control / Data Plane Separation

Traditional Nginx blurs configuration parsing, process management, and traffic handling inside a single C multi-process master/worker model. Nginora enforces a **strict boundary** between two planes inside a single memory-safe Rust binary:

1. **Control Plane** (cold path — infrequent, I/O-bound, human/API-driven):
   - Reads `.conf` files and `include` globs from disk.
   - Lexes, parses, validates, lints, and compiles configurations into immutable, pre-indexed **`RuntimeSnapshot`** instances.
   - Serves the **Dynamic Admin API** (`nginora-admin`) on an isolated Tokio runtime.
   - Runs background services: **Active Health Checks**, **Dynamic DNS Discovery**, **ACME Auto-TLS renewal** (`nginora-acme`), and **Redis rate-limit sync**.
   - Publishes newly compiled snapshots via atomic pointer swaps (`ArcSwap::store`) or coordinates Pingora graceful upgrades (`upgrade_sock` FD handoff).

2. **Data Plane** (hot path — millions of requests, latency-critical, strictly lock-free):
   - Powered by **Cloudflare Pingora's** multi-threaded Tokio work-stealing runtime (`pingora-core` + `pingora-proxy`).
   - Performs zero disk I/O, zero config parsing, zero regex compilation, and zero mutex locking for configuration reads.
   - Pins a single `Arc<RuntimeSnapshot>` at request entry (`early_request_filter`) via `ArcSwap::load_full()`, guaranteeing consistent routing, WAF policy, headers, and upstream resolution across the entire request lifecycle even if a reload occurs mid-flight.

```mermaid
flowchart TB
    subgraph CP["Control Plane (Isolated Runtime + Background Tasks)"]
        DISK[".conf / include globs"] --> AST["nginora-ast"]
        AST --> CFG["nginora-config (IR + Validator + Linter)"]
        ADM["nginora-admin (UDS / mTLS Axum)"] --> OVL["Runtime Overlay Store"]
        CFG --> COMP["Snapshot Compiler"]
        OVL --> COMP
        COMP --> |"ArcSwap::store (epoch N+1)"| SNAP["Shared ArcSwap (RuntimeSnapshot)"]
        ACME["nginora-acme (instant-acme)"] --> |"ArcSwap::store"| CERTS["Shared ArcSwap (CertStore)"]
        HC["Active Health Checkers"] --> |"AtomicBool / HealthMap"| UPREG["Shared UpstreamRuntimeRegistry"]
        DNS["TTL-Aware DNS Discovery"] --> |"ArcSwap (Backends)"| UPREG
    end

    subgraph DP["Data Plane (Pingora Tokio Work-Stealing Workers)"]
        SOCK["Listening Sockets (TCP / TLS / UDS)"] --> TLS["TlsAccept (Dynamic SNI)"]
        CERTS -.-> |"lock-free load"| TLS
        TLS --> HTTP["NginoraProxy (impl ProxyHttp)"]
        SNAP -.-> |"pin Arc(RuntimeSnapshot) in NginoraCtx"| HTTP
        UPREG -.-> |"lock-free peer select + shared conn pool"| HTTP
        HTTP --> UP["Backend Upstreams (H1 / H2 / WS / gRPC)"]
        HTTP --> OBS["nginora-telemetry (Prometheus / OTel / Async Log Writer)"]
    end
```

---

## 2. Crate Dependency DAG & Responsibilities

Nginora is organized as an **11-crate Cargo workspace** enforcing strict acyclic layering (`#![forbid(unsafe_code)]` across all crates):

```mermaid
flowchart TD
    CLI["nginora-cli"]
    ADMIN["nginora-admin"]
    PROXY["nginora-proxy"]
    ROUTER["nginora-router"]
    WAF["nginora-waf"]
    ACME["nginora-acme"]
    FASTCGI["nginora-fastcgi"]
    TELEM["nginora-telemetry"]
    CONFIG["nginora-config"]
    AST["nginora-ast"]
    CONF["nginora-conformance (dev/test)"]

    CLI --> PROXY
    CLI --> ADMIN
    CLI --> ROUTER
    CLI --> ACME
    CLI --> CONFIG
    CLI --> TELEM
    ADMIN --> CONFIG
    ADMIN --> PROXY
    ADMIN --> ROUTER
    ADMIN --> WAF
    ADMIN --> ACME
    PROXY --> ROUTER
    PROXY --> WAF
    PROXY --> ACME
    PROXY --> FASTCGI
    PROXY --> TELEM
    PROXY --> CONFIG
    ROUTER --> CONFIG
    WAF --> CONFIG
    ACME --> CONFIG
    FASTCGI --> CONFIG
    TELEM --> CONFIG
    CONFIG --> AST
    CONF -.-> CLI
    CONF -.-> CONFIG
```

| Crate | Layer | Key Public Types & Responsibilities |
| :--- | :-: | :--- |
| `nginora-ast` | 0 | `Lexer`, `Parser`, `ConfigFile`, `Directive`, `Argument`, `SourceSpan`, `ConfigFormatter`. Zero async/network dependencies. |
| `nginora-config` | 1 | `IncludeResolver`, `NginoraConfig` (serde IR), `Validator`, `NginxLinter`, `ConfigDiff`, `ReloadTier`, `RuntimeOverlay`, `SecretString`. Zero Pingora or Layer-2 crate coupling. |
| `nginora-router` | 2 | `VirtualHostRouter` (5-tier `server_name`), `LocationRouter` (hybrid Nginx prefix trie + `RegexSet` + `matchit`), `ProxyPassRewriter`, `VarEngine`, `RouteExplanation`. |
| `nginora-waf` | 2 | `WafEngine`, `IpBanTable` (radix trie + TTL), `RateLimiter` (exact sharded GCRA + Redis Lua GCRA + `pingora-limits` CMS flood detector), `CrsRuleSet` (Aho-Corasick + `regex`), `JsChallengeEngine`. |
| `nginora-acme` | 2 | `AcmeManager`, `Http01ChallengeMap`, `Alpn01ChallengeMap`, `Dns01Provider` trait, `CertPersistence` (`0600`), `RenewalScheduler`. |
| `nginora-fastcgi` | 2 | Pure-Rust async FastCGI framing client (`FastCgiPool`, TCP/UDS transport, `fastcgi_keep_conn` cross-thread pool, `fastcgi_param` / `fastcgi_split_path_info`). |
| `nginora-telemetry` | 2 | `MetricsRegistry` (Prometheus), `AccessLogPipeline` (bounded MPSC channel → async buffered writer), `OtelTracer` (W3C Trace Context). |
| `nginora-proxy` | 3 | `RuntimeSnapshot`, `SnapshotCompiler`, `NginoraProxy` (`impl ProxyHttp`), `NginoraCtx`, `NginoraTlsAccept` (`impl TlsAccept`), `CertStore`, `UpstreamRuntimeRegistry`, `StaticFileHandler`, `CompressionLayer`, `CacheLayer`. |
| `nginora-admin` | 4 | `AdminServer` (Axum over UDS / mTLS), `AuthMiddleware` (`SO_PEERCRED` / mTLS / constant-time Bearer), `MutationQueue`, `AuditLogger`. |
| `nginora-cli` | 5 | `nginora` binary, `clap` parser (`-t`, `-T`, `-s`, `audit`, `dump`, `explain-route`), custom `SignalOrchestrator`, Pingora `Server` bootstrap & `sd_notify`. |
| `nginora-conformance` | Test | Declarative YAML test runner, mock HTTP/H2/WS/gRPC/DNS upstreams, differential `nginx:stable` oracle comparator. |

---

## 3. Configuration Compilation Pipeline

Every startup, `-t` check, `SIGHUP` soft reload, or `POST /v1/config/reload` executes the identical deterministic 7-stage pipeline on a blocking Control Plane thread:

```text
[1. Source Loader]       Read root .conf + resolve include globs (sorted, cycle-checked, max depth 16)
         │
         ▼
[2. Lexer & Parser]      nginora-ast → lossless Spanned AST with FileId + byte offsets
         │
         ▼
[3. AST → Typed IR]      nginora-config → NginoraConfig (serde-serializable canonical struct)
         │               Applies context inheritance (main → http → server → location)
         ▼
[4. Validator & Linter]  Enforces directive contexts, arity, types (sizes/durations/CIDRs/regexes),
         │               duplicate default_server, proxy_pass rules; emits miette errors/warnings
         ▼
[5. Overlay Merge]       Merges active RuntimeOverlay (Admin API bans, drained servers, dynamic peers)
         │               deterministically over base NginoraConfig
         ▼
[6. Snapshot Compiler]   Builds immutable RuntimeSnapshot:
         │               - Precompiled VirtualHostRouter & LocationRouter per listener
         │               - Precompiled RegexSet & Aho-Corasick WAF tables
         │               - Pre-parsed HeaderName/HeaderValue templates
         │               - Reconciled UpstreamRuntimeRegistry (reusing unchanged pools!)
         ▼
[7. Diff & Publish]      ConfigDiff::classify(old, new):
                         - Tier-1: ArcSwap::store(new_snapshot) (< 5ms) + push to rollback ring buffer
                         - Tier-2: Reject live listener change on SIGHUP with clear log OR trigger FD upgrade
```

### Snapshot Immutability & Pool Reuse
When compiling epoch `N+1`, the Snapshot Compiler compares each `upstream` block's semantic definition against epoch `N`:
- **Unchanged upstream**: Shares the existing `Arc<UpstreamPool>` (preserving warm TCP/TLS keepalive connections, current health check state, and EWMA/active connection counters!).
- **Modified upstream**: Creates a new `UpstreamPool` (or updates peer weights/addresses cleanly) and gracefully shuts down obsolete background health-check tasks once epoch `N` drains.
- **Unchanged rate-limit zones**: Retains existing sharded exact GCRA tables and `pingora-limits` CMS estimators across soft reloads so a reload never resets active DDoS rate limits!

---

## 4. Pingora Data Plane Lifecycle (`impl ProxyHttp`)

Nginora maps every Nginx request processing phase cleanly onto Cloudflare Pingora's `ProxyHttp` trait hooks.

```mermaid
sequenceDiagram
    participant C as Client
    participant TLS as TlsAccept (SNI)
    participant P as NginoraProxy (ProxyHttp)
    participant WAF as nginora-waf
    participant R as nginora-router
    participant U as Upstream Peer

    C->>TLS: TCP Connect + TLS ClientHello (SNI, ALPN)
    TLS->>TLS: Lock-free CertStore lookup (ACME ALPN-01 / Exact / Wildcard / Default)
    TLS-->>C: TLS ServerHello + Cert
    C->>P: HTTP Request Headers
    P->>P: new_ctx() → initialize NginoraCtx (request_id, start_time)
    P->>P: early_request_filter() - pin RuntimeSnapshot, resolve real_ip, global Stage-1 IP ban & flood check
    P->>WAF: request_filter() Sub-phase 2a - ACME HTTP-01, PoW verify, deferred Stage-1 403/429 (returns Ok(true) pre-routing)
    P->>R: request_filter() Sub-phase 2b - Match server_name + location, scoped allow/deny & limit_conn, lazy map/geo/split_clients, set/if/rewrite
    P->>WAF: request_filter() Sub-phase 2c - Fixed-Cap GCRA/Redis limit_req, OWASP CRS (Pingora early body buffer), JS/PoW Challenge
    alt Short-circuit (ACME / WAF 403 / 429 / Challenge / return / Static File / FastCGI / Cache HIT)
        P-->>C: Local Response via LocalResponseWriter (add_header + compression; request_filter returns Ok(true))
    else Proxy to Upstream (request_filter returns Ok(false))
        P->>P: upstream_peer() → Select peer via LoadBalancer (skipping unhealthy/draining), build HttpPeer
        P->>U: Connect / Reuse Pooled Connection (H1/H2/TLS)
        P->>P: upstream_request_filter() → Apply proxy_pass URI rewrite, proxy_set_header, strip hop-by-hop, inject traceparent
        P->>U: Forward Request Headers & Body (Pingora native early-buffer replay + streaming)
        U-->>P: Upstream Response Headers
        P->>P: upstream_response_filter() → Validate 101 Upgrade (CVE-2026-2833), cache admission
        P->>P: response_filter() → Apply proxy_hide_header, proxy_redirect, add_header, compression headers
        P->>P: response_body_filter() → Stream body (optional gzip/br/zstd, zero-buffer for SSE)
        P-->>C: Stream Response to Client
    end
    P->>P: logging() → Emit Prometheus metrics, OTel span finish, async JSON/Nginx access log
```

### 4.1 Core Data Plane Struct Blueprints

> [!IMPORTANT]
> **Single Global Shared State Across All Listeners**: When Nginora binds multiple listening sockets (`0.0.0.0:80`, `[::]:80`, `0.0.0.0:443`, `[::]:443`), each listener registers a `NginoraProxy` with its own `listener_key`, but **ALL `NginoraProxy` instances MUST share the exact same `Arc<ArcSwap<RuntimeSnapshot>>`, `Arc<ArcSwap<CertStore>>`, `Arc<UpstreamRuntimeRegistry>`, and single set of background Active Health Check / DNS tasks**—never duplicating upstream pools or health probes per listener!

```rust
/// Shared proxy application state registered with Pingora `http_proxy_service`.
pub struct NginoraProxy {
    /// Listener identifier (e.g., "0.0.0.0:443") for per-listener virtual host lookup.
    pub listener_key: ListenerKey,
    /// Single global lock-free active snapshot shared across ALL listeners.
    pub snapshot: Arc<ArcSwap<RuntimeSnapshot>>,
    /// Lock-free live ACME HTTP-01 challenge map (token -> key_authorization).
    pub acme_http01: Arc<ArcSwap<HashMap<String, String>>>,
    /// Shared observability pipeline (Prometheus + async access log sender).
    pub telemetry: Arc<TelemetryHandle>,
}

/// Per-request context created once in `ProxyHttp::new_ctx` and carried through all hooks.
pub struct NginoraCtx {
    /// Monotonic request start timestamp for `$request_time`.
    pub started_at: Instant,
    /// Unique request identifier (`$request_id`, UUIDv7 or 128-bit hex).
    pub request_id: RequestId,
    /// Pinned configuration epoch for the entire lifetime of this request.
    pub snapshot: Option<Arc<RuntimeSnapshot>>,
    /// Trusted client IP after `set_real_ip_from` / `PROXY protocol` evaluation.
    pub client_ip: Option<IpAddr>,
    /// Deferred rejection from `early_request_filter` rendered cleanly in `request_filter` Sub-phase 2a.
    pub early_reject: Option<EarlyRejectAction>,
    /// Matched virtual host index & location route within `snapshot`.
    pub matched_server: Option<ServerId>,
    pub matched_location: Option<LocationId>,
    /// Computed upstream URI after `rewrite` + `proxy_pass` transformation.
    pub rewritten_uri: Option<Bytes>,
    /// Selected upstream metadata for retries (`proxy_next_upstream`) and logging.
    pub upstream_id: Option<UpstreamId>,
    pub upstream_tries: u8,
    pub upstream_addrs: SmallVec<[SocketAddr; 2]>,
    pub upstream_statuses: SmallVec<[u16; 2]>,
    pub upstream_start: Option<Instant>,
    /// Lazy memoized variable slots (`map`/`geo`/`split_clients`/`set`/`$1`..`$9`/`matchit`).
    pub vars: LazyVarBag,
    /// WAF evaluation trace (anomaly score, triggered rule IDs, truncated flag, action).
    pub waf_outcome: Option<WafOutcome>,
    /// Cache status (`HIT`, `MISS`, `BYPASS`, `STALE`, etc.) for `$upstream_cache_status`.
    pub cache_status: CacheStatus,
    /// OpenTelemetry active span context.
    pub trace_ctx: Option<TraceSpanHandle>,
}
```

### 4.2 Exact Hook Responsibilities

| Pingora `ProxyHttp` Hook | Exact Responsibilities in Nginora |
| :--- | :--- |
| `new_ctx` | Allocate lightweight `NginoraCtx` (stack/small-vec optimized, zero heap maps until needed), generate `request_id`, record `started_at`. |
| `early_request_filter` (`-> Result<()>`) | 1. Pin `ctx.snapshot = Some(self.snapshot.load_full())`.<br>2. Validate framing invariants & header limits (return `Err` on fatal protocol error).<br>3. Resolve true `client_ip` via `set_real_ip_from` + `real_ip_header` / `proxy_protocol`.<br>4. Run global Stage-1 checks (global `http`-level IP/CIDR allow/deny, dynamic Admin API ban list, global GeoIP/ASN, volumetric `pingora-limits` flood estimator, global `limit_conn`). On block, record `ctx.early_reject` for clean `403`/`429` emission in `request_filter` Sub-phase 2a (or return `Err` to drop immediately under extreme volumetric flood). |
| `request_filter` (`-> Result<bool>`) | **Sub-phase 2a (Pre-Routing Intercept)**: Serve `/.well-known/acme-challenge/*` HTTP-01 (`200 OK` → `Ok(true)`, bypassing redirects & Stage-2 WAF), verify `POST /.nginora/challenge/verify` PoW callbacks (`Ok(true)`), or emit any deferred `ctx.early_reject` (`403`/`429` → `Ok(true)`).<br>**Sub-phase 2b (Routing, Coalescing Guard & Scoped Access)**: Match `server` (5-tier `server_name`) and `location` (hybrid Nginx router, `rewrite` loop limit = 10, `try_files`); emit RFC 9113 `421 Misdirected Request` if HTTP/2 `:authority` switches to a server with a mismatched `ssl_verify_client` policy; enforce `server`/`location`-scoped `allow`/`deny`, GeoIP, and `limit_conn`; evaluate `set`, safe `if`, `return`, `internal` (with **`map`, `geo`, `split_clients` evaluated lazily & memoized on demand**); reject oversized `Content-Length` (`413`).<br>**Sub-phase 2c (WAF Stage-2, Auth Subrequest & Pre-Upstream Body Inspection)**: Run fixed-capacity sharded GCRA / Redis `limit_req`, OWASP CRS headers/URI inspection, **Pingora native early body buffering (`<= inspect_body_limit`) BEFORE `upstream_peer`** (skipped zero-copy on bodyless requests or non-inspectable MIME types; bounded decompression against gzip evasion), browser JS/PoW Challenge, optional `auth_request` async subrequest, and non-blocking `mirror` dispatch.<br>**Sub-phase 2d (Local Content & FastCGI via `LocalResponseWriter`)**: Serve static files (`root`/`alias`), `fastcgi_pass` (streaming `FCGI_STDOUT` chunks via `nginora-fastcgi` pooled TCP/UDS), or local `return`; **all `Ok(true)` local responses MUST execute `LocalResponseWriter` (`ResponsePolicyEngine`)** so `add_header` (respecting `always`/`inherit`), `expires`, `charset`, `server_tokens`, and streaming `gzip`/`brotli`/`zstd` apply identically to proxied responses despite Pingora skipping `response_filter` when `Ok(true)` is returned! |
| `request_body_filter` | Enforce streaming `client_max_body_size` (`413`) on chunked uploads where `Content-Length` was absent (while Pingora's native early-body replay buffer transparently forwards any WAF-inspected prefix without stream hangs). |
| `upstream_peer` | Look up target upstream pool in pinned `snapshot`, execute configured load-balancing algorithm (skipping unhealthy & draining peers, falling back to `backup`), construct `Box<HttpPeer>` with TLS/SNI/ALPN (`h2` if `proxy_http_version 2`), timeouts, and connection pool options. |
| `upstream_request_filter` | Apply `proxy_pass` URI transformation, strip RFC 9110 hop-by-hop headers (preserving `Upgrade` only if explicitly allowed), apply `proxy_set_header` with variable expansion, inject W3C `traceparent` / `X-Request-ID`. |
| `upstream_response_filter` | Validate strict `101 Switching Protocols` before allowing connection upgrade (`CVE-2026-2833`), record upstream status & timing, apply `proxy_hide_header` / `proxy_pass_header` / `proxy_redirect`. |
| `response_filter` | Apply `add_header` (respecting `always` and `inherit`), `server_tokens`, `X-Cache-Status`, and negotiate response compression (`Content-Encoding` + `Vary: Accept-Encoding`). |
| `response_body_filter` | Stream chunks to downstream; flush immediately when `proxy_buffering off` (SSE/LLM streaming); apply streaming compression when enabled. |
| `fail_to_connect` / `error_while_proxy` | Record passive failure (`max_fails`/`fail_timeout`), decide retry eligibility under `proxy_next_upstream` + idempotency rules + `proxy_next_upstream_tries` + `proxy_next_upstream_timeout`. |
| `fail_to_proxy` | Render configured `error_page` (or clean sanitized status page) without leaking internal details. |
| `logging` | Increment Prometheus counters/histograms, close OpenTelemetry span, enqueue structured JSON or Nginx-formatted access log entry onto non-blocking bounded channel (drop-with-metric-counter if disk stalls so Data Plane never blocks). |

---

## 5. Control Plane State & Runtime Overlay Model

Operators frequently mix **declarative GitOps `.conf` files** with **imperative runtime actions** (e.g., an automated anti-DDoS script calling `POST /v1/waf/bans` or a deployment pipeline calling `PATCH /v1/upstreams/api/servers?addr=10.0.1.5:8080` to `drain` a node).

Nginora resolves this cleanly via a **Two-Layer State Model**:

```text
Effective RuntimeSnapshot = Compile( BaseConfig (.conf files)  ⊕  RuntimeOverlay (Admin API) )
```

### Deterministic Merge Precedence
1. **BaseConfig**: Parsed strictly from `.conf` files on disk (immutable between reloads).
2. **RuntimeOverlay**: Thread-safe Control Plane struct (serialized via `MutationQueue`) holding:
   - Dynamic IP bans (`cidr → { expires_at, reason, created_by }`)
   - Upstream server runtime overrides (`(upstream, addr) → { weight?, state: Active | Drain | Down }`)
   - Dynamically added upstream servers (`upstream → Vec<DynamicServer>`)
   - Emergency WAF mode overrides (`scope → mode`)
3. **Reload Behavior**:
   - By default, a Tier-1 file reload (`nginora -s reload`) **re-applies** unexpired `RuntimeOverlay` entries onto the newly parsed `BaseConfig` (so reloading a vhost does NOT accidentally unban an active attacker or undrain a node under maintenance!).
   - An explicit `POST /v1/config/reload?reset_overlay=true` clears ephemeral overlays back to pure disk state.
   - Optional persistence (`overlay_state_file /var/lib/nginora/overlay.json;`) atomically writes overlays to disk so bans/drains survive process restarts.
4. **Compact IR Rollback Ring Buffer (Zero Memory Bloat)**:
   - Control Plane retains ONLY the **1** active compiled `RuntimeSnapshot` in RAM (never pinning 10× compiled DFAs, `CertStore`s, or stale `UpstreamPool` sockets!), while storing the last `N = 10` validated **`(EpochMeta, Arc<NginoraConfig>, RuntimeOverlay)`** IR snapshots (`~1–3 MB` even at 10,000 vhosts).
   - `POST /v1/config/rollback` recompiles the target IR epoch on a blocking Control Plane thread and swaps via `ArcSwap::store` in `< 50 ms`, keeping steady-state RAM at **1×** instead of **10×**.

---

## 6. Dynamic TLS & Multi-Domain SNI Architecture

A core requirement for Nginx drop-in hosting and built-in ACME is serving **thousands of distinct domains and certificates on a single `:443` listener** with zero-downtime certificate updates.

### 6.1 `CertStore` Data Structure
Stored inside `Arc<ArcSwap<CertStore>>`:
- `exact: AHashMap<AsciiLowerString, Arc<CompiledCert>>` — $O(k)$ expected time in SNI length ($O(1)$ independent of cert count) exact SNI lookup (`api.example.com`)
- `wildcards: AHashMap<AsciiLowerString, Arc<CompiledCert>>` — $O(k)$ parent-domain lookup for **RFC 9525 single-label TLS wildcards** (`*.example.com` matches `api.example.com` only, NOT `a.b.example.com` or apex `example.com` — distinct from HTTP `server_name *.example.com` which matches multi-level subdomains!)
- `alpn_challenges: AHashMap<AsciiLowerString, Arc<CompiledCert>>` — Active `acme-tls/1` self-signed validation certs generated by `nginora-acme`
- `default_cert: Arc<CompiledCert>` — Certificate belonging to the listener's `default_server` (or fallback rejection if `ssl_reject_handshake on;`)

### 6.2 TLS Backend Abstraction (`TlsProvider`)
As formalized in [ADR-0004](adr/0004-tls-backend-openssl-default-with-pluggable-rustls.md):
- **Default Production Backend (`pingora-openssl` / `pingora-boringssl`)**:
  - Implements Pingora's `TlsAccept` trait using OpenSSL/BoringSSL's native SNI & ALPN callbacks during the TLS `ClientHello` handshake.
  - On each handshake: inspect ALPN (if `acme-tls/1` → check `alpn_challenges`), inspect SNI hostname (lowercase ASCII), query `cert_store.load()` in lock-free $O(1)$ time, attach the matched `X509` chain + `PKey` to the `SslRef` handshake context.
  - Supports OCSP stapling, TLS 1.2/1.3, mTLS (`ssl_verify_client`), and FIPS builds out of the box.
- **Opt-in Pure-Rust Backend (`--features tls-rustls`)**:
  - Wraps `rustls::server::ResolvesServerCert` reading from the same `Arc<ArcSwap<CertStore>>` via Nginora's `TlsProvider` adapter layer for environments prioritizing 100% Rust cryptography.

---

## 7. Threading, Runtime Isolation & Backpressure

| Component | Execution Context | Sizing & Isolation Policy |
| :--- | :--- | :--- |
| **Pingora Data Plane** | Pingora multi-threaded Tokio runtime (`threads` mapped from `worker_processes auto`) | Dedicated OS threads pinned to CPU count; strictly non-blocking. |
| **Control Plane / Admin API** | Isolated 2-thread Tokio runtime (`nginora-admin`) | Completely isolated from Data Plane saturation; guarantees operator can issue bans/reloads even during a 100% CPU L7 DDoS attack. |
| **Config Compiler & Disk I/O** | Control Plane `spawn_blocking` pool | Never touches Data Plane worker threads. |
| **Background Services** | Pingora `BackgroundService` tasks (Active Health Checks, DNS TTL refresh, ACME renewal, Redis sync) | Async cooperative tasks with jittered intervals and bounded timeouts. |
| **Access Log Writer** | Single dedicated async writer task reading from a bounded MPSC channel (default `16,384` entries) | Uses `try_send` from Data Plane; if disk I/O stalls, drops log entries and increments `nginora_access_log_dropped_total` rather than stalling HTTP traffic. |
| **Traffic Mirror Worker** | Bounded async worker queue (default `4,096` mirrored requests) | Fire-and-forget `mirror` subrequests; drops gracefully with `nginora_mirror_dropped_total` if shadow upstream stalls so primary latency is strictly zero-impact. |

### 7.1 Pingora Micro-Architectural Performance & Allocation Budget
To guarantee the Nginx configuration layer **never degrades Pingora's native Data Plane speed**, every hot-path subsystem MUST enforce five mechanical invariants:
1. **Static vs. Dynamic Header Split**: Every `proxy_set_header` and `add_header` is compiled at config load into `HeaderTemplate::Static(HeaderName, HeaderValue)` (O(1) ref-counted `Bytes` clone, **0 heap allocations**) or `HeaderTemplate::Dynamic(HeaderName, Vec<TemplatePart>)` rendered into a single reusable per-request `BytesMut` scratch buffer.
2. **Dense Integer ID Indexing**: `ServerId(u32)`, `LocationId(u32)`, `UpstreamId(u32)`, and `VarId(u16)` index flat `Box<[T]>` slices inside `RuntimeSnapshot` via `.get()`—zero `HashMap<String, _>` lookups for upstreams, locations, or built-in variables during request execution.
3. **Honest Zero-Allocation Fast Path Budget**: Verified by Benchmark `B7` (`dhat-rs`): **`0` heap allocations** inside `nginora-router` lookup (exact/wildcard/prefix/`RegexSet` without captures), **`0` heap allocations** inside `nginora-waf` clean fast path, **`0` heap allocations** for `HeaderTemplate::Static`, and **`<= 4` small Nginora allocations** total on plain reverse proxy (excluding Pingora's mandatory `Box<HttpPeer>` and compact inline `AccessLogEntry`).
4. **Zero-Copy Streaming Bypass & Lazy Vars**: `GET`/`HEAD`/`OPTIONS`/`DELETE` (no body) and uploads outside inspectable MIME types bypass Pingora early body buffering completely via a single branch; `map`/`geo`/`split_clients` evaluate lazily on first read with per-request memoization.
5. **Fixed-Capacity `CachePadded` Shards**: Exact GCRA (`limit_req`) uses a pre-allocated sharded set-associative bucket table (zero rehashing, O(1) cache-line eviction, OOM-proof); `limit_conn` and `UpstreamPool` active-connection gauges use `crossbeam_utils::CachePadded` atomics and are skipped completely via `Option::None` when unconfigured.

---

## 8. Cross-References

- Formal `.conf` grammar and Nginx directive compatibility: [CONFIG_SYNTAX_AND_NGINX_COMPAT.md](CONFIG_SYNTAX_AND_NGINX_COMPAT.md)
- Hybrid router, load balancer, and protocol engine internals: [ROUTING_AND_PROXY_ENGINE.md](ROUTING_AND_PROXY_ENGINE.md)
- Dual-Tier reload state machines and CLI signals: [HOT_RELOAD_AND_LIFECYCLE.md](HOT_RELOAD_AND_LIFECYCLE.md)
- WAF, ACME, and Admin API specifications: [WAF_ACME_AND_ADMIN_API.md](WAF_ACME_AND_ADMIN_API.md)
