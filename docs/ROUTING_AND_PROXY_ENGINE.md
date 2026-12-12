# Routing, Load Balancing, Protocol & Caching Engine Specification

This document specifies `nginora-router` and the Data Plane execution subsystems of `nginora-proxy`: how Nginora achieves $O(k)$ routing while preserving **exact Nginx precedence**, distributes traffic across healthy dynamic upstreams, handles modern protocols (HTTP/2, WebSocket, gRPC, SSE), serves static assets, and caches responses with stampede protection.

---

## 1. Hybrid $O(k)$ Router Preserving 100% Nginx Precedence

A naive replacement of Nginx's router with a single Radix Tree (`matchit`) breaks Nginx compatibility because `matchit` resolves parameterized path segments rather than Nginx's **longest-prefix + `^~` short-circuit + declaration-ordered regex** algorithm. As documented in [ADR-0003](adr/0003-hybrid-router-nginx-precedence-and-radix-tree.md), Nginora compiles routing into a **two-level hybrid structure** achieving $O(k)$ lookup with zero precedence drift.

### 1.1 Level 1 — Per-Listener `VirtualHostRouter` (`server_name`)

Each listener socket (`0.0.0.0:80`, `0.0.0.0:443`, etc.) owns an immutable `VirtualHostRouter`:

```rust
pub struct VirtualHostRouter {
    /// Tier 1: O(k) exact host match (lowercase ASCII, port stripped)
    exact: AHashMap<Box<str>, ServerId>,
    /// Tier 2: Reversed-label Radix Trie for leading wildcards (*.api.example.com → moc.elpmaxe.ipa.*)
    /// Guarantees longest-wildcard match in O(k) independent of vhost count!
    leading_wildcards: ReversedDomainTrie<ServerId>,
    /// Tier 3: Forward-label Radix Trie for trailing wildcards (www.example.*)
    trailing_wildcards: ForwardDomainTrie<ServerId>,
    /// Tier 4: Linear-time RegexSet pre-screen + ordered Vec<CompiledHostRegex>
    regex_set: Option<RegexSet>,
    regex_hosts: Vec<CompiledHostRegex>,
    /// Tier 5: Default fallback server for this listener
    default_server: ServerId,
}
```

- **Complexity**:
  - Tiers 1–3: $O(k)$ expected time in hostname length $k$ (typically 15–40 bytes) and $O(1)$ independent of total virtual host count $N$ (10 or 100,000 domains)!
  - Tier 4: Evaluated ONLY if Tiers 1–3 miss; `RegexSet::matches(host)` runs a single linear-time pass ($O(k)$ amortized on lazy DFA cache hit, $O(k \cdot M)$ worst-case where $M$ is combined NFA state count—strictly linear in $k$ and immune to exponential PCRE backtracking) and picks the **smallest matching index** (preserving exact Nginx declaration order), then runs the single winning `Regex::captures(host)` ONLY if named captures are used.
  - Note: Nginx HTTP `server_name *.example.com` matches multi-level subdomains (`a.b.example.com`), whereas TLS SNI wildcard certificates in `CertStore` follow RFC 9525 single-label matching (`api.example.com` only).

### 1.2 Level 2 — Per-Server `LocationRouter`

Each `Server` compiles its `location` blocks into an immutable `LocationRouter`:

```rust
pub struct LocationRouter {
    /// Step 1: O(k) exact path match (`location = /path`)
    exact: AHashMap<Box<str>, LocationId>,
    /// Step 2 & 3: Compressed Prefix Radix Trie (`location /prefix` and `location ^~ /prefix`)
    /// Each terminal node carries `preferential: bool` (`^~`) and `LocationId`.
    /// Walking the URI bytes returns the longest matching prefix in O(k) with zero allocations.
    prefix_trie: PrefixRadixTrie<PrefixMatch>,
    /// Optional Nginora API Gateway Extension (`location ~matchit /users/{id}/posts/{*rest}`)
    matchit_router: Option<matchit::Router<LocationId>>,
    /// Step 4: Precompiled linear-time RegexSet (`~` and `~*` merged in exact declaration order)
    /// Case-insensitive `~*` patterns compile with `(?i)` flag inside the unified RegexSet.
    regex_set: Option<RegexSet>,
    regex_locations: Vec<CompiledLocationRegex>,
    /// Named locations (`location @fallback`) for `try_files` and `error_page`
    named: AHashMap<Box<str>, LocationId>,
}
```

#### Execution Flow (Deterministic & Zero-Allocation)
```mermaid
flowchart TD
    START["Normalized $uri"] --> E{"Step 1: exact.get(uri)?"}
    E -->|Hit| WIN_E["Return Exact LocationId"]
    E -->|Miss| P["Step 2: prefix_trie.longest_prefix(uri)"]
    P --> PREF{"Step 3: best_prefix has ^~?"}
    PREF -->|Yes| WIN_P["Return best_prefix (Skip Regex!)"]
    PREF -->|No| M{"Optional ~matchit hit?"}
    M -->|Hit| WIN_M["Return matchit LocationId + capture params"]
    M -->|Miss| R{"Step 4: regex_set.matches(uri)?"}
    R -->|Hit| WIN_R["Pick lowest index in declaration order; extract $1..$9 if needed"]
    R -->|Miss| F{"Step 5: best_prefix exists?"}
    F -->|Yes| WIN_F["Return best_prefix"]
    F -->|No| NF["404 Not Found"]
```

- **Why `RegexSet` preserves exact Nginx order**: `regex::RegexSet::matches(uri).iter().next()` ALWAYS returns matching indices in ascending order (`0, 1, 2, ...`), so the first index yielded is mathematically guaranteed to be the first matching regex in config declaration order—evaluated in a single linear-time pass ($O(k)$ amortized DFA, $O(k \cdot M)$ worst-case NFA, never exponential backtracking)!
- **`nginora explain-route`**: Executes this exact `VirtualHostRouter` + `LocationRouter` pipeline in dry-run mode and emits a structured JSON or human-readable trace explaining every step evaluated and why a specific location won.

### 1.3 Path Normalization & Security
Before matching `location`, the incoming raw request target is normalized into `$uri` (while preserving the untouched raw target + query string in `$request_uri`):
1. Reject malformed percent-encodings (e.g., `%ZZ`, truncated `%2`) and embedded NUL bytes (`%00`) with `400 Bad Request`.
2. Percent-decode all valid `%XX` octets (including `%2F` → `/` and `%2e` → `.`) to construct `$uri`—matching exact Nginx semantics so `location` matching and dot-segment resolution cannot be bypassed via double/encoded slashes.
   - When `proxy_pass` has **NO URI component** (`proxy_pass http://up;`), Nginora forwards the untouched raw `$request_uri` verbatim (preserving `%2F`, `%20`, and raw query).
   - When `proxy_pass` **HAS a URI component** (`proxy_pass http://up/;`), Nginora operates on normalized `$uri` (where `%2F` is decoded to `/`), replaces the matched prefix, and re-encodes special characters—matching `nginx:stable` verbatim!
3. Collapse consecutive slashes (`//` → `/`, controllable via `merge_slashes on|off;`, default `on`).
4. Resolve `/./` and `/../` dot-segments. Any attempt to traverse above `/` (e.g., `/../../etc/passwd` or `/%2e%2e/%2e%2e/etc/passwd`) MUST be rejected immediately with `400 Bad Request`.

---

## 2. Upstream Load Balancing, Active Health Checks & Dynamic DNS

Built directly on **`pingora-load-balancing`**, **`pingora-ketama`**, and **`pingora-core::protocols::l4::socket`**.

### 2.1 Shared Cross-Thread Upstream Pools
Unlike Nginx OSS (where 32 workers create 32 independent TCP pools per backend), Nginora shares each `UpstreamPool` across **all Tokio worker threads**. Benefits:
- Dramatically higher TCP/TLS keepalive hit rates.
- Lower backend file-descriptor & TLS handshake pressure.
- Exact global `max_conns` enforcement without shared-memory slab fragmentation.

### 2.2 Supported Load-Balancing Algorithms

| Nginx Directive | Nginora Algorithm | Implementation Details |
| :--- | :--- | :--- |
| *(default)* | Smooth Weighted Round-Robin (SWRR) | Matches Nginx smooth weighted distribution so high-weight nodes do not receive bursty clumps |
| `least_conn;` | Weighted Least Connections | Selects healthy peer minimizing `(active_conns + 1) / weight` via atomic `AtomicUsize` counters |
| `ip_hash;` | Client IP Hash | Hashes IPv4 `/24` prefix (first 3 octets, matching Nginx!) or full IPv6 address |
| `hash <expr> [consistent];` | Expression Hash / Ketama | Evaluates variable template (`$request_uri`, `$cookie_session`), uses `pingora-ketama` consistent ring when `consistent` is set |
| `random [two [least_conn]];` | Power of Two Choices (P2C) | Samples 2 healthy weighted peers and picks the one with fewer active connections (ideal for large microservice clusters) |

### 2.3 Passive + Active Health Checks
Every backend peer maintains an atomic `PeerHealthState`:
- **Passive Checks** (`max_fails=N fail_timeout=T`, defaults `max_fails=1 fail_timeout=10s`):
  - Tracked globally across all threads in a sliding failure window.
  - Reaching `max_fails` marks the peer unhealthy for `fail_timeout`, then admits a single probe request (half-open recovery).
- **Active Health Checks** (`health_check` directive — solving Nginx OSS Gap G4):
  - Runs as a dedicated Pingora `BackgroundService` per upstream (never blocks request threads).
  - Supported probe types:
    - `type=tcp`: TCP handshake (+ optional TLS handshake).
    - `type=http` / `type=https`: Sends `GET <uri>` (customizable method, `Host` header, TLS SNI), checks `expect_status` range (e.g. `200-299`) and optional `expect_body` substring/regex.
    - `type=grpc`: Invokes standard `grpc.health.v1.Health/Check` RPC over HTTP/2 and asserts `SERVING`.
  - State machine transitions require `fall` consecutive failures to eject and `rise` consecutive successes to re-admit (preventing flapping).
  - Supports `slow_start=<duration>` (linearly ramps effective weight from `1` up to configured `weight` over `slow_start` upon recovery).
  - Exposes `nginora_upstream_health_status{upstream,server}` (`1` = healthy, `0` = unhealthy, `0.5` = draining).

### 2.4 Dynamic TTL-Aware DNS Service Discovery (Solving Nginx OSS Gap G5)
When an `upstream` server specifies a DNS hostname (e.g., `server api.service.consul:8080;`) and `dns_resolver` (or `resolver`) is configured:
- A background `DnsServiceDiscovery` task resolves `A`, `AAAA` (and optionally `SRV` when `service=_http._tcp` is specified) records asynchronously via `hickory-resolver`.
- Refresh cadence respects DNS record TTL clamped between `[min_ttl (default 5s), max_ttl (default 300s)]` (or fixed override via `valid=30s`).
- If DNS returns transient `SERVFAIL` or timeout, Nginora retains the last known-good IP set ("stale-on-error") and increments `nginora_dns_lookup_errors_total` rather than blackholing traffic.
- When resolved IPs change, new peers are atomically merged into the `LoadBalancer` while in-flight requests on removed IPs finish cleanly.

### 2.5 Retry Policy (`proxy_next_upstream`)
- Retries occur ONLY before response headers have been flushed to the downstream client.
- Non-idempotent methods (`POST`, `LOCK`, `PATCH`) are **never** retried unless `non_idempotent` is explicitly included in `proxy_next_upstream`.
- Bounded strictly by both `proxy_next_upstream_tries` (default `0` = number of peers, capped at `16`) and `proxy_next_upstream_timeout`.
- Each retry excludes previously attempted peers in `ctx.upstream_addrs`.

---

## 3. Protocol Engine

### 3.1 HTTP/1.1 & HTTP/2 (Downstream AND Upstream)
- **Downstream HTTP/2**: Negotiated via ALPN (`h2`) on TLS listeners (`listen 443 ssl http2;` or `http2 on;`) and supported over cleartext (`h2c`) when explicitly enabled. Protects against HTTP/2 Rapid Reset (`CVE-2023-44487`) via Pingora stream reset rate thresholds and `http2_max_concurrent_streams` (default `128`).
- **HTTP/2 Coalescing & `421 Misdirected Request` (RFC 9113)**: When multiple virtual hosts share a wildcard/SAN TLS certificate on one HTTP/2 connection, Nginora allows coalesced requests across hosts for maximum speed—EXCEPT when the target `server` block's `ssl_verify_client` / mTLS policy differs from the TLS SNI handshake's policy, in which case Nginora returns `421 Misdirected Request` so the client opens a dedicated TLS connection cleanly.
- **Upstream HTTP/2 (`proxy_http_version 2;`)**: Unlike Nginx OSS (which forces HTTP/1.1 to HTTP backends), Nginora negotiates HTTP/2 (`h2` over TLS or `h2c` over plaintext) directly to upstreams, multiplexing hundreds of concurrent streams over a single pooled backend connection.

### 3.2 WebSocket Proxying & Strict `101` Upgrade Safety (`CVE-2026-2833`)
- Configured cleanly with standard Nginx directives (`proxy_http_version 1.1; proxy_set_header Upgrade $http_upgrade; proxy_set_header Connection $connection_upgrade;`).
- Built on Pingora `>= 0.9.1`: Nginora **never** switches the TCP connection into raw bidirectional tunnel mode or forwards post-header bytes until the upstream explicitly responds with `101 Switching Protocols` and valid `Upgrade` + `Connection: upgrade` headers.
- Unsolicited or disallowed `Upgrade` headers on non-WebSocket locations are stripped cleanly by RFC 9110 hop-by-hop filtering.

### 3.3 gRPC Proxying (`grpc_pass`)
- `grpc_pass grpc://backend;` (h2c) and `grpc_pass grpcs://backend;` (h2 over TLS) force HTTP/2 upstream framing, preserve `content-type: application/grpc*`, stream request/response frames bidirectionally without buffering, and propagate HTTP/2 trailers (`grpc-status`, `grpc-message`) untouched.

### 3.4 Server-Sent Events (SSE) & Streaming Responses
- Setting `proxy_buffering off;` (or receiving `Content-Type: text/event-stream` / `X-Accel-Buffering: no`) disables response buffering and flushes every chunk immediately in `response_body_filter`, making Nginora ideal for real-time feeds and AI/LLM token streaming.

### 3.5 Gateway Subrequests & Drop-In Hosting Protocols
- **`auth_request` / `auth_request_set`**: Executes an asynchronous internal subrequest inside `request_filter` Sub-phase 2c using Pingora's shared upstream connection pool (no body forwarded, original method/URI passed via `X-Original-URI`/`X-Original-Method` headers). Status `2xx` permits the request (capturing response headers into `auth_request_set` variables), `401`/`403` propagates immediately to the client, and any other status returns `500`.
- **`mirror` / `mirror_request_body`**: Clones request metadata (and bounded body if `mirror_request_body on;`) onto a bounded async background queue (`4,096` slots) for fire-and-forget traffic shadowing; if shadow upstreams stall, drops mirrored copies gracefully and increments `nginora_mirror_dropped_total` with **zero latency impact** on primary traffic.
- **`split_clients`**: Compiles percentage buckets into a flat sorted array queried via deterministic MurmurHash3 in $O(1)$ zero-allocation time for canary and A/B routing.
- **Native Rust FastCGI (`nginora-fastcgi`)**: Pure-Rust `#![forbid(unsafe_code)]` async FastCGI v1 framing client supporting `fastcgi_pass` (TCP & Unix Domain Socket e.g., `/run/php/php8.3-fpm.sock`), `fastcgi_param`, `fastcgi_index`, `fastcgi_split_path_info`, `fastcgi_read_timeout`, and `fastcgi_keep_conn` using a shared cross-thread connection pool so PHP-FPM / WordPress / Laravel deployments run directly on Nginora with higher pool efficiency than multi-process Nginx. Streams `FCGI_STDOUT` chunks incrementally through `LocalResponseWriter` (never buffering whole PHP responses in RAM!).

### 3.6 Unified `LocalResponseWriter` (`ResponsePolicyEngine`)
Because Pingora **skips `ProxyHttp::response_filter` and `response_body_filter`** whenever `request_filter` short-circuits with `Ok(true)`, ALL locally generated responses (static files, `fastcgi_pass`, `return`, `error_page`, WAF `403`/`429`/Challenge) MUST emit through a shared **`LocalResponseWriter`** implementing the exact same `ResponsePolicyEngine` as proxied responses—guaranteeing `add_header` (including `always` and `inherit`), `expires`, `charset`, `server_tokens`, and streaming chunked `gzip`/`brotli`/`zstd` compression behave identically across local and proxied locations!

---

## 4. Static File Serving & Compression

### 4.1 Hardened Static File Handler (`root` & `alias`)
- Resolves requested `$uri` against `root` (appends full `$uri`) or `alias` (replaces matched location prefix with alias directory—matching exact Nginx semantics).
- **Path Traversal Defense**: Rejects NUL bytes, resolves symlinks when `disable_symlinks on;` is set, and asserts `canonical_target.starts_with(&canonical_root)` before opening any file descriptor.
- Supports `index` fallback, `try_files`, strong/weak `ETag`, `Last-Modified`, conditional requests (`304 Not Modified`), single & multi-byte `Range` (`206 Partial Content` / `416 Range Not Satisfiable`), `HEAD` without body reads, and optional `autoindex`.
- Uses async chunked streaming (`tokio::fs::File` on blocking I/O pool) with bounded buffer sizes (`64 KiB`) so serving gigabyte files never exhausts memory or stalls worker threads.

### 4.2 Content Compression (`gzip`, `brotli`, `zstd`)
- Selects best mutually supported encoding via `Accept-Encoding` quality parsing (`zstd` > `br` > `gzip` when enabled).
- Skips responses smaller than `min_length` (default `1024` bytes), responses lacking a matching MIME type, responses already carrying `Content-Encoding`, `204`/`304` responses, and `text/event-stream` SSE responses.
- Always injects `Vary: Accept-Encoding` (merging cleanly if `Vary` already exists) and weakens strong `ETag` (`"abc"` → `W/"abc"`).

---

## 5. HTTP Response Caching (`pingora-cache` + `TinyUFO`)

- Configured via Nginx-compatible `proxy_cache_path` / `proxy_cache` or Nginora `cache_zone {}`.
- **Storage Tiers**:
  - **L1 In-Memory Cache**: Powered by Pingora's `TinyUFO` (lock-free, scan-resistant FIFO/S3-FIFO eviction algorithm preventing one-hit-wonder cache pollution).
  - **L2 Disk Cache (Optional)**: Content-addressed shard directories with atomic temp-file-rename writes and async background eviction enforcing `max_size`.
- **Stampede Protection (`proxy_cache_lock on;`)**: Built on Pingora's native cache lock—when 1,000 concurrent clients miss the same key simultaneously, only **1** request fetches from upstream while the remaining 999 coalesce onto the single fill response.
- **Resilience (`proxy_cache_use_stale`)**: Serves stale cached responses while revalidating asynchronously in the background (`updating` / `stale-while-revalidate`) or during upstream outages (`error`, `timeout`, `http_500`, `http_502`, `http_503`, `http_504`).
- **Observability**: Sets `$upstream_cache_status` (`HIT`, `MISS`, `EXPIRED`, `STALE`, `UPDATING`, `REVALIDATED`, `BYPASS`) and records `nginora_cache_requests_total{zone,status}`.

---

## 6. Pingora Hot-Path Performance Engineering

To ensure drop-in Nginx semantics **never dilute Cloudflare Pingora's native throughput and P99 tail latency**, Nginora enforces five low-level Data Plane optimizations:

1. **Pre-Classified Header Templates**: Static `proxy_set_header` and `add_header` entries compile to `HeaderTemplate::Static(HeaderName, HeaderValue)` (`Bytes`-backed O(1) ref-count clone, zero allocation). Dynamic entries containing `$var` expand into a single reusable per-request `BytesMut` scratch buffer instead of allocating temporary `String`s per header.
2. **Dense Integer Dispatch (`u32` IDs)**: Every `server`, `location`, `upstream`, and built-in variable compiles to a dense integer ID (`ServerId`, `LocationId`, `UpstreamId`, `VarId`) indexing flat immutable `Box<[T]>` slices inside `RuntimeSnapshot` via `.get()`—eliminating hash-map string lookups after initial host/path routing.
3. **Honest Zero-Allocation Fast Path Budget**: Verified by Benchmark `B7` (`dhat-rs`): **`0` heap allocations** in `nginora-router` lookup (exact/wildcard/prefix/`RegexSet` no-capture), **`0` heap allocations** in `nginora-waf` clean fast path, **`0` heap allocations** for `HeaderTemplate::Static`, and **`<= 4` small Nginora allocations** total on plain reverse proxy (excluding Pingora's mandatory `Box<HttpPeer>` and compact inline `AccessLogEntry`).
4. **Zero-Copy Streaming Bypass & Lazy Vars**: Requests without bodies (`GET`/`HEAD`/`OPTIONS`/`DELETE`) and uploads with non-inspectable MIME types skip Pingora early body buffering via a single branch, streaming directly across Pingora's zero-copy IO buffers; `map`, `geo`, and `split_clients` evaluate lazily on first read with per-request memoization.
5. **Fixed-Capacity `CachePadded` Shards**: Exact GCRA (`limit_req`) uses a pre-allocated sharded set-associative table (4–8 inline `(key_hash, tat_ns)` slots per 64-byte cache line, O(1) eviction, zero rehashing/OOM); `limit_conn` and `UpstreamPool` active-connection atomics use `crossbeam_utils::CachePadded` and are bypassed completely (`Option::None`) when unconfigured.
