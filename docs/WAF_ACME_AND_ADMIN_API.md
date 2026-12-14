# Native WAF, Automated TLS (ACME) & Dynamic Admin API Specification

While drop-in Nginx compatibility gets operators migrated effortlessly, Nginora's **three built-in production engines**—`nginora-waf`, `nginora-acme`, and `nginora-admin`—deliver capabilities that Nginx OSS either lacks entirely or requires fragile external C++/Lua/Certbot stacks to approximate.

---

## 1. Native WAF & Anti-DDoS Engine (`nginora-waf`)

### 1.1 Two-Stage Execution Pipeline
To protect CPU and memory under volumetric attacks while respecting Pingora's exact `ProxyHttp` hook return types (`early_request_filter -> Result<()>` vs `request_filter -> Result<bool>`), `nginora-waf` splits inspection into two deterministic stages:

```mermaid
flowchart LR
    REQ["Incoming Request"] --> S1["Stage 1: early_request_filter (Global Fast Path)"]
    subgraph Stage1["Stage 1 (< 20 µs, Zero Allocation, Pre-Routing)"]
        IP["1. Trusted real_ip Resolution"] --> BAN["2. Global & Dynamic Admin API IP/CIDR Bans"]
        BAN --> GEO["3. Global GeoIP/ASN & pingora-limits CMS Flood Check"]
        GEO --> CONN["4. Global limit_conn Enforcement"]
    end
    S1 -->|Blocked| R403["403 / 429 (Rendered in Sub-phase 2a or Immediate Drop)"]
    S1 -->|Pass| S2["Stage 2: request_filter (Post-Routing, Pre-Upstream)"]
    subgraph Stage2["Stage 2 (< 200 µs P99, Before upstream_peer)"]
        SC["5. Scoped server/location allow/deny & limit_conn"] --> RL["6. Fixed-Capacity Set-Associative GCRA / Redis limit_req"]
        RL --> CRS["7. OWASP CRS (Headers/URI + Pingora Early Body Buffer)"]
        CRS --> CHAL["8. Score vs Threshold -> Allow | Log | Block (403) | PoW Challenge"]
    end
    S2 -->|Blocked| R403B["403 / 429 / Challenge HTML (returns Ok(true), 0 bytes upstream)"]
    S2 -->|Pass| UP["upstream_peer & Proxy to Upstream"]
```

### 1.2 Stage 1 — Global Fast Path (`early_request_filter` + Sub-phase 2a)
- **Scope Boundary**: Stage 1 evaluates ONLY **global (`http`-level) rules and dynamic Admin API bans** that do not depend on `server`/`location` matching. Any `allow`/`deny`, GeoIP rule, or `limit_conn` declared inside a `server {}` or `location {}` block runs immediately after routing in `request_filter` Sub-phase 2b!
- **IP / CIDR Ban Table**: Compiled into an immutable compressed prefix radix trie (`ip_network_table` / binary trie) for $O(32)$ (IPv4) / $O(128)$ (IPv6) lookup. Supports both static global `allow`/`deny` rules and live TTL-expiring bans pushed via `POST /v1/waf/bans`.
- **Expired Ban Pruning**: Checked inline against monotonic `Instant` (zero stale bans even before background GC runs).
- **GeoIP / ASN (`.mmdb` & In-Memory ACLs)**: Pure-Rust `#![forbid(unsafe_code)]` MaxMind `.mmdb` v2 binary reader (`MmdbReader` over an immutable `Arc<[u8]>` buffer supporting `24`/`28`/`32`-bit search trees and IPv4/IPv6 with zero per-lookup locks) configured via `geoip_country_db` and `geoip_asn_db`, paired with `allow_countries`, `deny_countries`, `allow_asns`, and `deny_asns` (plus `allow_country`/`deny_country`/`allow_asn`/`deny_asn` aliases). Exposes `$geoip_country_code`, `$geoip_country_name`, `$geoip_asn`, and `$geoip_org`.
- **Volumetric Heavy-Hitter Detection**: Uses **`pingora-limits::rate::Rate`** (probabilistic Count-Min Sketch sliding-window estimator) and **`pingora-limits::inflight`**, configurable via `flood_threshold_rps`, for sub-linear-memory global flood detection across millions of randomized botnet IPs without risking hash-table memory exhaustion.
- **Connection Limiting (`limit_conn`)**: Bounded sharded `CachePadded` atomic table (`KeyHash → AtomicU32`, pre-sized to `zone` memory cap) with RAII decrement guard stored in `NginoraCtx` (guaranteed zero leak even on abrupt client disconnect!).
- **Clean Short-Circuit Contract**: Because `early_request_filter` returns `Result<()>`, normal Stage-1 denials set `ctx.early_reject` and emit a clean `403`/`429` inside `request_filter` Sub-phase 2a via `LocalResponseWriter` returning `Ok(true)`; extreme volumetric floods MAY return `Err(...)` directly to drop connections immediately.

### 1.3 Rate Limiting (`limit_req` Fixed-Capacity Set-Associative GCRA + Distributed Redis)
Because `pingora-limits::rate::Rate` is a probabilistic Count-Min Sketch estimator (unsuitable for computing exact Nginx `delay=N` sleep durations without hash-collision false positives), and because an unbounded `DashMap` uses sharded `RwLock`s that can stall on rehashing or OOM under 10M spoofed DDoS IPs, Nginora implements a **Dual-Engine Rate Limiter**:
- **Exact In-Memory `limit_req` (Default)**: A **Fixed-Capacity Sharded Set-Associative GCRA Table** pre-allocated strictly to the configured zone memory size (e.g., `zone=api_rl:20m`):
  - Partitioned into `S` (`64`–`256`) `CachePadded` shards; each shard is a flat array of **4-way or 8-way set-associative buckets** holding `(key_hash: u64, tat_ns: u64)` inline inside a single 64-byte CPU cache line.
  - On collision within a bucket, replaces any expired slot (`tat_ns <= now`) or evicts the oldest `tat_ns` entry in $O(1)$—**zero heap allocations, zero rehashing pauses, 100% OOM-proof even under 100M randomized botnet source IPs**, while computing exact Nginx `rate=10r/s`, `burst=20`, `nodelay`, `delay=N` (exact async `tokio::time::sleep`), `limit_req_status` (`503` Nginx default / `429` configurable), and `limit_req_dry_run on|off`.
- **Distributed Redis Mode** (`rate_limit_backend redis://...;`):
  - Pure-Rust `#![forbid(unsafe_code)]` async RESP2 wire client (`RedisRateLimitClient` over `tokio::net::TcpStream`) supporting `redis://[:password@]host:port[/db]` and Redis 6+ ACL `redis://username:password@host:port[/db]`, automatic `AUTH` / `SELECT` handshakes, and atomic Lua GCRA execution via `EVALSHA` (with automatic `NOSCRIPT` fallback to `EVAL`) under strict per-call timeouts (default `50 ms`).
  - **Degradation Policy**: Configurable `on_error=fail_open` (default: falls back automatically to the local fixed-capacity exact GCRA table so traffic never halts if Redis blips!) or `on_error=fail_closed` (returns `503` for high-security endpoints; note `nginora-config` validator retains static `NGN-E0150`/`NGN-W0220` checks).
- **Volumetric Anti-DDoS Mode**: Uses `pingora-limits::rate::Rate` (CMS) + `pingora-limits::inflight` as a complementary fixed-memory global heavy-hitter tripwire.

### 1.4 OWASP CRS-Compatible Detection Engine
- **Built-in Rule Categories (`crs_core` / `crs_strict`, `paranoia_level 1..=4`)**:
  - `920xxx`: HTTP Protocol Enforcement (missing Host, invalid Content-Length, disallowed methods, null bytes).
  - `930xxx`: Local File Inclusion (LFI) & Path Traversal (`../`, `/etc/passwd`, Windows/URL double-encoding).
  - `932xxx`: Remote Command Execution (RCE) / Shell injection patterns.
  - `941xxx`: Cross-Site Scripting (XSS) (`<script>`, event handlers, `javascript:` URIs).
  - `942xxx`: SQL Injection (SQLi) (`UNION SELECT`, boolean tautologies, comment injection, stacked queries).
  - `913xxx`: Automated Scanner & Known Exploit Path Detection.
  - `950xxx` (**Outbound Response Data Leakage**): Inspects outbound response bodies against `950100` (SQL error message leakage), `950200` (application stack trace / PHP fatal error leakage), and `950300` (PEM private key material leakage).
- **Custom Rulesets & Live Reload (`ruleset custom "<path>";`)**:
  - Loads external rule files in **YAML** (`.yaml`/`.yml`), **JSON** (`.json`), or **ModSecurity `SecRule`** (`.conf`/`.rules`/`.secrules`/`.modsec`) format with auto-detection, compiled into the same Aho-Corasick + linear-time `regex` engine and hot-reloaded live via `POST /v1/waf/rules/reload`.
- **Performance Architecture (Guaranteed `< 200 µs` P99, Zero ReDoS)**:
  1. **Normalization Pass**: Single-pass lowercase, URL-decode (up to 2 rounds to catch double-encoding), whitespace collapse, HTML entity decode (for XSS targets).
  2. **Aho-Corasick Pre-Filter**: All literal anchor keywords across the ruleset are compiled into one SIMD-accelerated `aho-corasick` automaton. Clean requests (99%+ of legitimate traffic) fail the pre-filter in `< 5 µs` and skip regex evaluation entirely!
  3. **Linear-Time Regex Verification**: Only candidate rules triggered by the pre-filter run their compiled Rust `regex::Regex` (guaranteed $O(n)$, immune to ReDoS).
  4. **Anomaly Scoring**: Each matched rule adds its severity weight (`CRITICAL=5`, `ERROR=4`, `WARNING=3`, `NOTICE=2`). If `total_score >= anomaly_threshold` (default `5`), the configured action (`block` / `detect_only` / `challenge`) fires.
- **Bounded Pre-Upstream Body Inspection & Structured MIME Parsers**:
  - Because `ProxyHttp::request_body_filter` executes *after* `upstream_peer` has already sent request headers upstream—and manually calling `session.read_request_body()` in `request_filter` drains the downstream stream and causes upstream hangs—Nginora uses **Pingora's native Early Body Buffering (`early_request_body_buffer_limit` / retry buffer)** enabled strictly when a matched location has WAF body inspection active AND the request has an inspectable MIME type.
  - **Structured MIME Token Extractors** (`nginora-waf::mime`): Isolates semantic tokens before CRS evaluation (eliminating JSON/XML syntax false positives) across `application/json` / `*+json` (max recursion depth `16`), `application/x-www-form-urlencoded`, `multipart/form-data` (max `256` parts, inspects field names, filenames, and text/nested structured parts while skipping raw binary media), and `application/xml` / `text/xml` / `*+xml` (max depth `32`), capped at `4,096` extracted tokens per body.
  - If blocked (`403`), `request_filter` emits the response via `LocalResponseWriter` and returns `Ok(true)` immediately—**zero headers or bytes ever touch the upstream**. If allowed, Pingora itself transparently replays the buffered prefix ahead of any remaining streamed bytes while `request_body_filter` enforces streaming `client_max_body_size`.
  - **Truncation Bypass Guard**: When a request body exceeds `inspect_body_limit` (default `64 KiB`, max `1 MiB`), `on_body_limit inspect_prefix` inspects the first `64 KiB` while setting `waf_body_truncated=true` and incrementing `nginora_waf_body_truncated_total` (high-security APIs can set `on_body_limit reject_413;` to eliminate truncation evasion completely!).
  - **Compressed Request-Body Evasion Guard**: When an inspectable request carries `Content-Encoding: gzip|deflate|br|zstd`, `allow_compressed_request_body off;` (default in `crs_strict`) rejects compressed bodies with `415 Unsupported Media Type`, while `on` (default in `crs_core`) performs bounded decompression capped at `inspect_body_limit` with a strict `<= 10:1` zip-bomb ratio limit (returning `400` if exceeded).
  - Binary uploads (`multipart/form-data` media, `application/octet-stream`, images/video) and bodyless methods (`GET`/`HEAD`/`OPTIONS`/`DELETE`) bypass early body buffering completely for zero-copy streaming.
- **Per-Location Tuning**: `waf { exclude_rule 942100; mode detect_only; }` overrides parent settings cleanly.

### 1.5 Native JS / Proof-of-Work Anti-DDoS Challenge (Stateless & Replay-Safe)
Designed for **browser-facing HTML `GET`/`HEAD` routes** (programmatic JSON/mobile `POST` APIs should use `mode block;` + strict `limit_req` instead, since HTTP redirects break non-browser API clients and drop `POST` bodies):
1. Check for `__nginora_clearance` cookie containing `version.expiry.ip_hash.ua_hash.hmac_sha256`.
2. Validate signature in constant time (`subtle::ConstantTimeEq`) and verify unexpired + bound to `$remote_addr` + normalized `User-Agent`.
3. If missing or invalid: server generates a **stateless HMAC-signed challenge token** `challenge_token = ts_unix.nonce_random.ip_hash.hmac_sha256(secret, ts|nonce|ip_hash|difficulty)` (valid for `120s`, requiring zero per-bot server memory) and returns `503 Service Unavailable` (or `429` / `200` configurable) with `Cache-Control: no-store` and a self-contained `< 4 KB` zero-external-dependency HTML/JS page:
   - Computes a `solution_nonce` such that `SHA256(challenge_token || ":" || solution_nonce)` has `>= difficulty` leading zero bits (e.g., `16` bits ≈ 15–50 ms on a real browser CPU, expensive for headless botnets at scale).
   - Submits `(challenge_token, solution_nonce, return_to)` via `POST /.nginora/challenge/verify` (intercepted in `request_filter` Sub-phase 2a before routing).
   - Server verifies: (a) `challenge_token` HMAC in constant time, `now - ts_unix <= 120s`, and `ip_hash` matches `$remote_addr`, (b) SHA-256 meets `difficulty`, (c) `nonce_random` has NOT been redeemed before via a bounded lock-free 120s anti-replay cache (preventing offline precomputation and replay attacks!), and (d) `return_to` is a safe relative path (`starts_with('/') && !starts_with("//")` preventing open redirects).
   - Sets the `HttpOnly; Secure; SameSite=Lax` `__nginora_clearance` cookie and redirects (`303 See Other`) back to `return_to`.

### 1.6 Passive TLS Client Fingerprinting (JA3 / JA4)
Every downstream TLS listener fingerprints the client's raw `ClientHello` with no configuration needed:
- A Pingora pre-TLS hook (`ClientHelloFingerprinter`) reads the `ClientHello` record(s) from the TCP stream, computes the fingerprints and **rewinds every byte**, so OpenSSL/BoringSSL/rustls see the untouched stream. It never rejects a connection: plaintext on a TLS port, PROXY protocol headers, malformed or oversized (`> 32 KiB`) hellos simply get no fingerprint. Slow clients are covered by Pingora's 60 s handshake timeout.
- The parser (`nginora_waf::tls_fingerprint`) is pure safe Rust (`forbid(unsafe_code)`) and bounds-checked. It is tested against the published JA3 (Salesforce) and JA4 (FoxIO) reference vectors and a corpus of real `ClientHello`s (Chromium, Go, Java, Node, OpenSSL 3.5 incl. ML-KEM, Python, rustls, Windows Schannel) whose values were cross-checked with Wireshark's independent implementation. It is also covered by fragmentation, truncation, extension-shuffle and mutation tests and by the `tls_client_hello` fuzz target. Cost: roughly 8–15 µs per handshake.
- GREASE is ignored everywhere, **including the signature-algorithm list**, as the JA4 spec requires. Current Chromium puts a random GREASE value there on every connection. Tools that keep it (Wireshark 4.6, FoxIO's Wireshark plugin) therefore report a different JA4 *suffix* for Chrome on each connection, while Nginora's stays stable. For hellos without sigalg GREASE (Firefox, Safari, curl, Go, Java, OpenSSL, rustls...) the values are identical to those tools'.

| Variable | Example | Meaning |
| :--- | :--- | :--- |
| `$ssl_ja4` | `t13d1516h2_8daaf6152771_e5627efa2ab1` | JA4: protocol + TLS version + SNI + cipher/extension counts + ALPN, then truncated SHA-256 of the **sorted** cipher list and of the sorted extensions + signature algorithms. Stable across Chrome's extension-order randomization. |
| `$ssl_ja4_r` | `t13d1516h2_002f,0035,..._0005,000a,..._0403,...` | JA4 with the raw lists instead of hashes (debugging, building allowlists). |
| `$ssl_ja3` | `ada70206e40642a3e4461f35503241d5` | JA3: MD5 of `$ssl_ja3_string`. Kept for compatibility with existing JA3 feeds; changes per connection for modern Chrome. |
| `$ssl_ja3_string` | `771,4865-4866-...,0-23-...,29-23-24,0` | Raw JA3 string (`Version,Ciphers,Extensions,Groups,PointFormats`, GREASE removed). |

They are empty for plaintext requests and work wherever variables do: `log_format` (`$ssl_ja3`/`$ssl_ja4`; the JSON access log adds `ja3`/`ja4` fields), `proxy_set_header`, `map`, `if`, and `limit_req_zone` keys:

```nginx
http {
    # Fill with fingerprints observed in your own logs; never block on JA4 alone.
    map $ssl_ja4 $ja4_blocked {
        default 0;
        "~_000000000000$" 1;   # ClientHello with no extensions: raw scripts / scanners
    }

    # Rate limit per client IP *and* TLS stack: one IP running many bots gets separate buckets,
    # thousands of real Chrome users behind one NAT do not share a single tiny bucket.
    limit_req_zone $remote_addr$ssl_ja4 zone=per_ip_stack:10m rate=20r/s;

    log_format fp '$remote_addr "$request" $status ja4=$ssl_ja4 ja3=$ssl_ja3';

    server {
        listen 443 ssl http2;
        access_log /var/log/nginora/fp.log fp;

        location / {
            if ($ja4_blocked) { return 403; }
            limit_req zone=per_ip_stack burst=40 nodelay;
            proxy_set_header X-JA4 $ssl_ja4;
            proxy_pass http://app;
        }
    }
}
```

Caveats: a fingerprint identifies the **TLS library and its settings**, not a user. Millions of browsers share one JA4, and tools such as uTLS or curl-impersonate can mimic a browser's hello. Use it as one WAF/rate-limit signal next to IP, ASN and behaviour. Behind a CDN or L4 load balancer that terminates TLS, the fingerprint is the CDN's, not the client's. Only the TLS-client JA4 is implemented; the other JA4+ methods (JA4S/JA4H/JA4T/...) are under the FoxIO License 1.1 and are deliberately excluded.

### 1.7 Native Edge Authentication & Sandboxed `wasm_filter`
In addition to `auth_request` subrequests, `nginora-proxy` executes native zero-external-sidecar edge authentication and WebAssembly HTTP filters inside `request_filter`:
- **HTTP Basic Auth (`auth_basic`, `auth_basic_user_file`)**: Pure-Rust `HtpasswdVerifier` supporting bcrypt (`$2a$`/`$2b$`/`$2y$`, capped at cost `20`), SHA-256/512-crypt (`$5$`/`$6$`, capped at `1_000_000` rounds), and Apache APR1 MD5 (`$apr1$`). File I/O and expensive KDF hashes are offloaded to `tokio::task::spawn_blocking` on cache miss and memoized in a fixed-capacity 64-shard SHA-256 cache (`4,096` entries) with `subtle::ConstantTimeEq`.
- **JWT Auth (`auth_jwt*`)**: Validates `Authorization: Bearer <jwt>` signatures using `HS256`/`HS384`/`HS512` (`auth_jwt_secret`), PEM/JWK key files (`auth_jwt_key_file`), or remote JWKS (`auth_jwt_jwks_uri`) with `auth_jwt_alg`, `auth_jwt_iss`, `auth_jwt_aud` checks (supporting asymmetric verification under both `tls-openssl` and `tls-rustls`), and exposes verified claims as `$jwt_claim_<name>`.
- **API Key & HMAC Signature Auth (`auth_apikey*`, `auth_hmac*`)**: Constant-time token lookup via configured header (`auth_apikey_header`) or query parameter (`auth_apikey_query`), and HMAC-SHA256/384/512 request signature verification (`auth_hmac_header`, `auth_hmac_secret`, `auth_hmac_alg`).
- **Sandboxed WebAssembly Filter (`wasm_filter`)**: Pure-Rust `#![forbid(unsafe_code)]` WebAssembly 1.0 MVP binary parser and deterministic stack-machine interpreter implementing core `proxy-wasm` HTTP filter ABI hooks (`proxy_on_request_headers`, `proxy_on_response_headers`, header get/add/replace/remove, local response, plugin config). Enforces strict safety bounds: `100,000` instruction fuel limit per hook call, `16`-page (`1 MiB`) linear memory cap, max `8 MiB` `.wasm` binary size, max `128` call depth, and `4,096` value stack depth.

---

## 2. Automated TLS / ACME Engine (`nginora-acme`)

Built natively on **`instant-acme` (`>= 0.8`)** so operators never need Certbot, cron hooks, or reload loops.

### 2.1 End-to-End Issuance & Rotation Architecture

```mermaid
sequenceDiagram
    participant Sched as RenewalScheduler (Background)
    participant Acme as instant-acme Client
    participant CA as ACME CA (Let's Encrypt / Pebble)
    participant DP as Pingora Data Plane (HTTP-01 / TLS-ALPN-01)
    participant Store as Disk Store (0600) + ArcSwap (CertStore)

    Sched->>Sched: Detect missing cert or expiry < renew_before (30d)
    Sched->>Acme: Create ACME Order for domain(s)
    Acme->>CA: POST /new-order
    CA-->>Acme: Challenge Token + Key Authorization
    Acme->>DP: Publish token into ArcSwap Http01ChallengeMap (or Alpn01ChallengeMap)
    Acme->>CA: Notify Challenge Ready
    CA->>DP: Validate GET /.well-known/acme-challenge/{token} (or ALPN acme-tls/1)
    DP-->>CA: Return Key Authorization immediately (bypassing routing/WAF!)
    CA-->>Acme: Order Valid → Finalize with CSR → Signed Fullchain PEM
    Acme->>Store: Atomic write PEM + Key (0600) -> Compile X509/PKey -> CertStore::store()
    Acme->>DP: Remove challenge token
    Note over DP,Store: Next TLS handshake immediately serves new certificate (0 dropped connections!)
```

### 2.2 Challenge Solvers, Key Types & EAB
1. **HTTP-01 (Default)**: Automatically intercepted inside `NginoraProxy::request_filter` **Sub-phase 2a** (returning `200 OK` + `Ok(true)`) on any configured plaintext port `80` listener at `/.well-known/acme-challenge/<token>` BEFORE `server_name` routing, `return 301 https://...` redirects, or Stage-2 WAF execute—so even global HTTP→HTTPS redirect blocks work effortlessly with zero extra `location` boilerplate! Config validation emits `NGN-E0145` if `challenge http-01` is enabled without any plaintext port-80 listener. In multi-node deployments (`cluster {}`), active HTTP-01 tokens are replicated across peer nodes via `POST /v1/cluster/sync`.
2. **TLS-ALPN-01**: Automatically handled inside `NginoraTlsAccept` when `ClientHello` advertises ALPN `acme-tls/1`, presenting the ephemeral self-signed `id-pe-acmeIdentifier` validation certificate on port `443` (works even when port `80` is closed!).
3. **DNS-01 (Required for Wildcards `*.example.com`)**: Pluggable `Dns01Provider` trait with built-in providers: `cloudflare`, AWS `route53` (pure-Rust **AWS SigV4** signing via `sign_aws_sigv4_request` + `dns_zone_id`), and generic `webhook` (`dns_webhook_url` POST create/delete TXT record with bearer auth) plus configurable propagation polling.
4. **Key Types & External Account Binding (EAB)**: Supports `key_type ecdsa-p256 | ecdsa-p384 | rsa-2048 | rsa-4096` (PKCS#8 keygen and PKCS#10 CSR signing) as well as JWS **External Account Binding** (`eab_kid` and `eab_hmac_key`) for enterprise ACME CAs (e.g., ZeroSSL, Google Trust Services, Step-CA).

### 2.3 Storage, Renewal & Multi-Node Coordination
- **Storage Layout** (`/var/lib/nginora/acme/`, dir `0700`, files `0600`):
  - `account.json` — Encrypted/permission-hardened ACME account credentials & ECDSA P-256 account key.
  - `certs/<domain>/fullchain.pem` and `certs/<domain>/privkey.pem` — Written atomically via `.tmp` + `fsync` + `rename`.
- **Renewal Scheduler**:
  - Polls every `12h` (plus random jitter `0–30m` to prevent thundering herds across fleets).
  - Renews when remaining lifetime `< renew_before` (default `30d`) or `< 33%` of cert lifetime (supporting short-lived 6-day ACME profiles!).
  - Failed renewals retry with exponential backoff (`5m → 15m → 1h → 6h`), emit `nginora_acme_renewal_errors_total`, and expose `nginora_tls_cert_expiry_timestamp_seconds{domain}` for alerting well before expiration.
- **Multi-Node HA Coordination**: Optional shared storage backend (NFS with `flock` lockfile OR Redis lease lock + encrypted cert blob sync) prevents multiple Nginora replicas from hitting Let's Encrypt rate limits simultaneously.

---

## 3. Dynamic Control Plane Admin API (`nginora-admin`)

Powered by **`axum` (`>= 0.8`)** running on an **isolated 2-thread Tokio runtime** so Data Plane saturation never blocks operator control.

### 3.1 Transport & Security Defaults
- **Disabled by default** unless an `admin_api {}` block is configured.
- **Default Transport**: Local Unix Domain Socket (`/run/nginora/admin.sock`, permissions `0660`). Caller UID/GID is inspected via `SO_PEERCRED` (`LOCAL_PEERCRED` on macOS) and recorded in the audit log.
- **Optional Remote Transport**: HTTPS with **mandatory** mTLS (`ssl_verify_client on;`) OR constant-time-verified Bearer API keys (`Authorization: Bearer <token>`). Binding plaintext HTTP Admin API to any non-loopback IP fails config validation with **`NGN-E0140`**.
- **Optimistic Concurrency**: Mutating endpoints accept optional `If-Match: "<snapshot_epoch>"` header (returning `409 Conflict` on epoch mismatch) and execute sequentially through an async `MutationQueue`.

### 3.2 Complete REST/JSON Endpoint Catalog (`/v1`)

Machine-readable OpenAPI 3.1.0 contract (request/response JSON schemas, error envelopes, `ETag`/`If-Match` headers): [docs/api/openapi-admin-v1.yaml](api/openapi-admin-v1.yaml).

| Method & Path | Scope | Description & Request / Response Contract |
| :--- | :--- | :--- |
| `GET /v1/health` | `read` | Liveness/readiness JSON: `{ "status": "ok", "epoch": 14, "uptime_secs": 86400 }` |
| `GET /v1/status` | `read` | Process PID, version, Pingora version, TLS backend, active connections, listener list, loaded certs count, overlay summary |
| `GET /v1/stats` | `read` | Aggregated telemetry snapshot for `nginora top` & `/dashboard`: connections, RPS, `2xx`–`5xx` buckets, upstream health/latencies, WAF counters, cache zone hit rates, cert expiry countdowns, and cluster sync summary |
| `GET /v1/config` | `read` | Returns current config (`?format=json\|conf&view=effective\|base\|overlay`). Secrets always redacted. Includes `ETag: "<epoch>"` |
| `POST /v1/config/validate` | `read` | Accepts raw `.conf` body (`text/plain`) or JSON IR; runs full lexer/parser/validator without applying; returns `{ "valid": bool, "errors": [...], "warnings": [...], "reload_tier": "tier1_soft"\|"tier2_upgrade" }` |
| `POST /v1/config/diff` | `read` | Dry-run `ConfigDiff::classify` comparison between active config and candidate `.conf` or JSON IR |
| `POST /v1/config/reload` | `write` | Reloads `.conf` from disk (or optional body if `allow_api_config_push on;`); `?reset_overlay=false\|true`; returns `{ "epoch": 15, "tier": "tier1_soft", "duration_ms": 2.4 }` |
| `POST /v1/config/rollback` | `write` | Recompiles the previous (or `{ "target_epoch": 13 }`) compact IR entry from the rollback ring buffer and swaps `ArcSwap` atomically in `< 50 ms` |
| `GET /v1/upstreams` | `read` | Lists all upstream clusters with server addresses, weights, active connections, and health status (`healthy` / `unhealthy` / `draining` / `down`) |
| `GET /v1/upstreams/{name}` | `read` | Detailed view of a single upstream including last active health check timestamp, probe latency, and DNS TTL remaining |
| `POST /v1/upstreams/{name}/servers` | `write` | Dynamically adds a backend server to runtime overlay: `{ "addr": "10.0.1.9:8080", "weight": 2, "backup": false }` |
| `PATCH /v1/upstreams/{name}/servers` *(or `/{addr}`)* | `write` | Updates weight or operational state live using canonical query selector `?addr=10.0.1.12:8080` (recommended for IPv6 `[::1]:8080` & `unix:/path` sockets) or percent-encoded path param: `{ "weight": 5, "state": "active"\|"drain"\|"down" }` |
| `DELETE /v1/upstreams/{name}/servers` *(or `/{addr}`)* | `write` | Removes a dynamically added server from the runtime overlay (`?addr=...` recommended, or percent-encoded path param) |
| `GET /v1/waf/status` | `read` | Active WAF rulesets, modes per scope, rule hit counters, active ban count |
| `GET /v1/waf/bans` | `read` | Lists active dynamic IP/CIDR bans with remaining TTL and reason |
| `POST /v1/waf/bans` | `write` | Immediately blocks an IP or CIDR across all workers (`< 5 ms`): `{ "cidr": "203.0.113.42/32", "ttl_seconds": 3600, "reason": "brute-force" }` |
| `DELETE /v1/waf/bans` *(or `/{cidr}`)* | `write` | Immediately unbans an IP/CIDR using canonical query selector `?cidr=203.0.113.42/32` (avoids `%2F` path-encoding issues) or percent-encoded path param |
| `PATCH /v1/waf/mode` | `write` | Live scoped WAF mode override (`http` or `server:<name>`) |
| `GET /v1/waf/ratelimits` | `read` | Inspects live rate-limit zone configurations and statuses |
| `POST /v1/waf/rules/reload` | `write` | Hot-reloads external custom YAML, JSON, or ModSecurity `SecRule` WAF rule files without restarting |
| `GET /v1/certs` | `read` | Lists loaded certificates in `CertStore`: domains, issuer, `not_after`, source (`file` / `acme` / `api`), days remaining |
| `POST /v1/certs/upload` | `write` | Uploads PEM `fullchain` + `privkey` and atomically hot-swaps into `ArcSwap<CertStore>` |
| `POST /v1/certs/{domain}/renew` | `write` | Triggers immediate out-of-band ACME renewal for `{domain}` |
| `POST /v1/cache/purge` | `write` | Purges cached objects by exact key or prefix across L1 memory & L2 disk tiers (`{ "zone": "api_cache", "prefix": "/v1/catalog/" }`) |
| `POST /v1/routes/explain` | `read` | Dry-run route debugger against the live `RuntimeSnapshot`: `{ "host": "api.example.com", "path": "/v1/users", "method": "GET", "port": 443 }` → returns exact matched server, location, tier, rewrites, and target upstream URI |
| `GET /v1/overlay` | `read` | Inspects active `RuntimeOverlay` entries |
| `GET /v1/audit` | `read` | Queries tamper-evident SHA-256 hash-chained `admin-audit.jsonl` entries (`?limit=100`) |
| `POST /v1/cluster/sync` | `cluster` | Receives HMAC-SHA256-signed (`X-Nginora-Cluster-Signature`, `X-Nginora-Cluster-Timestamp`, 30s replay window) peer `RuntimeOverlay` + revocation tombstones + ACME HTTP-01 tokens |
| `GET /v1/cluster/state` | `read/cluster` | Exports local node `RuntimeOverlay`, Lamport revision clock, and active ACME HTTP-01 tokens (accepts either Cluster HMAC signature or `Viewer` RBAC auth) |
| `GET /v1/metrics` | `read` | Prometheus text exposition format (same registry as `metrics {}` listener) |
| `GET /dashboard` *(+ `/dashboard/app.js`)* | `ui` | Embedded dark-mode SRE web dashboard protected by strict `Content-Security-Policy` (`default-src 'none'; script-src 'self'`), `X-Frame-Options: DENY`, and same-origin CSRF checks |

### 3.3 Immutable Audit Log Format (`admin-audit.jsonl`)
Every write endpoint emits one JSON line before returning HTTP `2xx`/`4xx`:
```json
{
  "ts": "2026-12-13T03:45:12.419Z",
  "actor": { "transport": "uds", "uid": 1000, "gid": 1000 },
  "method": "POST",
  "path": "/v1/waf/bans",
  "status": 201,
  "prev_epoch": 14,
  "new_epoch": 15,
  "summary": "Added IP ban 203.0.113.42/32 (ttl=3600s, reason=brute-force)"
}
```
