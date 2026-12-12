# Hot Reload, Graceful Upgrade, CLI & Process Lifecycle Specification

Zero-downtime configuration reloading is Nginx's defining operational feature—and also one of its biggest hidden pain points under modern workloads (RAM doubling on worker forks, zombie shutting-down workers pinned by long-lived WebSocket/gRPC/SSE streams, wiped keepalive pools).

This document defines Nginora's **Dual-Tier Zero-Downtime Reload Architecture**, its drop-in **Nginx-compatible CLI**, POSIX signal contracts, and process lifecycle management.

---

## 1. Dual-Tier Zero-Downtime Reload Architecture

Instead of forcing a full multi-process worker fork for every small routing or WAF change, Nginora evaluates `ConfigDiff::classify(old_config, new_config)` and automatically executes the safest, fastest reload tier:

### 1.1 `ConfigDiff::classify` Decision Matrix

| Configuration Change | Reload Tier | Mechanism | RAM Impact | Existing WS / gRPC / SSE Streams |
| :--- | :--- | :--- | :--- | :--- |
| `location`, `rewrite`, `return`, `map`, `geo`, `proxy_pass`, headers | **Tier 1 (Soft Reload)** | Atomic `ArcSwap::store` (`< 5 ms`) | Negligible (old snapshot freed once in-flight HTTP reqs finish) | **100% Untouched (Same Process & Thread)** |
| `upstream` servers, weights, LB algo, active `health_check`, DNS | **Tier 1 (Soft Reload)** | Atomic `ArcSwap::store` + pool reconciliation | Negligible (unchanged upstream pools reused!) | **100% Untouched** |
| `waf {}` rules, IP bans, rate limits (`limit_req`), JS challenge | **Tier 1 (Soft Reload)** | Atomic `ArcSwap::store` (existing rate counters preserved) | Negligible | **100% Untouched** |
| TLS certificates (`ssl_certificate` / `ssl_certificate_key` / ACME) | **Tier 1 (Soft Reload)** | Atomic `ArcSwap<CertStore>::store` | Negligible | **100% Untouched** |
| `access_log` format, `error_log` level, `tracing`, `cache_zone` policy | **Tier 1 (Soft Reload)** | Atomic `ArcSwap::store` | Negligible | **100% Untouched** |
| Adding, removing, or changing `listen` IP/port/UDS/`reuseport`/`proxy_protocol` | **Tier 2 (Graceful Upgrade)** | Pingora UDS FD Handoff (`upgrade_sock`) | Brief overlap during drain window | **Drained cleanly up to `graceful_shutdown_timeout_seconds`** |
| Changing `worker_processes`, `user`, or upgrading `nginora` binary on disk | **Tier 2 (Graceful Upgrade)** | Pingora UDS FD Handoff (`upgrade_sock`) | Brief overlap during drain window | **Drained cleanly up to `graceful_shutdown_timeout_seconds`** |

> [!NOTE]
> If an operator sends `SIGHUP` (`nginora -s reload`) after editing a `listen` port (a Tier-2 change):
> - **Default Safe Mode**: Nginora logs error `NGN-E0401` explaining that listener bindings changed and either automatically initiates a Tier-2 self-exec graceful upgrade (when `auto_upgrade_on_listener_change on;` is enabled—default on Linux) OR instructs the operator to run `nginora -s upgrade` (on platforms without FD handoff). In neither case are active connections ever dropped or corrupted.

---

## 2. Tier-1 Soft Reload Flow (`ArcSwap`)

```mermaid
sequenceDiagram
    participant Op as Operator / systemd / Admin API
    participant CP as Control Plane Reload Coordinator
    participant Disk as .conf Files & Certs
    participant Swap as ArcSwap (RuntimeSnapshot)
    participant DP as Pingora Data Plane Workers

    Op->>CP: SIGHUP / `nginora -s reload` / POST /v1/config/reload
    CP->>CP: Acquire single-flight reload lock (rejects overlapping reload races)
    CP->>Disk: spawn_blocking: Read files, expand globs, parse AST, validate IR
    alt Validation or Cert Load Fails
        CP-->>Op: Abort! Return non-zero / HTTP 422 + miette diagnostics
        Note over Swap,DP: Active Epoch N remains 100% untouched!
    else Validation Succeeds
        CP->>CP: Merge active RuntimeOverlay (bans, drained servers)
        CP->>CP: Compile RuntimeSnapshot (Epoch N+1) + reuse unchanged UpstreamPools & RateLimiters
        CP->>CP: Compile CertStore (verify all PEM certs/keys parse cleanly)
        CP->>CP: ConfigDiff::classify() == Tier1Soft
        CP->>Swap: CertStore.store(new_certs) & Snapshot.store(Epoch N+1)  [< 1 µs]
        CP->>CP: Push compact IR (EpochMeta, NginoraConfig, RuntimeOverlay) to rollback ring buffer (capacity 10)
        CP->>CP: Reconcile background tasks (start new health checkers, stop removed ones)
        CP-->>Op: Reload succeeded (Epoch N+1, duration_ms)
        Note over DP: New requests pin Epoch N+1 while in-flight requests drain on Epoch N cleanly
    end
```

### Atomicity & Consistency Guarantees
1. **Single-Flight Serialization**: Concurrent `SIGHUP` + Admin API reload requests serialize through an async mutex on the Control Plane—never racing two `ArcSwap::store` calls.
2. **All-or-Nothing Commit**: Every `.conf` file, regex, upstream address, and TLS certificate/key MUST validate and compile completely in memory before `ArcSwap::store` is called.
3. **Per-Request Snapshot Pinning**: Because every request calls `self.snapshot.load_full()` once inside `early_request_filter` and stores `Arc<RuntimeSnapshot>` in `NginoraCtx`, a request can NEVER observe Epoch `N` during `request_filter` and Epoch `N+1` during `response_filter`.

---

## 3. Tier-2 Graceful Binary & Listener Upgrade Flow (Pingora FD Handoff)

Leverages Pingora's native `ServerConf::upgrade_sock` (`SCM_RIGHTS` file descriptor transfer over Unix Domain Socket via `pingora-core::server::transfer_fd`) triggered by `nginora -s upgrade` (`SIGUSR2`):

```mermaid
sequenceDiagram
    participant Op as Operator / Package Manager
    participant Old as Old nginora Process (PID 1000)
    participant State as upgrade-overlay.json (0600)
    participant Sock as /run/nginora/upgrade.sock
    participant New as New nginora Process (PID 2000)
    participant Clients as Incoming & Active Clients

    Op->>Old: `nginora -s upgrade` (validates config first via `-t`!)
    Old->>State: Atomically snapshot active RuntimeOverlay (tmp + fsync + rename, mode 0600)
    Old->>New: Spawn new binary with `--upgrade` (`-u`) flag
    New->>New: Parse & validate config, load RuntimeOverlay snapshot, compile RuntimeSnapshot & CertStore
    New->>Sock: Connect to Old process over `upgrade_sock`
    Old->>Sock: Pingora transfer_fd sends listening socket FDs + listener address strings via SCM_RIGHTS
    Sock->>New: Receive inherited FDs (reuse unchanged listeners; bind any newly added listeners)
    New->>Clients: Begin accepting new TCP/TLS connections immediately (0 ECONNREFUSED!)
    New->>New: Write PID 2000 to `/run/nginora/nginora.pid` + send `sd_notify(MAINPID=2000, READY=1)`
    New-->>Old: Close upgrade_sock cleanly (completing Pingora FD transfer handshake)
    Old->>Old: Close listening FDs (stop accepting new connections)
    Old->>Clients: Wait `grace_period_seconds` (default 30s) + drain active connections up to `graceful_shutdown_timeout_seconds` (default 300s)
    Old->>Old: Exit cleanly (code 0)
```

> [!NOTE]
> **Why `RuntimeOverlay` Uses an Atomic Handoff File Instead of `upgrade_sock`**: Pingora's built-in `transfer_fd` wire protocol transmits listening socket FDs keyed by endpoint address strings only—it does not carry arbitrary application JSON. Writing the active overlay atomically to `/run/nginora/upgrade-overlay.json` (or `overlay_state_file`) with `0600` permissions before spawning `-u` keeps Pingora's upstream FD handoff protocol 100% unmodified while preserving active WAF bans and drained server states across binary upgrades.

### Failure Handling During Tier-2 Upgrade
- If the **new process fails** config validation, cert loading, or binding a newly added port BEFORE accepting the transferred FDs:
  - The new process exits non-zero and logs structured diagnostics (error `NGN-E0402`).
  - The **old process never stops accepting connections**, keeps ownership of the PID file, and traffic continues uninterrupted!
- **`systemd` Integration Requirement**: The service unit MUST set `NotifyAccess=all` (alongside `Type=notify`) so `systemd` accepts `sd_notify("MAINPID=2000\nREADY=1")` from the newly spawned binary during Tier-2 upgrades.
- **Timeout Controls** (configurable in `main` context, mapped directly to Pingora `ServerConf`):
  - `upgrade_sock /run/nginora/upgrade.sock;`
  - `grace_period_seconds 30;`
  - `graceful_shutdown_timeout_seconds 300;`

---

## 4. Command-Line Interface Specification (`nginora-cli`)

Nginora implements drop-in Nginx CLI flags so existing deployment scripts, Ansible roles, and muscle memory work immediately, alongside modern Nginora subcommands.

### 4.1 Nginx-Compatible Flags

| Command / Flag | Description | Exit Codes |
| :--- | :--- | :--- |
| `nginora` | Start Nginora using default config (`/etc/nginora/nginora.conf`) | `0` clean shutdown, `1` runtime/config error |
| `nginora -c <file>` | Specify configuration file path | — |
| `nginora -p <prefix>` | Set prefix path for relative config/log/state paths (default `/etc/nginora`) | — |
| `nginora -t [-c <file>] [--strict]` | Test configuration syntax, semantics, and cert readability; exit without starting (`--strict` promotes `NGN-Wxxxx` lints to errors) | `0` valid, `1` invalid |
| `nginora -T [-c <file>]` | Test configuration AND dump fully expanded `.conf` (all includes resolved, secrets redacted) to stdout | `0` valid, `1` invalid |
| `nginora -q` | Suppress non-error output during `-t` | — |
| `nginora -g "<directives>"` | Inject global directives from CLI (e.g., `-g "daemon off; error_log stderr info;"`) | — |
| `nginora -s reload` | Prefers **synchronous `POST /v1/config/reload`** over `/run/nginora/admin.sock` (blocking until the daemon validates, loads certs under its own UID, and commits `ArcSwap::store`, printing epoch/tier/ms or real daemon error); falls back to local `-t` + `SIGHUP` when `admin_api` is disabled | `0` reload committed, `1` daemon or validation failure |
| `nginora -s upgrade` | Validate config with `-t` first, then send `SIGUSR2` to trigger Tier-2 Graceful Binary/Listener Upgrade | `0` upgrade triggered, `1` failure |
| `nginora -s reopen` | Send `SIGUSR1` to reopen log files (`logrotate`) | `0` ok, `1` failure |
| `nginora -s quit` | Send `SIGQUIT` for graceful shutdown (drains active connections) | `0` ok, `1` failure |
| `nginora -s stop` | Send `SIGTERM` for fast shutdown | `0` ok, `1` failure |
| `nginora -v` | Print Nginora version (`nginora/1.0.0 (pingora/0.9.1)`) | `0` |
| `nginora -V` | Print version, Rust toolchain, Pingora version, TLS backend (`openssl`/`boringssl`/`rustls`), enabled cargo features, and default paths | `0` |

### 4.2 Nginora Extended Subcommands

| Subcommand | Description |
| :--- | :--- |
| `nginora audit [-c <file>] [--strict] [--format text\|json]` | Runs the Nginx compatibility & security linter (detects `add_header` wiping `NGN-W0201`, trailing-slash `proxy_pass` bugs `NGN-W0205`, weak TLS, shadowed regex locations, missing timeouts). |
| `nginora dump [-c <file>] --format conf\|json\|yaml` | Prints the compiled canonical IR (`NginoraConfig`) with secrets redacted. |
| `nginora explain-route [-c <file>] --host <h> --path <p> [--method GET] [--scheme https] [--port 443]` | Simulates routing resolution offline and prints the exact `listen` → `server_name` tier → `location` tier → `rewrite` → `proxy_pass` upstream URI trace. |
| `nginora acme status\|renew [--domain <d>]` | Queries or triggers ACME certificate renewal via the local Admin API UDS socket. |
| `nginora api <status\|reload\|rollback\|upstreams\|bans>` | Ergonomic CLI wrapper communicating over `/run/nginora/admin.sock` (no manual `curl --unix-socket` needed). |

---

## 5. POSIX Signal Table, Pingora Signal Bridging & Daemon Integration

> [!IMPORTANT]
> **Preventing Signal Collisions With Pingora's Default `Server::run_forever()`**:
> Upstream Pingora's built-in `Server::run_forever()` signal loop maps `SIGQUIT` to **FD-handoff graceful upgrade** and `SIGTERM` to **graceful shutdown**—the inverse of Nginx's POSIX signal convention (`SIGQUIT` = graceful shutdown, `SIGUSR2` = binary upgrade, `SIGTERM` = fast shutdown).
> Therefore, `nginora-cli` MUST NOT rely on `Server::run_forever()`'s hardcoded signal handler. Instead, it plugs a custom **`NginoraSignalWatch` (`impl pingora_core::server::ShutdownSignalWatch`)** into **`Server::run(RunArgs)`** that translates Nginx-standard POSIX signals into Pingora's `ShutdownSignal` variants (`FastShutdown` / `GracefulTerminate` / `GracefulUpgrade`) cleanly while handling `SIGHUP` and `SIGUSR1` out-of-band:

| Signal | Triggered By | Exact Behavior via `SignalOrchestrator` |
| :--- | :--- | :--- |
| `SIGHUP` | `nginora -s reload` / `systemctl reload nginora` | Tier-1 Soft Reload (`ArcSwap`). Emits `sd_notify("RELOADING=1")` → compiles → swaps → emits `sd_notify("READY=1")`. |
| `SIGUSR2` | `nginora -s upgrade` | Tier-2 Graceful Binary/Listener Upgrade: snapshots overlay, spawns new binary `-u`, invokes Pingora `upgrade_sock` FD transfer + drain. |
| `SIGUSR1` | `nginora -s reopen` / `logrotate` | Atomically reopens all `access_log` and `error_log` file descriptors without losing buffered entries. |
| `SIGQUIT` | `nginora -s quit` / `systemd KillSignal=SIGQUIT` | Graceful shutdown: emits `sd_notify("STOPPING=1")`, stops accepting new connections, drains in-flight requests up to `graceful_shutdown_timeout_seconds`, removes PID file, exits `0`. |
| `SIGTERM` / `SIGINT` | `nginora -s stop` / `docker stop` | Fast shutdown (short drain timeout `5s`) when `shutdown_on_sigterm fast;` (Nginx parity default), OR full graceful drain when `shutdown_on_sigterm graceful;` (recommended for Docker/Kubernetes when no `preStop` hook is configured). |

### PID File, Fork-Safety & Privilege Dropping
1. **POSIX Fork-Safety (`daemon on;`)**: If `daemon on;` is configured, daemonization MUST execute strictly **before** initializing any Tokio runtime, thread pool, or OpenSSL state via Pingora's `ServerConf::daemon = true` (NEVER call `fork()` after `Runtime::new()`, which causes silent deadlocks).
2. Bind privileged listening sockets (`80`, `443`) while holding `CAP_NET_BIND_SERVICE` (preferred over starting as full `root`).
3. Create `/run/nginora/admin.sock` (`0660`, group `nginora-admin` — under `systemd`, ensure `SupplementaryGroups=nginora-admin` so `chown`/group assignment succeeds without `EPERM`) and write PID atomically (`nginora.pid.tmp` → `rename`).
4. If `user <name>;` is configured:
   - If started as `root` (`euid == 0`), immediately drop privileges via `setgroups` + `setgid` + `setuid` before accepting traffic.
   - If already running as the target non-root UID (e.g., under `systemd` `User=nginora` + `NoNewPrivileges=true`), treat `user nginora;` as a verified safe no-op rather than failing with `EPERM`.
5. Notify `systemd` with `READY=1` only AFTER all listeners are bound and the initial `RuntimeSnapshot` + `CertStore` are live.
