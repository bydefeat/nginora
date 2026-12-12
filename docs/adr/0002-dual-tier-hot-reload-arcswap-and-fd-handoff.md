# ADR-0002: Dual-Tier Zero-Downtime Hot Reload (`ArcSwap` + Pingora FD Handoff)

- **Status**: Accepted
- **Date**: 2026-12-13

## Context

`nginx -s reload` is famous for zero-downtime reloads, yet its multi-process worker-forking design causes severe production issues:
- Every reload forks a complete duplicate set of workers, causing a **2× RAM spike** (frequently triggering Linux OOM killer on memory-constrained nodes).
- Long-lived connections (WebSocket, gRPC streams, Server-Sent Events, large downloads) pin old worker processes alive as "worker process is shutting down" zombies for hours across repeated reloads.
- Warm per-worker upstream keepalive connection pools are discarded on every reload.

Pingora natively provides a **Graceful Upgrade** mechanism (`upgrade_sock` UDS `SCM_RIGHTS` FD handoff), which is essential for binary upgrades and listener socket changes—but still spawns a new process if invoked for every minor routing or WAF change.

## Decision

Nginora implements a **Dual-Tier Zero-Downtime Reload Engine** governed by `ConfigDiff::classify(old, new)`:

1. **Tier 1 — Soft Reload via `arc_swap::ArcSwap<RuntimeSnapshot>` (Default for >95% of reloads)**:
   - Used whenever listening sockets and OS process settings (`listen`, `worker_processes`, `user`) are unchanged—covering routing, upstreams, WAF rules, rate limits, headers, TLS certificates, and logging.
   - Compiles the new immutable `RuntimeSnapshot` on a Control Plane blocking thread, reconciles and reuses unchanged `UpstreamPool`s and exact GCRA / `pingora-limits` CMS counters, and performs an atomic pointer swap (`ArcSwap::store`) in nanoseconds.
   - Each HTTP request pins `Arc<RuntimeSnapshot>` in `NginoraCtx` once at `early_request_filter` so mid-flight requests never see mixed epochs.
   - Retains only the **1** active compiled `RuntimeSnapshot` in RAM while storing the last 10 compact `(EpochMeta, Arc<NginoraConfig>, RuntimeOverlay)` IR entries in the rollback ring buffer (`< 50 ms` recompile on `POST /v1/config/rollback`, avoiding 10× memory bloat and pinned obsolete `UpstreamPool` sockets).
   - `nginora -s reload` prefers synchronous `POST /v1/config/reload` over `/run/nginora/admin.sock` (returning real daemon errors/epoch/latency) with `-t` + `SIGHUP` fallback when `admin_api` is disabled.

2. **Tier 2 — Graceful Upgrade via Pingora `upgrade_sock` UDS FD Handoff**:
   - Used when adding/removing/changing `listen` bindings, changing `worker_processes`, or upgrading the `nginora` binary (`nginora -s upgrade` / `SIGUSR2`).
   - Driven by a custom `NginoraSignalWatch` (`impl pingora_core::server::ShutdownSignalWatch`) passed to `Server::run(RunArgs)` (overriding Pingora `run_forever()`'s signal table so `SIGQUIT` remains Nginx-standard graceful shutdown while `SIGUSR2` triggers upgrade).
   - Atomically snapshots any active `RuntimeOverlay` to `/run/nginora/upgrade-overlay.json` (`0600`) prior to spawning `-u`, then transfers listening socket FDs over Pingora's unmodified `upgrade_sock` (`SCM_RIGHTS`) with zero `ECONNREFUSED`, draining old connections cleanly up to `graceful_shutdown_timeout_seconds`. Requires `NotifyAccess=all` under `systemd`.

## Consequences

### Positive
- Eliminates Nginx's reload RAM doubling and zombie worker problem for routine config/WAF/cert/upstream updates.
- Active WebSocket, gRPC, and SSE streams remain completely uninterrupted across unlimited Tier-1 reloads.
- Preserves warm upstream connection pools and active DDoS rate-limit state across reloads.
- Works identically on both Linux and macOS for Tier-1 reloads, while retaining full Linux zero-drop binary upgrades via Tier-2.

### Negative / Trade-offs
- Requires strict discipline that `RuntimeSnapshot` is 100% immutable and that no `arc_swap::Guard` is ever held across `.await` boundaries (enforced by `load_full()` into `NginoraCtx` and code review rules in [AGENTS.md](../../AGENTS.md)).
- Upstream pool reconciliation adds moderate Control Plane complexity to safely retire removed pools without leaking background health-check tasks.
