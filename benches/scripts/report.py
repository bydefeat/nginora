#!/usr/bin/env python3
"""Aggregate Nginora vs Nginx benchmark JSON results into Markdown + JSON reports.

Evaluates measured metrics against SPECS.md §3 Quantitative SLOs:
  - Proxy Overhead Latency: P50 < 0.08 ms, P99 < 0.30 ms (plain HTTP/1.1)
  - WAF Core Ruleset Overhead: added P99 < 0.20 ms (waf_mixed P99 - http1 P99)
  - Tier-1 Soft Reload Propagation: < 5.0 ms
  - Reload Connection Drops: 0 dropped/error requests
  - Reload RSS Growth: < 5.0%
"""

import argparse
import glob
import json
import os
import sys
from datetime import datetime, timezone
from typing import Any


SLOS = {
    "http1_p50_ms_max": 0.08,
    "http1_p99_ms_max": 0.30,
    "waf_p99_overhead_ms_max": 0.20,
    "reload_propagation_ms_max": 5.0,
    "reload_rss_growth_pct_max": 5.0,
    "reload_dropped_max": 0,
}


def fmt(val: Any, suffix: str = "", digits: int = 3) -> str:
    if val is None:
        return "—"
    if isinstance(val, bool):
        return "yes" if val else "no"
    if isinstance(val, float):
        return f"{val:.{digits}f}{suffix}"
    return f"{val}{suffix}"


def load_results(results_dir: str) -> dict[str, dict[str, dict[str, Any]]]:
    grouped: dict[str, dict[str, dict[str, Any]]] = {}
    for path in sorted(glob.glob(os.path.join(results_dir, "*.json"))):
        base = os.path.basename(path)
        if base in ("summary.json",):
            continue
        try:
            with open(path, "r", encoding="utf-8") as fh:
                data = json.load(fh)
        except Exception:
            continue
        scenario = data.get("scenario")
        target = data.get("target")
        if scenario and target:
            grouped.setdefault(scenario, {})[target] = data
    return grouped


def evaluate_slos(grouped: dict[str, dict[str, dict[str, Any]]]) -> list[dict[str, Any]]:
    checks: list[dict[str, Any]] = []

    http1_ng = grouped.get("http1", {}).get("nginora", {})
    waf_ng = grouped.get("waf_mixed", {}).get("nginora", {})
    reload_ng = grouped.get("reload", {}).get("nginora", {})

    # 1. HTTP/1.1 P50 & P99
    if http1_ng.get("status") == "ok":
        m = http1_ng.get("metrics", {})
        if m.get("p50_ms") is not None:
            checks.append({
                "slo": "HTTP/1.1 Proxy P50 Latency",
                "target": f"< {SLOS['http1_p50_ms_max']} ms",
                "measured": f"{m['p50_ms']:.4f} ms",
                "pass": m["p50_ms"] < SLOS["http1_p50_ms_max"],
            })
        if m.get("p99_ms") is not None:
            checks.append({
                "slo": "HTTP/1.1 Proxy P99 Latency",
                "target": f"< {SLOS['http1_p99_ms_max']} ms",
                "measured": f"{m['p99_ms']:.4f} ms",
                "pass": m["p99_ms"] < SLOS["http1_p99_ms_max"],
            })

    # 2. WAF + GCRA P99 overhead
    if http1_ng.get("status") == "ok" and waf_ng.get("status") == "ok":
        base_p99 = http1_ng.get("metrics", {}).get("p99_ms")
        waf_p99 = waf_ng.get("metrics", {}).get("p99_ms")
        if base_p99 is not None and waf_p99 is not None:
            delta = waf_p99 - base_p99
            checks.append({
                "slo": "WAF + GCRA Added P99 Overhead",
                "target": f"< {SLOS['waf_p99_overhead_ms_max']} ms",
                "measured": f"{delta:+.4f} ms",
                "pass": delta < SLOS["waf_p99_overhead_ms_max"],
            })

    # 3. Tier-1 Reload propagation, drops, RSS
    if reload_ng.get("status") == "ok":
        rm = reload_ng.get("metrics", {})
        if rm.get("propagation_p50_ms") is not None:
            checks.append({
                "slo": "Tier-1 Soft Reload Propagation (P50)",
                "target": f"< {SLOS['reload_propagation_ms_max']} ms",
                "measured": f"{rm['propagation_p50_ms']:.4f} ms",
                "pass": rm["propagation_p50_ms"] < SLOS["reload_propagation_ms_max"],
            })
        if rm.get("dropped_or_error_requests") is not None:
            checks.append({
                "slo": "Reload Dropped / Error Requests",
                "target": f"== {SLOS['reload_dropped_max']}",
                "measured": str(rm["dropped_or_error_requests"]),
                "pass": rm["dropped_or_error_requests"] <= SLOS["reload_dropped_max"],
            })
        if rm.get("rss_growth_pct") is not None:
            checks.append({
                "slo": "Reload Peak RSS Growth",
                "target": f"< {SLOS['reload_rss_growth_pct_max']}%",
                "measured": f"{rm['rss_growth_pct']:.2f}%",
                "pass": rm["rss_growth_pct"] < SLOS["reload_rss_growth_pct_max"],
            })

    return checks


def render_markdown(grouped: dict[str, dict[str, dict[str, Any]]], slo_checks: list[dict[str, Any]]) -> str:
    lines: list[str] = []
    lines.append("# Nginora vs Nginx Benchmark Comparison Report")
    lines.append("")
    lines.append(f"- **Generated (UTC)**: `{datetime.now(timezone.utc).isoformat()}`")
    lines.append(f"- **NGINORA_BIN**: `{os.environ.get('NGINORA_BIN', 'unset')}`")
    lines.append(f"- **NGINX_BIN**: `{os.environ.get('NGINX_BIN', 'unset')}`")
    lines.append("")

    # Scenario 1: HTTP/1.1
    if "http1" in grouped:
        lines.append("## 1. HTTP/1.1 Keepalive Reverse-Proxy Throughput & Tail Latency (B1)")
        lines.append("")
        lines.append("| Target | Status | Tool | RPS | P50 (ms) | P99 (ms) | P99.9 (ms) | Errors | RSS (KiB) |")
        lines.append("| :--- | :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: |")
        for tgt in ("nginora", "nginx"):
            rec = grouped["http1"].get(tgt)
            if not rec:
                continue
            m = rec.get("metrics", {})
            errs = (m.get("non_2xx") or 0) + (m.get("socket_errors") or 0) if rec.get("status") == "ok" else None
            lines.append(
                f"| `{tgt}` | {rec.get('status')} | `{rec.get('tool', '—')}` | "
                f"{fmt(m.get('rps'), '', 1)} | {fmt(m.get('p50_ms'))} | {fmt(m.get('p99_ms'))} | "
                f"{fmt(m.get('p999_ms'))} | {fmt(errs)} | {fmt(m.get('rss_kb'))} |"
            )
        lines.append("")

    # Scenario 2: HTTP/2 + TLS
    if "h2_tls" in grouped:
        lines.append("## 2. HTTP/2 & TLS 1.3 Termination Throughput (B2)")
        lines.append("")
        lines.append("| Target | Status | Tool | RPS | Mean (ms) | P50 (ms) | P99 (ms) | Failed | RSS (KiB) |")
        lines.append("| :--- | :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: |")
        for tgt in ("nginora", "nginx"):
            rec = grouped["h2_tls"].get(tgt)
            if not rec:
                continue
            m = rec.get("metrics", {})
            lines.append(
                f"| `{tgt}` | {rec.get('status')} | `{rec.get('tool', '—')}` | "
                f"{fmt(m.get('rps'), '', 1)} | {fmt(m.get('mean_ms'))} | {fmt(m.get('p50_ms'))} | "
                f"{fmt(m.get('p99_ms'))} | {fmt(m.get('failed_requests'))} | {fmt(m.get('rss_kb'))} |"
            )
        lines.append("")

    # Scenario 3: WAF + GCRA Mixed Traffic
    if "waf_mixed" in grouped:
        lines.append("## 3. WAF + GCRA Rate-Limit Overhead Under Mixed Clean + Attack Traffic (B4)")
        lines.append("")
        lines.append("| Target | Status | Tool | RPS | P50 (ms) | P99 (ms) | P99.9 (ms) | 403 Blocked | 429 RL | RSS (KiB) |")
        lines.append("| :--- | :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |")
        for tgt in ("nginora", "nginx"):
            rec = grouped["waf_mixed"].get(tgt)
            if not rec:
                continue
            m = rec.get("metrics", {})
            lines.append(
                f"| `{tgt}` | {rec.get('status')} | `{rec.get('tool', '—')}` | "
                f"{fmt(m.get('rps'), '', 1)} | {fmt(m.get('p50_ms'))} | {fmt(m.get('p99_ms'))} | "
                f"{fmt(m.get('p999_ms'))} | {fmt(m.get('status_403_waf_blocked'))} | "
                f"{fmt(m.get('status_429_rate_limited'))} | {fmt(m.get('rss_kb'))} |"
            )
        lines.append("")

    # Scenario 4: Zero-Drop Tier-1 SIGHUP Reload
    if "reload" in grouped:
        lines.append("## 4. Zero-Drop Tier-1 SIGHUP Reload Latency & Memory (B5)")
        lines.append("")
        lines.append("| Target | Status | Tool | Prop P50 (ms) | Prop Max (ms) | Drops/Errs | Base RSS (KiB) | Peak RSS (KiB) | RSS Growth | PID Stable |")
        lines.append("| :--- | :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: | :---: |")
        for tgt in ("nginora", "nginx"):
            rec = grouped["reload"].get(tgt)
            if not rec:
                continue
            m = rec.get("metrics", {})
            lines.append(
                f"| `{tgt}` | {rec.get('status')} | `{rec.get('tool', '—')}` | "
                f"{fmt(m.get('propagation_p50_ms'))} | {fmt(m.get('propagation_max_ms'))} | "
                f"{fmt(m.get('dropped_or_error_requests'))} | {fmt(m.get('baseline_rss_kb'))} | "
                f"{fmt(m.get('peak_rss_kb'))} | {fmt(m.get('rss_growth_pct'), '%', 2)} | "
                f"{fmt(m.get('pid_unchanged'))} |"
            )
        lines.append("")

    # SLO Evaluation Table
    lines.append("## 5. SPECS.md §3 SLO Evaluation (Nginora)")
    lines.append("")
    if slo_checks:
        lines.append("| SLO Metric | Target | Measured | Result |")
        lines.append("| :--- | :--- | :--- | :---: |")
        for chk in slo_checks:
            badge = "PASS" if chk["pass"] else "FAIL"
            lines.append(f"| {chk['slo']} | `{chk['target']}` | `{chk['measured']}` | **{badge}** |")
    else:
        lines.append("_No completed Nginora benchmark runs available for SLO evaluation (install `wrk2`/`oha`/`h2load` and build `nginora` release binary)._")
    lines.append("")

    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description="Generate Nginora vs Nginx Markdown + JSON comparison report")
    parser.add_argument("--results-dir", required=True, help="Directory containing per-scenario JSON files")
    parser.add_argument("--json-out", default=None, help="Output path for aggregated summary.json")
    parser.add_argument("--md-out", default=None, help="Output path for comparison.md")
    args = parser.parse_args()

    json_out = args.json_out or os.path.join(args.results_dir, "summary.json")
    md_out = args.md_out or os.path.join(args.results_dir, "comparison.md")

    grouped = load_results(args.results_dir)
    slo_checks = evaluate_slos(grouped)

    summary = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "slos": SLOS,
        "slo_evaluation": slo_checks,
        "scenarios": grouped,
    }

    with open(json_out, "w", encoding="utf-8") as fh:
        json.dump(summary, fh, indent=2)
        fh.write("\n")

    md = render_markdown(grouped, slo_checks)
    with open(md_out, "w", encoding="utf-8") as fh:
        fh.write(md)

    print(f"[report] Wrote {json_out} and {md_out}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
