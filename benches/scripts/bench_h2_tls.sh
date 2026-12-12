#!/usr/bin/env bash
# =============================================================================
# Scenario 2 (B2): HTTP/2 & TLS 1.3 Termination Throughput & Multiplexing
# Uses h2load (preferred) or oha --http2 --insecure.
#
# Usage:
#   bench_h2_tls.sh <nginora|nginx> [output_json]
# Env:
#   NGINORA_BIN, NGINX_BIN, BENCH_TOOL (auto|h2load|oha),
#   BENCH_H2_REQUESTS, BENCH_H2_CLIENTS, BENCH_H2_STREAMS, BENCH_THREADS
# =============================================================================

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib_common.sh
source "${SCRIPT_DIR}/lib_common.sh"

TARGET="${1:-nginora}"
OUT_JSON="${2:-${RESULTS_DIR}/h2-tls-${TARGET}.json}"

ensure_bench_dirs

TOOL="$(detect_h2_tool)"
if [[ "${TOOL}" == "none" ]]; then
    log_warn "Neither h2load nor oha found in PATH. Install via: brew install nghttp2 (for h2load) or brew install oha."
    write_skipped_json "${OUT_JSON}" "h2_tls" "${TARGET}" "none" "No HTTP/2 load generator (h2load/oha) found in PATH"
    exit 0
fi

if ! require_target_bin "${TARGET}"; then
    write_skipped_json "${OUT_JSON}" "h2_tls" "${TARGET}" "${TOOL}" "Target binary for ${TARGET} not executable"
    exit 0
fi

"${SCRIPT_DIR}/gen_certs.sh" "${BENCH_WORKDIR}/certs"

if [[ "${TARGET}" == "nginora" ]]; then
    LISTEN_PORT="${H2_NGINORA_PORT:-18443}"
    SRC_CONF="${BENCH_CONFIGS_DIR}/nginora-h2-tls.conf"
else
    LISTEN_PORT="${H2_NGINX_PORT:-18444}"
    SRC_CONF="${BENCH_CONFIGS_DIR}/nginx-h2-tls.conf"
fi

CONF_PATH="${BENCH_WORKDIR}/${TARGET}-h2-tls.rendered.conf"
PID_FILE="${BENCH_WORKDIR}/${TARGET}-h2-tls.pid"
RAW_OUT="${BENCH_WORKDIR}/${TARGET}-h2-tls.${TOOL}.out"

cleanup() {
    stop_proxy "${TARGET}" "${CONF_PATH}" "${PID_FILE}"
    if [[ "${BENCH_KEEP_UPSTREAM:-0}" != "1" ]]; then
        stop_mock_upstream "${UPSTREAM_PORT}"
    fi
}
trap cleanup EXIT

render_config "${SRC_CONF}" "${CONF_PATH}" "${LISTEN_PORT}" "${UPSTREAM_PORT}" "${BENCH_WORKERS}"
start_mock_upstream "${UPSTREAM_PORT}"
start_proxy "${TARGET}" "${CONF_PATH}" "${LISTEN_PORT}" "${PID_FILE}"

MASTER_PID="$(cat "${PID_FILE}")"
URL="https://127.0.0.1:${LISTEN_PORT}/api/items"

log_info "Running Scenario 2 (HTTP/2 + TLS) target=${TARGET} tool=${TOOL} url=${URL}"

if [[ "${TOOL}" == "h2load" ]]; then
    h2load \
        -n "${BENCH_H2_REQUESTS}" \
        -c "${BENCH_H2_CLIENTS}" \
        -m "${BENCH_H2_STREAMS}" \
        -t "${BENCH_THREADS}" \
        "${URL}" >"${RAW_OUT}" 2>&1
elif [[ "${TOOL}" == "oha" ]]; then
    oha \
        -n "${BENCH_H2_REQUESTS}" \
        -c "${BENCH_H2_CLIENTS}" \
        --http2 \
        --insecure \
        --no-tui \
        --output-format json \
        "${URL}" >"${RAW_OUT}" 2>&1
fi

RSS_KB="$(measure_rss_kb "${MASTER_PID}")"

python3 - "${RAW_OUT}" "${OUT_JSON}" "${TARGET}" "${TOOL}" "${RSS_KB}" "${BENCH_H2_REQUESTS}" "${BENCH_H2_CLIENTS}" "${BENCH_H2_STREAMS}" <<'PY'
import json
import re
import sys
from datetime import datetime, timezone

raw_path, out_json, target, tool, rss_kb, reqs, clients, streams = sys.argv[1:9]
with open(raw_path, "r", encoding="utf-8", errors="replace") as fh:
    raw = fh.read()


def to_ms(val_str: str, unit: str) -> float:
    val = float(val_str)
    u = unit.lower()
    if u == "us":
        return val / 1000.0
    if u == "ms":
        return val
    if u == "s":
        return val * 1000.0
    return val


rps = None
p50_ms = None
p99_ms = None
p999_ms = None
mean_ms = None
failed = 0

if tool == "oha":
    data = json.loads(raw)
    summary = data.get("summary", {})
    rps = summary.get("requestsPerSec")
    if summary.get("average") is not None:
        mean_ms = float(summary["average"]) * 1000.0
    pcts = data.get("latencyPercentiles", {})
    if "p50" in pcts:
        p50_ms = float(pcts["p50"]) * 1000.0
    if "p99" in pcts:
        p99_ms = float(pcts["p99"]) * 1000.0
    if "p99.9" in pcts:
        p999_ms = float(pcts["p99.9"]) * 1000.0
    failed = sum(int(v) for v in data.get("errorDistribution", {}).values())
else:
    # h2load output: "finished in 1.23s, 81300.81 req/s, 85.40MB/s"
    m_rps = re.search(r"finished in\s+[\d.]+(?:us|ms|s),\s+([\d.]+)\s+req/s", raw)
    if m_rps:
        rps = float(m_rps.group(1))
    # "time for request:  min  max  mean  sd  +/- sd"
    m_lat = re.search(
        r"time for request:\s+([\d.]+)(us|ms|s)\s+([\d.]+)(us|ms|s)\s+([\d.]+)(us|ms|s)",
        raw,
    )
    if m_lat:
        mean_ms = to_ms(m_lat.group(5), m_lat.group(6))
        p50_ms = mean_ms
    m_fail = re.search(r"(\d+)\s+failed", raw)
    if m_fail:
        failed = int(m_fail.group(1))

result = {
    "scenario": "h2_tls",
    "target": target,
    "tool": tool,
    "status": "ok",
    "timestamp": datetime.now(timezone.utc).isoformat(),
    "config": {
        "requests": int(reqs),
        "clients": int(clients),
        "max_concurrent_streams": int(streams),
    },
    "metrics": {
        "rps": rps,
        "mean_ms": round(mean_ms, 4) if mean_ms is not None else None,
        "p50_ms": round(p50_ms, 4) if p50_ms is not None else None,
        "p99_ms": round(p99_ms, 4) if p99_ms is not None else None,
        "p999_ms": round(p999_ms, 4) if p999_ms is not None else None,
        "failed_requests": failed,
        "rss_kb": int(rss_kb),
    },
}

with open(out_json, "w", encoding="utf-8") as fh:
    json.dump(result, fh, indent=2)
    fh.write("\n")
PY

log_info "Wrote Scenario 2 result to ${OUT_JSON}"
