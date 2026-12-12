#!/usr/bin/env bash
# =============================================================================
# Scenario 1 (B1): HTTP/1.1 Keepalive Reverse-Proxy Throughput & Tail Latency
# Measures RPS, p50 / p99 / p999 latency (ms), errors, and RSS (KiB).
#
# Usage:
#   bench_http1.sh <nginora|nginx> [output_json]
# Env:
#   NGINORA_BIN, NGINX_BIN, BENCH_TOOL (auto|wrk2|oha|wrk),
#   BENCH_THREADS, BENCH_CONNECTIONS, BENCH_DURATION, BENCH_RATE
# =============================================================================

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib_common.sh
source "${SCRIPT_DIR}/lib_common.sh"

TARGET="${1:-nginora}"
OUT_JSON="${2:-${RESULTS_DIR}/http1-${TARGET}.json}"

ensure_bench_dirs

TOOL="$(detect_http1_tool)"
if [[ "${TOOL}" == "none" ]]; then
    log_warn "Neither wrk2, oha, nor wrk found in PATH. Install via: brew install oha (or wrk2)."
    write_skipped_json "${OUT_JSON}" "http1" "${TARGET}" "none" "No HTTP/1.1 load generator (wrk2/oha/wrk) found in PATH"
    exit 0
fi

if ! require_target_bin "${TARGET}"; then
    write_skipped_json "${OUT_JSON}" "http1" "${TARGET}" "${TOOL}" "Target binary for ${TARGET} not executable"
    exit 0
fi

if [[ "${TARGET}" == "nginora" ]]; then
    LISTEN_PORT="${HTTP1_NGINORA_PORT:-18080}"
    SRC_CONF="${BENCH_CONFIGS_DIR}/nginora-http1.conf"
else
    LISTEN_PORT="${HTTP1_NGINX_PORT:-18081}"
    SRC_CONF="${BENCH_CONFIGS_DIR}/nginx-http1.conf"
fi

CONF_PATH="${BENCH_WORKDIR}/${TARGET}-http1.rendered.conf"
PID_FILE="${BENCH_WORKDIR}/${TARGET}-http1.pid"
RAW_OUT="${BENCH_WORKDIR}/${TARGET}-http1.${TOOL}.out"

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
URL="http://127.0.0.1:${LISTEN_PORT}/api/items"

log_info "Running Scenario 1 (HTTP/1.1 keepalive) target=${TARGET} tool=${TOOL} url=${URL} dur=${BENCH_DURATION}s conns=${BENCH_CONNECTIONS}"

if [[ "${TOOL}" == "wrk2" ]]; then
    wrk2 -t"${BENCH_THREADS}" -c"${BENCH_CONNECTIONS}" -d"${BENCH_DURATION}s" -R"${BENCH_RATE}" --latency "${URL}" >"${RAW_OUT}" 2>&1
elif [[ "${TOOL}" == "oha" ]]; then
    oha -z "${BENCH_DURATION}s" -c "${BENCH_CONNECTIONS}" -q "${BENCH_RATE}" --latency-correction --no-tui --output-format json "${URL}" >"${RAW_OUT}" 2>&1
elif [[ "${TOOL}" == "wrk" ]]; then
    wrk -t"${BENCH_THREADS}" -c"${BENCH_CONNECTIONS}" -d"${BENCH_DURATION}s" --latency "${URL}" >"${RAW_OUT}" 2>&1
fi

RSS_KB="$(measure_rss_kb "${MASTER_PID}")"

python3 - "${RAW_OUT}" "${OUT_JSON}" "${TARGET}" "${TOOL}" "${RSS_KB}" "${BENCH_DURATION}" "${BENCH_CONNECTIONS}" "${BENCH_RATE}" <<'PY'
import json
import re
import sys
from datetime import datetime, timezone

raw_path, out_json, target, tool, rss_kb, duration, conns, rate = sys.argv[1:9]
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
    if u == "m":
        return val * 60000.0
    return val


rps = None
p50_ms = None
p99_ms = None
p999_ms = None
non_2xx = 0
socket_errors = 0

if tool == "oha":
    data = json.loads(raw)
    summary = data.get("summary", {})
    rps = summary.get("requestsPerSec")
    pcts = data.get("latencyPercentiles", {})
    if "p50" in pcts:
        p50_ms = float(pcts["p50"]) * 1000.0
    if "p99" in pcts:
        p99_ms = float(pcts["p99"]) * 1000.0
    if "p99.9" in pcts:
        p999_ms = float(pcts["p99.9"]) * 1000.0
    status_dist = data.get("statusCodeDistribution", {})
    for code, cnt in status_dist.items():
        if not str(code).startswith("2"):
            non_2xx += int(cnt)
    err_dist = data.get("errorDistribution", {})
    socket_errors = sum(int(v) for v in err_dist.values())
else:
    m_rps = re.search(r"Requests/sec:\s+([\d.]+)", raw)
    if m_rps:
        rps = float(m_rps.group(1))
    for pct, name in [("50.000%", "p50"), ("50%", "p50"), ("99.000%", "p99"), ("99%", "p99"), ("99.900%", "p999"), ("99.9%", "p999")]:
        m = re.search(rf"^\s*{re.escape(pct)}\s+([\d.]+)(us|ms|s|m)\b", raw, re.MULTILINE)
        if m:
            ms = to_ms(m.group(1), m.group(2))
            if name == "p50" and p50_ms is None:
                p50_ms = ms
            elif name == "p99" and p99_ms is None:
                p99_ms = ms
            elif name == "p999" and p999_ms is None:
                p999_ms = ms
    m_non2 = re.search(r"Non-2xx or 3xx responses:\s+(\d+)", raw)
    if m_non2:
        non_2xx = int(m_non2.group(1))
    m_err = re.search(r"Socket errors:.*connect\s+(\d+),\s+read\s+(\d+),\s+write\s+(\d+),\s+timeout\s+(\d+)", raw)
    if m_err:
        socket_errors = sum(int(x) for x in m_err.groups())

result = {
    "scenario": "http1",
    "target": target,
    "tool": tool,
    "status": "ok",
    "timestamp": datetime.now(timezone.utc).isoformat(),
    "config": {
        "duration_s": int(duration),
        "connections": int(conns),
        "target_rate_rps": int(rate),
    },
    "metrics": {
        "rps": rps,
        "p50_ms": round(p50_ms, 4) if p50_ms is not None else None,
        "p99_ms": round(p99_ms, 4) if p99_ms is not None else None,
        "p999_ms": round(p999_ms, 4) if p999_ms is not None else None,
        "non_2xx": non_2xx,
        "socket_errors": socket_errors,
        "rss_kb": int(rss_kb),
    },
}

with open(out_json, "w", encoding="utf-8") as fh:
    json.dump(result, fh, indent=2)
    fh.write("\n")
PY

log_info "Wrote Scenario 1 result to ${OUT_JSON}"
