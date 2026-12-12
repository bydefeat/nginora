#!/usr/bin/env bash
# =============================================================================
# Scenario 3 (B4): WAF + GCRA Rate-Limit Overhead Under Mixed Clean + Attack Traffic
# Generates 90% clean API requests + 10% OWASP CRS attack payloads (SQLi, XSS,
# LFI, RCE, scanner UA) using wrk2/wrk + waf_mixed.lua or oha --urls-from-file.
#
# Usage:
#   bench_waf_mixed.sh <nginora|nginx> [output_json]
# =============================================================================

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib_common.sh
source "${SCRIPT_DIR}/lib_common.sh"

TARGET="${1:-nginora}"
OUT_JSON="${2:-${RESULTS_DIR}/waf-mixed-${TARGET}.json}"

ensure_bench_dirs

TOOL="$(detect_http1_tool)"
if [[ "${TOOL}" == "none" ]]; then
    log_warn "Neither wrk2, oha, nor wrk found in PATH. Install via: brew install oha (or wrk2)."
    write_skipped_json "${OUT_JSON}" "waf_mixed" "${TARGET}" "none" "No HTTP/1.1 load generator (wrk2/oha/wrk) found in PATH"
    exit 0
fi

if ! require_target_bin "${TARGET}"; then
    write_skipped_json "${OUT_JSON}" "waf_mixed" "${TARGET}" "${TOOL}" "Target binary for ${TARGET} not executable"
    exit 0
fi

if [[ "${TARGET}" == "nginora" ]]; then
    LISTEN_PORT="${WAF_NGINORA_PORT:-18082}"
    SRC_CONF="${BENCH_CONFIGS_DIR}/nginora-waf.conf"
else
    LISTEN_PORT="${WAF_NGINX_PORT:-18083}"
    SRC_CONF="${BENCH_CONFIGS_DIR}/nginx-waf.conf"
fi

CONF_PATH="${BENCH_WORKDIR}/${TARGET}-waf.rendered.conf"
PID_FILE="${BENCH_WORKDIR}/${TARGET}-waf.pid"
RAW_OUT="${BENCH_WORKDIR}/${TARGET}-waf.${TOOL}.out"
URLS_FILE="${BENCH_WORKDIR}/${TARGET}-waf-urls.txt"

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
BASE_URL="http://127.0.0.1:${LISTEN_PORT}"

log_info "Running Scenario 3 (WAF + GCRA mixed 90% clean / 10% attack) target=${TARGET} tool=${TOOL}"

if [[ "${TOOL}" == "wrk2" ]]; then
    wrk2 \
        -t"${BENCH_THREADS}" \
        -c"${BENCH_CONNECTIONS}" \
        -d"${BENCH_DURATION}s" \
        -R"${BENCH_RATE}" \
        -s "${SCRIPT_DIR}/waf_mixed.lua" \
        --latency \
        "${BASE_URL}" >"${RAW_OUT}" 2>&1
elif [[ "${TOOL}" == "oha" ]]; then
    # Generate a 100-entry URL list (90 clean, 10 attack) for oha --urls-from-file
    python3 - "${URLS_FILE}" "${BASE_URL}" <<'PY'
import sys

out_path, base = sys.argv[1:3]
attacks = [
    "/api/items?id=1%27%20OR%201=1--",
    "/api/search?q=UNION%20SELECT%20username,password%20FROM%20users",
    "/api/comment?body=%3Cscript%3Ealert(1)%3C/script%3E",
    "/api/profile?bio=%3Cimg%20src=x%20onerror=alert(1)%3E",
    "/api/files?path=../../../../etc/passwd",
    "/api/ping?host=127.0.0.1;cat%20/etc/passwd",
]
with open(out_path, "w", encoding="utf-8") as fh:
    for i in range(1, 101):
        if i % 10 == 0:
            fh.write(f"{base}{attacks[(i // 10) % len(attacks)]}\n")
        else:
            fh.write(f"{base}/api/items?id={i}\n")
PY
    oha \
        -z "${BENCH_DURATION}s" \
        -c "${BENCH_CONNECTIONS}" \
        -q "${BENCH_RATE}" \
        --latency-correction \
        --urls-from-file "${URLS_FILE}" \
        --no-tui \
        --output-format json >"${RAW_OUT}" 2>&1
elif [[ "${TOOL}" == "wrk" ]]; then
    wrk \
        -t"${BENCH_THREADS}" \
        -c"${BENCH_CONNECTIONS}" \
        -d"${BENCH_DURATION}s" \
        -s "${SCRIPT_DIR}/waf_mixed.lua" \
        --latency \
        "${BASE_URL}" >"${RAW_OUT}" 2>&1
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
    return val


rps = None
p50_ms = None
p99_ms = None
p999_ms = None
status_200 = None
status_403 = None
status_429 = None
non_2xx = 0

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
    sd = data.get("statusCodeDistribution", {})
    status_200 = int(sd.get("200", 0))
    status_403 = int(sd.get("403", 0))
    status_429 = int(sd.get("429", 0))
    non_2xx = sum(int(v) for k, v in sd.items() if not str(k).startswith("2"))
else:
    m_rps = re.search(r"Requests/sec:\s+([\d.]+)", raw)
    if m_rps:
        rps = float(m_rps.group(1))
    for pct, name in [("50.000%", "p50"), ("50%", "p50"), ("99.000%", "p99"), ("99%", "p99"), ("99.900%", "p999"), ("99.9%", "p999")]:
        m = re.search(rf"^\s*{re.escape(pct)}\s+([\d.]+)(us|ms|s)\b", raw, re.MULTILINE)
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

result = {
    "scenario": "waf_mixed",
    "target": target,
    "tool": tool,
    "status": "ok",
    "timestamp": datetime.now(timezone.utc).isoformat(),
    "config": {
        "duration_s": int(duration),
        "connections": int(conns),
        "target_rate_rps": int(rate),
        "attack_ratio_pct": 10,
    },
    "metrics": {
        "rps": rps,
        "p50_ms": round(p50_ms, 4) if p50_ms is not None else None,
        "p99_ms": round(p99_ms, 4) if p99_ms is not None else None,
        "p999_ms": round(p999_ms, 4) if p999_ms is not None else None,
        "status_200": status_200,
        "status_403_waf_blocked": status_403,
        "status_429_rate_limited": status_429,
        "non_2xx_total": non_2xx,
        "rss_kb": int(rss_kb),
    },
}

with open(out_json, "w", encoding="utf-8") as fh:
    json.dump(result, fh, indent=2)
    fh.write("\n")
PY

log_info "Wrote Scenario 3 result to ${OUT_JSON}"
