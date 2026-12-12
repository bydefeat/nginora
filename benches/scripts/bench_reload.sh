#!/usr/bin/env bash
# =============================================================================
# Scenario 4 (B5): Zero-Drop Tier-1 SIGHUP Reload Latency & Memory Benchmark
# Sustains continuous HTTP/1.1 load while executing BENCH_RELOAD_COUNT config
# mutations + SIGHUP reloads, measuring:
#   - Reload propagation latency (ms from SIGHUP to new X-Config-Epoch served)
#   - Baseline vs Peak RSS (KiB and % delta)
#   - PID stability (unchanged for Nginora Tier-1 ArcSwap)
#   - Dropped connections / non-2xx error count (SLO: 0)
#
# Usage:
#   bench_reload.sh <nginora|nginx> [output_json]
# =============================================================================

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib_common.sh
source "${SCRIPT_DIR}/lib_common.sh"

TARGET="${1:-nginora}"
OUT_JSON="${2:-${RESULTS_DIR}/reload-${TARGET}.json}"

ensure_bench_dirs

TOOL="$(detect_http1_tool)"
if ! require_target_bin "${TARGET}"; then
    write_skipped_json "${OUT_JSON}" "reload" "${TARGET}" "${TOOL}" "Target binary for ${TARGET} not executable"
    exit 0
fi

if [[ "${TARGET}" == "nginora" ]]; then
    LISTEN_PORT="${RELOAD_NGINORA_PORT:-18084}"
    SRC_CONF="${BENCH_CONFIGS_DIR}/nginora-reload.conf"
else
    LISTEN_PORT="${RELOAD_NGINX_PORT:-18085}"
    SRC_CONF="${BENCH_CONFIGS_DIR}/nginx-reload.conf"
fi

CONF_PATH="${BENCH_WORKDIR}/${TARGET}-reload.rendered.conf"
PID_FILE="${BENCH_WORKDIR}/${TARGET}-reload.pid"
LOAD_OUT="${BENCH_WORKDIR}/${TARGET}-reload-load.out"
RELOAD_SAMPLES="${BENCH_WORKDIR}/${TARGET}-reload-samples.jsonl"
LOAD_PID=""

cleanup() {
    if [[ -n "${LOAD_PID}" ]] && kill -0 "${LOAD_PID}" 2>/dev/null; then
        kill "${LOAD_PID}" 2>/dev/null || true
        wait "${LOAD_PID}" 2>/dev/null || true
    fi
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
LOAD_DURATION=$(( BENCH_RELOAD_COUNT * 2 + 6 ))

log_info "Running Scenario 4 (Tier-1 SIGHUP reload) target=${TARGET} reloads=${BENCH_RELOAD_COUNT} tool=${TOOL}"

# Start background load generator (or lightweight Python keepalive loader if wrk2/oha/wrk absent)
if [[ "${TOOL}" == "wrk2" ]]; then
    wrk2 -t"${BENCH_THREADS}" -c"${BENCH_CONNECTIONS}" -d"${LOAD_DURATION}s" -R"${BENCH_RATE}" --latency "${URL}" >"${LOAD_OUT}" 2>&1 &
    LOAD_PID=$!
elif [[ "${TOOL}" == "oha" ]]; then
    oha -z "${LOAD_DURATION}s" -c "${BENCH_CONNECTIONS}" -q "${BENCH_RATE}" --no-tui --output-format json "${URL}" >"${LOAD_OUT}" 2>&1 &
    LOAD_PID=$!
elif [[ "${TOOL}" == "wrk" ]]; then
    wrk -t"${BENCH_THREADS}" -c"${BENCH_CONNECTIONS}" -d"${LOAD_DURATION}s" --latency "${URL}" >"${LOAD_OUT}" 2>&1 &
    LOAD_PID=$!
else
    TOOL="python-loader"
    python3 - "${LISTEN_PORT}" "${LOAD_DURATION}" "${LOAD_OUT}" <<'PY' &
import http.client
import json
import sys
import time

port, dur, out_path = int(sys.argv[1]), float(sys.argv[2]), sys.argv[3]
deadline = time.monotonic() + dur
ok = 0
errors = 0
conn = http.client.HTTPConnection("127.0.0.1", port, timeout=2.0)
while time.monotonic() < deadline:
    try:
        conn.request("GET", "/api/items")
        resp = conn.getresponse()
        resp.read()
        if 200 <= resp.status < 300:
            ok += 1
        else:
            errors += 1
    except Exception:
        errors += 1
        try:
            conn.close()
        except Exception:
            pass
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=2.0)
with open(out_path, "w", encoding="utf-8") as fh:
    json.dump({"ok": ok, "errors": errors}, fh)
PY
    LOAD_PID=$!
fi

# Warmup 1s before recording baseline RSS
sleep 1
BASELINE_RSS_KB="$(measure_rss_kb "${MASTER_PID}")"
PEAK_RSS_KB="${BASELINE_RSS_KB}"
: >"${RELOAD_SAMPLES}"

for epoch in $(seq 2 $(( BENCH_RELOAD_COUNT + 1 ))); do
    # Atomically update X-Config-Epoch header in rendered config
    python3 - "${CONF_PATH}" "${epoch}" <<'PY'
import re
import sys

path, epoch = sys.argv[1], sys.argv[2]
with open(path, "r", encoding="utf-8") as fh:
    text = fh.read()
text = re.sub(r'add_header X-Config-Epoch "\d+" always;', f'add_header X-Config-Epoch "{epoch}" always;', text)
tmp = path + ".tmp"
with open(tmp, "w", encoding="utf-8") as fh:
    fh.write(text)
import os
os.replace(tmp, path)
PY

    # Send SIGHUP and measure propagation time until X-Config-Epoch == epoch
    PROP_MS="$(python3 - "${MASTER_PID}" "${LISTEN_PORT}" "${epoch}" <<'PY'
import http.client
import os
import signal
import sys
import time

pid, port, expected = int(sys.argv[1]), int(sys.argv[2]), sys.argv[3]
t0 = time.perf_counter()
os.kill(pid, signal.SIGHUP)

deadline = t0 + 5.0
propagated_ms = -1.0
while time.perf_counter() < deadline:
    try:
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=0.5)
        conn.request("GET", "/healthz")
        resp = conn.getresponse()
        resp.read()
        val = resp.getheader("X-Config-Epoch")
        conn.close()
        if val == expected:
            propagated_ms = (time.perf_counter() - t0) * 1000.0
            break
    except Exception:
        pass
    time.sleep(0.001)

print(f"{propagated_ms:.4f}")
PY
)"
    CUR_RSS_KB="$(measure_rss_kb "${MASTER_PID}")"
    if (( CUR_RSS_KB > PEAK_RSS_KB )); then
        PEAK_RSS_KB="${CUR_RSS_KB}"
    fi
    printf '{"epoch": %d, "propagation_ms": %s, "rss_kb": %d}\n' "${epoch}" "${PROP_MS}" "${CUR_RSS_KB}" >>"${RELOAD_SAMPLES}"
    sleep 0.3
done

if [[ -n "${LOAD_PID}" ]]; then
    wait "${LOAD_PID}" || true
    LOAD_PID=""
fi

END_PID="$(cat "${PID_FILE}" 2>/dev/null || echo "${MASTER_PID}")"
PID_UNCHANGED="true"
if [[ "${END_PID}" != "${MASTER_PID}" ]]; then
    PID_UNCHANGED="false"
fi

python3 - "${RELOAD_SAMPLES}" "${LOAD_OUT}" "${OUT_JSON}" "${TARGET}" "${TOOL}" "${BASELINE_RSS_KB}" "${PEAK_RSS_KB}" "${PID_UNCHANGED}" "${BENCH_RELOAD_COUNT}" <<'PY'
import json
import re
import statistics
import sys
from datetime import datetime, timezone

samples_path, load_path, out_json, target, tool, base_rss, peak_rss, pid_unchanged, reload_count = sys.argv[1:10]
base_rss = int(base_rss)
peak_rss = int(peak_rss)

samples = []
with open(samples_path, "r", encoding="utf-8") as fh:
    for line in fh:
        line = line.strip()
        if line:
            samples.append(json.loads(line))

valid_ms = [s["propagation_ms"] for s in samples if s["propagation_ms"] >= 0]
timeouts = sum(1 for s in samples if s["propagation_ms"] < 0)

dropped_or_errors = 0
try:
    with open(load_path, "r", encoding="utf-8", errors="replace") as fh:
        raw = fh.read()
    if tool == "oha":
        data = json.loads(raw)
        dropped_or_errors = sum(int(v) for v in data.get("errorDistribution", {}).values())
        dropped_or_errors += sum(
            int(v) for k, v in data.get("statusCodeDistribution", {}).items() if not str(k).startswith("2")
        )
    elif tool == "python-loader":
        data = json.loads(raw)
        dropped_or_errors = int(data.get("errors", 0))
    else:
        m_non2 = re.search(r"Non-2xx or 3xx responses:\s+(\d+)", raw)
        if m_non2:
            dropped_or_errors += int(m_non2.group(1))
        m_err = re.search(r"Socket errors:.*connect\s+(\d+),\s+read\s+(\d+),\s+write\s+(\d+),\s+timeout\s+(\d+)", raw)
        if m_err:
            dropped_or_errors += sum(int(x) for x in m_err.groups())
except Exception:
    pass

rss_growth_pct = 0.0
if base_rss > 0:
    rss_growth_pct = ((peak_rss - base_rss) / base_rss) * 100.0

p50_prop = statistics.median(valid_ms) if valid_ms else None
max_prop = max(valid_ms) if valid_ms else None
mean_prop = statistics.mean(valid_ms) if valid_ms else None

result = {
    "scenario": "reload",
    "target": target,
    "tool": tool,
    "status": "ok",
    "timestamp": datetime.now(timezone.utc).isoformat(),
    "config": {
        "reload_count": int(reload_count),
    },
    "metrics": {
        "propagation_p50_ms": round(p50_prop, 4) if p50_prop is not None else None,
        "propagation_mean_ms": round(mean_prop, 4) if mean_prop is not None else None,
        "propagation_max_ms": round(max_prop, 4) if max_prop is not None else None,
        "propagation_timeouts": timeouts,
        "baseline_rss_kb": base_rss,
        "peak_rss_kb": peak_rss,
        "rss_growth_pct": round(rss_growth_pct, 2),
        "pid_unchanged": pid_unchanged == "true",
        "dropped_or_error_requests": dropped_or_errors,
    },
    "samples": samples,
}

with open(out_json, "w", encoding="utf-8") as fh:
    json.dump(result, fh, indent=2)
    fh.write("\n")
PY

log_info "Wrote Scenario 4 result to ${OUT_JSON}"
