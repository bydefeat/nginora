#!/usr/bin/env bash
# =============================================================================
# Shared helpers for Nginora vs Nginx reproducible benchmark scripts.
# =============================================================================

set -euo pipefail

BENCH_SCRIPTS_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BENCH_ROOT_DIR="$(cd "${BENCH_SCRIPTS_DIR}/.." && pwd)"
REPO_ROOT_DIR="$(cd "${BENCH_ROOT_DIR}/.." && pwd)"
BENCH_CONFIGS_DIR="${BENCH_ROOT_DIR}/configs"

# Binary defaults (override via environment variables)
NGINX_BIN="${NGINX_BIN:-/opt/homebrew/bin/nginx}"
if [[ ! -x "${NGINX_BIN}" ]]; then
    NGINX_BIN="$(command -v nginx 2>/dev/null || echo "${NGINX_BIN}")"
fi

NGINORA_BIN="${NGINORA_BIN:-${REPO_ROOT_DIR}/target/release/nginora}"
if [[ ! -x "${NGINORA_BIN}" ]]; then
    if command -v nginora >/dev/null 2>&1; then
        NGINORA_BIN="$(command -v nginora)"
    fi
fi

# Runtime & load defaults
BENCH_WORKDIR="${BENCH_WORKDIR:-/tmp/nginora-bench}"
RESULTS_DIR="${RESULTS_DIR:-${BENCH_WORKDIR}/results}"
UPSTREAM_PORT="${UPSTREAM_PORT:-19080}"
UPSTREAM_BODY_BYTES="${UPSTREAM_BODY_BYTES:-1024}"
BENCH_WORKERS="${BENCH_WORKERS:-4}"
BENCH_THREADS="${BENCH_THREADS:-4}"
BENCH_CONNECTIONS="${BENCH_CONNECTIONS:-128}"
BENCH_DURATION="${BENCH_DURATION:-15}"
BENCH_RATE="${BENCH_RATE:-10000}"
BENCH_H2_REQUESTS="${BENCH_H2_REQUESTS:-100000}"
BENCH_H2_CLIENTS="${BENCH_H2_CLIENTS:-64}"
BENCH_H2_STREAMS="${BENCH_H2_STREAMS:-50}"
BENCH_RELOAD_COUNT="${BENCH_RELOAD_COUNT:-10}"
BENCH_TOOL="${BENCH_TOOL:-auto}"

log_info() {
    printf '[bench][%s] %s\n' "$(date +%H:%M:%S)" "$*" >&2
}

log_warn() {
    printf '[bench][%s][WARN] %s\n' "$(date +%H:%M:%S)" "$*" >&2
}

log_err() {
    printf '[bench][%s][ERROR] %s\n' "$(date +%H:%M:%S)" "$*" >&2
}

ensure_bench_dirs() {
    mkdir -p \
        "${BENCH_WORKDIR}" \
        "${BENCH_WORKDIR}/certs" \
        "${BENCH_WORKDIR}/nginx-tmp/body" \
        "${BENCH_WORKDIR}/nginx-tmp/proxy" \
        "${BENCH_WORKDIR}/nginx-tmp/fastcgi" \
        "${BENCH_WORKDIR}/nginx-tmp/uwsgi" \
        "${BENCH_WORKDIR}/nginx-tmp/scgi" \
        "${RESULTS_DIR}"
}

detect_http1_tool() {
    if [[ "${BENCH_TOOL}" != "auto" ]]; then
        if command -v "${BENCH_TOOL}" >/dev/null 2>&1; then
            printf '%s\n' "${BENCH_TOOL}"
            return 0
        fi
        log_err "Requested BENCH_TOOL=${BENCH_TOOL} is not installed in PATH."
        return 1
    fi
    if command -v wrk2 >/dev/null 2>&1; then
        printf 'wrk2\n'
    elif command -v oha >/dev/null 2>&1; then
        printf 'oha\n'
    elif command -v wrk >/dev/null 2>&1; then
        printf 'wrk\n'
    else
        printf 'none\n'
    fi
}

detect_h2_tool() {
    if [[ "${BENCH_TOOL}" != "auto" ]]; then
        if command -v "${BENCH_TOOL}" >/dev/null 2>&1; then
            printf '%s\n' "${BENCH_TOOL}"
            return 0
        fi
        log_err "Requested BENCH_TOOL=${BENCH_TOOL} is not installed in PATH."
        return 1
    fi
    if command -v h2load >/dev/null 2>&1; then
        printf 'h2load\n'
    elif command -v oha >/dev/null 2>&1; then
        printf 'oha\n'
    else
        printf 'none\n'
    fi
}

require_target_bin() {
    local target="$1"
    if [[ "${target}" == "nginora" ]]; then
        if [[ ! -x "${NGINORA_BIN}" ]]; then
            log_err "NGINORA_BIN not executable: ${NGINORA_BIN} (build with 'cargo build --release' or set NGINORA_BIN)"
            return 1
        fi
    elif [[ "${target}" == "nginx" ]]; then
        if [[ ! -x "${NGINX_BIN}" ]]; then
            log_err "NGINX_BIN not executable: ${NGINX_BIN} (install nginx or set NGINX_BIN=/opt/homebrew/bin/nginx)"
            return 1
        fi
    else
        log_err "Unknown target: ${target} (expected 'nginora' or 'nginx')"
        return 1
    fi
}

# Render a config template into BENCH_WORKDIR, substituting port/upstream/workers/workdir.
render_config() {
    local src_conf="$1"
    local dst_conf="$2"
    local listen_port="$3"
    local upstream_port="${4:-${UPSTREAM_PORT}}"
    local workers="${5:-${BENCH_WORKERS}}"

    python3 - "${src_conf}" "${dst_conf}" "${BENCH_WORKDIR}" "${listen_port}" "${upstream_port}" "${workers}" <<'PY'
import re
import sys

src, dst, workdir, listen_port, upstream_port, workers = sys.argv[1:7]
with open(src, "r", encoding="utf-8") as fh:
    text = fh.read()

text = text.replace("/tmp/nginora-bench", workdir)
text = re.sub(r"worker_processes\s+\S+;", f"worker_processes {workers};", text)
text = re.sub(r"server\s+127\.0\.0\.1:\d+;", f"server 127.0.0.1:{upstream_port};", text)
text = re.sub(r"(listen\s+127\.0\.0\.1:)\d+", rf"\g<1>{listen_port}", text)

with open(dst, "w", encoding="utf-8") as fh:
    fh.write(text)
PY
}

# Measure total RSS in KiB for a process and all its direct child workers.
measure_rss_kb() {
    local master_pid="$1"
    if [[ -z "${master_pid}" ]] || ! kill -0 "${master_pid}" 2>/dev/null; then
        printf '0\n'
        return 0
    fi
    python3 - "${master_pid}" <<'PY'
import subprocess
import sys

root = int(sys.argv[1])
try:
    out = subprocess.check_output(["ps", "-eo", "pid=,ppid=,rss="], text=True)
except Exception:
    print(0)
    sys.exit(0)

children = {}
rss_map = {}
for line in out.splitlines():
    parts = line.split()
    if len(parts) < 3:
        continue
    pid, ppid, rss = int(parts[0]), int(parts[1]), int(parts[2])
    rss_map[pid] = rss
    children.setdefault(ppid, []).append(pid)

total = 0
stack = [root]
seen = set()
while stack:
    p = stack.pop()
    if p in seen:
        continue
    seen.add(p)
    total += rss_map.get(p, 0)
    stack.extend(children.get(p, []))

print(total)
PY
}

wait_for_port() {
    local host="$1"
    local port="$2"
    local timeout_s="${3:-10}"
    python3 - "${host}" "${port}" "${timeout_s}" <<'PY'
import socket
import sys
import time

host, port, timeout_s = sys.argv[1], int(sys.argv[2]), float(sys.argv[3])
deadline = time.monotonic() + timeout_s
while time.monotonic() < deadline:
    try:
        with socket.create_connection((host, port), timeout=0.2):
            sys.exit(0)
    except OSError:
        time.sleep(0.05)
sys.exit(1)
PY
}

start_mock_upstream() {
    local port="${1:-${UPSTREAM_PORT}}"
    local pid_file="${BENCH_WORKDIR}/mock-upstream-${port}.pid"
    if [[ -f "${pid_file}" ]]; then
        local existing_pid
        existing_pid="$(cat "${pid_file}" 2>/dev/null || true)"
        if [[ -n "${existing_pid}" ]] && kill -0 "${existing_pid}" 2>/dev/null; then
            return 0
        fi
    fi
    python3 "${BENCH_SCRIPTS_DIR}/mock_upstream.py" \
        --host 127.0.0.1 \
        --port "${port}" \
        --body-bytes "${UPSTREAM_BODY_BYTES}" \
        --pid-file "${pid_file}" \
        >"${BENCH_WORKDIR}/mock-upstream-${port}.log" 2>&1 &
    if ! wait_for_port 127.0.0.1 "${port}" 10; then
        log_err "Mock upstream failed to start on 127.0.0.1:${port}"
        return 1
    fi
}

stop_mock_upstream() {
    local port="${1:-${UPSTREAM_PORT}}"
    local pid_file="${BENCH_WORKDIR}/mock-upstream-${port}.pid"
    if [[ -f "${pid_file}" ]]; then
        local pid
        pid="$(cat "${pid_file}" 2>/dev/null || true)"
        if [[ -n "${pid}" ]] && kill -0 "${pid}" 2>/dev/null; then
            kill "${pid}" 2>/dev/null || true
            wait "${pid}" 2>/dev/null || true
        fi
        rm -f "${pid_file}"
    fi
}

start_proxy() {
    local target="$1"
    local conf_path="$2"
    local listen_port="$3"
    local pid_file="$4"

    rm -f "${pid_file}"
    if [[ "${target}" == "nginora" ]]; then
        "${NGINORA_BIN}" -t -c "${conf_path}" >/dev/null
        "${NGINORA_BIN}" -c "${conf_path}" >"${BENCH_WORKDIR}/nginora-${listen_port}.stdout.log" 2>&1 &
        local bg_pid=$!
        if ! wait_for_port 127.0.0.1 "${listen_port}" 10; then
            kill "${bg_pid}" 2>/dev/null || true
            log_err "nginora failed to bind 127.0.0.1:${listen_port}"
            return 1
        fi
        if [[ ! -f "${pid_file}" ]]; then
            printf '%s\n' "${bg_pid}" >"${pid_file}"
        fi
    elif [[ "${target}" == "nginx" ]]; then
        "${NGINX_BIN}" -t -p "${BENCH_WORKDIR}/" -c "${conf_path}" >/dev/null 2>&1
        "${NGINX_BIN}" -p "${BENCH_WORKDIR}/" -c "${conf_path}"
        if ! wait_for_port 127.0.0.1 "${listen_port}" 10; then
            log_err "nginx failed to bind 127.0.0.1:${listen_port}"
            return 1
        fi
    else
        log_err "Unsupported proxy target: ${target}"
        return 1
    fi
}

stop_proxy() {
    local target="$1"
    local conf_path="$2"
    local pid_file="$3"

    if [[ -f "${pid_file}" ]]; then
        local pid
        pid="$(cat "${pid_file}" 2>/dev/null || true)"
        if [[ -n "${pid}" ]] && kill -0 "${pid}" 2>/dev/null; then
            if [[ "${target}" == "nginx" ]] && [[ -x "${NGINX_BIN}" ]]; then
                "${NGINX_BIN}" -p "${BENCH_WORKDIR}/" -c "${conf_path}" -s stop >/dev/null 2>&1 || kill "${pid}" 2>/dev/null || true
            else
                kill -TERM "${pid}" 2>/dev/null || true
            fi
            local i
            for i in $(seq 1 40); do
                if ! kill -0 "${pid}" 2>/dev/null; then
                    break
                fi
                sleep 0.05
            done
            kill -KILL "${pid}" 2>/dev/null || true
        fi
        rm -f "${pid_file}"
    fi
}

write_skipped_json() {
    local out_json="$1"
    local scenario="$2"
    local target="$3"
    local tool="$4"
    local reason="$5"

    python3 - "${out_json}" "${scenario}" "${target}" "${tool}" "${reason}" <<'PY'
import json
import sys
from datetime import datetime, timezone

out_json, scenario, target, tool, reason = sys.argv[1:6]
payload = {
    "scenario": scenario,
    "target": target,
    "tool": tool,
    "status": "skipped",
    "reason": reason,
    "timestamp": datetime.now(timezone.utc).isoformat(),
}
with open(out_json, "w", encoding="utf-8") as fh:
    json.dump(payload, fh, indent=2)
    fh.write("\n")
PY
}
