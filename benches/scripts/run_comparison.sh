#!/usr/bin/env bash
# =============================================================================
# Nginora vs Nginx Reproducible Benchmark Comparison Orchestrator
#
# Runs matched comparison scenarios (http1, h2, waf, reload) against Nginora
# and Nginx, then emits both JSON (summary.json) and Markdown (comparison.md)
# reports evaluated against SPECS.md §3 SLOs.
#
# Usage:
#   NGINX_BIN=/opt/homebrew/bin/nginx NGINORA_BIN=target/release/nginora \
#     ./benches/scripts/run_comparison.sh [options]
#
# Options:
#   --scenarios <csv>   Comma-separated subset of: http1,h2,waf,reload (default: all)
#   --targets <csv>     Comma-separated subset of: nginora,nginx (default: nginora,nginx)
#   --output-dir <dir>  Output directory for JSON/Markdown reports (default: /tmp/nginora-bench/results)
#   --dry-run           Validate environment, binaries, and configs without running load tests
#   -h, --help          Show this help message
# =============================================================================

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib_common.sh
source "${SCRIPT_DIR}/lib_common.sh"

SCENARIOS="http1,h2,waf,reload"
TARGETS="nginora,nginx"
DRY_RUN=0

usage() {
    sed -n '2,21p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --scenarios)
            SCENARIOS="$2"
            shift 2
            ;;
        --targets)
            TARGETS="$2"
            shift 2
            ;;
        --output-dir)
            RESULTS_DIR="$2"
            shift 2
            ;;
        --dry-run)
            DRY_RUN=1
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            log_err "Unknown option: $1"
            usage
            exit 1
            ;;
    esac
done

export NGINX_BIN NGINORA_BIN BENCH_WORKDIR RESULTS_DIR
ensure_bench_dirs

log_info "Benchmark Environment:"
log_info "  NGINORA_BIN = ${NGINORA_BIN} ($( [[ -x "${NGINORA_BIN}" ]] && echo 'ready' || echo 'missing' ))"
log_info "  NGINX_BIN   = ${NGINX_BIN} ($( [[ -x "${NGINX_BIN}" ]] && echo 'ready' || echo 'missing' ))"
log_info "  HTTP/1 tool = $(detect_http1_tool)"
log_info "  HTTP/2 tool = $(detect_h2_tool)"
log_info "  SCENARIOS   = ${SCENARIOS}"
log_info "  TARGETS     = ${TARGETS}"
log_info "  RESULTS_DIR = ${RESULTS_DIR}"

# Ensure TLS certs exist for config syntax checks and H2 runs
"${SCRIPT_DIR}/gen_certs.sh" "${BENCH_WORKDIR}/certs"

if [[ "${DRY_RUN}" == "1" ]]; then
    log_info "Dry-run mode: validating matched configs..."
    if [[ -x "${NGINX_BIN}" ]]; then
        for cfg in nginx-http1.conf nginx-h2-tls.conf nginx-waf.conf nginx-reload.conf; do
            "${NGINX_BIN}" -t -p "${BENCH_WORKDIR}/" -c "${BENCH_CONFIGS_DIR}/${cfg}" >/dev/null 2>&1 \
                && log_info "  nginx -t OK: ${cfg}" \
                || { log_err "  nginx -t FAILED: ${cfg}"; exit 1; }
        done
    fi
    if [[ -x "${NGINORA_BIN}" ]]; then
        for cfg in nginora-http1.conf nginora-h2-tls.conf nginora-waf.conf nginora-reload.conf; do
            "${NGINORA_BIN}" -t -c "${BENCH_CONFIGS_DIR}/${cfg}" >/dev/null 2>&1 \
                && log_info "  nginora -t OK: ${cfg}" \
                || { log_err "  nginora -t FAILED: ${cfg}"; exit 1; }
        done
    fi
    log_info "Dry-run completed."
    exit 0
fi

# Start shared mock upstream once across all scenario invocations
cleanup_all() {
    stop_mock_upstream "${UPSTREAM_PORT}"
}
trap cleanup_all EXIT

export BENCH_KEEP_UPSTREAM=1
start_mock_upstream "${UPSTREAM_PORT}"

IFS=',' read -r -a SCENARIO_LIST <<< "${SCENARIOS}"
IFS=',' read -r -a TARGET_LIST <<< "${TARGETS}"

for scenario in "${SCENARIO_LIST[@]}"; do
    for target in "${TARGET_LIST[@]}"; do
        case "${scenario}" in
            http1)
                "${SCRIPT_DIR}/bench_http1.sh" "${target}" "${RESULTS_DIR}/http1-${target}.json"
                ;;
            h2|h2_tls)
                "${SCRIPT_DIR}/bench_h2_tls.sh" "${target}" "${RESULTS_DIR}/h2-tls-${target}.json"
                ;;
            waf|waf_mixed)
                "${SCRIPT_DIR}/bench_waf_mixed.sh" "${target}" "${RESULTS_DIR}/waf-mixed-${target}.json"
                ;;
            reload)
                "${SCRIPT_DIR}/bench_reload.sh" "${target}" "${RESULTS_DIR}/reload-${target}.json"
                ;;
            *)
                log_err "Unknown scenario: ${scenario} (expected http1, h2, waf, reload)"
                exit 1
                ;;
        esac
    done
done

python3 "${SCRIPT_DIR}/report.py" \
    --results-dir "${RESULTS_DIR}" \
    --json-out "${RESULTS_DIR}/summary.json" \
    --md-out "${RESULTS_DIR}/comparison.md"

log_info "Done! Summary JSON: ${RESULTS_DIR}/summary.json"
log_info "Done! Markdown report: ${RESULTS_DIR}/comparison.md"
