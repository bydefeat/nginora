#!/usr/bin/env bash
# =============================================================================
# Generate self-signed ECDSA P-256 TLS certificate for HTTP/2 & TLS benchmarks.
# =============================================================================

set -euo pipefail

OUT_DIR="${1:-/tmp/nginora-bench/certs}"
mkdir -p "${OUT_DIR}"

CERT_FILE="${OUT_DIR}/server.crt"
KEY_FILE="${OUT_DIR}/server.key"

if [[ -f "${CERT_FILE}" && -f "${KEY_FILE}" && "${FORCE_REGEN_CERTS:-0}" != "1" ]]; then
    exit 0
fi

if ! command -v openssl >/dev/null 2>&1; then
    echo "[gen_certs] ERROR: openssl is required to generate benchmark TLS certs" >&2
    exit 1
fi

TMP_CNF="${OUT_DIR}/openssl-bench.cnf"
cat >"${TMP_CNF}" <<'EOF'
[req]
distinguished_name = req_distinguished_name
x509_extensions = v3_req
prompt = no

[req_distinguished_name]
CN = localhost

[v3_req]
keyUsage = critical, digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth
subjectAltName = @alt_names

[alt_names]
DNS.1 = localhost
IP.1 = 127.0.0.1
EOF

openssl ecparam -name prime256v1 -genkey -noout -out "${KEY_FILE}" 2>/dev/null
openssl req -new -x509 \
    -key "${KEY_FILE}" \
    -out "${CERT_FILE}" \
    -days 30 \
    -config "${TMP_CNF}" \
    -extensions v3_req 2>/dev/null

chmod 600 "${KEY_FILE}"
rm -f "${TMP_CNF}"
echo "[gen_certs] Generated ${CERT_FILE} and ${KEY_FILE}" >&2
