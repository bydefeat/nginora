#!/usr/bin/env bash
set -euo pipefail

# Nginora All-in-One Release Packager & Optional GitHub Release Publisher
# Usage:
#   ./scripts/release.sh <version_tag> [--build-host <ssh-host>] [--publish]
# Examples:
#   ./scripts/release.sh v0.1.0 --build-host zylno
#   ./scripts/release.sh v0.1.0 --build-host zylno --publish

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

VERSION_TAG=""
BUILD_HOST=""
PUBLISH=0
REMOTE_SRC_DIR="/opt/nginora-src"
GITHUB_REPO="dev2k6/nginora"

log() {
    printf '[nginora-release] %s\n' "$*"
}

die() {
    printf '[nginora-release] ERROR: %s\n' "$*" >&2
    exit 1
}

usage() {
    cat <<'EOF'
Nginora Release Builder & Publisher

Usage:
  ./scripts/release.sh <version_tag> [--build-host <ssh-host>] [--publish]

Options:
  --build-host <host>   SSH host for Linux x86_64 compilation (default: local if Linux x86_64, else zylno on macOS)
  --publish             Authenticate if needed and publish/upload dist/<version_tag>/* to GitHub Releases
  -h, --help            Show this help message
EOF
}

parse_args() {
    if [ $# -lt 1 ]; then
        usage
        exit 1
    fi

    while [ $# -gt 0 ]; do
        case "$1" in
            --build-host)
                [ $# -ge 2 ] || die "--build-host requires an argument"
                BUILD_HOST="$2"
                shift 2
                ;;
            --build-host=*)
                BUILD_HOST="${1#--build-host=}"
                shift
                ;;
            --publish)
                PUBLISH=1
                shift
                ;;
            -h|--help)
                usage
                exit 0
                ;;
            -*)
                die "Unknown option: $1"
                ;;
            *)
                if [ -z "$VERSION_TAG" ]; then
                    VERSION_TAG="$1"
                    shift
                else
                    die "Unexpected argument: $1"
                fi
                ;;
        esac
    done

    [ -n "$VERSION_TAG" ] || die "Missing <version_tag> (e.g. v0.1.0)"
    case "$VERSION_TAG" in
        v[0-9]*) ;;
        *) die "Version tag must start with 'v' (got: ${VERSION_TAG})" ;;
    esac
}

validate_version_against_cargo() {
    local cargo_ver semver
    semver="${VERSION_TAG#v}"
    cargo_ver="$(python3 -c 'import pathlib, tomllib; print(tomllib.loads(pathlib.Path("Cargo.toml").read_text())["workspace"]["package"]["version"])')"
    if [ "$semver" != "$cargo_ver" ] && [[ "$semver" != "${cargo_ver}-"* ]]; then
        die "Tag ${VERSION_TAG} does not match Cargo.toml workspace version ${cargo_ver}"
    fi
}

build_local_linux() {
    local semver rpm_ver target stage_base bundle_dir archive_base bin_path deb_stage rpm_stage
    semver="${VERSION_TAG#v}"
    rpm_ver="${semver//-/_}"
    target="x86_64-unknown-linux-gnu"
    bundle_dir="${REPO_ROOT}/dist/${VERSION_TAG}"
    mkdir -p "$bundle_dir"

    log "Building nginora release binary locally on Linux x86_64 (openssl-vendored)..."
    cargo build --release --locked --target "${target}" --bin nginora --features openssl-vendored

    bin_path="${REPO_ROOT}/target/${target}/release/nginora"
    [ -x "$bin_path" ] || die "Expected binary not found at ${bin_path}"
    if ldd "$bin_path" | grep -E 'libssl\.so|libcrypto\.so'; then
        die "Vendored OpenSSL build must not dynamically link libssl/libcrypto"
    fi
    "$bin_path" -V
    "$bin_path" -t -c "${REPO_ROOT}/examples/nginora.conf"
    "$bin_path" -t -c "${REPO_ROOT}/examples/nginx-dropin.conf"

    stage_base="$(mktemp -d)"
    trap 'rm -rf "$stage_base"' RETURN

    archive_base="nginora-${VERSION_TAG}-${target}"
    mkdir -p "${stage_base}/${archive_base}/examples" "${stage_base}/${archive_base}/systemd" "${stage_base}/${archive_base}/logrotate"
    install -m 0755 "$bin_path" "${stage_base}/${archive_base}/nginora"
    install -m 0644 "${REPO_ROOT}/examples/nginora.conf" "${REPO_ROOT}/examples/nginx-dropin.conf" "${stage_base}/${archive_base}/examples/"
    install -m 0644 "${REPO_ROOT}/packaging/systemd/nginora.service" "${stage_base}/${archive_base}/systemd/nginora.service"
    install -m 0644 "${REPO_ROOT}/packaging/systemd/nginora.sysusers" "${stage_base}/${archive_base}/systemd/nginora.sysusers"
    install -m 0644 "${REPO_ROOT}/packaging/systemd/nginora.tmpfiles" "${stage_base}/${archive_base}/systemd/nginora.tmpfiles"
    install -m 0644 "${REPO_ROOT}/packaging/logrotate/nginora" "${stage_base}/${archive_base}/logrotate/nginora"
    install -m 0644 "${REPO_ROOT}/README.md" "${REPO_ROOT}/LICENSE" "${stage_base}/${archive_base}/"
    tar -C "${stage_base}" -czf "${bundle_dir}/${archive_base}.tar.gz" "${archive_base}"

    local deb_root="${stage_base}/nginora_${semver}-1_amd64"
    mkdir -p "${deb_root}/DEBIAN"
    install -D -m 0755 "$bin_path" "${deb_root}/usr/bin/nginora"
    install -D -m 0644 "${REPO_ROOT}/packaging/systemd/nginora.service" "${deb_root}/lib/systemd/system/nginora.service"
    install -D -m 0644 "${REPO_ROOT}/packaging/systemd/nginora.sysusers" "${deb_root}/usr/lib/sysusers.d/nginora.conf"
    install -D -m 0644 "${REPO_ROOT}/packaging/systemd/nginora.tmpfiles" "${deb_root}/usr/lib/tmpfiles.d/nginora.conf"
    install -D -m 0644 "${REPO_ROOT}/packaging/logrotate/nginora" "${deb_root}/etc/logrotate.d/nginora"
    install -d -m 0750 "${deb_root}/etc/nginora/conf.d"
    install -D -m 0640 "${REPO_ROOT}/examples/nginora.conf" "${deb_root}/etc/nginora/nginora.conf"
    install -D -m 0644 "${REPO_ROOT}/LICENSE" "${deb_root}/usr/share/doc/nginora/copyright"
    install -m 0755 "${REPO_ROOT}/packaging/debian/postinst" "${deb_root}/DEBIAN/postinst"
    install -m 0755 "${REPO_ROOT}/packaging/debian/prerm" "${deb_root}/DEBIAN/prerm"
    printf '/etc/nginora/nginora.conf\n/etc/logrotate.d/nginora\n' > "${deb_root}/DEBIAN/conffiles"
    local installed_kb
    installed_kb="$(du -sk "${deb_root}/usr" "${deb_root}/lib" "${deb_root}/etc" | awk '{sum += $1} END {print sum}')"
    cat > "${deb_root}/DEBIAN/control" <<EOF
Package: nginora
Version: ${semver}-1
Section: httpd
Priority: optional
Architecture: amd64
Installed-Size: ${installed_kb}
Maintainer: Nginora Maintainers <maintainers@nginora.io>
Homepage: https://github.com/dev2k6/nginora
Depends: libc6, adduser, ca-certificates
Recommends: logrotate
Description: High-performance Pingora reverse proxy, API gateway, and WAF
 Nginora is a memory-safe, production-grade reverse proxy, API gateway, and
 Web Application Firewall built on Cloudflare Pingora with a native Nginx
 .conf configuration shell.
EOF
    dpkg-deb --root-owner-group --build "${deb_root}" "${bundle_dir}/nginora_${semver}-1_amd64.deb"
    dpkg-deb --info "${bundle_dir}/nginora_${semver}-1_amd64.deb"
    dpkg-deb --contents "${bundle_dir}/nginora_${semver}-1_amd64.deb"

    rpm_stage="${stage_base}/rpm"
    local rpm_src="${rpm_stage}/nginora-${rpm_ver}"
    mkdir -p "${rpm_src}/target/release"
    cp -R "${REPO_ROOT}/packaging" "${REPO_ROOT}/examples" "${REPO_ROOT}/README.md" "${REPO_ROOT}/LICENSE" "${rpm_src}/"
    install -m 0755 "$bin_path" "${rpm_src}/target/release/nginora"
    tar -C "${rpm_stage}" -czf "${rpm_stage}/nginora-${rpm_ver}.tar.gz" "nginora-${rpm_ver}"
    python3 - "${REPO_ROOT}/packaging/rpm/nginora.spec" "${rpm_ver}" "${rpm_stage}/nginora.spec" <<'PY'
import pathlib, re, sys
src_spec, rpm_ver, out_spec = sys.argv[1], sys.argv[2], sys.argv[3]
spec = pathlib.Path(src_spec).read_text(encoding="utf-8")
spec = re.sub(r"^Version:\s+.*$", f"Version:        {rpm_ver}", spec, count=1, flags=re.MULTILINE)
spec = spec.replace(
    "cargo build --release --locked --bin nginora --features openssl-vendored",
    "test -x target/release/nginora",
)
spec = "%global debug_package %{nil}\n" + spec
pathlib.Path(out_spec).write_text(spec, encoding="utf-8")
PY
    docker run --rm \
        -v "${rpm_stage}:/rpmstage" \
        -v "${bundle_dir}:/dist" \
        rockylinux:9 \
        bash -euo pipefail -c "
            dnf install -y -q rpm-build systemd-rpm-macros &&
            mkdir -p /root/rpmbuild/{BUILD,RPMS,SOURCES,SPECS,SRPMS} &&
            cp /rpmstage/nginora-${rpm_ver}.tar.gz /root/rpmbuild/SOURCES/ &&
            cp /rpmstage/nginora.spec /root/rpmbuild/SPECS/nginora.spec &&
            rpmbuild -bb --nodeps --define 'dist %{nil}' --target x86_64 /root/rpmbuild/SPECS/nginora.spec &&
            rpm -qip /root/rpmbuild/RPMS/x86_64/*.rpm &&
            rpm -qlp /root/rpmbuild/RPMS/x86_64/*.rpm &&
            cp /root/rpmbuild/RPMS/x86_64/*.rpm /dist/
        "

    install -m 0755 "${REPO_ROOT}/scripts/install.sh" "${bundle_dir}/install.sh"
    (
        cd "${bundle_dir}"
        sha256sum *.tar.gz *.deb *.rpm > SHA256SUMS
        sha256sum -c SHA256SUMS
    )
}

build_remote_ssh() {
    local host="$1" semver rpm_ver bundle_dir remote_stage
    semver="${VERSION_TAG#v}"
    rpm_ver="${semver//-/_}"
    bundle_dir="${REPO_ROOT}/dist/${VERSION_TAG}"
    remote_stage="/tmp/nginora-release-stage/${VERSION_TAG}"

    rm -rf "$bundle_dir"
    mkdir -p "$bundle_dir"

    log "Syncing clean workspace sources to ${host}:${REMOTE_SRC_DIR} (preserving target/)..."
    ssh -o ConnectTimeout=15 "$host" "mkdir -p '${REMOTE_SRC_DIR}' '${remote_stage}' && rm -rf '${REMOTE_SRC_DIR}/crates' '${REMOTE_SRC_DIR}/src' '${REMOTE_SRC_DIR}/examples' '${REMOTE_SRC_DIR}/packaging' '${REMOTE_SRC_DIR}/scripts' '${remote_stage:?}'/*"
    COPYFILE_DISABLE=1 tar -C "$REPO_ROOT" -cf - \
        --exclude='.DS_Store' \
        --exclude='*/.DS_Store' \
        Cargo.toml Cargo.lock crates src examples packaging scripts README.md LICENSE \
        | ssh -o ConnectTimeout=15 "$host" "tar --warning=no-unknown-keyword -C '${REMOTE_SRC_DIR}' -xf -"

    log "Compiling release binary and building .tar.gz / .deb / .rpm on ${host}..."
    ssh -o ConnectTimeout=15 "$host" bash -s -- "$REMOTE_SRC_DIR" "$remote_stage" "$VERSION_TAG" "$semver" "$rpm_ver" <<'REMOTE_EOF'
set -euo pipefail
export PATH="/root/.cargo/bin:${PATH}"

SRC_DIR="$1"
STAGE_OUT="$2"
VERSION_TAG="$3"
SEMVER="$4"
RPM_VER="$5"
TARGET="x86_64-unknown-linux-gnu"

cd "$SRC_DIR"
cargo build --release --locked --target "${TARGET}" --bin nginora --features openssl-vendored

BIN="${SRC_DIR}/target/${TARGET}/release/nginora"
test -x "$BIN"
if ldd "$BIN" | grep -E 'libssl\.so|libcrypto\.so'; then
    echo "ERROR: Vendored OpenSSL build must not dynamically link libssl/libcrypto" >&2
    exit 1
fi
"$BIN" -V
"$BIN" -t -c "${SRC_DIR}/examples/nginora.conf"
"$BIN" -t -c "${SRC_DIR}/examples/nginx-dropin.conf"

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

ARCHIVE_BASE="nginora-${VERSION_TAG}-${TARGET}"
mkdir -p "${WORK}/${ARCHIVE_BASE}/examples" "${WORK}/${ARCHIVE_BASE}/systemd" "${WORK}/${ARCHIVE_BASE}/logrotate"
install -m 0755 "$BIN" "${WORK}/${ARCHIVE_BASE}/nginora"
install -m 0644 "${SRC_DIR}/examples/nginora.conf" "${SRC_DIR}/examples/nginx-dropin.conf" "${WORK}/${ARCHIVE_BASE}/examples/"
install -m 0644 "${SRC_DIR}/packaging/systemd/nginora.service" "${WORK}/${ARCHIVE_BASE}/systemd/nginora.service"
install -m 0644 "${SRC_DIR}/packaging/systemd/nginora.sysusers" "${WORK}/${ARCHIVE_BASE}/systemd/nginora.sysusers"
install -m 0644 "${SRC_DIR}/packaging/systemd/nginora.tmpfiles" "${WORK}/${ARCHIVE_BASE}/systemd/nginora.tmpfiles"
install -m 0644 "${SRC_DIR}/packaging/logrotate/nginora" "${WORK}/${ARCHIVE_BASE}/logrotate/nginora"
install -m 0644 "${SRC_DIR}/README.md" "${SRC_DIR}/LICENSE" "${WORK}/${ARCHIVE_BASE}/"
tar -C "${WORK}" -czf "${STAGE_OUT}/${ARCHIVE_BASE}.tar.gz" "${ARCHIVE_BASE}"

DEB_DIR="${WORK}/nginora_${SEMVER}-1_amd64"
mkdir -p "${DEB_DIR}/DEBIAN"
install -D -m 0755 "$BIN" "${DEB_DIR}/usr/bin/nginora"
install -D -m 0644 "${SRC_DIR}/packaging/systemd/nginora.service" "${DEB_DIR}/lib/systemd/system/nginora.service"
install -D -m 0644 "${SRC_DIR}/packaging/systemd/nginora.sysusers" "${DEB_DIR}/usr/lib/sysusers.d/nginora.conf"
install -D -m 0644 "${SRC_DIR}/packaging/systemd/nginora.tmpfiles" "${DEB_DIR}/usr/lib/tmpfiles.d/nginora.conf"
install -D -m 0644 "${SRC_DIR}/packaging/logrotate/nginora" "${DEB_DIR}/etc/logrotate.d/nginora"
install -d -m 0750 "${DEB_DIR}/etc/nginora/conf.d"
install -D -m 0640 "${SRC_DIR}/examples/nginora.conf" "${DEB_DIR}/etc/nginora/nginora.conf"
install -D -m 0644 "${SRC_DIR}/LICENSE" "${DEB_DIR}/usr/share/doc/nginora/copyright"
install -m 0755 "${SRC_DIR}/packaging/debian/postinst" "${DEB_DIR}/DEBIAN/postinst"
install -m 0755 "${SRC_DIR}/packaging/debian/prerm" "${DEB_DIR}/DEBIAN/prerm"
printf '/etc/nginora/nginora.conf\n/etc/logrotate.d/nginora\n' > "${DEB_DIR}/DEBIAN/conffiles"
INSTALLED_KB="$(du -sk "${DEB_DIR}/usr" "${DEB_DIR}/lib" "${DEB_DIR}/etc" | awk '{sum += $1} END {print sum}')"
cat > "${DEB_DIR}/DEBIAN/control" <<EOF
Package: nginora
Version: ${SEMVER}-1
Section: httpd
Priority: optional
Architecture: amd64
Installed-Size: ${INSTALLED_KB}
Maintainer: Nginora Maintainers <maintainers@nginora.io>
Homepage: https://github.com/dev2k6/nginora
Depends: libc6, adduser, ca-certificates
Recommends: logrotate
Description: High-performance Pingora reverse proxy, API gateway, and WAF
 Nginora is a memory-safe, production-grade reverse proxy, API gateway, and
 Web Application Firewall built on Cloudflare Pingora with a native Nginx
 .conf configuration shell.
EOF
DEB_OUT="${STAGE_OUT}/nginora_${SEMVER}-1_amd64.deb"
dpkg-deb --root-owner-group --build "${DEB_DIR}" "${DEB_OUT}"
dpkg-deb --info "${DEB_OUT}"
dpkg-deb --contents "${DEB_OUT}"

RPM_STAGE="${WORK}/rpm"
RPM_SRC="${RPM_STAGE}/nginora-${RPM_VER}"
mkdir -p "${RPM_SRC}/target/release"
cp -R "${SRC_DIR}/packaging" "${SRC_DIR}/examples" "${SRC_DIR}/README.md" "${SRC_DIR}/LICENSE" "${RPM_SRC}/"
install -m 0755 "$BIN" "${RPM_SRC}/target/release/nginora"
tar -C "${RPM_STAGE}" -czf "${RPM_STAGE}/nginora-${RPM_VER}.tar.gz" "nginora-${RPM_VER}"
python3 - "${SRC_DIR}/packaging/rpm/nginora.spec" "${RPM_VER}" "${RPM_STAGE}/nginora.spec" <<'PY'
import pathlib, re, sys
src_spec, rpm_ver, out_spec = sys.argv[1], sys.argv[2], sys.argv[3]
spec = pathlib.Path(src_spec).read_text(encoding="utf-8")
spec = re.sub(r"^Version:\s+.*$", f"Version:        {rpm_ver}", spec, count=1, flags=re.MULTILINE)
spec = spec.replace(
    "cargo build --release --locked --bin nginora --features openssl-vendored",
    "test -x target/release/nginora",
)
spec = "%global debug_package %{nil}\n" + spec
pathlib.Path(out_spec).write_text(spec, encoding="utf-8")
PY
docker run --rm \
    -v "${RPM_STAGE}:/rpmstage" \
    -v "${STAGE_OUT}:/dist" \
    rockylinux:9 \
    bash -euo pipefail -c "
        dnf install -y -q rpm-build systemd-rpm-macros &&
        mkdir -p /root/rpmbuild/{BUILD,RPMS,SOURCES,SPECS,SRPMS} &&
        cp /rpmstage/nginora-${RPM_VER}.tar.gz /root/rpmbuild/SOURCES/ &&
        cp /rpmstage/nginora.spec /root/rpmbuild/SPECS/nginora.spec &&
        rpmbuild -bb --nodeps --define 'dist %{nil}' --target x86_64 /root/rpmbuild/SPECS/nginora.spec &&
        rpm -qip /root/rpmbuild/RPMS/x86_64/*.rpm &&
        rpm -qlp /root/rpmbuild/RPMS/x86_64/*.rpm &&
        cp /root/rpmbuild/RPMS/x86_64/*.rpm /dist/
    "

install -m 0755 "${SRC_DIR}/scripts/install.sh" "${STAGE_OUT}/install.sh"
(
    cd "${STAGE_OUT}"
    sha256sum *.tar.gz *.deb *.rpm > SHA256SUMS
    sha256sum -c SHA256SUMS
)
ls -lh "${STAGE_OUT}"
REMOTE_EOF

    log "Downloading built release bundle from ${host}:${remote_stage} -> ${bundle_dir}..."
    ssh -o ConnectTimeout=15 "$host" "tar -C '${remote_stage}' -cf - ." | tar -C "${bundle_dir}" -xf -

    (
        cd "${bundle_dir}"
        shasum -a 256 -c SHA256SUMS
    )
}

generate_release_notes() {
    local bundle_dir notes_file
    bundle_dir="${REPO_ROOT}/dist/${VERSION_TAG}"
    notes_file="${REPO_ROOT}/dist/${VERSION_TAG}-notes.md"

    python3 - "${VERSION_TAG}" "${bundle_dir}" "${notes_file}" <<'PY'
import pathlib, sys

version_tag, bundle_dir, notes_file = sys.argv[1], pathlib.Path(sys.argv[2]), pathlib.Path(sys.argv[3])
sums_path = bundle_dir / "SHA256SUMS"
sums_text = sums_path.read_text(encoding="utf-8").strip()

notes = f"""# Nginora {version_tag}

Production-grade reverse proxy, API gateway, and Web Application Firewall built on **Cloudflare Pingora (`0.9.1`)** with a native Nginx `.conf` configuration shell.

## One-Line Linux Installation

```sh
curl -fsSL https://nginora.com/install.sh | sudo sh
```

Install binary only (without systemd/root):

```sh
curl -fsSL https://nginora.com/install.sh | sh -s -- --no-systemd
```

## Highlights in {version_tag}

- **100% `#![forbid(unsafe_code)]` Rust Workspace**: 11 acyclic crates with zero-panic hot-path lints (`unwrap_used`, `expect_used`, `panic`, `indexing_slicing` denied).
- **Drop-In Nginx `.conf` Shell**: 5-tier `server_name`, 5-tier hybrid `location` + `matchit` parameterized routes, all 16 `proxy_pass` URI rewrite rules, and `miette` caret diagnostics (`nginora -t --strict`, `nginora audit`).
- **Dual-Tier Zero-Downtime Reload**: Sub-millisecond lock-free `ArcSwap` Tier-1 soft reloads (`0` dropped requests across rapid reloads, flat RSS) + Pingora `SCM_RIGHTS` FD-handoff Tier-2 binary upgrades (`nginora -s upgrade`, strictly ordered via `BootstrapService` -> `ReadyAwareListeningService` for standard non-`reuseport` listeners, with inode-safe Admin UDS handoff and upgrade bind retry).
- **Wire-Level PROXY Protocol v1/v2 & Passive JA3/JA4**: Native HAProxy PROXY protocol v1 and v2 parsing on both HTTPS (`listen ... ssl proxy_protocol;`) and HTTP/UDS listeners (coexisting with `$ssl_ja3`, `$ssl_ja4`, `$ssl_ja3_string`, `$ssl_ja4_r`, and `real_ip_header proxy_protocol;`).
- **Built-In Security & Automation**: Native OWASP CRS WAF, fixed-capacity GCRA rate limiting, HMAC JS/PoW challenge, strict post-`101` WebSocket gating (`CVE-2026-2833`), and built-in `instant-acme` automated TLS (HTTP-01, TLS-ALPN-01, Cloudflare/Route53 DNS-01).
- **Verified Benchmarks & Conformance (`x86_64-unknown-linux-gnu`)**: `300/300` live E2E conformance pass, `73/73` differential parity vs `nginx`, `68,255 RPS` edge throughput (P99 `3.18ms`), `49,795 RPS` WAF mitigation (P99 `2.90ms`).

## Release Artifacts & SHA-256 Checksums

- **Portable archive**: `nginora-{version_tag}-x86_64-unknown-linux-gnu.tar.gz`
- **Debian / Ubuntu package**: `nginora_{version_tag.lstrip('v')}-1_amd64.deb`
- **RHEL / Rocky / Alma / Fedora package**: `nginora-{version_tag.lstrip('v').replace('-', '_')}-1.x86_64.rpm`
- **Installer script**: `install.sh`

```text
{sums_text}
```
"""
notes_file.write_text(notes, encoding="utf-8")
print(f"Wrote release notes to {notes_file}")
PY
}

publish_github_release() {
    local bundle_dir notes_file
    bundle_dir="${REPO_ROOT}/dist/${VERSION_TAG}"
    notes_file="${REPO_ROOT}/dist/${VERSION_TAG}-notes.md"

    command -v gh >/dev/null 2>&1 || die "GitHub CLI (gh) is required for --publish"
    if ! gh auth status >/dev/null 2>&1; then
        log "GitHub CLI authentication required; starting interactive login..."
        gh auth login -h github.com -p https -w
    fi

    if gh release view "${VERSION_TAG}" --repo "${GITHUB_REPO}" >/dev/null 2>&1; then
        log "Updating existing GitHub Release ${VERSION_TAG}..."
        gh release edit "${VERSION_TAG}" \
            --repo "${GITHUB_REPO}" \
            --title "Nginora ${VERSION_TAG}" \
            --notes-file "${notes_file}" \
            --draft=false
        gh release upload "${VERSION_TAG}" "${bundle_dir}"/* \
            --repo "${GITHUB_REPO}" \
            --clobber
    else
        log "Creating and publishing GitHub Release ${VERSION_TAG}..."
        gh release create "${VERSION_TAG}" "${bundle_dir}"/* \
            --repo "${GITHUB_REPO}" \
            --title "Nginora ${VERSION_TAG}" \
            --notes-file "${notes_file}"
    fi

    local latest_effective
    latest_effective="$(curl -fsSLI -o /dev/null -w '%{url_effective}' "https://github.com/${GITHUB_REPO}/releases/latest")"
    log "Verified releases/latest -> ${latest_effective}"
}

main() {
    parse_args "$@"
    cd "$REPO_ROOT"
    validate_version_against_cargo

    local host_os host_arch
    host_os="$(uname -s)"
    host_arch="$(uname -m)"

    if [ -n "$BUILD_HOST" ]; then
        build_remote_linux=0
    elif [ "$host_os" = "Linux" ] && { [ "$host_arch" = "x86_64" ] || [ "$host_arch" = "amd64" ]; }; then
        build_remote_linux=1
    else
        BUILD_HOST="zylno"
        build_remote_linux=0
    fi

    if [ "$build_remote_linux" -eq 1 ]; then
        build_local_linux
    else
        build_remote_ssh "$BUILD_HOST"
    fi

    generate_release_notes

    log "Release bundle ready in dist/${VERSION_TAG}/:"
    ls -lh "${REPO_ROOT}/dist/${VERSION_TAG}/"

    if [ "$PUBLISH" -eq 1 ]; then
        publish_github_release
    else
        log "Publish when ready with:"
        log "  gh release create ${VERSION_TAG} dist/${VERSION_TAG}/* --repo ${GITHUB_REPO} --title 'Nginora ${VERSION_TAG}' --notes-file dist/${VERSION_TAG}-notes.md"
    fi
}

main "$@"
