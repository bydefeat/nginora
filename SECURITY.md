# Security Policy

Nginora takes edge-proxy and WAF security seriously. For the full STRIDE threat model, protocol smuggling defenses (`CVE-2025-4366`, `CVE-2026-2833`), ReDoS/SSRF mitigations, and `#![forbid(unsafe_code)]` engineering policy, see [docs/SECURITY.md](docs/SECURITY.md).

---

## Supported Versions

| Version | Supported | Security Backports |
| :--- | :---: | :--- |
| `v1.N` (current minor) | Yes | Active bugfix & security releases |
| `v1.(N-1)` (previous minor) | Yes | Critical & High security backports |
| `< v1.(N-1)` / pre-1.0 snapshots | No | Upgrade to latest supported minor release |

---

## Reporting a Vulnerability

**Please do NOT report security vulnerabilities via public GitHub Issues or Pull Requests.**

1. Open a private report through **GitHub Security Advisories** (`Security → Advisories → Report a vulnerability`) in the Nginora repository.
2. Include:
   - Affected Nginora version (`nginora -V`), OS/architecture, and enabled Cargo features.
   - Minimal `.conf` snippet and reproducible HTTP/TLS/Admin API request payload.
   - Impact assessment (e.g., request smuggling, WAF bypass, DoS, auth bypass, secret leak).

---

## Response & Patch SLAs

Aligned with [docs/SECURITY.md](docs/SECURITY.md#5-vulnerability-disclosure--patch-sla) and [docs/BUILD_AND_RELEASE.md](docs/BUILD_AND_RELEASE.md#83-emergency-security-hotfix-lifecycle--72h-critical-cve-sla):

| Severity | Initial Acknowledgement | Target Patch Release |
| :--- | :---: | :---: |
| **Critical** (RCE, HTTP request smuggling, auth bypass, crash-on-packet) | `< 24 hours` | `< 72 hours` |
| **High** (WAF bypass, DoS / resource exhaustion, TLS downgrade) | `< 48 hours` | `< 7 days` |
| **Medium / Low** | `< 5 business days` | Next minor patch release |

Every confirmed security fix ships with a regression test in `tests/e2e/` or `tests/conformance/`, signed release artifacts (`cosign`), and a coordinated CVE advisory.
