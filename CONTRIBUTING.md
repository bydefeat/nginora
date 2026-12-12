# Contributing to Nginora

Thank you for contributing to **Nginora**! Before opening a Pull Request, read the authoritative engineering invariants in [AGENTS.md](AGENTS.md) and the build/test commands in [docs/BUILD_AND_RELEASE.md](docs/BUILD_AND_RELEASE.md).

---

## 1. Core Engineering Rules (Enforced in CI)

Every contribution MUST preserve these non-negotiable guarantees:
1. **Zero `unsafe` Code**: All 11 workspace crates declare `#![forbid(unsafe_code)]`.
2. **Zero-Panic Data Plane**: No `.unwrap()`, `.expect()`, `panic!()`, or unchecked slice indexing in library code (`clippy::unwrap_used`, `clippy::expect_used`, `clippy::panic`, `clippy::indexing_slicing`).
3. **Strict Acyclic Crate Layering**: Never introduce dependencies from lower layers to higher layers (see [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md#2-crate-dependency-dag--responsibilities)).
4. **Drop-In Nginx Semantics First**: Any PR touching `.conf` parsing, routing, `proxy_pass`, headers, or directives MUST follow the 9-step Directive SOP in [AGENTS.md](AGENTS.md#6-standard-operating-procedure-adding-a-directive-or-feature) and pass both `nginora-conformance` and the `nginx:stable` differential oracle.
5. **ReDoS-Free & Lock-Free Hot Path**: Use only linear-time `regex` / `aho-corasick`, `ArcSwap::load_full()`, `LocalResponseWriter` for all `Ok(true)` local responses, and `CachePadded` bounded counters.

---

## 2. Branching & Pull Request Workflow

1. Fork or branch from `main` using descriptive names (`feat/parser-ebnf`, `fix/waf-gzip-ratio`, `docs/openapi-v1`).
2. Write tests first (unit, `insta` snapshot, `proptest`, or YAML conformance fixture under `tests/conformance/`).
3. Run the full local verification suite from [docs/BUILD_AND_RELEASE.md](docs/BUILD_AND_RELEASE.md#3-post-coding-verification-workflow-before-every-commit--pr):
   ```bash
   cargo fmt --all -- --check
   cargo clippy --workspace --all-targets -- -D warnings
   cargo nextest run --workspace
   cargo nextest run -p nginora-conformance
   NGINORA_DIFF_NGINX=1 cargo nextest run -p nginora-conformance --test differential
   cargo audit && cargo deny check
   ```
4. Use **Conventional Commits** (`feat(scope): ...`, `fix(scope): ...`, `perf(scope): ...`, `docs(scope): ...`, `test(scope): ...`).
5. Update relevant specs (`SPECS.md`, `docs/CONFIG_SYNTAX_AND_NGINX_COMPAT.md`, `docs/api/openapi-admin-v1.yaml`) and add an entry under `[Unreleased]` in [CHANGELOG.md](CHANGELOG.md).

---

## 3. Architectural Changes (ADRs)

Significant design changes (new crate, protocol change, concurrency model change, or intentional Nginx divergence) MUST include an Architecture Decision Record under `docs/adr/NNNN-short-title.md` and receive maintainer review before merging.

---

## 4. Reporting Security Issues

**Do NOT open public GitHub issues for security vulnerabilities.** Follow the private reporting process in [SECURITY.md](SECURITY.md).

---

## 5. License

By contributing to Nginora, you agree that your contributions will be licensed under the [Apache License 2.0](LICENSE).
