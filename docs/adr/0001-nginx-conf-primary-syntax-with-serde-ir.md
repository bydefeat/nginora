# ADR-0001: Native Nginx `.conf` Primary Syntax Compiled to a Typed `serde` IR

- **Status**: Accepted
- **Date**: 2026-12-13

## Context

When building a standalone reverse proxy on Cloudflare Pingora, two primary configuration strategies exist:
1. **TOML / YAML / HCL** via `serde` (fastest initial implementation; used by Pingap and Traefik).
2. **Native Nginx `.conf` block syntax** (`http {}`, `server {}`, `location {}`, `upstream {}`, `include`, `;`) parsed by a custom Rust lexer/parser.

Nginora's core product goal is to act as a **drop-in Nginx upgrade** ("Pingora Core + Nginx Configuration Shell") so teams with years of Nginx configs, Ansible/Terraform templates, and muscle memory can migrate immediately without rewriting thousands of lines of routing logic—while still offering a clean JSON API for dynamic management and dashboards.

## Decision

Nginora adopts a **two-stage representation**:
1. **Primary User-Facing Format**: Native Nginx `.conf` syntax parsed by a hand-written, zero-copy Rust Lexer and Recursive-Descent Parser (`nginora-ast`) preserving exact file/byte/line/column `SourceSpan` metadata for `miette` diagnostics.
2. **Canonical Intermediate Representation (IR)**: `nginora-ast` lowers into a strongly-typed `serde`-serializable `NginoraConfig` struct (`nginora-config`). All validation, linting, `ConfigDiff` classification, `nginora dump --format json|yaml|conf`, and the `nginora-admin` REST/JSON API operate strictly on this typed IR.
3. **First-Class Nginora Extensions**: New capabilities (`admin_api {}`, `acme {}`, `waf {}`, `health_check`, `dns_resolver`, `add_header ... inherit;`, `proxy_http_version 2;`) follow native `.conf` block/directive grammar so configs stay unified.

## Consequences

### Positive
- True drop-in compatibility with existing Nginx `.conf` files and `nginx -t` / `-T` workflows.
- Zero `serde` boilerplate sacrificed for internal APIs, Admin JSON endpoints, diffing, or config serialization.
- Hand-written recursive-descent parser gives dramatically better error recovery and caret diagnostics (`miette`) than parser generators or generic TOML errors, and is trivial to fuzz (`cargo-fuzz`) and property-test (`proptest`).
- Completely avoids requiring an external `nginora convert` step that drifts out of sync with operators' GitOps repos.

### Negative / Trade-offs
- Higher upfront Phase 0 engineering investment (~1,500–2,500 LoC in `nginora-ast` + `nginora-config`) compared to `toml::from_str`.
- Must handle subtle Nginx lexical edge cases (e.g., inline regex `{n,m}` quantifiers without whitespace, `#` inside URLs, `$var` inside single quotes), mitigated via strict EBNF grammar and continuous fuzzing in [TESTING_STRATEGY.md](../TESTING_STRATEGY.md).
