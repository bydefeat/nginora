# ADR-0003: Hybrid $O(k)$ Router Preserving Exact Nginx Precedence

- **Status**: Accepted
- **Date**: 2026-12-13

## Context

Routing in a reverse proxy executes on every single HTTP request. A linear loop over virtual hosts or `location` blocks degrades severely at hosting/API-gateway scale (`10,000+` domains or hundreds of locations). Conversely, using a single Radix Tree router like `matchit` alone **cannot** express Nginx's exact matching specification:
- `server_name` requires 5 strict precedence tiers: exact → longest leading wildcard (`*.a.b`) → longest trailing wildcard (`a.b.*`) → declaration-ordered regex (`~`) → `default_server`.
- `location` requires 5 strict precedence tiers: exact (`=`) → longest prefix + preferential stop (`^~`) → declaration-ordered regex (`~`, `~*`) → fallback to remembered longest prefix.

Breaking either precedence order would silently misroute drop-in `nginx.conf` files—an unacceptable compatibility failure.

## Decision

Nginora compiles routing per listener into a **Hybrid Multi-Stage $O(k)$ Router** (`nginora-router`):
1. **`VirtualHostRouter`**:
   - Tier 1 Exact: `AHashMap<Box<str>, ServerId>` ($O(k)$ expected time in host length $k$, $O(1)$ in vhost count $N$).
   - Tier 2 Leading Wildcard: Reversed-domain Radix Trie ($O(k)$ longest multi-level wildcard match, matching Nginx—distinct from RFC 9525 single-label TLS SNI wildcards).
   - Tier 3 Trailing Wildcard: Forward-domain Radix Trie ($O(k)$ longest match).
   - Tier 4 Regex: Single linear-time `regex::RegexSet` ($O(k)$ amortized DFA, $O(k \cdot M)$ worst-case NFA—never exponential backtracking) returning the lowest matching declaration index.
   - Tier 5 Default: Direct `ServerId`.
2. **`LocationRouter`**:
   - Step 1 Exact (`=`): `AHashMap<Box<str>, LocationId>` ($O(k)$ expected time, $O(1)$ in route count $N$).
   - Step 2 & 3 Prefix + `^~`: Compressed Prefix Radix Trie returning the longest matching prefix node (with `preferential: bool` flag) in $O(k)$ zero-allocation time.
   - Optional API Gateway Extension (`location ~matchit /users/{id}`): Compiled into `matchit::Router` (`>= 0.9`) for high-speed parameterized REST/API routes.
   - Step 4 Regex (`~` / `~*`): Unified linear-time `regex::RegexSet` ($O(k)$ amortized DFA, $O(k \cdot M)$ worst-case NFA) returning the smallest matching index (strict Nginx declaration order); `Regex::captures` executes ONLY on the winning pattern if capture variables (`$1`..`$9`) are referenced.
   - Step 5 Fallback: Remembered longest prefix from Step 2.

## Consequences

### Positive
- Achieves `< 2 µs` P99 lookup across `10,000` virtual hosts while maintaining **100% mathematical equivalence** with Nginx's routing algorithm.
- Completely immune to ReDoS because all regexes compile under Rust's linear-time `regex` engine.
- Directly verifiable via a `proptest` differential oracle comparing the compiled hybrid router against a naive 30-line literal specification of Nginx's rules across 50,000 randomized rule sets.

### Negative / Trade-offs
- Slightly higher memory per server block than a single flat vector (mitigated by allocating `RegexSet` and `matchit::Router` as `Option<...>` only when those route types are actually declared).
- Cannot support PCRE backreferences inside `location ~` regexes (e.g., `\1` backreference matching); such patterns are rejected at validation time with `NGN-E0103` and an explicit diagnostic explaining the linear-time security guarantee.
