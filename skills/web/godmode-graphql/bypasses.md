# GraphQL Bypass Playbook — `godmode-graphql`

GraphQL-specific bypasses for introspection filters, authorization, rate limits, WAF signatures, and persisted-query allowlists. Each is tied to the control it defeats and the tell it leaves. Stack-dependent — verify against the fingerprinted engine (graphw00f). Authorized scope only.

---

## 1. Introspection-filter evasion

| Defeats | Technique |
|---|---|
| naive regex on literal `__schema` | whitespace / newline / comma / comment after `__schema`: `__schema ` `__schema\n` `__schema,` `__schema#x` |
| exact-string match | aliased: `query{ q:__schema{types{name}} }` ; `__type(name:"...")` instead of `__schema` |
| filter on JSON POST only | transport switch: `GET ?query=` or `application/x-www-form-urlencoded` POST |
| introspection fully disabled | **suggestion leakage** — near-miss field names trigger "Did you mean …?"; walk with Clairvoyance |
| both off | infer from error messages, known schemas for the engine/SaaS, `.graphql`/SDL files in JS bundles |

## 2. Authorization bypass (reach fields the top-level guard misses)

```text
nested resolver     : me { organization { members { email } } }   (relation not re-checked)
sibling alias        : a:secretField b:secretField                (per-field authz inconsistently applied)
Relay node()         : node(id:"<b64>") — global-id resolver often skips per-type authz
mutation vs query    : a field read-guarded may be writable via a mutation, or vice-versa
fragment on interface: ...on AdminUser { privilegedField }         (type-condition reaches a guarded type)
aliased __typename    : probe which union/interface members exist, then target the unguarded one
```
Confirm with a provisioned second account; prove one benign field (see `godmode-idor`).

## 3. Rate-limit bypass

```text
aliasing   : N invocations of the same field in one operation (per-request limiter never counts them)
batching   : array of N operations in one HTTP request
mix        : batched operations each containing M aliases -> N*M attempts per request
variables  : identical query text, varying variables -> defeats query-text-hash limiters
```
Pair with `godmode-race-condition` single-packet when the limit is a true counter race.

## 4. WAF / signature evasion on argument payloads

```text
variables     : move the injection out of inline literals into variables (WAF sees only $var)
aliasing      : fragment the signature across sibling aliased fields
transport     : GET / form-encoded when the WAF models only JSON POST
encoding      : unicode escapes in string literals (\u0027 for '), block-string """...""" form
split literal : string concat where the resolver reassembles
```
Combine with `godmode-waf-bypass` and `godmode-parameter-pollution`.

## 5. Persisted-queries / APQ allowlist

```text
If arbitrary queries are rejected (persisted-query allowlist / Automatic Persisted Queries):
  - look for the register/APQ endpoint (sha256Hash + query) — some servers auto-register on first send
  - replay/alter a known persisted-query hash's variables (the ALLOWED query, attacker-chosen inputs)
  - check for a non-persisted debug/admin transport that skips the allowlist
  - GET APQ: ?extensions={"persistedQuery":{"version":1,"sha256Hash":"..."}}
```

## 6. CSRF enablement

```text
state-changing op reachable via:
  GET ?query=mutation{...}          (no preflight)
  application/x-www-form-urlencoded (simple request, no preflight)
  text/plain body with JSON content (bypasses some CSRF middleware)
-> a cross-site form/img/fetch runs the mutation as the victim (see arsenal.md §8)
```

---

## Detection note (for the report)
Tells: `__schema`/`__type` queries in production; repeated near-miss field names (suggestion probing / Clairvoyance); single requests with hundreds of aliases or array-batched operations; identical query text with cycling variables (rate-limit evasion); mutations arriving via GET or form-encoded POST (CSRF); APQ registrations from untrusted clients. The finding is usually a **missing per-operation / per-field control** — name whether the gap is introspection exposure, resolver-level authz, operation-level rate limiting, or CSRF protection, and map each to the matching remediation (disable introspection+suggestions, resolver-level authz, cost/depth/batch limits, CSRF token + no GET/form-encoded for mutations).
