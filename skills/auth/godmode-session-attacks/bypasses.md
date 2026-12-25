# Session Defense Bypass Playbook — `godmode-session-attacks`

Each technique is tied to the control it defeats and the observable it leaves. Authorized testing only; use isolated test accounts.

---

## 1. Cookie Sandwich — defeat `HttpOnly` (PortSwigger 2025)

| Defeats | How |
|---|---|
| `HttpOnly` (JS can't read the cookie) | abuse legacy RFC2109 cookie parsing so a reflecting endpoint echoes the HttpOnly value between two attacker cookies |

```text
Cookie: param1="start; sessionId=secret; param2=end"
# Server (legacy mode) treats the quoted value as spanning sessionId -> reflected back to attacker.
# Prerequisites: app reflects the crafted cookie; attacker has a read channel (CORS+credentials / same-origin XSS).
# Enabler: $Version=1 cookie switches Tomcat into legacy parse; you must control cookie ORDER in the request.
# Defender fix tell: Rfc6265CookieProcessor (modern) disables this; __Host- prefix breaks the ordering trick.
```

## 2. Cookie Chaos — defeat `__Host-` / `__Secure-` prefixes (PortSwigger 2025)

```text
# Browser prefix guarantees (__Host- = no Domain, Secure, Path=/; __Secure- = Secure) can be bypassed
# via legacy/lenient cookie parsing, letting you inject a high-privilege cookie from:
- a subdomain (should be blocked by __Host-)
- an insecure http origin (should be blocked by __Secure-)
# Earlier concrete instance: leading '=' in the cookie name bypassed the prefix check (CVE-2022-40958, Firefox).
# Test: can you overwrite a __Host-SESSION / __Secure-* the app trusts, from a forbidden context?
```

## 3. Cookie tossing — overwrite the parent-domain cookie

```text
# From a weak/XSS'd sibling subdomain, set a cookie scoped to the parent:
Set-Cookie: SESSION=attacker; Domain=.target.com; Path=/
# Browser sends BOTH (host-only + domain) cookies; path/domain precedence decides which the app reads.
# Impact: session fixation, CSRF-token overwrite, and OAuth-flow hijack (Snyk 2024 -> IdP ATO;
#   GitPod fixed with the __Host- prefix, CVE-2024-21583).
# Precedence trick: more specific Path (Path=/admin) or an earlier-set cookie can win ordering.
```

## 4. SameSite bypasses

```text
# SameSite=Lax still sends the cookie on top-level GET navigations and some methods:
- use a GET-based state-change endpoint, or a top-level navigation (window.open / link / form GET)
- method override to turn a "safe" GET into a state change
# SameSite=None requires Secure; if the app sets None without Secure, some browsers drop it -> test actual behaviour.
# Sibling-subdomain requests are same-site -> a subdomain XSS can issue same-site requests.
```

## 5. Fixation precondition bypasses

```text
# App rotates on login (good) but NOT on privilege step-up -> fixate before the step-up.
# App ignores client-supplied ID in the cookie but reads it from the URL/param -> deliver via URL.
# App regenerates the ID but keeps server-side state keyed on the old ID -> old ID still authed.
```

## 6. Logout / revocation bypasses

```text
# Client-only logout: replay the old cookie -> still valid.
# JWT: no denylist -> valid until exp; refresh token not revoked -> re-mint.
# Partial revocation: access token revoked but refresh/remember-me not -> regain access.
# Logout CSRF side-channels: force-logout to drop a victim onto an attacker-fixated session.
```

## Detection note (for the report)
Tie the working bypass to the control it defeated: legacy cookie parsing (sandwich/chaos), broad `Domain` scope (tossing), `SameSite` reliance without CSRF tokens, missing rotation, or client-only logout. A single ID used from two IPs/UAs concurrently, or an authed request succeeding post-logout, is the measurable finding.
