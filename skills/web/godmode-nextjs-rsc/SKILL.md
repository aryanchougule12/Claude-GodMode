---
name: godmode-nextjs-rsc
description: "Next.js and React Server Components (RSC) testing for authorized web work: fingerprint Next.js, App vs Pages Router and patch level (x-powered-by, _next/static build IDs, __NEXT_DATA__, self.__next_f, RSC: 1 / text/x-component, _buildManifest.js), enumerate Server Actions (Next-Action IDs) and source maps, then check framework CVEs: CVE-2025-29927 x-middleware-subrequest auth bypass, React2Shell CVE-2025-55182 RSC RCE (safe side-channel check only), the Dec 2025 RSC DoS and source-exposure follow-ups, CVE-2025-57822 and CVE-2024-34351 SSRF, CVE-2026-64645 rewrites SSRF, Pages Router cache poisoning. Load when a target serves /_next/ assets or RSC payloads. Do not use for generic React SPA client-side bugs (use godmode-xss) or for writing RCE exploit chains."
version: "1.0.0"
last_verified: "2026-12-31"
category: web
surface: "Web application / Next.js and React Server Components"
severity: critical
difficulty: advanced
triggers:
  - "next.js"
  - "nextjs"
  - "react server components"
  - "rsc"
  - "react2shell"
  - "cve-2025-55182"
  - "cve-2025-29927"
  - "x-middleware-subrequest"
  - "server actions"
  - "next-action header"
  - "_next/static"
  - "middleware bypass next.js"
tags:
  - web
  - nextjs
  - react
  - framework
  - authorization-bypass
  - deserialization
  - ssrf
  - cache-poisoning
  - fingerprinting
mitre:
  - T1190
  - T1592.002
cwe:
  - CWE-285
  - CWE-502
  - CWE-918
  - CWE-200
  - CWE-1395
owasp:
  - "A01:2021"
  - "A01:2025"
  - "A06:2021"
  - "A03:2025"
  - "A08:2021"
  - "A08:2025"
  - "A10:2021"
  - "WSTG-INFO-08"
  - "WSTG-ATHZ-02"
capec:
  - CAPEC-115
  - CAPEC-586
  - CAPEC-664
  - CAPEC-141
tools:
  - burp-suite
  - nuclei
  - react2shell-scanner
  - fix-react2shell-next
prerequisites:
  - godmode-rules-of-engagement
related:
  - godmode-web-cache-poisoning
  - godmode-deserialization
  - godmode-ssrf
  - godmode-access-control
  - godmode-open-redirect
  - godmode-websocket-security
  - godmode-cspt
  - godmode-xss
  - godmode-csrf
  - godmode-fast-checking
authorization: required
sources:
  - title: "GitHub Advisory GHSA-f82v-jwr5-mffw — Authorization Bypass in Next.js Middleware (CVE-2025-29927)"
    url: "https://github.com/vercel/next.js/security/advisories/GHSA-f82v-jwr5-mffw"
    date: "2025-03-21"
    kind: advisory
  - title: "Vercel changelog — Vercel Firewall proactively protects against vulnerability with middleware"
    url: "https://vercel.com/changelog/vercel-firewall-proactively-protects-against-vulnerability-with-middleware"
    date: "2025-03-22"
    kind: advisory
  - title: "Rachid Allam (zhero) and Yasser Allam — Next.js and the corrupt middleware"
    url: "https://zhero-web-sec.github.io/research-and-things/nextjs-and-the-corrupt-middleware"
    date: "2025-03-18"
    kind: research
  - title: "Zscaler ThreatLabz — CVE-2025-29927: Next.js middleware authorization bypass flaw"
    url: "https://zscaler.com/blogs/security-research/cve-2025-29927-next-js-middleware-authorization-bypass-flaw"
    date: "2025-03-27"
    kind: blog
  - title: "Vercel changelog — Summary of CVE-2025-55182 (React2Shell)"
    url: "https://vercel.com/changelog/summary-of-CVE-2025-55182"
    date: "2025-12-03"
    kind: advisory
  - title: "React blog — Critical security vulnerability in React Server Components (CVE-2025-55182)"
    url: "https://react.dev/blog/2025/12/03/critical-security-vulnerability-in-react-server-components"
    date: "2025-12-03"
    kind: advisory
  - title: "GitHub Advisory GHSA-9qr9-h5gf-34mp — Next.js RCE in React flight protocol"
    url: "https://github.com/vercel/next.js/security/advisories/GHSA-9qr9-h5gf-34mp"
    date: "2025-12-03"
    kind: advisory
  - title: "CVE.org — CVE-2025-55182 (React Server Components pre-auth RCE)"
    url: "https://www.cve.org/CVERecord?id=CVE-2025-55182"
    date: "2025-12-03"
    kind: cve
  - title: "Searchlight Cyber (Adam Kues) — High fidelity detection mechanism for RSC/Next.js RCE"
    url: "https://www.slcyber.io/research/high-fidelity-detection-mechanism-for-rsc-next-js-rce-cve-2025-55182-cve-2025-66478"
    date: "2025-12-04"
    kind: research
  - title: "assetnote/react2shell-scanner (README: --safe-check, --waf-bypass)"
    url: "https://github.com/assetnote/react2shell-scanner"
    date: "2025-12"
    kind: tool
  - title: "Next.js blog — Security update December 11, 2025 (CVE-2025-55183, CVE-2025-55184, CVE-2025-67779)"
    url: "https://nextjs.org/blog/security-update-2025-12-11"
    date: "2025-12-11"
    kind: advisory
  - title: "React blog — Denial of service and source code exposure in React Server Components"
    url: "https://react.dev/blog/2025/12/11/denial-of-service-and-source-code-exposure-in-react-server-components"
    date: "2025-12-11"
    kind: advisory
  - title: "CVE.org — CVE-2026-23864 (React Server Components DoS, fixed 19.0.4 / 19.1.5 / 19.2.4)"
    url: "https://www.cve.org/CVERecord?id=CVE-2026-23864"
    date: "2026-01-26"
    kind: cve
  - title: "Vercel changelog — CVE-2025-57822 (middleware NextResponse.next() SSRF)"
    url: "https://vercel.com/changelog/cve-2025-57822"
    date: "2025-08-29"
    kind: advisory
  - title: "GitHub Advisory GHSA-fr5h-rqp8-mj6g — Next.js Server-Side Request Forgery in Server Actions (CVE-2024-34351)"
    url: "https://github.com/vercel/next.js/security/advisories/GHSA-fr5h-rqp8-mj6g"
    date: "2024-05-09"
    kind: advisory
  - title: "GitHub Advisory GHSA-p9j2-gv94-2wf4 — Next.js SSRF in rewrites via attacker-controlled destination hostname (CVE-2026-64645)"
    url: "https://github.com/vercel/next.js/security/advisories/GHSA-p9j2-gv94-2wf4"
    date: "2026-07-27"
    kind: advisory
  - title: "Rachid Allam (zhero) — Next.js, cache, and chains: the stale elixir (CVE-2024-46982)"
    url: "https://zhero-web-sec.github.io/research-and-things/nextjs-cache-and-chains-the-stale-elixir"
    date: "2025-01-21"
    kind: research
  - title: "GitHub Advisory GHSA-gp8f-8m3g-qvj9 — Cache Poisoning in Next.js (CVE-2024-46982)"
    url: "https://github.com/vercel/next.js/security/advisories/GHSA-gp8f-8m3g-qvj9"
    date: "2024-09-17"
    kind: advisory
  - title: "GitHub Advisory GHSA-qpjv-v59x-3qc4 — Next.js race condition to cache poisoning (CVE-2025-32421)"
    url: "https://github.com/vercel/next.js/security/advisories/GHSA-qpjv-v59x-3qc4"
    date: "2025-05-14"
    kind: advisory
  - title: "GitHub Advisory GHSA-jcc7-9wpm-mj36 — Next.js null origin bypasses dev HMR WebSocket CSRF checks (CVE-2026-27977)"
    url: "https://github.com/vercel/next.js/security/advisories/GHSA-jcc7-9wpm-mj36"
    date: "2026-03-17"
    kind: advisory
  - title: "Next.js docs — How to think about data security in Next.js (Server Actions, allowedOrigins, encryption key)"
    url: "https://nextjs.org/docs/app/guides/data-security"
    date: "2026-11-11"
    kind: docs
  - title: "ProjectDiscovery nuclei-templates — CVE-2025-29927, CVE-2025-55182, CVE-2025-57822, CVE-2024-34351"
    url: "https://github.com/projectdiscovery/nuclei-templates/tree/main/http/cves/2025"
    date: "2025-12"
    kind: tool
  - title: "PortSwigger — Top 10 web hacking techniques of 2025"
    url: "https://portswigger.net/research/top-10-web-hacking-techniques-of-2025"
    date: "2026-02-05"
    kind: research
---

# Next.js and React Server Components

Next.js is now one of the most common front ends on bug bounty scopes, and its server side is reached through framework plumbing that most testers never look at: middleware that runs before routing, Server Actions that are plain POST endpoints keyed by an ID, the RSC "flight" protocol that deserializes request bodies, and an internal cache that decides what a CDN stores. The 2025 CVEs (a one-header middleware bypass with CVSS 9.1 and a CVSS 10.0 pre-auth RCE in the flight protocol) made patch-level checks the highest-yield first step on any Next.js target. This skill fingerprints the stack and version, maps the server-side entry points, and checks each framework CVE with a non-destructive probe.

> **Authorization:** Only test targets in a written, authorized scope (signed engagement, bug-bounty policy, your own lab). For React2Shell, use the side-channel crash check, never a code-execution PoC, unless the rules of engagement explicitly allow command execution. Do not run the DoS CVEs against production. See `godmode-rules-of-engagement`.

## Quick Workflow

1. **Fingerprint:** confirm Next.js, App Router vs Pages Router, self-hosted vs Vercel, and narrow the version (see Reconnaissance).
2. **Map entry points:** middleware-protected paths, Server Action IDs, route handlers (`/api/*`, `route.ts`), rewrites and redirects, `/_next/data/<buildId>/` JSON, image optimizer, source maps.
3. **Patch-level triage:** compare the version window with the CVE table; pick probes only for CVEs whose preconditions match (router type, hosting, feature in use).
4. **Probe safely:** one-header middleware check, React2Shell side-channel check, Host/Origin checks on Server Actions, cache checks with a cache-buster.
5. **Escalate by logic, not by exploit:** Server Actions without per-action auth, IDOR in action arguments, data over-exposure in RSC payloads and `__NEXT_DATA__`.
6. **Prove and report:** status-code diff or error-marker evidence, exact version, fixed version from the advisory.

---

## Reconnaissance & Surface Mapping

### Is it Next.js, and which router?

| Signal | Meaning |
|---|---|
| `X-Powered-By: Next.js` response header | Next.js (default on; removed when `poweredByHeader: false`) |
| `/_next/static/...` asset paths | Next.js build output; the path segment after `static/` on `_buildManifest.js` is the build ID |
| `<script id="__NEXT_DATA__" type="application/json">` | **Pages Router**; JSON holds `buildId`, `page`, `query`, `props.pageProps` |
| `self.__next_f.push(` in HTML | **App Router** (RSC flight data streamed inline) |
| Request with `RSC: 1` returns `Content-Type: text/x-component` and `Vary` listing `RSC`, `Next-Router-State-Tree` | App Router RSC endpoint |
| `x-nextjs-cache: HIT/MISS/STALE`, `x-nextjs-prerender`, `x-nextjs-stale-time` | Next.js cache layer in play (ISR/prerender) |
| `x-vercel-id`, `x-vercel-cache`, `server: Vercel` | Hosted on Vercel (several CVEs below do not apply there) |
| `x-middleware-rewrite` / redirect to locale (`/en`) on `/` | Middleware likely present (confirm by behaviour, header names vary by version) |

```bash
# Headers + router markers in one pass
curl -sk -D- https://target/ -o page.html | grep -iE 'x-powered-by|x-nextjs|x-vercel|vary|server'
grep -oE '__NEXT_DATA__|self\.__next_f\.push|/_next/static/[^/"]+/_buildManifest\.js' page.html | sort -u

# RSC response check (App Router)
curl -sk -H 'RSC: 1' -D- -o /dev/null https://target/ | grep -iE 'content-type|vary'

# Pages Router route list from the build manifest (also exposes hidden/admin page names)
BID=$(grep -oE '/_next/static/[^/"]+/_buildManifest\.js' page.html | head -1 | cut -d/ -f4)
curl -sk "https://target/_next/static/$BID/_buildManifest.js" | grep -oE '"/[^"]*"' | sort -u
```

### Version narrowing

- In a browser console on the target, `window.next.version` returns the client runtime version when the bundle exposes it.
- Otherwise bracket the version by features: App Router implies 13.4+; `self.__next_f` RSC streaming; Turbopack chunk names (`/_next/static/chunks/turbopack-*`) imply newer builds; `proxy.ts` replaces `middleware.ts` in Next.js 16 (source-code reviews).
- React version for RSC checks: `react-server-dom-*` is bundled into Next.js, so the **Next.js version decides React2Shell exposure** on Next.js apps; for other RSC frameworks (React Router RSC, Waku, Parcel/Vite RSC plugins), check the `react-server-dom-*` package version in source or lockfiles.

### Server Actions and source maps

- Use the app with Burp proxying: Server Action calls are `POST` requests carrying a `Next-Action: <hex id>` header, usually with `Next-Router-State-Tree`, and an RSC response.
- Grep client chunks for action references: `createServerReference` calls carry the action ID. Next.js removes unused actions at build time and regenerates IDs between builds (Next.js data-security docs), so IDs are per build; collect them from the current build.
- Source maps: request `<chunk>.js.map` for chunks under `/_next/static/chunks/`. If served (`productionBrowserSourceMaps: true`), they reveal original source, action names and API paths. Feed them to `godmode-info-disclosure` style review.

Full fingerprint and enumeration commands: [arsenal](arsenal.md).

---

## Detection & Triage

| Check | Precondition | Safe probe | Positive signal |
|---|---|---|---|
| CVE-2025-29927 middleware bypass | Self-hosted, Next.js 11.1.4 to < 12.3.5 / 13.x < 13.5.9 / 14.x < 14.2.25 / 15.x < 15.2.3, auth done in middleware | Same GET to a protected path with and without `x-middleware-subrequest` | 401/302 without header, 200 with it |
| React2Shell CVE-2025-55182 | App Router on Next.js 14.3.0-canary.77+, 15.x < patched, 16.0.x < 16.0.7; or other RSC framework on React 19.0.0, 19.1.0, 19.1.1, 19.2.0 | Searchlight side-channel crash request | `500`, `text/x-component`, body contains `E{"digest"` |
| CVE-2025-57822 middleware SSRF | Self-hosted, < 14.2.32 / < 15.4.7, middleware passes request headers into `NextResponse.next()` | Code review or OAST host in a forwarded header (e.g. `Location`) | Callback from the app host |
| CVE-2024-34351 Server Actions SSRF | Self-hosted, 13.4.0 to < 14.1.1, a Server Action that redirects to a relative path | Server Action request with `Host`/`Origin` set to an OAST host | Server fetches from your host |
| CVE-2026-64645 rewrites SSRF | 12.0.0 to 15.5.20 or 16.0.0 to 16.2.10, rewrite/redirect destination host built from request input | Point the controlled host part at an OAST domain | Proxied response or callback; redirect variant is an open redirect |
| CVE-2024-46982 cache poisoning | 13.5.1 to 14.2.9, Pages Router, non-dynamic SSR route, not on Vercel | Cache-busted request with `x-now-route-matches` (see `godmode-web-cache-poisoning`) | JSON `pageProps` served from the HTML URL |

### CVE-2025-29927 — header values by version

The researchers' write-up gives the value as the middleware's module path:

```text
x-middleware-subrequest: pages/_middleware          # before 12.2 (also nested pages/<dir>/_middleware)
x-middleware-subrequest: middleware                 # 12.2+ without /src
x-middleware-subrequest: src/middleware             # 12.2+ with /src
x-middleware-subrequest: middleware:middleware:middleware:middleware:middleware     # recent 13.x-15.x (recursion depth check, 5)
x-middleware-subrequest: src/middleware:src/middleware:src/middleware:src/middleware:src/middleware
```

```bash
P=/admin   # a path middleware protects
curl -sk -o /dev/null -w '%{http_code} no-header\n' https://target$P
for v in middleware src/middleware pages/_middleware \
  middleware:middleware:middleware:middleware:middleware \
  src/middleware:src/middleware:src/middleware:src/middleware:src/middleware; do
  curl -sk -o /dev/null -w "%{http_code} $v\n" -H "x-middleware-subrequest: $v" https://target$P
done
```

Secondary effects from the same bug (from the write-up): middleware that sets the CSP or security headers is skipped, and a skipped locale rewrite can make a CDN cache a 404 at `/` (cache-poisoning DoS). Report those as impact only when observed, and use a cache-buster.

### React2Shell — side-channel check, not RCE

Searchlight Cyber's detection sends a Server Action style multipart request whose flight payload references a property of a missing chunk. Vulnerable RSC versions throw and return a 500 RSC error; patched versions ignore the reference. No attacker code runs.

```bash
# Preferred: Assetnote's scanner in safe mode (its default mode is an RCE PoC; do not use it without ROE approval)
python3 scanner.py -u https://target --safe-check
python3 scanner.py -l hosts.txt -t 10 -o results.json --safe-check
```

The raw request is in [arsenal](arsenal.md). Interpret it carefully:

- `500` + `text/x-component` + `E{"digest"` = likely vulnerable.
- No 500 = patched, not an RSC app, the action path is wrong, or a WAF blocked it. Per the write-up, a negative is not conclusive behind a WAF, and the probe can also flag hosts outside the advisory version range, so confirm the version before reporting.
- The nuclei template `CVE-2025-55182` executes an arithmetic shell command on the target to prove RCE. Treat it as a code-execution PoC and run it only when the ROE permits that.

---

## Exploitation

Keep framework CVEs to proof-of-presence; the real bounty value is usually in application logic that the framework exposes.

### Server Actions are public endpoints

Next.js documents that every exported action is reachable by a direct POST, and that a page-level auth check does not protect actions defined on that page. Test each captured action:

1. Replay the `Next-Action` request without cookies, then with a low-privilege session (vertical access control).
2. Change object IDs in the action arguments (IDOR; `godmode-idor`).
3. Inspect the RSC response for fields the UI never shows (over-returned records).
4. CSRF: actions compare `Origin` with `Host`/`X-Forwarded-Host`. A proxy that rewrites `Host`, or a broad `serverActions.allowedOrigins` wildcard, can reopen CSRF (`godmode-csrf`).

### Middleware-only authorization

Even on patched versions, middleware is a routing layer. Look for matcher gaps: paths missing from `config.matcher`, trailing-slash, case, `/_next/data/<buildId>/<page>.json` routes and locale prefixes that reach the page without passing the matcher, and route handlers that never re-check the session. See `godmode-access-control`.

### Data exposure in RSC payloads and `__NEXT_DATA__`

Server Components passing whole database rows to client components leak every field in the flight data. Request pages with `RSC: 1` and read `__NEXT_DATA__.props.pageProps` for tokens, emails, internal IDs and feature flags.

### SSRF paths

- Rewrites/redirects with a host taken from params (`CVE-2026-64645`) and middleware header reflection (`CVE-2025-57822`): use an OAST domain, see `godmode-ssrf`.
- Server Actions Host-header SSRF (`CVE-2024-34351`) on old self-hosted builds.
- Image optimizer (`/_next/image?url=`): only hosts in `images.remotePatterns`/`domains` should be fetched; a wildcard pattern is an SSRF and cost-abuse finding.

### Cache chains

Pages Router internal cache poisoning (`CVE-2024-46982`, later `CVE-2025-32421` race variant) can turn `pageProps` JSON into the cached HTML response and, if a reflected prop is attacker-controlled, into stored XSS. The probes and cache-buster discipline live in `godmode-web-cache-poisoning`.

---

## Current Techniques & Recent CVEs

All entries checked against the CVE record (cvelistV5) and the vendor advisory on 2026-12-31.

| Date | CVE | Applies to | Fixed in | Notes |
|---|---|---|---|---|
| 2025-03-21 | **CVE-2025-29927** middleware auth bypass (CVSS 9.1) | Next.js 11.1.4+ to < 12.3.5, 13.x < 13.5.9, 14.x < 14.2.25, 15.x < 15.2.3; self-hosted | 12.3.5, 13.5.9, 14.2.25, 15.2.3 | Vercel-hosted apps protected; workaround strips `x-middleware-subrequest` at the edge — GHSA-f82v-jwr5-mffw |
| 2025-12-03 | **CVE-2025-55182** React2Shell, pre-auth RCE via flight deserialization (CVSS 10.0) | `react-server-dom-webpack/-turbopack/-parcel` 19.0.0, 19.1.0, 19.1.1, 19.2.0; Next.js 14.3.0-canary.77+, 15.x, 16.0.x (App Router) | React 19.0.1, 19.1.2, 19.2.1; Next.js 15.0.5, 15.1.9, 15.2.6, 15.3.6, 15.4.8, 15.5.7, 16.0.7, 15.6.0-canary.58, 16.1.0-canary.12 | 14.3 canary users downgrade to 14.x stable or 14.3.0-canary.76. The Next.js twin ID **CVE-2025-66478 is now REJECTED** in the CVE list (duplicate); cite CVE-2025-55182 |
| 2025-12-11 | **CVE-2025-55184** DoS (High) and **CVE-2025-55183** Server Function source exposure (Medium) | Same RSC packages through 19.2.1; Next.js App Router 13.3+ (DoS), 15.x/16.x (both) | Superseded by the entries below | Found while reviewing the React2Shell patch; no RCE |
| 2025-12-11 | **CVE-2025-67779** incomplete DoS fix | RSC 19.0.2, 19.1.3, 19.2.2 | Next.js 14.2.35, 15.0.7, 15.1.11, 15.2.8, 15.3.8, 15.4.10, 15.5.9, 16.0.10, 15.6.0-canary.60, 16.1.0-canary.19 | `npx fix-react2shell-next` bumps to these versions |
| 2026-01-26 | **CVE-2026-23864** further RSC DoS cases | RSC 19.0.0 to < 19.0.4, 19.1.0 to < 19.1.5, 19.2.0 to < 19.2.4 | React 19.0.4, 19.1.5, 19.2.4 | React blog marks 19.0.3, 19.1.4, 19.2.3 as incomplete |
| 2025-08-29 | **CVE-2025-57822** middleware SSRF (CVSS 6.5) | < 14.2.32, < 15.4.7; self-hosted, `NextResponse.next()` fed request headers | 14.2.32, 15.4.7 | Correct usage: `NextResponse.next({ request })` |
| 2024-05-09 | **CVE-2024-34351** Server Actions SSRF via `Host` (CVSS 7.5) | 13.4.0 to < 14.1.1; self-hosted, action redirects to a relative path | 14.1.1 | GHSA-fr5h-rqp8-mj6g |
| 2026-07-27 | **CVE-2026-64645** rewrites SSRF / redirects open redirect | 12.0.0 to 15.5.20, 16.0.0 to 16.2.10 | 15.5.21, 16.2.11 | Only when the destination hostname is built from request input; see `godmode-open-redirect` |
| 2024-09-17 | **CVE-2024-46982** Pages Router cache poisoning | 13.5.1 to 14.2.9, non-dynamic SSR routes | 13.5.7, 14.2.10 | Zhero's "stale elixir"; `__nextDataReq` part not covered by the CVE per the author |
| 2025-05-14 | **CVE-2025-32421** race condition to cache poisoning | < 14.2.24, 15.0.0 to < 15.1.6, Pages Router | 14.2.24, 15.1.6 | Fix strips `x-now-route-matches` |
| 2025-07-03 | **CVE-2025-49826** 204 response cached (DoS) | 15.0.4-canary.51 to < 15.1.8 | 15.1.8 | Do not reproduce on production |
| 2026-03-17 | **CVE-2026-27977** dev HMR WebSocket accepts `Origin: null` | `next dev` 16.0.1 to < 16.1.7 | 16.1.7 | Only matters when a dev server is exposed; see `godmode-websocket-security` |
| 2026-02-05 | Zhero's Next.js cache chains ranked #7 in PortSwigger's Top 10 of 2025 | Pages Router caching | — | Framework cache bugs keep recurring; re-test after each upgrade |

Availability-only CVEs (CVE-2024-56332 Server Actions hang, CVE-2024-47831 image optimizer CPU) are version findings to report from fingerprinting, not things to trigger.

---

## WAF / Filter / Defense Bypass

- **Edge header stripping (29927):** many CDNs and WAF vendors added rules to drop `x-middleware-subrequest`. Test from the origin IP only when it is in scope and documented (`godmode-edge-misconfiguration`), and remember case variants are normalized by HTTP parsers, so they rarely help.
- **React2Shell WAF rules:** vendors shipped body-inspection rules after December 2025. The Assetnote scanner's `--waf-bypass` pads the body with junk data so it exceeds inspection limits. Use it only with the `--safe-check` probe, and treat a WAF block as a finding about defence-in-depth, not proof of patching (Vercel itself says its WAF rules are not a substitute for upgrading).
- **Matcher gaps:** a middleware matcher that does not cover `/_next/data/`, locale-prefixed or trailing-slash forms is the most common "bypass" on patched builds.

---

## Proving Impact (Safe PoC)

- **29927:** two requests side by side: protected path without the header (401/307) and with it (200), plus a screenshot of non-sensitive content proving the page rendered. Do not browse further into admin functions.
- **React2Shell:** the side-channel response (status, content type, `E{"digest"` marker) plus the fingerprinted Next.js/React version and the matching advisory row. That is sufficient for programs that accept version-plus-detection evidence; ask the program before any code-execution proof.
- **Server Action auth/IDOR:** the replayed `Next-Action` request from an unauthorised or other-tenant session and the returned data, redacted, using test accounts you own.
- **SSRF:** OAST DNS/HTTP interaction with a unique subdomain and timestamps; never pivot to metadata endpoints without explicit permission.
- **Cache issues:** a unique cache-buster query on every poisoning attempt, so no real user receives a poisoned page.

---

## Detection / Defender View

- **WAF/edge logs:** any external request carrying `x-middleware-subrequest` is suspicious; legitimate values are generated inside the Next.js process. Alert on it and drop it at the edge.
- **React2Shell:** spikes of `POST` requests with `Next-Action` headers that do not match the build's action IDs, multipart bodies containing flight references (`"$1:`, `$@`, `$B`) and `__proto__` or `constructor` strings, and 500 responses with `text/x-component`. On the host, the Node.js server spawning `sh`, `curl` or `wget` is the high-confidence signal (EDR process lineage).
- **Server Actions abuse:** action calls without a session cookie, action calls from origins outside `allowedOrigins`, high request rates to one action ID.
- **Cache poisoning:** requests carrying `x-now-route-matches`, `__nextDataReq` or `x-nextjs-data` from the internet; HTML routes suddenly served as JSON (`x-nextjs-cache: HIT` on unexpected paths).
- **Inventory:** SCA for `next` and `react-server-dom-*` versions in lockfiles and container images; the version tables above are the alert thresholds.

---

## Remediation

- **Upgrade** to the fixed versions in the table (or later in the same line); for RSC, React 19.0.4, 19.1.5 or 19.2.4 and Next.js 14.2.35, 15.0.7, 15.1.11, 15.2.8, 15.3.8, 15.4.10, 15.5.9, 16.0.10 or later cover the December 2025 RSC set. `npx fix-react2shell-next` performs the version bumps for Next.js projects.
- **Strip `x-middleware-subrequest`** (and other internal `x-middleware-*`, `x-now-*`, `x-nextjs-*` request headers) at the reverse proxy or CDN for self-hosted deployments.
- **Do not rely on middleware (or `proxy.ts`) alone for authorization.** Re-check session and ownership in every Server Action, route handler and data-access function, as the Next.js data-security guide prescribes.
- **Server Actions:** validate arguments, return minimal DTOs, keep `serverActions.allowedOrigins` narrow, and pin `NEXT_SERVER_ACTIONS_ENCRYPTION_KEY` only with key management and rotation.
- **Middleware:** pass request headers through the `request` option (`NextResponse.next({ request })`, as Vercel's CVE-2025-57822 notice recommends) and never copy client headers into response headers.
- **Rewrites/redirects:** never build destination hostnames from request input; use fixed hosts.
- **Production hygiene:** `poweredByHeader: false`, no `productionBrowserSourceMaps`, never expose `next dev`, restrict `images.remotePatterns` to exact hosts.

```js
// next.config.js — minimal hardening
module.exports = {
  poweredByHeader: false,
  productionBrowserSourceMaps: false,
  images: { remotePatterns: [{ protocol: 'https', hostname: 'cdn.example.com' }] },
  experimental: { serverActions: { allowedOrigins: ['app.example.com'] } },
};
```

---

## Engagement Cheatsheet

```bash
# 1. fingerprint
curl -sk -D- https://target/ -o p.html | grep -iE 'x-powered-by|x-nextjs|vercel'
grep -oE '__NEXT_DATA__|self\.__next_f\.push' p.html | sort -u
curl -sk -H 'RSC: 1' -D- -o /dev/null https://target/ | grep -i content-type
# 2. version-driven CVE triage (table above), then:
nuclei -u https://target -id CVE-2025-29927,CVE-2025-57822,CVE-2024-34351   # review templates first
python3 scanner.py -u https://target --safe-check                            # React2Shell, no code execution
# 3. 29927 manual diff
curl -sk -o /dev/null -w '%{http_code}\n' https://target/admin
curl -sk -o /dev/null -w '%{http_code}\n' -H 'x-middleware-subrequest: middleware:middleware:middleware:middleware:middleware' https://target/admin
# 4. Server Actions: capture Next-Action requests in Burp, replay unauthenticated and cross-tenant
# 5. cache bugs -> godmode-web-cache-poisoning (always with a cache-buster)
```

---

## Pitfalls & OPSEC

- Vercel-hosted apps are not affected by 29927, 57822, 34351 or the Pages Router cache CVEs; check `x-vercel-*` before spending time.
- A 200 with the middleware header can be a soft-404 or a public page; compare body length and content, not only the status.
- `CVE-2025-66478` is rejected; reports citing it alone may be bounced. Cite CVE-2025-55182 and GHSA-9qr9-h5gf-34mp.
- React2Shell scanners' default modes and public PoCs execute commands. Using one without ROE approval turns a valid finding into an incident.
- The December 2025 DoS CVEs hang the Node.js process; never "confirm" them on a live target.
- Action IDs change between builds; a replay that fails after a deploy is not a fix.
- Cache probes without a unique buster can poison the page for real users.

---

## Key References

- MITRE ATT&CK T1190, T1592.002; CWE-285, CWE-502, CWE-918, CWE-200, CWE-1395; OWASP A01/A06/A08/A10:2021, A01/A03/A08:2025; WSTG-INFO-08, WSTG-ATHZ-02; CAPEC-115, CAPEC-586, CAPEC-664, CAPEC-141.
- GHSA-f82v-jwr5-mffw (CVE-2025-29927) — https://github.com/vercel/next.js/security/advisories/GHSA-f82v-jwr5-mffw
- Vercel — middleware vulnerability changelog (2025-03-22) — https://vercel.com/changelog/vercel-firewall-proactively-protects-against-vulnerability-with-middleware
- Allam and Allam — Next.js and the corrupt middleware (2025-03) — https://zhero-web-sec.github.io/research-and-things/nextjs-and-the-corrupt-middleware
- Zscaler ThreatLabz — CVE-2025-29927 analysis (2025-03-27) — https://zscaler.com/blogs/security-research/cve-2025-29927-next-js-middleware-authorization-bypass-flaw
- Vercel — Summary of CVE-2025-55182 (2025-12-03) — https://vercel.com/changelog/summary-of-CVE-2025-55182
- React — Critical vulnerability in RSC (2025-12-03) — https://react.dev/blog/2025/12/03/critical-security-vulnerability-in-react-server-components
- GHSA-9qr9-h5gf-34mp — https://github.com/vercel/next.js/security/advisories/GHSA-9qr9-h5gf-34mp ; CVE-2025-55182 — https://www.cve.org/CVERecord?id=CVE-2025-55182
- Searchlight Cyber — High fidelity detection for RSC/Next.js RCE (2025-12-04) — https://www.slcyber.io/research/high-fidelity-detection-mechanism-for-rsc-next-js-rce-cve-2025-55182-cve-2025-66478
- assetnote/react2shell-scanner — https://github.com/assetnote/react2shell-scanner
- Next.js security update 2025-12-11 — https://nextjs.org/blog/security-update-2025-12-11
- React — DoS and source code exposure in RSC (2025-12-11) — https://react.dev/blog/2025/12/11/denial-of-service-and-source-code-exposure-in-react-server-components ; CVE-2026-23864 — https://www.cve.org/CVERecord?id=CVE-2026-23864
- Vercel — CVE-2025-57822 (2025-08-29) — https://vercel.com/changelog/cve-2025-57822
- GHSA-fr5h-rqp8-mj6g (CVE-2024-34351) — https://github.com/vercel/next.js/security/advisories/GHSA-fr5h-rqp8-mj6g
- GHSA-p9j2-gv94-2wf4 (CVE-2026-64645) — https://github.com/vercel/next.js/security/advisories/GHSA-p9j2-gv94-2wf4
- Zhero — Next.js, cache, and chains: the stale elixir (2025-01-21) — https://zhero-web-sec.github.io/research-and-things/nextjs-cache-and-chains-the-stale-elixir
- GHSA-gp8f-8m3g-qvj9 (CVE-2024-46982) — https://github.com/vercel/next.js/security/advisories/GHSA-gp8f-8m3g-qvj9 ; GHSA-qpjv-v59x-3qc4 (CVE-2025-32421) — https://github.com/vercel/next.js/security/advisories/GHSA-qpjv-v59x-3qc4
- GHSA-jcc7-9wpm-mj36 (CVE-2026-27977) — https://github.com/vercel/next.js/security/advisories/GHSA-jcc7-9wpm-mj36
- Next.js docs — Data security — https://nextjs.org/docs/app/guides/data-security
- ProjectDiscovery nuclei-templates — https://github.com/projectdiscovery/nuclei-templates/tree/main/http/cves/2025
- PortSwigger — Top 10 web hacking techniques of 2025 (2026-02-05) — https://portswigger.net/research/top-10-web-hacking-techniques-of-2025
- Companion file: [arsenal](arsenal.md) (fingerprint commands, action enumeration, raw safe-check request)
