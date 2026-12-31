---
name: godmode-xs-leaks
description: "Cross-site leaks (XS-Leaks) for authorized web testing: infer a victim's cross-origin state from an attacker page via browser side channels. Covers the oracle model (state-dependent response, cross-site trigger, observable), frame counting via window.length, history.length and navigation detection, error-event and CSP-violation oracles, cache probing and what HTTP cache partitioning still leaves, timing and connection-pool attacks (the 2025 redirect-host leak), the 2025 ETag length leak, ID-attribute focus leaks, postMessage broadcasts and scroll-to-text. Maps each leak to the defence that kills it (SameSite, COOP, CORP, Fetch Metadata, framing protection) and when a leak is worth reporting. Tools: XSinator, xsleaks.dev, Burp. Load for WSTG-CLNT-16 or XS-Search on search and account pages. Do not use for XSS, CORS or CSRF bugs; use godmode-xss, godmode-cors or godmode-csrf."
version: "1.0.0"
last_verified: "2026-12-31"
category: web
surface: "Web application / Browser side channels"
severity: medium
difficulty: expert
triggers:
  - "xs-leaks"
  - "xs leak"
  - "cross-site leak"
  - "xs-search"
  - "frame counting"
  - "history.length oracle"
  - "cache probing"
  - "connection pool leak"
  - "etag length leak"
  - "cross-site search timing"
  - "WSTG-CLNT-16"
tags:
  - web
  - client-side
  - side-channel
  - privacy
  - browser
cwe:
  - CWE-203
  - CWE-208
  - CWE-200
owasp:
  - "A01:2021"
  - "A01:2025"
  - "WSTG-CLNT-16"
capec:
  - CAPEC-462
tools:
  - xsinator
  - burp-suite
  - chromium
  - firefox
prerequisites:
  - godmode-rules-of-engagement
related:
  - godmode-csrf
  - godmode-cors
  - godmode-clickjacking
  - godmode-xss
  - godmode-dom-vulns
  - godmode-web-cache-poisoning
authorization: required
sources:
  - title: "XS-Leaks Wiki (xsleaks.dev)"
    url: "https://xsleaks.dev/"
    kind: docs
  - title: "XS-Leaks Wiki: Frame Counting"
    url: "https://xsleaks.dev/docs/attacks/frame-counting/"
    kind: docs
  - title: "XS-Leaks Wiki: Navigations"
    url: "https://xsleaks.dev/docs/attacks/navigations/"
    kind: docs
  - title: "XS-Leaks Wiki: Error Events"
    url: "https://xsleaks.dev/docs/attacks/error-events/"
    kind: docs
  - title: "XS-Leaks Wiki: Cache Probing"
    url: "https://xsleaks.dev/docs/attacks/cache-probing/"
    kind: docs
  - title: "XS-Leaks Wiki: Connection Pool"
    url: "https://xsleaks.dev/docs/attacks/timing-attacks/connection-pool/"
    kind: docs
  - title: "XS-Leaks Wiki: ID Attribute"
    url: "https://xsleaks.dev/docs/attacks/id-attribute/"
    kind: docs
  - title: "XS-Leaks Wiki: Scroll to Text Fragment"
    url: "https://xsleaks.dev/docs/attacks/experiments/scroll-to-text-fragment/"
    kind: docs
  - title: "XS-Leaks Wiki: Resource Isolation Policy"
    url: "https://xsleaks.dev/docs/defenses/isolation-policies/resource-isolation/"
    kind: docs
  - title: "XS-Leaks Wiki: SameSite Cookies"
    url: "https://xsleaks.dev/docs/defenses/opt-in/same-site-cookies/"
    kind: docs
  - title: "XS-Leaks Wiki: Partitioned HTTP Cache"
    url: "https://xsleaks.dev/docs/defenses/secure-defaults/partitioned-cache/"
    date: "2021-09"
    kind: docs
  - title: "Takeshi Kaneko (Ark) - Cross-Site ETag Length Leak"
    url: "https://blog.arkark.dev/2025/12/26/etag-length-leak"
    date: "2025-12-26"
    kind: research
  - title: "Salvatore Abello - XSS-Leak: Leaking Cross-Origin Redirects"
    url: "https://blog.babelo.xyz/posts/cross-site-subdomain-leak/"
    date: "2025-09-18"
    kind: research
  - title: "PortSwigger Research - Top 10 web hacking techniques of 2025"
    url: "https://portswigger.net/research/top-10-web-hacking-techniques-of-2025"
    date: "2026-02-05"
    kind: research
  - title: "XSinator - XS-Leak browser test suite (Knittel, Mainka, Niemietz, Noss, Schwenk; CCS 2021)"
    url: "https://xsinator.com/"
    date: "2021"
    kind: tool
  - title: "Ruhr University Bochum - XSinator.com: From a Formal Model to the Automatic Evaluation of Cross-Site Leaks in Web Browsers"
    url: "https://casa.rub.de/forschung/publikationen/detail/xsinatorcom-from-a-formal-model-to-the-automatic-evaluation-of-cross-site-leaks-in-web-browsers"
    date: "2021"
    kind: research
  - title: "Chrome for Developers - Gaining security and privacy by partitioning the cache"
    url: "https://developer.chrome.com/blog/http-cache-partitioning"
    date: "2020-10-06"
    kind: docs
  - title: "Mozilla Security Blog - Firefox 85 cracks down on supercookies"
    url: "https://blog.mozilla.org/security/2021/01/26/supercookie-protections/"
    date: "2021-01-26"
    kind: docs
  - title: "Chromium - SameSite Updates"
    url: "https://chromium.org/updates/same-site"
    date: "2020-08"
    kind: docs
  - title: "OWASP WSTG (latest) - Cross-Site Leaks (WSTG-CLNT-16)"
    url: "https://wstg.owasp.org/latest/15-Client-side/16-Cross_Site_Leaks"
    kind: standard
---

# XS-Leaks (Cross-Site Leaks)

An XS-Leak lets an attacker page learn one bit (or a few bits) about a victim's state on another site without reading the response. The browser sends the victim's cookies with a cross-site request; the response body stays opaque, but its side effects (frame count, status-driven events, cache state, timing, navigation, history entries, socket usage) are observable. Repeat the bit query and you get XS-Search: leaking a search result, an email address, a CSRF token prefix or "is this user an admin". The work is finding a state-dependent endpoint and an observable that survives the target's defences and the current browser's mitigations.

> **Authorization:** Only test within a written, authorized scope (signed engagement, bug-bounty policy, your own lab, or a CTF). Run every oracle against your own test accounts; never probe real users' state. See `godmode-rules-of-engagement`.

## Quick Workflow

1. **Find state-dependent endpoints.** Search, filter, inbox, "does this exist" lookups, profile and settings pages whose response differs by logged-in user (status, length, frame count, redirect target, headers).
2. **Check how the victim's cookies travel cross-site.** `SameSite=None` reaches subresources and iframes; `Lax` (explicit or Chromium's default) only reaches top-level GET navigations, so you need `window.open` or a top-level navigation.
3. **Check the defences:** COOP, CORP, `X-Frame-Options`/`frame-ancestors`, Fetch Metadata enforcement, `Vary`, `Cache-Control`. The table in [Defence matrix](#defence-matrix) tells you which oracles remain.
4. **Pick an oracle** whose defence is missing, build a PoC page, and calibrate it against your two test accounts (state A vs state B) until the signal is reliable.
5. **Escalate the bit** into data (character-by-character XS-Search) or a privacy impact (user de-anonymisation, account enumeration of the visiting user).
6. **Report with impact**, not with "a leak exists" (see [When it is worth reporting](#when-it-is-worth-reporting)).

---

## Reconnaissance & Surface Mapping

```bash
# Headers that decide which oracles survive (run per interesting endpoint, logged in)
curl -s -o /dev/null -D - -b "session=TEST_A" 'https://target.example/search?q=a' \
  | grep -iE 'set-cookie|cross-origin-(opener|resource|embedder)-policy|x-frame-options|content-security-policy|vary|cache-control|etag|content-disposition'

# Cookie SameSite attributes: missing attribute = Lax-by-default in Chromium
curl -s -D - 'https://target.example/login' -o /dev/null | grep -i set-cookie
```

Map for each candidate endpoint:

| Question | Why it matters |
|---|---|
| Does state change the status code (200 vs 404/403)? | Error-event oracle |
| Does state change the number of iframes? | Frame counting via `window.length` |
| Does state cause a redirect (and to which host)? | Navigation, CSP-violation and connection-pool oracles |
| Does state change response size or headers (ETag, Content-Disposition)? | ETag length, download detection |
| Does state change focusable element IDs? | ID-attribute oracle |
| Does the page send `postMessage` on load? | postMessage broadcast oracle |
| Does it set COOP / CORP / XFO / Fetch Metadata checks? | Which oracles are blocked |

Mine search features first: they give attacker-chosen input to a state-dependent response, the classic XS-Search shape.

---

## Detection & Triage

The oracle model has three parts, and a finding needs all three:

1. **State-dependent behaviour** on the target (response differs between victim state A and B).
2. **A cross-site trigger** that carries the victim's credentials (iframe, `window.open`, `<script>`/`<img>`/`<link>`, `fetch` with `mode: 'no-cors'`, form, top-level navigation).
3. **An observable** the attacker page can read: an event, a property readable through a window reference (`length`, `history.length` on own windows, `closed`, `origin` throw), a timing, a cache state, a socket-pool effect or a CSP violation.

Triage loop on two test accounts:

```text
state A (has the secret / match)    -> run oracle -> signal X
state B (no secret / no match)      -> run oracle -> signal Y
X != Y reliably over 10+ runs       -> leak confirmed for this browser
```

Record the browser, version and profile settings (third-party cookie blocking changes results). A leak that works only with third-party cookies enabled in Chrome is weaker than one that uses top-level navigation.

---

## Exploitation

Full PoC snippets are in [arsenal](arsenal.md). Each technique below names its defence.

### Frame counting (`window.length`)

A window reference exposes `length` (number of child frames) cross-origin. Open the target in a popup or iframe, sample `win.length`, compare with your baseline. Sampling over time catches pages that add frames as they load. Defences: for iframes, SameSite (Lax), framing protection; for windows, COOP (xsleaks.dev frame-counting table).

### Navigation and redirect detection

- **`history.length` on a window you control:** navigate the reference to the target, bring it back to your origin, read `history.length`. Defended by COOP for windows, by SameSite Lax and framing protection for iframes.
- **iframe `onload` counting:** count load events to detect extra navigations.
- **CSP violation:** set `connect-src` (or `form-action` for top-level GET form submissions where Lax cookies are needed) to the expected origin only; a `securitypolicyviolation` event means the response redirected elsewhere. The wiki notes the `form-action` variant does not work in Firefox.
- **Max-redirect and URL-length inflation:** pre-chain 19 redirects, or pad a fragment to one character under the browser's URL limit, so one extra redirect turns into a detectable error.
- **Download detection:** `Content-Disposition: attachment` keeps the window on the attacker origin; COOP and framing protection are ignored for downloads.

### Error events

`<script src>` / `<img src>` / `<link>` to the target: `onload` vs `onerror` reveals 2xx vs 4xx/5xx. Works when the session cookie reaches subresources (SameSite=None, or same-site attacker positions). Defences: SameSite Lax, Resource Isolation Policy (Fetch Metadata).

### Cache probing

Invalidate the resource, make the victim's browser load the target so it caches a state-dependent subresource, then probe the cache (timing, an `AbortController` with a very short timeout, or an error-event trick where a cached copy skips a failing request). HTTP cache partitioning (Chrome 86, keyed by top-level site and frame site; Firefox 85 network partitioning) blocks cross-site probing in most cases, but the wiki notes it does not cover requests from same-site subdomains or window navigations. The navigation-based bypass (load in a window, `window.stop()` after a short timeout, check if the origin changed) is defeated by `Vary: Sec-Fetch-Site`.

### Timing and the connection pool

- **Network and execution timing:** measure load time of the target (via `performance.now()` around an event) to distinguish heavy vs light responses. Noisy; needs many samples.
- **Connection-pool exhaustion:** Chromium caps total sockets (Abello's write-up states 256 across origins, 6 per origin). Fill the pool from attacker hosts, release one socket, and see whether the target request or yours gets it.
- **Connection-pool priority redirect-host leak (Abello, 2025-09-18, #8 of PortSwigger's 2025 top 10):** with the pool exhausted, Chromium schedules equal-priority requests by port, scheme, then host, lexicographically, not FIFO. Racing a pending cross-origin redirect against attacker hosts that sort just above or below a guess leaks the redirect's hostname (for example `admin.` vs `app.` subdomain) by binary search. Chromium only; Google treated it as working as intended; the post describes no mitigation.

### ETag length leak (Kaneko, 2025-12-26, #6 of 2025)

Demonstrated on SECCON CTF 14 `impossible-leak` against a Node app using the `etag` package, which encodes body size in hex inside the ETag:

1. Use CSRF to create enough data that a search hit crosses a hex-digit boundary (hit = one character longer ETag than a miss).
2. On revisit the browser sends `If-None-Match` with that ETag, so a hit's request is one byte longer.
3. Pad the URL so total request headers sit exactly at Node's 16 KiB `maxHeaderSize`; only the hit gets `431 Request Header Fields Too Large`.
4. Read the 431 indirectly: Chromium replaces rather than pushes a history entry when a same-URL navigation fails, so `history.length` grows by 2 on a 431 and by 3 otherwise. Chromium caps history at 50 entries; recycle windows.

The same post covers a binary variant where an empty result omits the ETag entirely. The takeaway for real targets: any header that varies with state and is echoed back by the browser (ETag, Last-Modified, cookies grown by the app) can be pushed against a server header limit.

### ID attribute and focus

Load the target in an iframe with `#someId`. If a focusable element with that ID exists, focus moves into the frame and your page gets `blur`. The wiki says it does not seem to work in Firefox. Defences: SameSite Lax, framing protection, Document Policies.

### postMessage broadcasts

Pages that `postMessage(data, '*')` to `window.opener` or `parent` on load leak that data (or the fact a message was sent) to any opener. This overlaps with godmode-dom-vulns, which covers origin checks in depth.

### Scroll-to-Text Fragment

`#:~:text=word` scrolls to text if present. Chrome only, top-level navigations only, needs a user interaction, one word per query, and current detection (IntersectionObserver in an injected iframe, or lazy-loaded image cache probing) needs markup injection on the target. Low value alone; useful when you already have HTML injection but no script.

---

## Current Techniques & Recent CVEs

| Date | Technique / item | Applies to | Notes |
|---|---|---|---|
| 2025-09-18 | Connection-pool priority redirect-host leak (Abello) | Chromium | Leaks redirect hostnames and subdomains; no fix expected per the author |
| 2025-12-26 | Cross-site ETag length leak (Kaneko) | Chromium + servers with header limits | ETag + `If-None-Match` + 431 + `history.length` |
| 2026-02-05 | PortSwigger top 10 of 2025 lists both as #6 and #8 | Research | Confirms XS-Leaks as an active research area |
| 2021 | XSinator: 34 leaks tested across 56 browser/OS combinations, 14 new attack classes (Ruhr University Bochum) | All major browsers | Run it to see which leaks a given browser build still has |
| 2020-2021 | HTTP cache partitioning (Chrome 86, Firefox 85) | Cache probing | Kills most cross-site cache probing; not same-site subdomains or navigations |
| 2020-08-11 | SameSite=Lax-by-default target population set to 100% of Chrome Stable 80+ | Error events, iframes | Lax still sends cookies on top-level `window.open`; window-based oracles survive |

Re-run XSinator in the exact browser version you report against: browser vendors close leaks quietly, and a leak in one Chromium release may be gone in the next.

---

## Defence matrix

From the xsleaks.dev attack pages (check the page for footnotes before you rely on a cell):

| Oracle | SameSite Lax | COOP | Framing protection | Isolation policy |
|---|---|---|---|---|
| Frame counting via iframe | blocks | no | blocks | FIP |
| Frame counting via window | no | blocks | no | NIP |
| `history.length` (windows) | no | blocks | no | NIP |
| Error events | blocks | no | no | RIP |
| Download navigation (windows) | no | no | no | NIP |
| CSP-violation redirect detection | no | no | no | RIP + NIP |
| ID attribute | blocks | no | blocks | FIP |
| Connection pool | no | no | no | no (wiki lists only randomized capacity) |

FIP, NIP and RIP are the wiki's Framing, Navigation and Resource Isolation Policies. "Randomized capacity" (a browser-side pool size an attacker cannot predict) is the only defence the wiki lists for connection-pool leaks. CORP blocks cross-origin `no-cors` subresource loads of the resource it is set on. `Vary: Sec-Fetch-Site` defeats the window-based cache bypass.

---

## WAF / Filter / Defense Bypass

XS-Leaks do not send payloads to the server, so a WAF rarely sees anything unusual. What you bypass are browser and app defences:

- **SameSite Lax** - use top-level navigations (`window.open`, `location`, GET forms) and window-reference oracles (frame count, `history.length`, connection pool) instead of iframes and subresources.
- **Framing protection** - switch to popups.
- **COOP on the target page** - find a state-dependent page or endpoint without COOP (APIs, downloads, legacy pages); COOP is per response.
- **Cache partitioning** - attack from a same-site position if you have one (user-content subdomain, takeover-able subdomain), or use navigation timing.
- **Popup blockers** - a single user click allows one `window.open`; reuse the same window for many queries by navigating it.

---

## When it is worth reporting

Many programs class a bare leak as low or informational, and some list "login state detection" or similar as out of scope. Strengthen the report by showing:

- **Data, not a bit:** XS-Search recovering a secret (email, document title, token prefix, private repo name) character by character.
- **Identity:** de-anonymising the visitor (which account, which org, whether they are an admin of X).
- **Reach:** works in the default configuration of current Chrome and at least one other browser, with one click or less.
- **Chain:** the leaked value feeds another bug (token prefix enables CSRF, leaked object ID enables IDOR).

Check the program's policy and godmode-vrt-severity before submitting.

---

## Proving Impact (Safe PoC)

- Use two test accounts you own (state A and B) and show the PoC page distinguishing them. Never point the PoC at real users.
- For XS-Search, plant a known marker secret in your own account (for example a note containing `gm-canary-7f3a`) and leak only that.
- Record the browser and version, the number of runs, and the success rate. Include a short screen capture.
- Keep request volume modest; character-by-character searches can send thousands of requests. Throttle and stop once you have recovered a few characters of the canary.

---

## Detection / Defender View

- **Server logs:** bursts of near-identical authenticated GETs to search or lookup endpoints with an incrementing prefix parameter (`q=a`, `q=b`, ...) and a cross-site `Referer`, or `Sec-Fetch-Site: cross-site` with `Sec-Fetch-Dest: iframe`, `script` or `image` on endpoints that should only serve same-origin XHR.
- **Fetch Metadata telemetry:** log `Sec-Fetch-Site`, `Sec-Fetch-Mode` and `Sec-Fetch-Dest` per request; a resource-isolation policy in report-only mode surfaces cross-site access to sensitive endpoints before you enforce it.
- **Unusual 431 responses** or requests with very long URLs and fragments to state-dependent endpoints (inflation and ETag-length attacks pad headers).
- **CSP and COOP reports:** `Cross-Origin-Opener-Policy-Report-Only` and CSP `report-to` endpoints show cross-origin openers and framing attempts.
- Browser-side leaks themselves are invisible to the server; detection relies on the request patterns above.

## Remediation

- **Cookies:** `SameSite=Lax` minimum on session cookies, `Strict` where the UX allows; set it explicitly.
- **Fetch Metadata resource isolation policy:** reject requests where `Sec-Fetch-Site` is `cross-site` unless they are top-level GET navigations or explicitly public endpoints (xsleaks.dev Resource Isolation Policy).
- **COOP:** `Cross-Origin-Opener-Policy: same-origin` on authenticated pages severs window references (kills frame counting, `history.length` and navigation oracles through popups).
- **CORP:** `Cross-Origin-Resource-Policy: same-origin` (or `same-site`) on authenticated resources.
- **Framing:** `Content-Security-Policy: frame-ancestors 'self'` (and `X-Frame-Options: DENY` for older browsers).
- **Cache:** `Cache-Control: no-store` (or `private` plus `Vary: Sec-Fetch-Site`) on state-dependent responses; avoid reflecting `Origin` in `Access-Control-Allow-Origin` for cacheable resources.
- **App design:** make state-dependent responses uniform (same status, same frame structure, same size bucket); require a POST or a user-specific unguessable token for search; strip ETags from per-user responses or use constant-length strong validators; avoid state-dependent redirects to distinguishable hosts.

## Engagement Cheatsheet

```bash
# 1. find state-dependent endpoints (logged in as test A vs test B), diff status/length/frames/redirects
# 2. read defences
curl -s -D - -o /dev/null -b "$A" https://target.example/search?q=x | grep -iE 'opener|resource-policy|frame|set-cookie|vary|etag'
# 3. pick the oracle the defences leave open (see Defence matrix)
#    no COOP + state-dependent iframes  -> window.length
#    no COOP + state-dependent redirect -> history.length / CSP violation / connection pool
#    SameSite=None + 200 vs 404         -> error events
# 4. host the PoC from arsenal.md on your own origin, calibrate on A vs B, 10+ runs
# 5. escalate to XS-Search of a planted canary; report browser, version, success rate
# 6. confirm current browser exposure with https://xsinator.com/
```

## Pitfalls & OPSEC

- Third-party cookie blocking (Safari, Firefox strict mode, Chrome settings) silently kills iframe and subresource oracles; test in default and hardened profiles.
- Timing oracles drift with network jitter; use medians over many runs and report the error rate.
- Browser updates close leaks; a PoC that worked last month may not work now. Pin and report the version.
- Popups need a user gesture; design one-click PoCs that reuse a single window.
- XS-Search sends many authenticated requests as the victim; throttle and limit to your own canary data.
- Do not confuse a CORS misconfiguration (you can read the body) with an XS-Leak (you cannot); the first is a different and usually higher-severity bug (godmode-cors).

## Key References

- CWE-203, CWE-208, CWE-200; OWASP A01:2021 / A01:2025; WSTG-CLNT-16 (WSTG latest); CAPEC-462.
- XS-Leaks Wiki: attacks (frame counting, navigations, error events, cache probing, connection pool, ID attribute, scroll-to-text) and defences (SameSite, resource isolation, partitioned cache) - https://xsleaks.dev/
- Takeshi Kaneko - Cross-Site ETag Length Leak (2025-12-26) - https://blog.arkark.dev/2025/12/26/etag-length-leak
- Salvatore Abello - XSS-Leak: Leaking Cross-Origin Redirects (2025-09-18) - https://blog.babelo.xyz/posts/cross-site-subdomain-leak/
- PortSwigger Research - Top 10 web hacking techniques of 2025 - https://portswigger.net/research/top-10-web-hacking-techniques-of-2025
- XSinator test suite - https://xsinator.com/ ; paper record - https://casa.rub.de/forschung/publikationen/detail/xsinatorcom-from-a-formal-model-to-the-automatic-evaluation-of-cross-site-leaks-in-web-browsers
- Chrome HTTP cache partitioning (Chrome 86) - https://developer.chrome.com/blog/http-cache-partitioning
- Firefox 85 network partitioning - https://blog.mozilla.org/security/2021/01/26/supercookie-protections/
- Chromium SameSite updates - https://chromium.org/updates/same-site
- OWASP WSTG latest, Cross-Site Leaks - https://wstg.owasp.org/latest/15-Client-side/16-Cross_Site_Leaks
- Companion file: [arsenal](arsenal.md) (PoC snippets for each oracle)
