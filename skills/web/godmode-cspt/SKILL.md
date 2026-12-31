---
name: godmode-cspt
description: "Client-side path traversal (CSPT) for authorized web testing: attacker input that the front end concatenates into a fetch(), XMLHttpRequest or axios path, so the victim's browser sends an authenticated same-origin request to a different API endpoint. Covers source discovery (path params, query, fragment, stored IDs), router decoding quirks (%2F, %2e%2e, React Router matchPath %252F from the April 2026 eight-framework study), CSPT2CSRF against state-changing sinks with the app's own CSRF token and SameSite cookies, GET-sink chains to open redirect, JSONP or XSS, CSPT via uploaded JSON gadgets and file-type bypasses, and tracing with Doyensec's CSPT Burp extension, CSPTPlayground, DOM Invader v3 and Eval Villain. Maps to WSTG-CLNT-17. Do not use for server-side path traversal, classic CSRF or DOM XSS without a request sink; use godmode-path-traversal, godmode-csrf or godmode-dom-vulns."
version: "1.0.0"
last_verified: "2026-12-31"
category: web
surface: "Web application / Single-page app"
severity: high
difficulty: advanced
triggers:
  - "cspt"
  - "client-side path traversal"
  - "cspt2csrf"
  - "cspt2xss"
  - "path traversal in fetch"
  - "on-site request forgery"
  - "fetch diversion"
  - "router param in api path"
  - "WSTG-CLNT-17"
tags:
  - web
  - client-side
  - csrf
  - path-traversal
  - spa
cwe:
  - CWE-22
  - CWE-352
owasp:
  - "A01:2021"
  - "A01:2025"
  - "WSTG-CLNT-17"
capec:
  - CAPEC-126
  - CAPEC-62
tools:
  - burp-suite
  - cspt-burp-extension
  - csptplayground
  - dom-invader
  - eval-villain
  - domloggerpp
prerequisites:
  - godmode-rules-of-engagement
related:
  - godmode-csrf
  - godmode-dom-vulns
  - godmode-file-upload
  - godmode-xss
  - godmode-open-redirect
  - godmode-path-traversal
  - godmode-idor
authorization: required
sources:
  - title: "Doyensec (Maxence Schmitt) - Exploiting Client-Side Path Traversal to Perform CSRF: Introducing CSPT2CSRF"
    url: "https://blog.doyensec.com/2024/07/02/cspt2csrf.html"
    date: "2024-07-02"
    kind: research
  - title: "Doyensec - CSPT2CSRF whitepaper"
    url: "https://www.doyensec.com/resources/Doyensec_CSPT2CSRF_Whitepaper.pdf"
    date: "2024-07"
    kind: research
  - title: "Doyensec (Maxence Schmitt) - Bypassing File Upload Restrictions To Exploit Client-Side Path Traversal"
    url: "https://blog.doyensec.com/2025/01/09/cspt-file-upload.html"
    date: "2025-01-09"
    kind: research
  - title: "Doyensec (Maxence Schmitt) - CSPT Resources"
    url: "https://blog.doyensec.com/2025/03/27/cspt-resources.html"
    date: "2025-03-27"
    kind: research
  - title: "Doyensec (Dennis Goodlett) - CSPT with Eval Villain"
    url: "https://blog.doyensec.com/2024/12/03/cspt-with-eval-villain.html"
    date: "2024-12-03"
    kind: blog
  - title: "doyensec/CSPTBurpExtension (GitHub)"
    url: "https://github.com/doyensec/CSPTBurpExtension"
    kind: tool
  - title: "doyensec/CSPTPlayground (GitHub)"
    url: "https://github.com/doyensec/CSPTPlayground"
    kind: tool
  - title: "PT dbugs - Client-Side Path Traversal Across Major Frontend Frameworks (Critical Thinking Podcast study)"
    url: "https://dbugs.ptsecurity.com/news/client-side-path-traversal-across-major-frontend-frameworks-20260413"
    date: "2026-04-13"
    kind: research
  - title: "PortSwigger Research (Gareth Heyes) - DOM Invader v3"
    url: "https://portswigger.net/research/dom-invader-v3"
    date: "2026-12-11"
    kind: tool
  - title: "PortSwigger (Dafydd Stuttard) - On-site request forgery"
    url: "https://portswigger.net/blog/on-site-request-forgery"
    kind: blog
  - title: "Michelin CERT - Grafana CVE-2023-5123 write-up"
    url: "https://medium.com/@maxime.escourbiac/grafana-cve-2023-5123-write-up-74e1be7ef652"
    kind: writeup
  - title: "CVE-2023-5123 - Grafana JSON datasource plugin path traversal"
    url: "https://www.cve.org/CVERecord?id=CVE-2023-5123"
    date: "2024-02"
    kind: cve
  - title: "kapytein - From an innocent client-side path traversal to account takeover"
    url: "https://kapytein.nl/security/web/2023/12/17/from-an-innocent-client-side-path-traversal-to-account-takeover/"
    date: "2023-12-17"
    kind: writeup
  - title: "WHATWG URL Standard (dot segments, tab/newline removal)"
    url: "https://url.spec.whatwg.org/"
    kind: standard
  - title: "OWASP WSTG (latest) - Client-side Path Traversal (WSTG-CLNT-17)"
    url: "https://wstg.owasp.org/latest/15-Client-side/17-Client-side_Path_Traversal"
    kind: standard
---

# Client-Side Path Traversal (CSPT)

Single-page apps build API URLs from the page URL: `/notes/:id` becomes `fetch('/api/notes/' + id)`. If `id` can hold `../`, the victim's own browser sends an authenticated request to an endpoint the attacker chooses, from the real origin, through the app's own HTTP client. That request carries the session cookies (SameSite does not apply: it is same-origin), the `Authorization` bearer the client adds, and any per-session CSRF header. This is why CSPT revives CSRF on apps that "fixed" CSRF (CSPT2CSRF), and why a GET sink whose response feeds the DOM can become XSS (CSPT2XSS). The constraint is that the attacker usually controls only the path, not the method, headers or body.

> **Authorization:** Only test within a written, authorized scope. CSPT2CSRF fires state-changing requests in the victim's session: use your own second account as the victim and benign target endpoints. See `godmode-rules-of-engagement`.

## Quick Workflow

1. **Find sources:** every value from the URL (path segments, query, fragment) or from stored data (IDs in JSON, uploaded files) that the front end places in a request path.
2. **Confirm the traversal:** append a canary and a `../` probe, and watch the request that actually leaves the browser (Burp history or DevTools Network).
3. **Map reachable sinks:** for each source, note the HTTP method, the fixed prefix and suffix around your value, and whether a body or query is appended.
4. **Pick an impact:** state-changing endpoint with the same method (CSPT2CSRF), a GET whose response is rendered (CSPT2XSS), an open redirect or JSONP endpoint on the same origin, or a chain where a GET response supplies the ID for a later POST.
5. **Beat decoding and filters** with the router quirks below.
6. **Prove it on your own accounts** with a one-click link and report the source, sink, method and impact.

---

## Reconnaissance & Surface Mapping

```bash
# JS bundles: request helpers that template path params
grep -RnoE "fetch\(\s*[\`'\"][^\`'\"]*\\\$\{[^}]+\}" bundle/ | head
grep -RnoE "(axios|http|api)\.(get|post|put|patch|delete)\(\s*[\`'\"][^\`'\"]*\\\$\{" bundle/ | head
grep -RnoE "useParams\(\)|params\.[a-zA-Z]+|\$route\.params|ActivatedRoute|page\.params" bundle/ | head
# Generated API clients (OpenAPI generators) often insert string path params without validation
grep -RnoE "replace\(['\"]\{[a-zA-Z]+\}['\"]" bundle/ | head
```

Sources to enumerate:

| Source | Example | Trigger |
|---|---|---|
| Route path param | `/team/:teamId/settings` | page load (0-click on link) |
| Query param | `?file=report.pdf` -> `fetch('/api/files/' + file)` | page load |
| Fragment | `#/item/123` (hash routers) | page load |
| Stored ID | JSON field `_id`, `ownerId`, `avatar` reused in a later request path | when the stored object is viewed |
| Uploaded file | JSON file parsed client-side, value used in a path | when the file is opened |

**Tooling:**
- **Doyensec CSPT Burp extension** (passive scanner over proxy history): finds query parameters reflected in the path of other requests, generates "Copy URL With Canary" / "Export Sources With Canary" links to confirm, and helps list sinks by host and method. It does not find DOM-based or stored CSPT until you use the canary feature. Requires Java 17+ (Montoya API).
- **DOM Invader v3** (Burp 2026.12.2): flags URL parameters that reach request sinks (`fetch`, `XMLHttpRequest`, `WebSocket`, `EventSource`, `sendBeacon`), and its Chrome debugger mode "Find the canary in requests" reports requests carrying the canary in URL, body or headers.
- **Eval Villain** (Firefox add-on): hooks `fetch` and other sinks; path-as-source is off by default and must be enabled for CSPT.
- **DOMLogger++**: configurable sink hooks with canary search, useful to hook your own list of request helpers.
- **CSPTPlayground**: Doyensec's Docker lab (React front end, Express API) with CSPT2CSRF and CSPT2XSS gadgets for practice.

---

## Detection & Triage

```text
1. Baseline:  /notes/123            -> GET /api/notes/123
2. Canary:    /notes/gmcspt1        -> GET /api/notes/gmcspt1          (value reaches the path)
3. Probe:     /notes/123%2F..%2Fgm  -> ?                                (router decoding)
              /notes/..%2Fgm        -> GET /api/gm  means traversal works
4. No-op:     append %2fasdf%2f..   -> same request as baseline        (traversal accepted, normalises away)
```

Decision points:
- **Request path changed** -> CSPT confirmed; now find sinks.
- **Value arrives URL-encoded (`..%2F`)** -> the client encodes `/`; the browser will not traverse. A value that is exactly `..` still traverses one level, because `encodeURIComponent` does not encode dots (`/api/users/${encodeURIComponent('..')}/profile` -> `/api/profile`).
- **Value is rejected or stripped** -> try the encodings in [arsenal](arsenal.md).
- **Back end sees `%2F` literally** -> some servers or proxies decode and normalise later; test the server directly (see godmode-path-traversal).

---

## Exploitation

### How the browser normalises the path

The WHATWG URL parser, which `fetch` and XHR use, decides what actually leaves the browser:
- `../` and `./` segments are collapsed. `%2e%2e`, `.%2e` and `%2e.` count as `..` (case-insensitive), so `%2e%2e/` traverses even if the app filters literal `..`.
- `\` is a path separator for http(s) URLs, so `..\` traverses too.
- `%2F` is **not** a separator: it is sent as-is and only matters if the server decodes it.
- ASCII tab, CR and LF are removed from the input before parsing. If a decoded value contains a literal tab (`.%09.` decoded by the router to `.\t.`), the browser turns it into `..` while a filter that looked for `..` saw something else. The PT dbugs summary of the April 2026 study mentions a WAF bypass built on how `fetch()` handles tab characters.
- `new URL(input, base)`: an input starting with `//host` or a scheme switches host, turning CSPT into a cross-origin request (token leak via `Authorization` header to the attacker host when the client adds it).

### Router decoding (April 2026 framework study)

The Critical Thinking Podcast study summarised by PT dbugs (2026-04-13) tested React, Next.js, Vue, Nuxt, Angular, Ember, SvelteKit and SolidStart, and found the common root cause: routers decode route parameters when they extract them, so a `%2F` in the address bar arrives in component code as `/`, and developers concatenate that into `fetch()`. It also reported a React Router `matchPath` gadget: `matchPath` replaces `%2F` with `/` case-sensitively, so `%252F` (uppercase F) leads to traversal while `%252f` does not. Treat per-framework behaviour as version-specific and confirm it in the target's actual router.

### CSPT2CSRF (state-changing sink)

Requirements: a source that reaches a request whose method is POST/PUT/PATCH/DELETE, and a target endpoint with the same method that accepts whatever body the client sends (often none, or the original body).

```text
Illustrative example (not from a specific target):
Page:    https://app.example/projects/:id      (button "Archive" -> POST /api/projects/${id}/archive)
Link:    https://app.example/projects/..%2Fusers%2Fme%2Fnotifications%2Ftest%3F
id:      ../users/me/notifications/test?        (router decodes %2F and %3F)
Result:  POST /api/users/me/notifications/test?/archive   with the victim's cookies, bearer and CSRF header
```

Tips:
- End the payload with `?` (encoded as `%3F` if the router would split on it) or `#` to cut off the fixed suffix; on some clients a trailing `%23` works.
- Match the method: one front end often has several sources, each feeding a different method. Inventory them all.
- If the body is fixed, look for target endpoints that ignore the body or accept the same field names.
- 0-click (fires on page load) is worth more than 1-click (needs the victim to press a button on the attacker-chosen page); note which in the report.

### GET sinks: chains

- **Open redirect / JSONP on the same origin:** steer a script or data fetch to an endpoint that returns attacker-controlled content. Where the client follows redirects and renders the result, this becomes CSPT2XSS (godmode-open-redirect).
- **Data rendered into the DOM:** traverse to an endpoint whose response contains attacker-controlled fields (a profile bio, an uploaded file) that the page renders with `innerHTML` or similar. Chain with godmode-dom-vulns.
- **GET-to-POST chain:** a GET CSPT loads an attacker object (for example, a JSON document the attacker uploaded), and a later state-changing request takes its path from that object's `id`. Doyensec reports file upload and download features as the most common gadget for this.

### CSPT with file upload (Doyensec, 2025-01-09)

When the gadget is an uploaded JSON file whose `_id` the front end uses in a path, upload validation stands in the way. Bypasses Doyensec published:

- **mmmagic:** finds `%PDF` anywhere in the first 1024 bytes; put it inside a JSON string.
- **pdflib:** needs a structurally valid PDF with one page; keep PDF objects separated by spaces, not line feeds, so the file remains valid JSON.
- **`file` command:** tries JSON detection first; pad with whitespace beyond its 1 MB read limit so it falls back to PDF.
- **file-type:** checks `WEBP` at offset 8; `{"aaa":"WEBP","_id":"../../../../CSPT?"}` places it there.

Full gadget files are in [arsenal](arsenal.md). See godmode-file-upload for upload testing in general.

---

## Current Techniques & Recent CVEs

| Date | Technique / CVE | Applies to | Notes |
|---|---|---|---|
| 2024-02-14 | CVE-2023-5123 (published) | Grafana JSON datasource plugin | Dashboard-supplied path parameter with `../` reached other paths on the configured endpoint |
| 2023-12-17 | CSPT to account takeover (kapytein) | Bug bounty write-up | Example of escalating a "harmless" CSPT |
| 2024-07-02 | CSPT2CSRF (Doyensec) | SPAs with CSRF defences | Mattermost and Rocket.Chat cases in the whitepaper; Burp extension released |
| 2024-12-03 | Eval Villain path source for CSPT | Firefox tooling | Enable path search; probe with `%2fasdf%2f..` |
| 2025-01-09 | CSPT via uploaded JSON + file-type bypasses | Upload features | mmmagic, pdflib, `file`, file-type |
| 2025-03-27 | Doyensec CSPT resources list | Reference | Write-ups, talks, labs, CTFs (Intigriti 0824, ECSC 2024) |
| 2026-04-13 | Eight-framework CSPT study | React, Next.js, Vue, Nuxt, Angular, Ember, SvelteKit, SolidStart | Router param decoding; React Router `matchPath` `%252F` |
| 2026-12-11 | DOM Invader v3 request sinks | Burp 2026.12.2 | Flags URL params reaching `fetch`/XHR and finds canaries in requests |

---

## WAF / Filter / Defense Bypass

- Literal `..` blocked: `%2e%2e/`, `.%2e/`, `%2e./` (normalised by the browser), `..\`, router-decoded `%252e%252e%252f` where the router decodes once more.
- `/` blocked: rely on the router to decode `%2F` (or `%252F` against React Router `matchPath`, per the 2026 study).
- Filter on the decoded value but traversal after a second decode: double-encode for the layer that decodes twice.
- Literal-tab trick: a value the router decodes to `.\t.` becomes `..` after the URL parser strips the tab.
- Suffix in the way: `?`, `%3F`, `#`, `%23`, or a path that ignores trailing segments.
- Prefix pins the host: `new URL()` with `//attacker.example` or `https:` only if the code passes your value as the URL's first argument.

The full list of strings is in [arsenal](arsenal.md).

---

## Proving Impact (Safe PoC)

- Use two accounts you own: attacker and victim. Send the victim a link; show the request in Burp with the victim's session, and the resulting state change on the victim account only.
- Choose a benign, reversible target endpoint (toggle a preference, add a harmless label, subscribe to a test notification), not one that deletes data or changes credentials, unless the program asks for the maximum-impact demonstration on your own account.
- For CSPT2XSS, render `document.domain` from your own uploaded content.
- In the report give: source, sink (method and full path template), the payload URL, whether it is 0-click or 1-click, which defences it bypasses (SameSite, CSRF token, custom header) and why.

---

## Detection / Defender View

- **Server logs:** requests whose path does not match any route the front end normally calls for that page, especially paths carrying the original fixed suffix as a query string (`/api/users/me/notifications/test?/archive`); `Referer` pointing at a page whose route param contains `..`, `%2F`, `%252F` or `%2e`.
- **Front-end telemetry:** log or alert when an API helper is called with a path segment containing `/`, `..`, `\` or encoded forms.
- **API gateway:** reject requests whose normalised path differs from the raw path, or that hit sensitive state-changing endpoints with an unexpected `Referer` route.
- **Code review / SAST:** flag template literals or concatenation building request paths from route params, query values or fetched JSON fields; CodeQL and Semgrep can model router params as sources and `fetch`/`axios` path arguments as sinks.

## Remediation

- Do not put untrusted values into request paths. Pass identifiers as query or body parameters to a fixed path where possible.
- Validate identifiers against a strict pattern before use (`/^[0-9]+$/`, a UUID regex); reject anything else. `encodeURIComponent` alone does not stop a value of `..`.
- Centralise path building in one helper that encodes each segment and rejects `.`/`..` segments, and use it in generated API clients too.
- Server side: require action-specific CSRF protection (a token bound to the action, or re-authentication) on sensitive state changes, and strict request schemas that reject unexpected bodies and query strings. A per-session token that the client attaches to every request does not stop CSPT2CSRF.
- Do not render API responses as HTML; treat responses from traversed paths as untrusted.
- Upload features: validate file type with one consistent parser and serve user uploads with `Content-Type` that the front end will not parse as JSON for privileged flows.

```js
// Safe path builder
const SEG = /^[A-Za-z0-9_-]{1,64}$/;
function apiPath(tpl, params) {
  return tpl.replace(/:([a-z]+)/gi, (_, k) => {
    const v = String(params[k]);
    if (!SEG.test(v)) throw new Error('bad path param ' + k);
    return v;
  });
}
fetch(apiPath('/api/notes/:id', { id: routeId }));
```

## Engagement Cheatsheet

```bash
# 1. browse the SPA through Burp with the CSPT extension and DOM Invader v3 (request sinks on)
# 2. per source: canary, then traversal
https://app.example/notes/gmcspt1
https://app.example/notes/..%2Fgmcspt1
https://app.example/notes/%2e%2e%2Fgmcspt1
https://app.example/notes/..%252Fgmcspt1        # double-decoding routers
https://app.example/notes/123%2fasdf%2f..       # no-op traversal check
# 3. inventory sinks per method (Burp: filter by method + host, or the extension's sink organizer)
# 4. CSPT2CSRF: same-method sensitive endpoint, cut the suffix with %3F or %23
https://app.example/projects/..%2Fusers%2Fme%2Fnotifications%2Ftest%3F   # then click Archive
# 5. CSPT2XSS / chain: traverse to an endpoint that returns your stored content
# 6. prove on your own victim account; report 0-click vs 1-click
```

## Pitfalls & OPSEC

- DevTools and Burp show the request after browser normalisation; check what the server actually received.
- Hash-based routers and history-based routers decode differently; so do major versions of the same router.
- Some clients add a trailing slash or `.json`; adjust the suffix cut.
- State-changing PoCs can hit real data if you test against your main account; use a disposable victim account.
- A GET-only CSPT without a rendering sink, redirect or chain is usually low severity; keep looking for a chain before reporting.
- Server-side normalisation by a reverse proxy can also produce traversal with `%2F`; that is server-side path traversal (godmode-path-traversal), report it as such.

## Key References

- CWE-22, CWE-352; OWASP A01:2021 / A01:2025; WSTG-CLNT-17 (WSTG latest); CAPEC-126, CAPEC-62.
- Doyensec - CSPT2CSRF blog and whitepaper (2024-07-02) - https://blog.doyensec.com/2024/07/02/cspt2csrf.html
- Doyensec - CSPT and file upload bypasses (2025-01-09) - https://blog.doyensec.com/2025/01/09/cspt-file-upload.html
- Doyensec - CSPT resources (2025-03-27) - https://blog.doyensec.com/2025/03/27/cspt-resources.html
- Doyensec - CSPT with Eval Villain (2024-12-03) - https://blog.doyensec.com/2024/12/03/cspt-with-eval-villain.html
- CSPT Burp extension - https://github.com/doyensec/CSPTBurpExtension ; CSPT Playground - https://github.com/doyensec/CSPTPlayground
- PT dbugs - CSPT across major frontend frameworks (2026-04-13) - https://dbugs.ptsecurity.com/news/client-side-path-traversal-across-major-frontend-frameworks-20260413
- PortSwigger Research - DOM Invader v3 (2026-12-11) - https://portswigger.net/research/dom-invader-v3
- PortSwigger - On-site request forgery - https://portswigger.net/blog/on-site-request-forgery
- CVE-2023-5123 (Grafana JSON datasource) - https://www.cve.org/CVERecord?id=CVE-2023-5123 ; Michelin CERT write-up - https://medium.com/@maxime.escourbiac/grafana-cve-2023-5123-write-up-74e1be7ef652
- kapytein - CSPT to account takeover (2023-12-17) - https://kapytein.nl/security/web/2023/12/17/from-an-innocent-client-side-path-traversal-to-account-takeover/
- WHATWG URL Standard - https://url.spec.whatwg.org/
- OWASP WSTG latest, Client-side Path Traversal - https://wstg.owasp.org/latest/15-Client-side/17-Client-side_Path_Traversal
- Companion file: [arsenal](arsenal.md) (traversal strings, suffix cuts, upload gadgets)
