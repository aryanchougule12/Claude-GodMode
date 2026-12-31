---
name: godmode-edge-misconfiguration
description: "Testing documented CDN, edge, proxy and storage features that trust or reveal too much, per PortSwigger's Pwned as intended (Dec 2026): Akamai Pragma debug headers (akamai-x-get-extracted-values leaking variables, cache-key output) and Enhanced Debug, EdgeWorkers failover SSRF and CSP nonce rewrite, S3 GetObject response-* overrides signed by a proxy (content-type swap to XSS) with Varnish keys that ignore them, Wasabi response- headers, Envoy treating external clients as internal so X-Envoy-* headers are honored, X-Forwarded-For trust and origin bypass. Uses Param Miner with large header wordlists and the BART agent loop. Do not use for classic unkeyed-header cache poisoning (use godmode-web-cache-poisoning) or Host header attacks (use godmode-host-header)."
version: "1.0.0"
last_verified: "2026-12-31"
category: web
surface: "Web application / CDN, edge proxy and object storage"
severity: high
difficulty: advanced
triggers:
  - "akamai pragma"
  - "akamai debug headers"
  - "edgeworkers"
  - "s3 response-content-type"
  - "response header override"
  - "envoy x-envoy headers"
  - "cdn misconfiguration"
  - "edge misconfiguration"
  - "pwned as intended"
  - "debug header leak"
  - "x-forwarded-for trust"
tags:
  - web
  - cdn
  - edge
  - misconfiguration
  - cache
  - debug-headers
  - object-storage
  - reverse-proxy
mitre:
  - T1190
  - T1552
  - T1595.002
cwe:
  - CWE-489
  - CWE-215
  - CWE-348
  - CWE-79
  - CWE-918
  - CWE-200
owasp:
  - "A05:2021"
  - "A02:2025"
  - "A01:2021"
  - "A01:2025"
  - "WSTG-CONF-01"
  - "WSTG-CONF-02"
capec:
  - CAPEC-141
  - CAPEC-664
  - CAPEC-63
tools:
  - burp-suite
  - param-miner
  - bart
  - turbo-intruder
  - curl
prerequisites:
  - godmode-rules-of-engagement
related:
  - godmode-web-cache-poisoning
  - godmode-ssrf
  - godmode-access-control
  - godmode-host-header
  - godmode-xss
  - godmode-aws
  - godmode-ai-assisted-hunting
  - godmode-waf-bypass
authorization: required
sources:
  - title: "PortSwigger Research (Zakhar Fedotkin) — Pwned as intended: weaponizing documentation at scale"
    url: "https://portswigger.net/research/pwned-as-intended"
    date: "2026-12-12"
    kind: research
  - title: "d0ge/bart — BART Burp extension (MCP) and agent worker used in Pwned as intended"
    url: "https://github.com/d0ge/bart"
    date: "2026-12"
    kind: tool
  - title: "Akamai TechDocs — Pragma headers (Edge Diagnostics)"
    url: "https://techdocs.akamai.com/edge-diagnostics/docs/pragma-headers"
    date: "2026"
    kind: docs
  - title: "Akamai TechDocs — Enhanced Debug behavior (Property Manager)"
    url: "https://techdocs.akamai.com/property-mgr/docs/enhanced-debug"
    date: "2026"
    kind: docs
  - title: "AWS — Amazon S3 API Reference: GetObject (response header override parameters)"
    url: "https://docs.aws.amazon.com/AmazonS3/latest/API/API_GetObject.html"
    date: "2026"
    kind: docs
  - title: "Envoy docs — HTTP header manipulation (x-envoy-internal, internal_address_config, sanitizing)"
    url: "https://www.envoyproxy.io/docs/envoy/latest/configuration/http/http_conn_man/headers"
    date: "2026"
    kind: docs
  - title: "MDN — X-Forwarded-For: security and privacy concerns"
    url: "https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/X-Forwarded-For"
    date: "2026"
    kind: docs
  - title: "PortSwigger param-miner (Guess headers, custom wordlists)"
    url: "https://github.com/PortSwigger/param-miner"
    date: "2020-09"
    kind: tool
  - title: "PortSwigger bambdas repository (scan checks)"
    url: "https://github.com/PortSwigger/bambdas"
    date: "2026"
    kind: tool
  - title: "PortSwigger — URL validation bypass cheat sheet"
    url: "https://portswigger.net/web-security/ssrf/url-validation-bypass-cheat-sheet"
    date: "2024"
    kind: docs
  - title: "Cloudflare docs — Protect your origin server"
    url: "https://developers.cloudflare.com/fundamentals/basic-tasks/protect-your-origin-server/"
    date: "2026"
    kind: docs
---

# Edge, CDN and Storage Misconfiguration

Modern targets sit behind several layers that each ship powerful, documented features: debug switches on the CDN, scriptable edge workers, storage APIs that rewrite response headers on request, and service proxies that obey control headers from "internal" clients. Zakhar Fedotkin's December 2026 research showed that these features, working exactly as their documentation describes, become vulnerabilities when an untrusted client can reach them: leaked edge variables holding access tokens, XSS through a content-type override, retry amplification through proxy headers, and SSRF inside edge scripts. Because one CDN or proxy configuration is reused across many hosts, one confirmed behaviour often repeats across a whole program.

> **Authorization:** Only test hosts in written scope. Debug output can contain third-party credentials: stop at proving the leak, redact it, and do not use leaked keys against other accounts or hosts without explicit permission. Retry and timeout headers can amplify load; never send amplification values to production. See `godmode-rules-of-engagement`.

## Quick Workflow

1. **Identify the layers:** CDN (Akamai, Fastly, Cloudflare, CloudFront), cache (Varnish), service proxy (Envoy, Istio), storage backend (S3, Wasabi, GCS) from response headers and error pages.
2. **Discover honoured inputs:** Param Miner "Guess headers" and "Guess params" with a large header wordlist on representative requests; save hits to Burp Organizer.
3. **Read the vendor docs for every hit:** the documented behaviour tells you the impact (debug output, header override, routing change).
4. **Check trust boundaries:** does the layer treat you as internal? Does a proxy sign or forward parameters it should drop? Is the cache key missing an input that changes the response?
5. **Prove the minimum:** one leaked non-secret variable, one content-type flip on your own object, one honoured control header with a benign value.
6. **Report the config, not just the request:** name the feature, the doc that describes it, and the setting that exposes it.

---

## Reconnaissance & Surface Mapping

| Response signal | Layer |
|---|---|
| `Server: AkamaiGHost`, `X-Akamai-*`, `Akamai-GRN` | Akamai |
| `Server: envoy`, `x-envoy-upstream-service-time` | Envoy (often Istio or an API gateway) |
| `Via: ... varnish`, `X-Varnish`, `Age` | Varnish cache |
| `x-amz-request-id`, `x-amz-id-2`, S3-style XML errors | S3 or an S3-compatible store (also via a proxy) |
| `X-Cache`, `X-Served-By`, `Fastly-*` | Fastly |
| `CF-Ray`, `CF-Cache-Status` | Cloudflare |

### Header discovery at scale

- Param Miner: right-click a request, "Guess headers" (and "Guess params", "Guess cookies"). It supports custom wordlists; the Pwned as intended work used a 10,000-header list mined from GitHub code with BigQuery, published with the BART tool.
- Run it on several request types per host (HTML page, static asset, API call, redirect), because edge rules usually differ by path.
- Rate-limit with Burp's resource pools or the Distribute Damage extension, as the Param Miner README advises.

---

## Detection & Triage

### Akamai Pragma debug headers

Akamai documents legacy `Pragma` values that add diagnostic response headers. Exposure test: send any `Pragma` value and look for `Akamai-X-True-Ttl` or the headers below. The research found sites honouring them from the internet.

| `Pragma:` value | Response header | Why it matters |
|---|---|---|
| `akamai-x-get-extracted-values` | `X-Akamai-Session-Info` | Property Manager variables used for the request; in the research a `PMUSER_` variable held a live access token for a sibling dev host |
| `akamai-x-get-cache-key`, `akamai-x-get-true-cache-key` | `X-Cache-Key`, `X-True-Cache-Key` | Exact cache key: shows which inputs are unkeyed (feeds `godmode-web-cache-poisoning`) |
| `akamai-x-check-cacheable`, `akamai-x-cache-on`, `akamai-x-cache-remote-on` | `X-Check-Cacheable`, `X-Cache`, `X-Cache-Remote` | Cacheability and hit/miss per tier |
| `akamai-x-get-client-ip` | `X-Akamai-Pragma-Client-IP` | Which client IP Akamai believes you are (trust checks) |
| `akamai-x-ew-debug`, `akamai-x-ew-onclientrequest` and related | `X-Akamai-EdgeWorker-*-Info` | EdgeWorkers execution detail (normally requires a trace token) |

```bash
curl -sk -D- -o /dev/null https://target/ -H 'Pragma: akamai-x-cache-on, akamai-x-get-cache-key, akamai-x-check-cacheable, akamai-x-get-extracted-values' \
  | grep -iE '^(x-cache|x-cache-key|x-true-cache-key|x-check-cacheable|x-akamai-session-info|akamai-x-true-ttl)'
```

Akamai's newer **Enhanced Debug** behaviour replaces Pragma debugging with an `Akamai-Debug` header that requires a token derived from a 64-byte hex debug key, and its "Disable Pragma Debugging" option is on by default. A property that still answers Pragma values has opted back in or predates the behaviour.

### EdgeWorkers debugging and edge-script SSRF

EdgeWorkers debug output needs an `Akamai-Ew-Trace` token (start, expiry, scope, HMAC-SHA256) plus a `Pragma: akamai-x-ew-debug...` value. In the research, a leaked key allowed generating that token, which exposed a failover handler building `https://<host>${page}` from a parameter. An `@` in the parameter turned the host into userinfo and sent the edge request elsewhere (URL-validation bypasses from PortSwigger's cheat sheet; see `godmode-ssrf`). Test edge scripts only where you have legitimate visibility (published debug output, source in scope).

### S3 response-header override parameters

`GetObject` accepts `response-content-type`, `response-content-disposition`, `response-cache-control`, `response-content-encoding`, `response-content-language` and `response-expires`. AWS documents that these require a signed request (Authorization header or presigned URL) and cannot be used anonymously. The vulnerable pattern is therefore a **proxy that signs whatever query string the client sends**:

```bash
# 1. Does the proxy forward and sign the override? Use a harmless type change on an existing asset.
curl -sk -D- -o /dev/null 'https://assets.target/app/vendor.js?response-content-type=text/plain' | grep -i '^content-type'
# 2. If honoured: an HTML/JS-gadget file or your own uploaded object rendered inline
curl -sk -D- -o /dev/null 'https://assets.target/uploads/<your-object>?response-content-type=text/html&response-content-disposition=inline' | grep -iE '^content-(type|disposition)'
```

Impact in the research: an old AngularJS file containing a template-injection gadget rendered as HTML on the asset origin (XSS), and user downloads turned into rendered pages. A presigned URL that a user can extend with their own `response-*` parameters is the same problem only if the signature does not cover them (S3 SigV4 presigned URLs sign the query string, so appended parameters normally break the signature).

### Cache keys that ignore response-changing inputs

The same research found Varnish excluding the override parameters from the cache key, so one poisoned response served the original asset URL to everyone. Check: request `?response-content-type=text/plain&cb=<unique>` then `?cb=<unique>`; if the second returns `text/plain` from cache (`Age` > 0, `X-Varnish` with two IDs), the key is missing the parameter.

### Wasabi and other S3-compatible stores

Per the research, Wasabi documents returning any `response-`-prefixed request header as a response header without the prefix. Test with a benign header (`response-x-gm-test: 1`); the research describes open redirect via `response-refresh` and possible response splitting via length or transfer-encoding overrides. Verify against the provider's current docs before reporting.

### Envoy treating external clients as internal

Envoy sets `x-envoy-internal: true` on internal requests and strips Envoy-only headers (for example `x-envoy-force-trace`) from external ones. "Internal" depends on the trusted client address: with `use_remote_address: false` and `xff_num_trusted_hops: 0`, a request whose XFF holds exactly one internal address counts as internal. When a reverse proxy in front of Envoy connects from a private IP and Envoy trusts that address, internet clients look internal and their `X-Envoy-*` headers survive. Since Envoy 1.33.0 no address is internal unless `internal_address_config` is set.

```bash
# Benign probe: force-trace adds a request-id style header when honoured
curl -sk -D- -o /dev/null https://target/ -H 'x-envoy-force-trace: true' | grep -iE '^(x-request-id|request-id|x-envoy)'
```

Headers the research showed being honoured: `X-Envoy-Force-Trace`, `X-Envoy-Upstream-Rq-Per-Try-Timeout-Ms`, `X-Envoy-Max-Retries`, `X-Envoy-Retry-On`, `X-Envoy-Upstream-Alt-Stat-Name`. Prove trust with force-trace only; the retry and timeout combination produced close to 1,000 backend requests per client request in the research and is a DoS primitive.

### X-Forwarded-For and client-IP trust

MDN's guidance: only addresses added by trusted proxies are reliable, and if the server is directly reachable from the internet no part of XFF can be trusted. Test IP-based rules (admin allowlists, rate limits, geo rules) with `X-Forwarded-For`, `X-Real-IP`, `True-Client-IP`, `CF-Connecting-IP` and repeated XFF headers; compare with `Pragma: akamai-x-get-client-ip` output where available. Overlaps with `godmode-access-control` and `godmode-host-header`.

### Origin reachable without the edge

If the origin accepts connections from anywhere, every edge control (WAF, header stripping, debug restrictions) is optional for an attacker. Candidate origin IPs come from historical DNS, certificates, mail headers and non-proxied subdomains (`godmode-asset-discovery`). Confirm only with a request to an origin IP that the program lists as in scope, using the correct `Host`; report the exposure itself (CDN vendors, Cloudflare among them, document restricting origins to edge IP ranges or using authenticated origin pulls).

Wordlists and more probes: [arsenal](arsenal.md).

---

## Exploitation

Chain from the documented feature to a concrete impact the program cares about:

| Feature found | Typical chain | Pivot skill |
|---|---|---|
| Extracted-values leak | Variable holds a token or internal hostname; use only to show read access to an in-scope host | `godmode-access-control` |
| Cache-key output | Find unkeyed header or parameter, poison with a cache-buster | `godmode-web-cache-poisoning` |
| Signed `response-content-type` | Render JS/uploaded content as HTML on the asset origin; check cookie scope and CSP | `godmode-xss` |
| Envoy internal trust | Honoured routing or stats headers, admin `/stats` injection (out of Envoy's threat model per the research) | `godmode-ssrf` |
| XFF trust | IP allowlist bypass, rate-limit bypass | `godmode-access-control` |
| Edge script URL building | SSRF or content spoofing from the edge | `godmode-ssrf` |

---

## Current Techniques & Recent CVEs

| Date | Technique | Applies to | Notes / Source |
|---|---|---|---|
| 2026-12-12 | Documented features as vulnerabilities (Pwned as intended) | Akamai, EdgeWorkers, NetStorage, S3 proxies, Varnish, Wasabi, Envoy | Found at scale with a 10,000-header wordlist, Param Miner and a worker plus validator agent loop — PortSwigger Research |
| 2026-12 | BART: Burp extension exposing Burp over MCP plus a Dockerized agent worker; needs Turbo Intruder's MCP server enabled | Burp Suite Pro | Author advises running it sandboxed — d0ge/bart |
| 2026-12 | Bambda scan checks for S3 response overrides and Akamai variable disclosure | Burp Suite | PortSwigger/bambdas repository |
| current | Akamai Enhanced Debug (`Akamai-Debug` + token) with Pragma debugging disabled by default | Akamai Property Manager | Remediation path for Pragma leaks — Akamai TechDocs |
| 1.33.0 | Envoy: no address is internal unless `internal_address_config` is set | Envoy | Changes the default trust model — Envoy docs |

No CVEs are assigned for most of these: they are configuration findings, so severity rests on the demonstrated impact.

---

## WAF / Filter / Defense Bypass

- Edge header stripping is often path-scoped: retest hits on static, API and error paths.
- Header names are case-insensitive. Several Pragma values are commonly sent comma-separated in one header to cut request count; if a combined header returns nothing, retry each value alone before concluding.
- For URL-building edge scripts, use the PortSwigger URL validation bypass cheat sheet (userinfo `@`, backslashes, encoded delimiters) rather than ad hoc payloads.
- An origin reachable directly bypasses every edge control; treat it as its own finding.

---

## Proving Impact (Safe PoC)

- **Debug leak:** one request and response showing the debug header, with secrets redacted to the first and last two characters. Do not use a leaked credential beyond a single read that proves its scope, and only against in-scope hosts.
- **Response override:** a content-type flip on an object you uploaded, or on a public static file with a harmless marker (`alert(document.domain)` only if the program allows XSS PoCs).
- **Cache-key gap:** poison only a URL carrying your unique cache-buster and show a second, clean client receiving it.
- **Envoy trust:** `x-envoy-force-trace` effect only; describe the retry amplification risk from the research instead of demonstrating it.
- **XFF trust:** access to an IP-restricted resource with a spoofed header, read-only.

---

## Detection / Defender View

- **CDN logs:** requests carrying `Pragma` values beginning with `akamai-x-`, `Akamai-Ew-Trace`, `Akamai-Debug` from non-corporate IPs; responses containing `X-Akamai-Session-Info` or `X-Cache-Key` to the internet.
- **Storage access logs:** S3 server access logs or CloudTrail data events with `response-content-type` or `response-content-disposition` in the request URI, especially values like `text/html` on script or upload paths.
- **Proxy telemetry:** external requests arriving with `X-Envoy-*` headers; spikes in upstream retries or per-try timeouts tied to single client requests; `x-envoy-internal: true` on traffic that entered through the public listener.
- **Header-fuzzing patterns:** thousands of distinct header names from one client in a short window (Param Miner style) is a reliable scan signature.
- **Origin exposure:** origin web servers receiving traffic from non-CDN source ranges.

---

## Remediation

- **Akamai:** enable Enhanced Debug (token-based `Akamai-Debug`) and keep "Disable Pragma Debugging" on; never store secrets in `PMUSER_` variables that are not marked hidden or sensitive; restrict EdgeWorkers debug keys and rotate any key that appeared in a response.
- **Edge scripts:** build upstream URLs from fixed hosts and validated paths, never by concatenating request input after a hostname.
- **Storage proxies:** do not sign or forward client-supplied `response-*` parameters; allowlist the query parameters a proxy passes to S3; set `Content-Type` and `Content-Disposition: attachment` on upload at write time; serve user content from a separate sandbox domain.
- **Caches:** include every parameter and header that changes the response in the cache key, or strip it before the cache.
- **Envoy:** set `use_remote_address` and `xff_num_trusted_hops` to match the real proxy chain, define `internal_address_config` explicitly, keep the admin interface off public listeners.
- **Client IP:** derive it from the rightmost address added by a trusted proxy; ignore client-sent `X-Real-IP`, `True-Client-IP` and similar unless set by your edge.
- **Origin:** accept traffic only from CDN ranges or with authenticated origin pulls / mTLS.

```yaml
# Envoy HCM (sketch): one trusted proxy in front, explicit internal ranges
use_remote_address: false
xff_num_trusted_hops: 1
internal_address_config:
  cidr_ranges:
    - address_prefix: 10.20.0.0
      prefix_len: 16
```

---

## Engagement Cheatsheet

```bash
# layers
curl -sk -D- -o /dev/null https://target/ | grep -iE '^(server|via|x-cache|x-varnish|x-amz|x-envoy|cf-ray|akamai)'
# Akamai debug exposure
curl -sk -D- -o /dev/null https://target/ -H 'Pragma: akamai-x-get-cache-key, akamai-x-get-extracted-values' | grep -iE 'cache-key|session-info|true-ttl'
# S3 override through a proxy
curl -sk -D- -o /dev/null 'https://assets.target/a.js?response-content-type=text/plain' | grep -i content-type
# Envoy trust (benign)
curl -sk -D- -o /dev/null https://target/ -H 'x-envoy-force-trace: true' | grep -i request-id
# Burp: Param Miner > Guess headers with the BART header wordlist on each request type; triage hits against vendor docs
```

---

## Pitfalls & OPSEC

- A debug header in a response can be added by the origin, not the CDN; confirm which layer produced it before naming the vendor.
- `Akamai-X-True-Ttl` alone shows exposure, not impact; programs usually want the leaked data or the cache-key insight that it enables.
- Leaked edge credentials often belong to the customer's other accounts or vendors: using them can take you out of scope immediately.
- S3 presigned URLs sign their query string; a "works with my presigned URL" result is usually expected behaviour, not a bug.
- Retry, timeout and failover headers affect shared infrastructure; one test request can become hundreds upstream.
- Header guessing is loud and can trigger WAF bans across a whole CDN account; throttle and test from a dedicated IP.

---

## Key References

- MITRE ATT&CK T1190, T1552, T1595.002; CWE-489, CWE-215, CWE-348, CWE-79, CWE-918, CWE-200; OWASP A05:2021, A02:2025, A01:2021, A01:2025; WSTG-CONF-01, WSTG-CONF-02; CAPEC-141, CAPEC-664, CAPEC-63.
- PortSwigger Research — Pwned as intended (2026-12-12) — https://portswigger.net/research/pwned-as-intended
- d0ge/bart — https://github.com/d0ge/bart
- Akamai — Pragma headers — https://techdocs.akamai.com/edge-diagnostics/docs/pragma-headers
- Akamai — Enhanced Debug — https://techdocs.akamai.com/property-mgr/docs/enhanced-debug
- AWS — GetObject — https://docs.aws.amazon.com/AmazonS3/latest/API/API_GetObject.html
- Envoy — HTTP header manipulation — https://www.envoyproxy.io/docs/envoy/latest/configuration/http/http_conn_man/headers
- MDN — X-Forwarded-For — https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/X-Forwarded-For
- PortSwigger param-miner — https://github.com/PortSwigger/param-miner ; bambdas — https://github.com/PortSwigger/bambdas
- PortSwigger — URL validation bypass cheat sheet — https://portswigger.net/web-security/ssrf/url-validation-bypass-cheat-sheet
- Cloudflare — Protect your origin server — https://developers.cloudflare.com/fundamentals/basic-tasks/protect-your-origin-server/
- Companion file: [arsenal](arsenal.md) (header lists, probe scripts, triage matrix)
