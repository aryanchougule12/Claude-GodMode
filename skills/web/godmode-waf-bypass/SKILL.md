---
name: godmode-waf-bypass
description: "Web Application Firewall and input-filter bypass for authorized testing: fingerprint the WAF, isolate the trigger, then bypass via documented request-body inspection limits (Cloudflare, AWS WAF, Azure, Cloud Armor, Akamai), Unicode normalization and code-point tricks (Lost in Translation 2025, REcollapse), parser differentials in JSON/multipart/XML/URL (joernchen 2025, WAFFLED), content-type and charset confusion (CRS/ModSecurity CVEs), JSON-in-SQL (Team82), multipart boundary and filename parsing, chunked and HTTP/2 transport, path normalization (/;/, /..;/, double encoding), method override, case/comment/keyword mutation, sqlmap tampers and origin-IP discovery. Canonical bypass reference for the library. Load when a payload that should work is blocked (403/406/challenge), when confirming a WAF in front of a target, or when tuning SQLi/XSS/SSTI/RCE payloads past a filter."
version: "1.2.0"
last_verified: "2026-12-31"
category: web
surface: "Web application behind a WAF / CDN"
severity: high
difficulty: advanced
triggers:
  - "waf bypass"
  - "bypass web application firewall"
  - "cloudflare bypass"
  - "modsecurity bypass"
  - "403 blocked payload"
  - "wafw00f"
  - "origin ip discovery"
  - "filter evasion"
  - "unicode normalization bypass"
  - "request body size limit waf"
tags:
  - waf-bypass
  - evasion
  - encoding
  - web
  - filter-evasion
  - parser-differential
mitre:
  - T1190
  - T1027
cwe:
  - CWE-693
  - CWE-436
  - CWE-180
owasp:
  - "A03:2021"
  - "A05:2025"
  - "A05:2021"
  - "A02:2025"
capec:
  - CAPEC-120
  - CAPEC-267
tools:
  - wafw00f
  - burp-suite
  - recollapse
  - sqlmap
  - nuclei
  - ffuf
prerequisites:
  - godmode-rules-of-engagement
related:
  - godmode-sqli
  - godmode-xss
  - godmode-ssti
  - godmode-parameter-pollution
  - godmode-request-smuggling
  - godmode-path-traversal
  - godmode-file-upload
authorization: required
sources:
  - title: "PortSwigger Research — Top 10 web hacking techniques of 2025 (#4 Unicode normalization, #10 parser differentials)"
    url: "https://portswigger.net/research/top-10-web-hacking-techniques-of-2025"
    date: "2026-02-05"
    kind: research
  - title: "Ryan Barnett & Isabella Barnett — Lost in Translation: Exploiting Unicode Normalization (Black Hat USA 2025)"
    url: "https://i.blackhat.com/BH-USA-25/Presentations/USA-25-Barnett-Lost-In-Translation-Exploiting-Unicode-compressed.pdf"
    date: "2025-08"
    kind: talk
  - title: "joernchen — Parser Differentials: When Interpretation Becomes a Vulnerability (OffensiveCon 2025)"
    url: "https://www.offensivecon.org/speakers/2025/joernchen.html"
    date: "2025-05"
    kind: research
  - title: "Gareth Heyes — Bypassing character blocklists with unicode overflows"
    url: "https://portswigger.net/research/bypassing-character-blocklists-with-unicode-overflows"
    date: "2025-01-28"
    kind: research
  - title: "REcollapse — regex and normalization fuzzing helper (0xacb)"
    url: "https://github.com/0xacb/recollapse"
    date: "2022-11"
    kind: tool
  - title: "ActiveScan++ 2.0.3 (Unicode processing checks)"
    url: "https://github.com/PortSwigger/active-scan-plus-plus"
    date: "2025-01-23"
    kind: tool
  - title: "Cloudflare docs — WAF managed rules, maximum body size"
    url: "https://developers.cloudflare.com/waf/managed-rules/"
    date: "2026-12"
    kind: docs
  - title: "Microsoft Learn — Application Gateway WAF request size limits and inspection limit"
    url: "https://learn.microsoft.com/en-us/azure/web-application-firewall/ag/application-gateway-waf-request-size-limits"
    date: "2026-02-25"
    kind: docs
  - title: "Microsoft Learn — Azure Front Door limits (WAF request body inspection 128 KB)"
    url: "https://learn.microsoft.com/en-us/azure/azure-resource-manager/management/azure-subscription-service-limits"
    date: "2026-12"
    kind: docs
  - title: "AWS WAF Developer Guide — Managing body inspection size limits"
    url: "https://docs.aws.amazon.com/waf/latest/developerguide/web-acl-setting-body-inspection-limit.html"
    date: "2026-12"
    kind: docs
  - title: "Google Cloud Armor — Preconfigured WAF rules overview (request body inspection up to 64 kB)"
    url: "https://docs.cloud.google.com/armor/docs/waf-rules"
    date: "2026-12"
    kind: docs
  - title: "Akamai TechDocs — Request body settings (inspection limit default 8 KB; 8/16/32)"
    url: "https://techdocs.akamai.com/terraform/docs/request-body-settings"
    date: "2026-12"
    kind: docs
  - title: "Claroty Team82 — {JS-ON: Security-OFF}: abusing JSON-based SQL to bypass WAF"
    url: "https://claroty.com/team82/research/js-on-security-off-abusing-json-based-sql-to-bypass-waf"
    date: "2022-12-08"
    kind: research
  - title: "WAFFLED: Exploiting Parsing Discrepancies to Bypass Web Application Firewalls (arXiv:2503.10846)"
    url: "https://arxiv.org/abs/2503.10846"
    date: "2025-03"
    kind: research
  - title: "NVD — CVE-2022-39955 / CVE-2022-39956 (CRS charset and multipart encoding bypasses)"
    url: "https://nvd.nist.gov/vuln/detail/CVE-2022-39956"
    date: "2022-09-20"
    kind: cve
  - title: "NVD — CVE-2023-38199 (CRS multiple Content-Type headers)"
    url: "https://nvd.nist.gov/vuln/detail/CVE-2023-38199"
    date: "2023-07-13"
    kind: cve
  - title: "NVD — CVE-2024-1019 (ModSecurity v3 path decoding before path/query split)"
    url: "https://nvd.nist.gov/vuln/detail/CVE-2024-1019"
    date: "2024-01-30"
    kind: cve
  - title: "NVD — CVE-2026-21876 (CRS rule 922110 multipart charset check)"
    url: "https://nvd.nist.gov/vuln/detail/CVE-2026-21876"
    date: "2026-01-08"
    kind: cve
  - title: "Orange Tsai — Breaking Parser Logic (Black Hat USA 2018)"
    url: "https://i.blackhat.com/us-18/Wed-August-8/us-18-Orange-Tsai-Breaking-Parser-Logic-Take-Your-Path-Normalization-Off-And-Pop-0days-Out-2.pdf"
    date: "2018-08"
    kind: talk
  - title: "GoSecure — A scientific notation bug in MySQL left AWS WAF clients vulnerable to SQL injection"
    url: "https://www.gosecure.net/blog/2021/10/19/a-scientific-notation-bug-in-mysql-left-aws-waf-clients-vulnerable-to-sql-injection/"
    date: "2021-10-19"
    kind: research
  - title: "James Kettle — HTTP/2: The Sequel is Always Worse"
    url: "https://portswigger.net/research/http2"
    date: "2021-08"
    kind: research
  - title: "The Register — Cloudflare fixes ACME validation flaw that bypassed WAF to origin"
    url: "https://www.theregister.com/2026/01/20/cloudflare_fixes_acme_validation/"
    date: "2026-01-20"
    kind: blog
  - title: "Ethiack (Bruno Mendes) — Bypassing WAFs for fun and JS injection with parameter pollution"
    url: "https://ethiack.com/info-hub/research/bypassing-wafs-for-fun-and-js-injection-with-parameter-pollution"
    date: "2025-08-04"
    kind: research
  - title: "Hacktron — React2Shell Vercel WAF bypass (multipart parser differentials)"
    url: "https://www.hacktron.ai/blog/react2shell-vercel-waf-bypass"
    date: "2026-05-04"
    kind: research
  - title: "sqlmap — tamper scripts (1.10)"
    url: "https://github.com/sqlmapproject/sqlmap/tree/master/tamper"
    date: "2026-12"
    kind: tool
  - title: "wafw00f — WAF fingerprinting tool"
    url: "https://github.com/EnableSecurity/wafw00f"
    kind: tool
  - title: "FoxIO — JA4+ network fingerprinting suite"
    url: "https://github.com/FoxIO-LLC/ja4"
    date: "2026-12"
    kind: tool
  - title: "OWASP CRS — Core Rule Set"
    url: "https://coreruleset.org/"
    kind: docs
---

# WAF Bypass / Filter Evasion — Offensive Testing Methodology

A WAF is a signature-and-heuristics layer in front of the application. It is defence in depth, not a fix, and nearly
every bypass has one root cause: **the WAF and the application decode, parse, normalize or route the same request
differently, or the WAF never inspects the bytes that matter.** This skill is the library's canonical bypass
reference: [bypasses.md](bypasses.md) holds the long ladders (one copy, linked from `godmode-sqli`, `godmode-xss`,
`godmode-ssti` and others) and [arsenal.md](arsenal.md) the payload sets.

> **Authorization:** Evasion is only for proving that an *authorized* finding is reachable despite the WAF. Report
> the bypass and the underlying bug together. Origin-IP discovery and WAF tuning traffic can touch infrastructure or
> trip rate limits outside the program's expectations: confirm scope and rules first. See `godmode-rules-of-engagement`.

## Quick Workflow

1. **Confirm and fingerprint** the WAF (wafw00f, block page, headers, cookies). Vendor tells you which limits apply.
2. **Isolate the trigger**: binary-search the blocked payload down to the token, byte or location that blocks.
3. **Pick the axis** with the best documented odds: body-size limit → parser differential (JSON/multipart/URL) →
   content-type/charset → Unicode normalization → path normalization → encoding/case/comment mutation → transport.
4. **Confirm at the sink** with a benign marker; a mutation that passes the WAF but does not execute is not a finding.
5. **Or go around it**: origin reachable directly, or an exempted path.
6. **Report** clean-blocked vs mutated-executed side by side, plus the WAF-owner fix and the app fix.

---

## Reconnaissance & Surface Mapping

```bash
wafw00f -a https://target.example/
curl -s -o /dev/null -w '%{http_code}\n' "https://target.example/?x=<script>alert(1)</script>"   # see the block
```

| WAF | Tells | Probe first |
|---|---|---|
| **Cloudflare** | `Server: cloudflare`, `cf-ray`, `__cf_bm`, 1020 / challenge page, `cf-mitigated` | body limit (plan-dependent), origin IP, exempted paths, JSON/multipart, Unicode |
| **AWS WAF** | `x-amzn-requestid`, `x-amz-cf-id` (CloudFront), 403 with AWS request id | body inspection size and oversize handling, JSON parsing fallback, MySQL scientific notation (2021) |
| **Azure AppGW / Front Door** | `x-azure-ref`, DRS/CRS block page, `x-ms-*` | inspection limit vs max body size, Detection mode, multipart/JSON |
| **Google Cloud Armor** | `Via: 1.1 google`, Google 403 page | body inspection window, preconfigured rule sensitivity |
| **Akamai** | `AkamaiGHost`, `x-akamai-*`, `ak_bmsc` | body inspection size, URL normalization, Expect/desync history (CVE-2025-32094) |
| **F5 BIG-IP ASM / Imperva** | `TS*`/`BIGipServer` cookies, support id; `incap_ses`, `visid_incap`, `X-Iinfo` | encoding normalization, chunked, parameter pollution, origin |
| **ModSecurity / CRS** | generic 403, paranoia-level behaviour | CRS/ModSecurity version vs the CVEs below, comment/encoding mutations |

---

## Detection & Triage

```text
Full payload blocked ........................ remove halves until it passes -> isolates the signature token
Only a keyword blocks ....................... case / comment / fragment / normalization (bypasses.md 2, 10)
Only a byte blocks (< > ' ") ................ encode, fullwidth, normalization candidates (arsenal.md 1, 1b)
Blocked in a small body, allowed in a big one  body inspection limit (bypasses.md 1)
Blocked as form, allowed as JSON/multipart .. content-type flip / parser differential (bypasses.md 3, 4, 6)
Blocked on /admin, allowed on /;/admin ...... path normalization (bypasses.md 8)
Everything blocked, even benign requests .... client-fingerprint / bot layer, not payload rules (bypasses.md 14)
```

Baseline every mutation against a known-blocked and a known-allowed request so you attribute the result to the
change, not to rate limiting or a challenge.

---

## Exploitation

Each class: what it defeats → technique → safe confirmation → fix for the WAF owner. Full ladders in [bypasses.md](bypasses.md).

### 1. Request-body inspection limits (oversize and padded bodies)

WAFs inspect only the first part of a body. Documented limits (read 2026-12-31):

| WAF | Inspected body | Notes |
|---|---|---|
| Cloudflare managed rules | Enterprise 128 KB; Free 1 MB; other paid plans lower by default | `http.request.body.truncated` exists for custom rules (Enterprise) |
| Azure Application Gateway WAF | 128 KB (CRS 3.1 and older); CRS 3.2+/DRS: configurable up to 2 MB, default 128 KB | inspection limit can be set below max body size; Detection mode ignores the rest |
| Azure Front Door WAF | 128 KB | |
| AWS WAF | ALB default 8 KB (8/16/32/48/64 KB); AppSync fixed 8 KB; CloudFront, API Gateway, Cognito, App Runner, Verified Access default 16 KB, up to 64 KB | only the first N bytes are forwarded to AWS WAF; each rule's oversize handling (Continue / Match / No match) decides the rest; no body inspection for gRPC |
| Google Cloud Armor | up to 64 kB of the request body, configurable | preconfigured rules include `json-sqli-canary` / CRS `942550` for JSON-based SQLi |
| Akamai App & API Protector | default 8 KB; options 8, 16, 32 KB | `request_body_inspection_limit` per configuration, overridable per policy |

```text
{"pad":"AAAA...(step 8K,16K,64K,128K,1M)...","q":"' OR 1=1-- -"}
```
Confirm: unpadded payload blocked; padded payload executes the marker; padded benign request allowed. Fix: block or
challenge bodies larger than the inspection window (AWS oversize handling, Cloudflare `body.truncated`), set the Azure
inspection limit equal to the max body size, and cap bodies at the edge to what the WAF inspects.

### 2. Unicode normalization and code-point tricks

If the app applies NFKC/NFKD, case folding, Windows best-fit mapping or code-point truncation **after** the WAF looked
at the raw string, fullwidth and compatibility characters become ASCII metacharacters at the sink:

```text
＜script＞alert(document.domain)＜/script＞      ＇ OR 1=1-- -      ｓｅｌｅｃｔ (NFKC → select)
```
Measure, do not guess: `recollapse -m 3 -e 1 "<payload>"` generates normalization variants per position; ActiveScan++
2.0.3 flags Unicode processing issues; Heyes (PortSwigger, 2025-01-28) documented "unicode overflow": a character
stored in one byte keeps its low byte (U+4E3C → `<`). Research:
Barnett and Barnett, "Lost in Translation: Exploiting Unicode Normalization" (Black Hat USA 2025, #4 of the
PortSwigger Top 10 2025). Fix: normalize once, before validation and before WAF inspection; reject non-ASCII in
fields that never need it.

### 3. Parser differentials (JSON, multipart, XML, URL, headers)

Feed both components the same ambiguous input and look for divergent interpretation (joernchen 2025, #10 of the Top
10 2025; WAFFLED automated it against AWS, Azure, Cloud Armor, Cloudflare and ModSecurity):

```json
{"q":"benign","q":"' OR 1=1-- -"}
{"q":"\u0027 OR 1=1-- -"}
```
Fix: RFC-strict parsing at the edge, reject duplicate keys/parameters and invalid encodings, share the canonical form.

### 4. Content-type and charset confusion (documented cases)

Duplicate `Content-Type` headers (CVE-2023-38199), multiple `charset` names (CVE-2022-39955), encoded multipart parts
(CVE-2022-39956, ModSecurity CVE-2022-48279), earlier-part charset missed by rule 922110 (CVE-2026-21876, CRS < 4.22.0
/ 3.3.8). Test only charsets the back end actually honours. Fix: one allowed Content-Type and charset per endpoint,
reject duplicates, keep CRS/ModSecurity current.

### 5. JSON inside SQL (Team82, 2022)

Use a database JSON expression as the always-true term instead of `1=1` (exact PostgreSQL, SQLite and MySQL forms in
[bypasses.md](bypasses.md) section 5). The five vendors named in 2022 (Palo Alto, F5, AWS, Cloudflare, Imperva) added JSON parsing; still test other and
self-hosted WAFs.

### 6. Multipart boundary and filename parsing

Duplicate `boundary=` (Hacktron 2026: WAF read the last, busboy the first), per-part `charset=utf16le`, a fake
`--boundary-- ` terminator, non-UTF-8 header bytes that make the WAF fail open, duplicate `filename=` (CVE-2026-44974),
RFC 5987 `filename*=`, per-part `Content-Transfer-Encoding`. Confirm which copy the app reads with a benign value
first. Variants: [arsenal.md](arsenal.md) 6c.

### 7. Chunked transfer and HTTP/2 handling

Split the signature across chunks where the WAF inspects chunks without reassembly; on HTTP/2 front ends, look for
block decisions made before the body and HTTP/2→HTTP/1.1 translation differences (Kettle 2021). Exact chunk example
in [bypasses.md](bypasses.md) section 7; desync mechanics in `godmode-request-smuggling`.

### 8. Path normalization

```text
/;/admin   /foo/..;/admin   /admin;x=1        Tomcat path parameters behind a proxy (Orange Tsai, Black Hat USA 2018)
/%2561dmin   //admin   /admin/.               double decoding, duplicate slash, dot segment
```
ModSecurity v3 < 3.0.12 decoded `%3F` before splitting path from query, hiding path payloads (CVE-2024-1019).
Cloudflare skipped WAF checks on `/.well-known/acme-challenge/<token>` when the token matched any active challenge (not one for that hostname); fixed 2025-10-27, disclosed January 2026.
Fix: normalize the path once at the edge and match rules on the normalized form; never exempt a path prefix blindly.

### 9. Method override, case/comment/keyword mutation, tampers, pollution

`X-HTTP-Method-Override`, `_method`, HEAD-for-GET; `UnIoN/**/SeLeCt`, `/*!50000UNION*/`, `UNIOUNIONN`; MySQL scientific
notation against AWS WAF (GoSecure 2021, sqlmap `scientific`); >100 parameters against Lua-Nginx WAFs (`luanginx`);
duplicate-parameter splitting (`godmode-parameter-pollution`; Ethiack 2025-08-04: 17.6% of 17 WAF configurations
passed a plain `';alert(1),'`, 70.6% passed its line-break split payload). Tamper selection table: [bypasses.md](bypasses.md) section 11.

### 10. Go around it: origin IP and client fingerprints

Passive origin discovery (CT logs, historical DNS, MX/SPF, favicon hash, staging hosts) then one benign
`curl --resolve` to prove reachability, in scope only. If benign requests are challenged too, you are hitting a
bot-management layer that scores TLS (JA3/JA4) and header order: coordinate with the program (allow-listed test
identity or header, or Burp's browser) rather than treating fingerprint spoofing as the finding.

---

## Payload Arsenal

Per-byte encodings, Unicode normalization candidates, per-context SQLi/XSS/command/path sets, body padding generator,
multipart variants and tamper chains: [arsenal.md](arsenal.md). Ladders, documented limits and fixes:
[bypasses.md](bypasses.md).

---

## Current Techniques & Recent CVEs

| Date | Technique / CVE | Applies to | Source |
|---|---|---|---|
| 2025-08 | **Unicode normalization exploitation** ("Lost in Translation", #4 Top 10 2025) | apps normalizing after the WAF | Barnett & Barnett, Black Hat USA 2025 |
| 2025-05 | **Parser differentials** methodology (#10 Top 10 2025) | any multi-parser chain | joernchen |
| 2025-01-28 | **Unicode overflow** truncation to ASCII metacharacters | libraries truncating code points | Heyes, PortSwigger |
| 2026-01 | **CVE-2026-21876** CRS rule 922110 checks only the last multipart part's charset | CRS < 4.22.0 / 3.3.8 | CVE record |
| 2026-05 | **Multipart differentials against Vercel's WAF**: duplicate `boundary=`, per-part UTF-16LE charset, fake terminator, non-UTF-8 header byte (fail-open) | WAF in front of busboy | Hacktron 2026-05-04 |
| 2026-01 | **Cloudflare ACME-challenge path**: WAF skipped when the token matched any active challenge | Cloudflare (fixed 2025-10-27) | The Register 2026-01-20 |
| 2025-08 | **Parameter-pollution splitting** (17.6% plain vs 70.6% line-break split across 17 WAF configs) | ASP.NET / Node behind WAFs | Ethiack 2025-08-04 |
| 2025-08 | **CVE-2025-32094** Akamai `OPTIONS` + `Expect: 100-continue` + obsolete line folding discrepancy between Akamai servers | Akamai Ghost before 2025-03-26 | CVE record; `godmode-request-smuggling` |
| 2025-03 | **WAFFLED** parsing-discrepancy bypasses (JSON, multipart, XML) | AWS, Azure, Cloud Armor, Cloudflare, ModSecurity | arXiv 2503.10846 |
| 2025-02 | **CVE-2025-27110** libmodsecurity 3.0.13 misses HTML entities with leading zeros | ModSecurity 3.0.13 | CVE record |
| 2024-01 | **CVE-2024-1019** ModSecurity v3 decodes the URL before splitting path and query | ModSecurity 3.0.0-3.0.11 | CVE record |
| 2023-07 | **CVE-2023-38199** multiple Content-Type headers | CRS through 3.3.4 | CVE record |
| 2022-12 | **JSON inside SQL** | signature WAFs without JSON grammar | Team82 |
| 2022-09 | **CVE-2022-39955 / 39956** charset and multipart encoding bypasses | CRS < 3.2.2 / 3.3.3 | CVE records |
| 2021-10 | **MySQL scientific notation** (`1.e(`) | AWS WAF SQLi rules at the time | GoSecure |

All CVE rows were checked against cvelistV5 records on 2026-12-31.

## WAF / Filter / Defense Bypass

This skill is the bypass reference. Layering for hardened targets: body-size window + parser differential + mutation.
Keep `godmode-parameter-pollution` (duplicate parameters) and `godmode-request-smuggling` (desync) in reach.

## Proving Impact (Safe PoC)

- Deliver the pair: clean payload **blocked** (status, block-page or ray id) and mutated payload **executing** a benign
  marker (`alert(document.domain)`, `version()`, `id`, OAST callback), plus a benign control with the same mutation.
- For body-limit findings, report the measured window (the smallest padding that passes) and the vendor's documented limit.
- For origin bypass, one authorized request to the origin; no scanning or attacking the origin beyond the proof.
- Never use the bypass to run a destructive payload; the bypass is the finding.

## Detection / Defender View

- **In logs:** bursts of near-identical requests with incremental encoding/casing changes; oversized bodies with a
  small suspicious tail and `body.truncated` set; duplicate Content-Type headers, parameters or JSON keys; multipart
  with duplicate boundary/name; fullwidth or other non-ASCII characters in ASCII-only fields; `;`/`..;` in paths;
  method-override headers; direct-to-origin traffic from outside CDN ranges.
- **Telemetry:** WAF logs vs application logs for the same request id (a payload the app saw but the WAF logged as
  clean is a differential); alert on 403→200 flips for the same logical payload from one client.
- **Hunt:** origin exposed via CT/DNS history; WAF in Detection/monitor mode on production; inspection limit below the
  app's accepted body size.

## Remediation

- **Fix the vulnerability.** A bypassable WAF over a real bug is a real bug.
- **Inspect or reject:** block bodies that exceed the inspection window (or raise the window to the app's maximum);
  reject what the WAF cannot parse instead of passing it.
- **One canonical form:** normalize Unicode, decode and resolve paths once at the edge, reject duplicate
  parameters/keys/Content-Type headers and unknown charsets; RFC-strict JSON/multipart parsing shared with the app.
- **Lock the origin** to the CDN (source IP allow-list plus authenticated origin pulls or a secret header).
- **Keep rule sets current** (CRS 4.22.0+/3.3.8+, ModSecurity 3.0.14+) and run production WAFs in blocking mode.

## Engagement Cheatsheet

```bash
wafw00f -a https://target.example/                                   # 1. fingerprint
# 2. isolate trigger (binary search)   3. body padding ladder 8K/16K/64K/128K/1M
recollapse -m 3 -e 1 "<script>"                                      # 4. normalization variants
# 5. duplicate key / duplicate Content-Type / multipart boundary   6. /;/  /..;/  %2561
sqlmap -r req.txt --tamper=space2comment,between,randomcase           # 7. SQLi tampers
curl -s --resolve target.example:443:<origin-ip> https://target.example/   # 8. origin (in scope)
# 9. confirm marker at the sink; report blocked vs bypassed + WAF fix + app fix
```

## Pitfalls & OPSEC

- A mutation that passes the WAF but does not execute at the sink is useless: confirm the context (HTML/JS/SQL/path).
- Tuning traffic trips rate limits and bans: throttle, and agree a test identity with the program when needed.
- Body padding can hit the **app's** size limit (413) or cost the target money on metered APIs: step up gradually.
- WAFs change; a public bypass may already be fixed. Re-derive against the live target.
- Do not conclude "no WAF" from one 200: rules may be scoped to methods, paths or content types, or run in monitor mode.
- Challenge pages are a bot layer, not a payload signature: a different problem with a different fix.

## Key References

- CWE-693, CWE-436, CWE-180; OWASP A03:2021 / A05:2025 (injection reached), A05:2021 / A02:2025 (WAF misconfiguration); CAPEC-120, CAPEC-267; ATT&CK T1190, T1027.
- PortSwigger Top 10 of 2025 — https://portswigger.net/research/top-10-web-hacking-techniques-of-2025
- Barnett & Barnett — Lost in Translation (Black Hat USA 2025) — https://i.blackhat.com/BH-USA-25/Presentations/USA-25-Barnett-Lost-In-Translation-Exploiting-Unicode-compressed.pdf
- joernchen — Parser Differentials — https://www.offensivecon.org/speakers/2025/joernchen.html
- Heyes — unicode overflows — https://portswigger.net/research/bypassing-character-blocklists-with-unicode-overflows
- REcollapse — https://github.com/0xacb/recollapse ; ActiveScan++ — https://github.com/PortSwigger/active-scan-plus-plus
- Cloudflare managed rules body size — https://developers.cloudflare.com/waf/managed-rules/
- Azure AppGW WAF limits — https://learn.microsoft.com/en-us/azure/web-application-firewall/ag/application-gateway-waf-request-size-limits
- AWS WAF body inspection — https://docs.aws.amazon.com/waf/latest/developerguide/web-acl-setting-body-inspection-limit.html ; Cloud Armor — https://docs.cloud.google.com/armor/docs/waf-rules ; Akamai — https://techdocs.akamai.com/terraform/docs/request-body-settings
- Claroty Team82 — JSON-based SQL WAF bypass (2022-12-08) — https://claroty.com/team82/research/js-on-security-off-abusing-json-based-sql-to-bypass-waf
- WAFFLED (arXiv 2503.10846) — https://arxiv.org/abs/2503.10846
- Orange Tsai — Breaking Parser Logic (2018) — https://i.blackhat.com/us-18/Wed-August-8/us-18-Orange-Tsai-Breaking-Parser-Logic-Take-Your-Path-Normalization-Off-And-Pop-0days-Out-2.pdf
- GoSecure — MySQL scientific notation (2021-10-19) — https://www.gosecure.net/blog/2021/10/19/a-scientific-notation-bug-in-mysql-left-aws-waf-clients-vulnerable-to-sql-injection/
- Kettle — HTTP/2: The Sequel is Always Worse (2021) — https://portswigger.net/research/http2
- CRS/ModSecurity CVEs: CVE-2022-39955, CVE-2022-39956, CVE-2022-48279, CVE-2023-38199, CVE-2024-1019, CVE-2025-27110, CVE-2026-21876
- The Register — Cloudflare ACME (2026-01-20) — https://www.theregister.com/2026/01/20/cloudflare_fixes_acme_validation/
- Ethiack — parameter pollution (2025-08-04) — https://ethiack.com/info-hub/research/bypassing-wafs-for-fun-and-js-injection-with-parameter-pollution
- Hacktron — Vercel WAF multipart bypasses (2026-05-04) — https://www.hacktron.ai/blog/react2shell-vercel-waf-bypass
- sqlmap tampers — https://github.com/sqlmapproject/sqlmap/tree/master/tamper ; wafw00f — https://github.com/EnableSecurity/wafw00f ; JA4+ — https://github.com/FoxIO-LLC/ja4 ; OWASP CRS — https://coreruleset.org/
