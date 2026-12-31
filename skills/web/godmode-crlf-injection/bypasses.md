# CRLF & Header Injection — Bypass Ladder

Companion to [SKILL.md](SKILL.md). Each rung names the defense it targets. Authorized testing only.

| # | Defense observed | Try | Why it can work |
|---|---|---|---|
| 1 | Strips the `\r\n` pair only | `%0a` alone, `%0d` alone | Firefox splits on bare LF (Heyes 2026); many servers treat LF as a line end |
| 2 | Filter stops at NUL | `%00%0d%0a` | cpp-httplib v0.17.3-v0.18.3 missed CRLF prefixed with a null byte (CVE-2025-0825) |
| 3 | One decoding pass before the check | `%250d%250a` | a later layer (proxy, framework, app) decodes again |
| 4 | ASCII-only blacklist | `%E5%98%8A` (U+560A) / `%E5%98%8D` (U+560D) | servers that truncate code points to their low byte produce `\n` / `\r` (PayloadsAllTheThings; Twitter 2015 case) |
| 5 | Query parameters sanitized | inject in the path: `/%0d%0aX:%20y` | path reaches `Location` or nginx `$uri` in `proxy_pass`/`return` |
| 6 | Header name blacklist (`Set-Cookie`) | case changes `sEt-CoOkIe`, leading space folding `%0d%0a%20Set-Cookie` | header names are case-insensitive; some intermediaries accept obsolete line folding |
| 7 | Value length limit | shortest impact header: `%0aSet-Cookie:a=b` | proves injection within tight limits |
| 8 | HTTP/2 or HTTP/3 front end rejects newlines | force HTTP/1.1 (`curl --http1.1`, Burp HTTP/1 toggle), or find request-side injection the proxy performs itself | protocol-layer rejection applies only to the hop that speaks H2/H3 |
| 9 | Escaping of `<>"'&` in the body | `Content-Encoding` injection with a compressed stream | escaping applies to compressed bytes; the browser decodes afterwards (Heyes 2026) |
| 10 | CSP on the page | inject `Content-Security-Policy-Report-Only` + reporting, or a weaker enforcing CSP | header-only impacts need no script execution |

Cross-surface encoding and WAF fingerprinting: `godmode-waf-bypass`.
