# Host Header Validation Bypass Ladder — `godmode-host-header`

How Host checks fail, ordered from cheapest to most specialised. Authorized testing only. Each rung names the defence it defeats.

---

## 1. Validation that parses Host loosely

| Rung | Payload | Defeats |
|---|---|---|
| 1 | `Host: target.example:<payload>` | check strips or ignores the port, link builder keeps it |
| 2 | `Host: nottarget.example` | `endsWith("target.example")` without a leading dot |
| 3 | `Host: target.example.<oast>` | `startsWith` or `contains` checks |
| 4 | `Host: sub.target.example` | "any subdomain" rules; pair with `godmode-subdomain-takeover` |
| 5 | `Host: TARGET.example`, `Host: target.example.` | exact-match lists that do not normalize case or the root dot |

## 2. Front end and back end read different values

| Rung | Shape | Defeats |
|---|---|---|
| 6 | duplicate `Host` (both orders) | front end validates first, back end uses last (or the reverse) |
| 7 | absolute-URL request line + different `Host` | RFC 9112 says the request-target wins; some stacks use Host anyway |
| 8 | indented `Host` before the real one | obs-fold treated as continuation by one hop, as a header by another |
| 9 | HTTP/2 `:authority` vs `host` | HTTP/2 front end checks `:authority`, downgraded HTTP/1.1 back end gets `host` |
| 10 | `X-Forwarded-Host`, `X-Host`, `X-Forwarded-Server`, `X-HTTP-Host-Override`, `Forwarded: host=` | app trusts override headers that the edge forwards unstripped |
| 11 | list values: `X-Forwarded-Host: good, <oast>` | parser takes the last element, validator the first |

## 3. Validation keyed to the connection, not the request

| Rung | Shape | Defeats |
|---|---|---|
| 12 | valid request, then forged Host on the same keep-alive connection | front ends that route per connection after validating the first request |
| 13 | request smuggling to deliver the forged Host | full front-end bypass; see `godmode-request-smuggling` |

## 4. Validation only at one entry point

- Origin IP or origin hostname directly (bypasses the CDN's Host enforcement).
- Alternate ports and plain HTTP listeners.
- Legacy or mobile API hostnames on the same back end.

## 5. Reflection encoded in HTML but not in email links

- The page escapes the value, but the mailer template builds the link with a different helper that does not: always test the email, not only the page.
- Plain-text email parts carry the raw value even when the HTML part is escaped.

Stop at the first rung that proves the issue; record the exact request for the report.
