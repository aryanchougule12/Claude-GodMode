# CORS Comparator-Flaw & Bypass Playbook — `godmode-cors`

Every origin-validation flaw paired with the server logic that causes it, the test origin that proves it, and the observable it leaves. **Authorized testing only.** `SKILL.md` carries the curated subset.

---

## 1. Comparator-flaw tree (server-side origin check → exploit origin)

| Server comparison logic | Accepts | Exploit origin you register/control |
|---|---|---|
| `origin == allowlistEntry` (exact) | only exact members | **none — correct control**; pivot to subdomain/null |
| reflect any `Origin` unconditionally | everything | any domain you own |
| `origin.endsWith("target.example")` (no leading dot) | `https://eviltarget.example` | register a look-alike ending in the target's domain |
| `origin.endsWith(".target.example")` | any real subdomain only | not registrable; chain subdomain XSS/takeover |
| `origin.contains("target.example")` | `https://target.example.evil.test`, `https://eviltarget.example` (and `https://evil.test/target.example` if a full URL is checked) | yours |
| `origin.startsWith("https://target.example")` | `https://target.example.evil.test`, `https://target.example@evil.test`* | yours |
| `origin.startsWith("https://target")` | `https://target.evil.test` | yours |
| regex `target\.example` (unanchored) | `https://nottarget.example.evil` / `https://sub.target.example.io` | yours |
| regex `target.example` (unescaped dot) | `https://targetXexample.evil.test` | register `targetxexample...` |
| split on `.` and compare labels wrongly | varies | craft label set |
| trust any `*.target.example` | any subdomain | XSS/takeover a real subdomain |
| compare host only (scheme ignored) | `http://target.example` | downgrade / mixed-content |
| strip port before compare | `https://target.example:1337` | any port |
| trust literal `null` | `Origin: null` | sandboxed iframe / `data:` / `blob:` |

\* Userinfo tricks (`@`) matter more for redirect/SSRF validators than for the browser-sent `Origin`, which the browser computes — but server-side origin *parsers* that re-parse the header can still be fooled; test empirically.

## 2. null-origin producers

```text
- <iframe sandbox="allow-scripts" srcdoc="..."> (no allow-same-origin)  -> Origin: null
- data:text/html,<script>...</script>                                  -> Origin: null
- blob: documents                                                      -> Origin: null
- some cross-origin redirects / meta-refresh chains                    -> Origin: null
```

Defeats: an allowlist that includes the literal string `null` (common dev/test leftover). `ACAO: null` + `ACAC: true` is exploitable from any of the above contexts.

## 3. Wildcard + credentials reflection bug

```text
Config:  allow_origins = ['*'] ,  allow_credentials = True   (Starlette/FastAPI-style and others)
Browser rule says ACAO:* cannot carry credentials, so some middleware "helpfully" REFLECTS the
request Origin instead of emitting literal '*'. Result: ACAO:<your origin> + ACAC:true.
=> Always send a concrete Origin header and read the response; don't assume '*' config = safe.
```

## 4. Preflight (`OPTIONS`) pitfalls

```text
- Non-simple request (custom header / non-simple content-type / non-GET-POST-HEAD) triggers a
  preflight. The server must reflect your origin AND allow the method/headers on the OPTIONS too,
  or the real request never fires — a reflection seen only on the actual response is a false win.
- Some servers reflect on the actual request but NOT the preflight (or vice versa). Test both.
- Access-Control-Allow-Headers / -Methods that are reflected/wildcarded widen what you can send.
- Access-Control-Max-Age caches the preflight; a permissive cached preflight persists.
```

## 5. Alternate-header allowlists

Some apps key CORS/trust decisions on a header other than `Origin` (e.g. `Referer`, a custom `X-Origin`, or an app-level "host" param). If the ACAO is derived from such a header, fuzz *that* header with the same comparator-flaw matrix.

## 6. Internal-service reach (bypass CORS entirely)

```text
- Localhost/internal services with wildcard or reflected CORS: a page on the victim's machine reads
  them directly.
- DNS rebinding: hostname resolves to your IP (load JS), then re-resolves to 127.0.0.1 / RFC1918;
  subsequent fetches are SAME-ORIGIN, so CORS doesn't apply at all. Short TTL + two A records.
- Private Network Access (PNA): modern Chrome sends a preflight for public->private subresource
  requests; a target that doesn't honor PNA (or a service with permissive CORS) is reachable.
  See godmode-ssrf.
```

## 7. What is NOT a bypass (avoid false positives)

- `ACAO: *` **without** `ACAC: true` on a public endpoint — low/no impact unless it leaks secrets unauthenticated.
- Reflection with **no** credentials echoed and the data is already public.
- A reflection that only appears on the actual response but the preflight blocks the real request.
- A credentialed cross-site read only works with credentials the browser attaches itself: `SameSite=None; Secure` cookies (blocked or partitioned by default in Safari and Firefox), HTTP Basic/NTLM/Negotiate and TLS client certificates. `Lax`/`Strict` cookies are sent only from a same-site origin (a chained subdomain). Bearer tokens in an `Authorization` header are not attached automatically, so reflection on a token-only API is not a data-theft bug by itself. Test the target's real auth model and browser (MDN third-party cookies; Fetch Standard).

## 8. Detection note (for the report)

Tells left behind: per-request-varying `ACAO` (reflection), especially with `ACAC: true`; unusual `Origin` values (`null`, lookalike domains, attacker domains) in access logs; bursts of credentialed cross-origin reads from one external referrer; preflights for unusual methods/headers. Tie the chosen bypass to the exact validator flaw and what the client's logging did/didn't surface.
