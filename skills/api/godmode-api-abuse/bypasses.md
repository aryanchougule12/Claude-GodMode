# Rate-Limit & Anti-Automation Bypass Playbook — `godmode-api-abuse`

Each technique is paired with the control it defeats and what it leaves in logs. Authorized testing only. **First fingerprint the limiter**: send 30 identical sensitive requests and read the response — `429` after N, `Retry-After`, `X-RateLimit-*`, or a silent soft-fail tell you what it keys on. Then mutate that key.

---

## 0. Canonical rate-limit bypass ladder (linked from godmode-auth-bypass and godmode-mfa-bypass)

Walk it top to bottom; stop at the first rung that lets attempt N+1 *process*. Record which rung worked, because that is the fix.

| # | Rung | Request pattern | Source |
|---|---|---|---|
| 1 | Fingerprint the limiter | 30 identical requests; read `429`, `Retry-After`, `X-RateLimit-*`, lockout text, or a silent soft-fail | OWASP API4:2023 |
| 2 | Client-IP header trust | rotate `X-Forwarded-For` / `X-Real-IP` / `True-Client-IP` per request (§2) | PortSwigger Academy brute-force labs; PayloadsAllTheThings ffuf `-H "X-Forwarded-For: FUZZ"` |
| 3 | Counter reset by a success | interleave a valid login to *your own* account every N-1 attempts, if the per-IP counter resets on success | PortSwigger Academy "Flawed brute-force protection" |
| 4 | Path / case / query key | `/login/`, `/Login`, `/login?x=1`, `/api/v1//login` (§3, §6) | limiter keyed on raw path |
| 5 | Identity rotation | new session/token/API key; for per-account limits, a pool of your own test accounts (§4) | — |
| 6 | Many guesses per request | GraphQL aliases / array batching, JSON-RPC batch, REST array (`"password":["a","b",...]`) (§5, [`arsenal.md`](arsenal.md) §1) | Checkmarx GraphQL batching; PortSwigger "multiple credentials per request" lab |
| 7 | Race the counter | single-packet attack: `Engine.BURP2` + `gate`/`openGate` (§7) | PortSwigger "Smashing the state machine" (2023-08-09) |
| 8 | Unlimited sibling endpoint | old version, mobile, partner or GraphQL route to the same action (§10) | OWASP API9:2023 |
| 9 | Method / override | `X-HTTP-Method-Override`, `_method=` (§8) | — |
| 10 | Network-level key | IPv6 /64 rotation; JA3/TLS-fingerprint-keyed limiters (Burp has a recognisable JA3) — use a browser-driven client or a TLS-impersonating client; distributed sourcing only where the RoE allows | PayloadsAllTheThings "Brute Force & Rate Limit"; brutecat (2025-06-09) |

Ladder rules: one variable per rung; confirm the state change (OTP accepted, coupon applied), not a 200; keep attempt counts to what proves the bypass (e.g. show attempt 50 processed, then stop) and never lock out real users.

---

## 1. What is the limiter keyed on? (decide the attack)

| Observation | Keyed on | Try |
|---|---|---|
| `429` after N from one IP, resets by time | client IP | §2 header spoof, §6 distributed, §7 race |
| `429` tied to exact path | path string | §3 path/case mutation |
| `429` per account/token | identity | §4 token/account rotation, §5 batch/alias |
| `429` with `X-RateLimit-Remaining` | app-layer counter | §5 batch/alias, §7 race |
| no `429` ever | **no limiter** | it's API4/API6 directly — report it |

---

## 2. Header-based IP spoofing (limiter trusts client headers)

Defeats: edge/app limiters that read a client-supplied IP header instead of the socket peer.

```http
X-Forwarded-For: 1.2.3.4            X-Real-IP: 1.2.3.4           X-Client-IP: 1.2.3.4
X-Forwarded-Host: 1.2.3.4           X-Originating-IP: 1.2.3.4    True-Client-IP: 1.2.3.4
CF-Connecting-IP: 1.2.3.4           Forwarded: for=1.2.3.4       X-Forwarded-For: 1.2.3.4, 5.6.7.8
```

Rotate the value each request (Burp Intruder / Turbo Intruder, iterate `1.2.3.{1..255}`), or with ffuf:

```bash
ffuf -w passwords.txt:PASS -w ips.txt:IP -mode pitchfork -u https://target.tld/login -X POST \
     -d "username=test&password=PASS" -H "X-Forwarded-For: IP" -mc all
```

Observable: many requests from one socket IP with varying XFF.

---

## 3. Path / case / format mutation (limiter keys on exact path)

Defeats: limiters that hash the raw request path.

```http
POST /api/v1/login     POST /api/v1/login/      POST /api/v1//login
POST /API/v1/login     POST /api/v1/Login       POST /api/v1/login%2f
POST /api/v1/./login   POST /api/v1/login?      POST /api/v1/login;x=1
```

Backend must still route all of them to the handler — confirm the action processed.

---

## 4. Token / account / session rotation

Defeats: per-identity limiters. Rotate the auth token, session, or API key each request; use a pool of planted accounts for per-account limits. Some limiters reset the window on a fresh session — just re-authenticate.

---

## 5. Batching / aliases (count-per-request limiters)

Defeats: any per-HTTP-request counter. One request carries hundreds of operations. See [`arsenal.md`](arsenal.md) §1 for GraphQL alias, GraphQL batch, JSON-RPC batch, and REST-array payloads. This is usually the strongest bypass because it needs no IP/path tricks — the limiter never sees the operation count.

---

## 6. Query / body padding & distributed sourcing

```http
# naive key(url) differs when query differs
POST /api/v1/login?x=1   ?x=2   ?cachebust=<rand>
# distribute across source IPs where in scope (cloud functions, proxy pool) — coordinate with RoE
```

---

## 7. Race window (fire before the counter increments)

Defeats: check-then-increment limiters with a TOCTOU gap. Single-packet attack / concurrent burst lands N requests inside the window before the counter catches up. See [`arsenal.md`](arsenal.md) §2 and `godmode-race-condition`.

---

## 8. Method / override quirks

```http
X-HTTP-Method-Override: POST        _method=POST
# OPTIONS/HEAD not counted by the limiter but still trigger side effects on some stacks
```

---

## 9. Proxy/backend parser gap (HPP, duplicate keys)

Defeats: validation at the edge that disagrees with the app on which value wins.

```http
amount=10&amount=10000          {"role":"user","role":"admin"}
```

The edge/WAF sees the first value (allowed), the app uses the last (attacker). Framework-dependent — test, don't assume (PHP=last, ASP.NET=concatenates, Express=array, etc.).

---

## 10. Shadow / zombie / old-version endpoints

Old or undocumented endpoints frequently lack the limiter the current one added. Sweep `v1/v2/beta/internal/mobile/legacy` (see [`arsenal.md`](arsenal.md) §8) and run the brute where there's no control.

---

## 11. CAPTCHA / device-check evasion (note, don't over-engineer)

- CAPTCHA token **reuse**: is the solved token single-use, or can one token cover many requests?
- CAPTCHA only on the **UI path** but absent on the direct API endpoint → call the API directly.
- Device/fingerprint header is client-supplied → rotate or omit it.
- Report the *gap* (control is bypassable/optional); do not integrate paid solver services.

---

## Validation & detection note (for the report)

Every bypass must be confirmed end-to-end: did request N+1 actually **process** (OTP accepted, coupon applied, balance moved), or just return 200 with a soft failure? A silent soft-fail is not a bypass. Each technique leaves tells — rotating `X-Forwarded-For`, abnormal operations-per-request (batch/alias), traffic to deprecated versions, timing spikes (race). Tie the chosen bypass to what the client's limiter/monitoring did or didn't catch; the bypass working silently *is* the finding.
