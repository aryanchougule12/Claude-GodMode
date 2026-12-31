---
name: godmode-race-condition
description: "Web race condition / TOCTOU testing for authorized engagements: detect and exploit limit-overrun races (coupon reuse, gift-card/withdrawal double-spend, vote/like inflation), multi-endpoint and single-endpoint collisions, time-sensitive (rate-limit/OTP) bypasses, and partial-construction races. Centers on James Kettle's single-packet attack (HTTP/2), the 2024 ping-frame/connection-warming refinement, last-byte synchronization (HTTP/1.1), and HTTP/3 variants, with Turbo Intruder, h2spacex, and Burp Repeater tab-groups, plus RyotaK's first-sequence-sync for breaking the single-packet size limit. Includes copy-paste Turbo Intruder templates (arsenal.md). Load when an action should only be allowed once or N times, when testing coupon/balance/transfer/OTP logic, or when you suspect a TOCTOU window between check and use."
version: "1.2.0"
last_verified: "2026-12-25"
category: web
surface: "Web application / API business logic"
severity: high
difficulty: advanced
triggers:
  - "race condition"
  - "toctou"
  - "single packet attack"
  - "limit overrun"
  - "double spend"
  - "coupon reuse race"
  - "turbo intruder"
  - "last byte sync"
  - "otp rate limit bypass"
tags:
  - race-condition
  - toctou
  - business-logic
  - http2
  - web
mitre:
  - T1190
cwe:
  - CWE-362
  - CWE-367
owasp:
  - "A04:2021"
  - "WSTG-BUSL-07"
capec:
  - CAPEC-26
tools:
  - burp-suite
  - turbo-intruder
  - ffuf
  - python
prerequisites:
  - godmode-rules-of-engagement
related:
  - godmode-request-smuggling
  - godmode-graphql
  - godmode-parameter-pollution
  - godmode-sqli
authorization: required
sources:
  - title: "PortSwigger — Race conditions (Web Security Academy)"
    url: "https://portswigger.net/web-security/race-conditions"
    kind: docs
  - title: "PortSwigger Research — Smashing the state machine: the true potential of web race conditions"
    url: "https://portswigger.net/research/smashing-the-state-machine"
    date: "2023-08"
    kind: research
  - title: "PortSwigger Research — The single-packet attack: making remote race-conditions 'local'"
    url: "https://portswigger.net/research/the-single-packet-attack-making-remote-race-conditions-local"
    date: "2023-10"
    kind: research
  - title: "GMO Flatt Security — Beyond the limit: expanding single-packet race condition with a first sequence sync"
    url: "https://flatt.tech/research/posts/beyond-the-limit-expanding-single-packet-race-condition-with-first-sequence-sync"
    date: "2024-08"
    kind: research
  - title: "Turbo Intruder (PortSwigger / GitHub) — race-single-packet-attack.py"
    url: "https://github.com/PortSwigger/turbo-intruder"
    kind: tool
  - title: "OWASP WSTG — Testing for Process Timing / race conditions"
    url: "https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/10-Business_Logic_Testing/07-Test_Defenses_Against_Application_Misuse"
    kind: standard
  - title: "YesWeHack — The ultimate guide to race condition vulnerabilities"
    url: "https://www.yeswehack.com/learn-bug-bounty/ultimate-guide-race-condition-vulnerabilities"
    kind: blog
  - title: "James Kettle — Listen to the whispers: web timing attacks that actually work (Black Hat USA 2024 / DEF CON 32)"
    url: "https://portswigger.net/research/listen-to-the-whispers-web-timing-attacks-that-actually-work"
    date: "2024-08-07"
    kind: research
  - title: "h2spacex — improved single-packet attack example (send_ping_frame / send_frames)"
    url: "https://github.com/nxenon/h2spacex/blob/main/examples/improved-spa-method.py"
    kind: tool
  - title: "h2spacex — Python single-packet-attack / HTTP/2 low-level timing toolkit"
    url: "https://github.com/nxenon/h2spacex"
    kind: tool
  - title: "CyberArk — Racing and Fuzzing HTTP/3: open-sourcing QuicDraw (H3 race conditions)"
    url: "https://www.cyberark.com/resources/threat-research-blog/racing-and-fuzzing-http-3-open-sourcing-quicdraw"
    kind: research
---

# Web Race Conditions / TOCTOU — Offensive Testing Methodology

A race condition is a window where two requests both pass a check before either commits its side effect — the classic time-of-check / time-of-use (TOCTOU) gap. If an action is meant to happen *once* (redeem a coupon, withdraw a balance, accept an invite) and the "have you already done it?" check and the "do it" write aren't atomic, firing many requests inside that window makes the app do it many times. Kettle's **single-packet attack** collapsed the network-jitter problem that used to make these flaky, turning remote races into near-local reliability — this is now a first-class web bug class.

> **Authorization:** Limit-overrun races manipulate real balances, inventory, and state — they can move money or corrupt data irreversibly. Only test within a written scope, use the smallest burst that proves the window, and prefer reversible targets (test coupons, your own balance, staging). Clean up created state. See `godmode-rules-of-engagement`.

## Quick Workflow

1. **Find a "should only happen once/N times" action** — redeem, withdraw, transfer, vote, invite-accept, 2FA/OTP submit, email change, file upload slot.
2. **Confirm a single, sequential request works**, and note the expected single-use limit.
3. **Synchronize a burst** so all requests land inside the TOCTOU window: single-packet attack over HTTP/2, or last-byte sync over HTTP/1.1.
4. **Observe over-limit success** (coupon applied twice, balance went negative, 2 accounts from one invite).
5. **Tune**: warm the connection, strip caching, align server-side processing (benchmark the window).
6. **Prove impact with a minimal over-run** and write up with an atomicity/locking fix.

---

## Reconnaissance & Surface Mapping

Catalog state-changing endpoints and the invariants they protect:

```text
# High-value race targets (each has a "check then use" invariant)
POST /coupon/redeem        once-per-code / once-per-user
POST /wallet/withdraw      balance >= amount           (double-spend)
POST /gift-card/apply      single-use balance
POST /transfer             sender balance check
POST /2fa/verify, /otp     attempts <= N (rate-limit)
POST /invite/accept        seats <= plan limit
POST /vote , /like         one per user
POST /account/email        uniqueness / confirmation state
POST /register             username uniqueness
multi-step: /checkout then /apply-discount   (multi-endpoint race)
```

Prefer HTTP/2 targets — the single-packet attack needs HTTP/2. Check: `curl -sI --http2 https://target/ -o /dev/null -w '%{http_version}\n'`.

---

## Detection & Triage

### The sub-state "canary" test (Smashing the State Machine)

Before a full attack, probe for *any* observable race by sending a small parallel group and watching for anomalies: different response to identical requests, inconsistent error messages, or a value that should be unique appearing twice. Many races expose a brief "sub-state" (e.g. a user half-created) you can detect even when you can't yet overrun a limit.

```
# Decision tree
Single request succeeds, 2nd sequential fails with "already used" .. candidate: retry in parallel
Parallel burst -> 2+ successes ................................... LIMIT-OVERRUN confirmed
Parallel burst -> inconsistent/duplicate values ................. sub-state / partial-construction race
Parallel burst -> no change ..................................... window too small or atomic; try more reqs / align timing
Works on HTTP/1 but flaky ....................................... switch to single-packet (HTTP/2) for reliability
```

### Synchronization primitives

- **Single-packet attack (HTTP/2):** send 20–30 requests in one TCP packet by withholding the last frame of each stream, then releasing all at once. Eliminates network jitter → ~1 ms spread. Target **must** support HTTP/2.
- **Last-byte sync (HTTP/1.1):** send all of each request except the final byte; when all are staged, release the last byte of each nearly simultaneously. Works without HTTP/2 but with more jitter.

---

## Exploitation

### Turbo Intruder — single-packet attack (the default)

Burp → extension **Turbo Intruder** → use the bundled `examples/race-single-packet-attack.py`:

```python
def queueRequests(target, wordlists):
    # one connection, HTTP/2, engine tuned for the single-packet attack
    engine = RequestEngine(endpoint=target.endpoint,
                           concurrentConnections=1,
                           engine=Engine.BURP2)
    # queue N identical requests, all gated on one release
    for i in range(30):
        engine.queue(target.req, gate='race1')
    # release every queued request in a single packet
    engine.openGate('race1')

def handleResponse(req, interesting):
    table.add(req)   # inspect status/length/body for over-limit successes
```

Load the exact request (right-click the request in Burp → *Extensions → Turbo Intruder → Send to Turbo Intruder*), fix any session token, then run. Look for 2+ `200`/success responses where only one should occur.

### Burp Repeater tab-group (no scripting)

Add the request to a **tab group**, then *Send group in parallel (single-packet attack)*. Fast for a quick 2-of-N proof without Turbo Intruder.

### Limit-overrun (coupon / withdrawal / gift-card double-spend)

Fire N identical redemptions/withdrawals in one packet. The balance/limit check passes for all before any decrement commits → coupon applied N times, balance goes negative, gift card spent twice.

### Multi-endpoint race (different requests, same window)

Two *different* endpoints that share state, sent together — e.g. confirm an order while applying a discount, or add funds while withdrawing. Queue both in the same gate so they interleave server-side.

```python
engine.queue(confirmOrderReq, gate='r')
engine.queue(applyDiscountReq, gate='r')
engine.openGate('r')
```

### Single-endpoint "partial construction" race

Hit an object mid-creation (e.g. a user whose record exists but whose role/limits aren't set yet) to act in the gap — classic for privilege or uniqueness bypass (two accounts with the same email).

### Rate-limit / OTP bypass

If "max 3 OTP attempts" is enforced by a counter incremented after validation, a parallel burst of guesses all read the same low counter → effectively unlimited guesses within the window. Combine with a small candidate set (e.g. 4-digit OTP) only where explicitly in scope.

---

## Payload Arsenal

The curated single-packet template above covers the common case. The **full set of copy-paste Turbo Intruder templates** — single-packet with the 2024 ping-frame refinement, last-byte sync (HTTP/1.1), multi-endpoint gate, connection-warming, OTP/limit-overrun with a wordlist, first-sequence-sync notes, and an h2spacex HTTP/2 script — is in [`arsenal.md`](arsenal.md).

### Single-packet attack (HTTP/2, the default)

Matches Turbo Intruder's bundled `race-single-packet-attack.py` (Jython, so `xrange` also works):

```python
def queueRequests(target, wordlists):
    engine = RequestEngine(endpoint=target.endpoint, concurrentConnections=1, engine=Engine.BURP2)
    for i in range(20):
        engine.queue(target.req, gate='race1')   # 'gate' withholds part of each request
    engine.openGate('race1')                       # send them in sync (PortSwigger: ~1 ms median spread)
def handleResponse(req, interesting):
    table.add(req)
```

HTTP/1-only target: use `Engine.THREADED` or `Engine.BURP` (last-byte sync). A negative timestamp in the results means the server answered before the request was complete.

### Ping-frame refinement (2024)

Kettle, "Listen to the whispers" (2024-08-07): an extra sacrificial HTTP/2 PING frame makes the OS coalesce the following header frames, so requests are processed together; the sequence is PING, headers without the final data, short wait (~100 ms), PING, final data frames. Burp's built-in single-packet attack (Repeater group send, `Engine.BURP2`) already includes it — no script change needed. The "30,000 µs → 200 µs" figure in that paper is the smallest *timing-attack* differential Kettle had exploited, not a race-window size. For explicit frame control use h2spacex (`send_ping_frame()`, `send_frames()`; see [`arsenal.md`](arsenal.md) §7).

### Timing side channels (same research)

The same synchronised pair can *measure* sub-millisecond response differences: compare the bottom quartile of ~30 paired measurements to find hidden parameters (Param Miner added response-time mining) and scoped SSRF that OAST cannot see (a faster repeat suggests DNS caching; an over-long 64-octet DNS label prevents the lookup). Use it to find the code path worth racing, then attack.

### Burp Repeater tab-group (no scripting)

```text
Add N copies of the request to a tab group -> "Send group in parallel (single-packet attack)".
Fast 2-of-N proof. For HTTP/1.1 targets Burp falls back to last-byte sync automatically.
```

### Quick limit-overrun check (coupon / withdraw / gift-card)

```python
for i in range(20):
    engine.queue(target.req, gate='g')   # 20 identical redemptions
engine.openGate('g')
# success criterion: 2+ success responses / negative balance / duplicate unique row
```

Full templates (multi-endpoint, OTP wordlist, warming, last-byte, first-sequence-sync, h2spacex) are in [`arsenal.md`](arsenal.md).

---

## Current Techniques & Recent CVEs

Race conditions are usually app-logic bugs (not CVEs), so track the *techniques* that make them exploitable at distance.

| Date | Technique / research | Applies to | Notes / Source |
|---|---|---|---|
| 2024-08 | **Ping-frame refinement** — sacrificial HTTP/2 PING so the OS coalesces the header frames; added to Burp's built-in single-packet attack; h2spacex exposes `send_ping_frame()` | HTTP/2 targets | Kettle, "Listen to the whispers" (2024-08-07); h2spacex README |
| 2024-08 | **Web timing attacks** — smallest exploited timing differential cut from 30,000 µs to 200 µs; parameter discovery via timing, scoped-SSRF detection via DNS-caching timing | Any HTTP/2 app with timing-dependent logic | Kettle 2024 (validated on ~30,000 live sites) |
| 2024-08 | **First-sequence-sync** — breaks the single-packet attack's ~1,500-byte / 20–30-request cap using IP fragmentation + TCP sequence reordering; ~10,000 requests in ~166 ms | Large requests / races needing thousands of parallel hits | RyotaK / GMO Flatt Security |
| 2024 | **HTTP/3 (QUIC) races — QuicDraw** — last-byte-sync adapted to HTTP/3 so the attack reaches QUIC-only front-ends; open-sourced H3 race/fuzz tooling | HTTP/3 / QUIC targets (no HTTP/2 downgrade available) | CyberArk threat research — verify tool version before use |
| 2023-08 | **Single-packet attack** — 20–30 HTTP/2 requests in one packet; median spread 1 ms (σ 0.3 ms) vs 4 ms (σ 3 ms) for last-byte sync | Any HTTP/2 target | PortSwigger "Smashing the state machine" (2023-08-09); Turbo Intruder `race-single-packet-attack.py` |
| 2023-08 | **Sub-state / state-machine races** — exploit brief intermediate object states, not just limit overruns | Multi-step flows, partial construction | "Smashing the State Machine" |
| canonical | **Last-byte synchronization** | HTTP/1.1 targets | Pre-staged requests, simultaneous final-byte release |

Verify any product-specific race CVE against the vendor advisory before citing — most race findings are per-application logic flaws, not catalogued CVEs.

---

## Bypass Playbook

Races are often *invisible* to signature WAFs — the payloads are legitimate requests; only their timing is hostile. The defences you actually defeat here are **rate limits, counters, and jitter**:

| Defence in the way | Bypass |
|---|---|
| Rate-limiter that counts *after* the action | This is the bug — a single-packet burst all passes the check before any count commits |
| Per-second / per-minute throttle on bursts | Single-packet delivery puts ~30 requests in **one** packet, under most per-second windows; or warm the connection then fire |
| Network jitter hiding a sub-ms window | single-packet attack (ping-frame refinement is built into Burp) + connection warming |
| Single-packet ~1,500-byte / ~30-request cap | First-sequence-sync (IP fragmentation + TCP reorder) for thousands of parallel requests |
| HTTP/2 downgraded / only HTTP/3 at the edge | QuicDraw-style HTTP/3 last-byte sync; otherwise last-byte sync on HTTP/1.1 |
| Single-use CSRF/session token invalidating queued reqs | Grab a fresh token, or disable Turbo Intruder's token handling, and ensure every queued request carries a valid one |
| CDN/cache serving some requests a cached response | Cache-buster param or target a non-cacheable method so every request hits origin |

For request-level WAF evasion (encoding, smuggling the request past a front-end) see `godmode-waf-bypass` and `godmode-request-smuggling`.

---

## Proving Impact (Safe PoC)

- **Minimal over-run.** Prove the window with the smallest excess — e.g. a coupon applied **twice**, or a balance that drops by **2× one withdrawal**, not draining an account. Screenshot the two success responses + the resulting state.
- Prefer **reversible, low-value** targets: a test coupon you control, your own wallet funded with a tiny amount, a staging mirror.
- Record the exact request, the number of parallel requests, and the sync method so the fix can be verified.
- **Clean up:** refund/void any created state; tell the client immediately if anything irreversible occurred.

## Detection / Defender View

- **In logs:** clusters of identical state-changing requests within milliseconds on one connection/user; successful actions exceeding a documented limit; balances/counters going negative or inconsistent; duplicate "unique" rows (same email/username/order) created near-simultaneously.
- **Telemetry/queries:** alert when the count of a once-per-user action > 1 in a short window; monitor for negative balances and constraint-violation retries at the DB; flag HTTP/2 connections carrying many concurrent streams to a sensitive endpoint.
- **Hunt:** reconcile financial/inventory ledgers for over-redemption; look for OTP endpoints with many validation attempts logged inside one window.

## Remediation

- **Make check-and-act atomic.** Use a single transactional statement: `UPDATE wallet SET balance = balance - :amt WHERE id=:id AND balance >= :amt` and verify rows-affected, rather than `SELECT` then `UPDATE`.
- **Enforce at the database:** unique constraints (one vote/email/coupon per user), `SELECT ... FOR UPDATE` / row locks, optimistic locking (version column), or serializable isolation for the critical section.
- **Idempotency keys** for money-moving endpoints so a replay/duplicate is a no-op.
- **Distributed locks / mutexes** (e.g. per-coupon, per-account) when state spans services.
- **Count rate-limit attempts before** validating, and store the limiter in a store with atomic increment (not an after-the-fact write).

## Engagement Cheatsheet

```bash
# 1. confirm HTTP/2 (enables single-packet attack)
curl -sI --http2 https://target/ -o /dev/null -w '%{http_version}\n'
# 2. baseline: one redeem/withdraw works; a 2nd sequential is rejected
# 3. Burp Repeater tab-group -> "Send group in parallel (single-packet attack)"  (quick 2-of-N)
# 4. Turbo Intruder -> race-single-packet-attack.py, queue 20-30, openGate once
# 5. look for 2+ successes / negative balance / duplicate unique value
# 6. prove minimal over-run, clean up state, report: "make check+act atomic (DB lock / idempotency)"
```

## Pitfalls & OPSEC

- **Session/CSRF tokens** that are single-use will invalidate your queued requests — grab a fresh token, or disable Turbo Intruder's token handling, and ensure all queued requests carry a valid one.
- **Cache / CDN** can serve a cached response to some requests, hiding the race — add a cache-buster or target non-cacheable methods.
- The window can be **sub-millisecond**; if a 30-request burst does nothing, benchmark server processing and try more requests, first-sequence-sync, or a multi-endpoint variant.
- Over-firing can **corrupt real data or move money** — keep bursts small, target reversible state, and coordinate with the client.
- HTTP/1-only targets need **last-byte sync**; don't expect single-packet reliability there.
- False positives: a "double success" can be a legitimate retry/idempotent response — confirm the *side effect* (state actually changed twice), not just two 200s.

## Key References

- CWE-362 (concurrent execution / race condition), CWE-367 (TOCTOU); OWASP A04:2021; WSTG-BUSL-07; CAPEC-26; ATT&CK T1190.
- PortSwigger — Race conditions (Academy) — https://portswigger.net/web-security/race-conditions
- PortSwigger Research — Smashing the State Machine (2023) — https://portswigger.net/research/smashing-the-state-machine
- PortSwigger Research — The single-packet attack (2023) — https://portswigger.net/research/the-single-packet-attack-making-remote-race-conditions-local
- GMO Flatt Security — Beyond the limit: first sequence sync (2024) — https://flatt.tech/research/posts/beyond-the-limit-expanding-single-packet-race-condition-with-first-sequence-sync
- James Kettle — Listen to the whispers: web timing attacks that actually work (2024-08-07) — https://portswigger.net/research/listen-to-the-whispers-web-timing-attacks-that-actually-work
- Turbo Intruder — https://github.com/PortSwigger/turbo-intruder ; h2spacex — https://github.com/nxenon/h2spacex ; QuicDraw (HTTP/3) — https://www.cyberark.com/resources/threat-research-blog/racing-and-fuzzing-http-3-open-sourcing-quicdraw
- YesWeHack — Ultimate guide to race conditions — https://www.yeswehack.com/learn-bug-bounty/ultimate-guide-race-condition-vulnerabilities
- Companion file in this skill folder: [`arsenal.md`](arsenal.md) (full Turbo Intruder / h2spacex template set).
