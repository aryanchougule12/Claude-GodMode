---
name: godmode-mfa-bypass
description: "Multi-factor / 2FA bypass for authorized web/API testing: OTP brute-force and rate-limit/lockout bypass, response and status manipulation to skip the factor, flow/step skipping and forced browsing past 2FA, backup/recovery-code abuse, remember-device and trust-token flaws, OTP reuse/non-expiry/lack-of-binding, enrollment bypass and attacker-controlled factor enrollment, and (for sanctioned testing only, described as methodology) SIM-swap and push-fatigue/MFA-bombing plus AiTM OTP-relay. Notes WebAuthn/FIDO2 as the phishing-resistant control. Covers mapping the 2FA state machine, Burp Intruder/Turbo Intruder OTP attacks, and safe PoC. Load when testing OTP/TOTP/SMS/email codes, authenticator apps, push approval, or any second-factor step."
version: "1.2.0"
last_verified: "2026-12-25"
category: auth
surface: "Multi-factor / two-factor authentication"
severity: high
difficulty: intermediate
triggers:
  - "mfa bypass"
  - "2fa bypass"
  - "otp bypass"
  - "two factor"
  - "totp brute force"
  - "push fatigue"
  - "mfa bombing"
  - "backup code abuse"
  - "remember device bypass"
  - "sim swap"
tags:
  - mfa
  - 2fa
  - otp
  - authentication
  - auth
mitre:
  - T1621
  - T1111
  - T1110
cwe:
  - CWE-287
  - CWE-307
  - CWE-308
owasp:
  - "A07:2021"
  - "A07:2025"
  - "WSTG-ATHN-11"
capec:
  - CAPEC-115
tools:
  - burp-suite
  - turbo-intruder
  - evilginx
prerequisites:
  - godmode-rules-of-engagement
related:
  - godmode-auth-bypass
  - godmode-session-attacks
  - godmode-oauth
  - godmode-jwt
  - godmode-api-abuse
authorization: required
sources:
  - title: "PortSwigger Web Security Academy — 2FA / multi-factor authentication bypass"
    url: "https://portswigger.net/web-security/authentication/multi-factor"
    kind: docs
  - title: "MITRE ATT&CK — T1621 Multi-Factor Authentication Request Generation"
    url: "https://attack.mitre.org/techniques/T1621/"
    kind: standard
  - title: "CSA Singapore — Defending Against MFA Bypass Attacks (AD-2024-020)"
    url: "https://www.csa.gov.sg/alerts-advisories/Advisories/2024/ad-2024-020"
    date: "2024"
    kind: advisory
  - title: "Cobalt — Bypassing the Protections: MFA Bypass Techniques for the Win"
    url: "https://www.cobalt.io/blog/bypassing-the-protections-mfa-bypass-techniques-for-the-win"
    kind: blog
  - title: "NIST SP 800-63B — Digital Identity Guidelines (Authentication)"
    url: "https://pages.nist.gov/800-63-3/sp800-63b.html"
    kind: standard
  - title: "HackerOne — How Inadequate Authentication Logic Led to MFA Bypass and ATO"
    url: "https://www.hackerone.com/blog/how-inadequate-authentication-logic-led-mfa-bypass-and-account-takeover"
    kind: writeup
  - title: "Proofpoint — Don't Phish, Let Me Down: FIDO authentication downgrade"
    url: "https://www.proofpoint.com/us/blog/threat-insight/dont-phish-let-me-down-fido-authentication-downgrade"
    date: "2025-08-12"
    kind: research
  - title: "Push Security — MFA downgrade attacks"
    url: "https://pushsecurity.com/blog/mfa-downgrade-attacks"
    date: "2025-07-21"
    kind: research
  - title: "PortSwigger Web Security Academy — Bypassing rate limits via race conditions"
    url: "https://portswigger.net/web-security/race-conditions/lab-race-conditions-bypassing-rate-limits"
    kind: docs
---

# MFA / 2FA Bypass — Offensive Testing Methodology

MFA is only as strong as the step that enforces it. The common bypasses are not breaking TOTP math — they are the application letting you brute the code, skip the step, reuse a code, trust a device you control, or relay the code in real time. Phishing-resistant factors (FIDO2/WebAuthn/passkeys) close the relay class; almost everything else is testable logic.

> **Authorization:** Only test MFA for accounts and apps within a written, authorized scope. Use test accounts you control; keep OTP brute-force within agreed rate limits. Social-factor techniques (SIM swap, push fatigue) are described here as **methodology for sanctioned testing only** — do not harass real users or carriers. See `godmode-rules-of-engagement`.

## Quick Workflow

1. **Map the 2FA state machine.** First factor -> intermediate state -> OTP/push step -> authenticated. Note what token represents "password verified" and what endpoint grants the final session.
2. **Skip it:** force-browse past 2FA; reuse the intermediate token as if the factor passed; flip a response boolean.
3. **Brute it:** OTP space vs rate limiting/lockout; test counter resets and bypasses.
4. **Abuse codes:** reuse, non-expiry, no user-binding, backup codes, enrollment.
5. **Device trust:** forge/steal "remember this device" tokens.
6. **Real-time/social (sanctioned):** AiTM OTP relay, push fatigue, SIM swap — describe and, where authorized, demonstrate controlled.
7. **Prove bypass** between two test accounts; report the broken enforcement.

---

## Reconnaissance & Surface Mapping

```text
# Capture the full sequence in Burp:
POST /login            -> sets an intermediate cookie/token ("mfa_required":true)
POST /2fa/verify       -> {"code":"123456"}  -> grants full session on success
GET  /2fa/resend       -> new OTP
POST /2fa/trust-device -> remember-device token
# Record: factor type (SMS/email/TOTP/push/WebAuthn), code length & charset,
#         validity window, attempts allowed, and which response/token = "authenticated".
```

---

## Detection & Triage

```text
# TRIAGE 1 — step skipping / forced browsing (highest value, lowest noise)
#   After first factor, request a post-2FA endpoint directly with the intermediate token.
#   Returns gated data / full session -> 2FA not enforced server-side.

# TRIAGE 2 — response/status manipulation
#   Intercept the /2fa/verify response; flip {"success":false}->true or {"mfa":"fail"}->"ok".
#   Client-trusting flows let you in.

# TRIAGE 3 — rate limiting on OTP
#   Submit many codes. No lockout/throttle after N wrong -> brute the whole space
#   (6-digit = 1,000,000; often far fewer with a live window).

# TRIAGE 4 — code hygiene
#   Reuse a used code; use an expired code; use account A's code on account B;
#   request OTP for victim but verify while logged into attacker context.
```

Decision tree (instant full-bypass checks first):

```text
post-2FA resource reachable w/ intermediate token (T1) -> factor not enforced. STOP, confirm gated read.
else client-trusted verify response (T2)                -> flip boolean/status; confirm a SUBSEQUENT gated read.
else code hygiene broken (T4: reuse/expiry/cross-acct)  -> use the hygiene flaw; no brute needed.
else no/weak rate limit (T3)                            -> brute the live window; or single-packet race a lazy counter.
else enroll endpoint takes pre-2FA token                -> enroll attacker authenticator (ATO).
else remember-device token weak/unbound                 -> forge/reuse it.
else weaker factor enrolled alongside passkey           -> downgrade (sanctioned) then AiTM-relay the weak factor.
else passkey-only, WebAuthn in use                       -> test IMPLEMENTATION (origin/RP-ID/challenge/uv), not relay.
```

Triage 1/2 are often instant full bypass — test before any brute force. Against a passkey-only flow, do not claim "AiTM works" — pivot to WebAuthn implementation flaws (arsenal.md §11).

---

## Exploitation

### 1. Step skipping / forced browsing

```text
# The intermediate "password verified" token is treated as fully authenticated by later pages.
POST /login (valid creds)        -> intermediate session
GET  /account  /dashboard  /api/me   # skip /2fa entirely
# Or: the final-session endpoint can be called without the OTP step having succeeded.
```

### 2. Response / status manipulation

```text
# Intercept /2fa/verify response:
{"status":"failure","authenticated":false}  ->  {"status":"success","authenticated":true}
HTTP/1.1 401  ->  HTTP/1.1 200   (+ honor any Set-Cookie)
# Works when the client, not the server, decides the outcome.
```

### 3. OTP brute-force & rate-limit bypass

```text
# Burp/Turbo Intruder over the code space within the live window:
POST /2fa/verify   code=§000000§   # 6-digit numeric
```

Before brute-forcing, find what the OTP throttle is keyed on and whether the counter is atomic. The canonical rate-limit bypass ladder (forwarding headers, identifier/path mutation, batching, shadow endpoints) lives in `godmode-api-abuse`; the OTP-specific items (resend resets the budget, restarting the flow, single-packet race of a lazy attempt counter) are in [`bypasses.md`](bypasses.md) section 1.

Keep attempts within engagement limits; OTP brute against production is noisy and can lock real users.

### 4. OTP reuse / non-expiry / missing binding

```text
# Reuse: same OTP accepted twice (no single-use enforcement).
# Non-expiry: an old OTP still valid long after issue.
# No binding: OTP generated for user A validates for user B; or OTP not bound to the
#   session/transaction that requested it -> request in attacker session, deliver to victim.
# Infinite resend with the SAME code -> larger effective brute window.
```

### 5. Backup / recovery-code abuse

```text
# Backup codes with weak entropy/format, not invalidated after use, or brute-forceable
#   (no rate limit on the recovery path even when the OTP path is limited).
# Recovery flow that disables MFA with only first-factor + a weak code -> MFA downgrade.
```

### 6. Remember-device / trust-token flaws

```text
# The "remember this device" token is the whole second factor for 30 days. If it is:
#   - predictable / forgeable / not bound to the account -> forge it, skip MFA
#   - accepted cross-account -> use your trusted-device token for another account
#   - set before MFA actually completes -> get it during a partial flow
```

### 7. Enrollment / downgrade bypass

```text
# Enroll YOUR authenticator on the victim account if the enroll endpoint only needs the
#   intermediate (pre-2FA) token (overlaps godmode-auth-bypass / password-reset ATO).
# Force a weaker factor: if the app offers SMS fallback, downgrade from TOTP/WebAuthn to SMS,
#   then attack SMS (relay/SIM).
# Passkey/FIDO2 downgrade via an AiTM proxy (sanctioned phishing scope only):
#   - Proofpoint (Yaniv Miron, 2025-08-12): an Evilginx phishlet spoofs a user agent that the IdP
#     does not support FIDO2 for (Safari on Windows vs Microsoft Entra ID); the victim gets an error,
#     picks another enrolled method (e.g. Authenticator code), and the proxy captures the session cookie.
#     Research PoC; Proofpoint had not seen it in the wild.
#   - Push Security (Luke Jennings, 2025-07-21): the proxy rewrites the relayed MFA prompt to drop the
#     passkey option, or picks the password fallback on SSO accounts; shows Tycoon kit JavaScript doing
#     this against Google accounts.
#   Both need a weaker method still enrolled. An account with only phishing-resistant methods is not downgradable.
```

### 8. Real-time relay & social factors (sanctioned testing only)

```text
# AiTM OTP relay (evilginx-class reverse proxy): phish the login on an authorized test
#   target, relay password + OTP in real time, and capture the authenticated session cookie.
#   Defeats SMS/TOTP/push-approval; FIDO2/WebAuthn is designed to resist it.
# Push fatigue / MFA bombing: with a known password, repeatedly trigger push prompts until
#   the user approves. Number-matching and push rate limits mitigate (NIST 800-63B).
# SIM swap: social-engineering the carrier to port the victim number -> receive SMS OTP.
#   Describe for a sanctioned social-engineering engagement; never target real users/carriers
#   outside explicit written authorization and legal scope.
```

---

## Payload Arsenal

The curated techniques above cover the common path; the **full arsenal** — step-skipping, response/status flips, the OTP brute + rate-limit-bypass ladder, single-packet race recipe, code-hygiene abuse, backup-code and remember-device flaws, enrollment/downgrade, passkey/FIDO2 downgrade (sanctioned), AiTM relay / push fatigue / SIM swap (sanctioned social-engineering only), and **WebAuthn implementation-flaw tests** (origin/RP-ID/challenge/uv) — is in [`arsenal.md`](arsenal.md).

```text
# skip:    POST /login (valid) -> GET /dashboard  (reuse intermediate token, no OTP)
# flip:    {"verified":false}->true   401->200   {"require_2fa":true}->false
# brute:   POST /2fa/verify code=§000000§   (match exact success signal; mind the live window)
# race:    Turbo Intruder race-single-packet-attack.py over 000000.. before the counter persists
# hygiene: reuse a used OTP | account-A code on account-B | request for victim, verify in attacker session
# enroll:  POST /2fa/enroll with only the pre-2FA token -> bind attacker TOTP/phone
# downgrade (sanctioned): "use another method" -> SMS/TOTP -> AiTM-relay that factor
# webauthn impl: missing origin/RP-ID check | challenge reuse | uv=0 accepted | attestation unchecked
```

## Bypass Playbook

Most MFA bugs are enforcement flaws; the "bypass" is the missing server-side check. High-signal moves (full ladder in [`bypasses.md`](bypasses.md)):

- **OTP rate limit:** generic ladder in `godmode-api-abuse`; OTP-specific: single-packet race a lazy counter, resend resets the budget, restart the flow.
- **Enforcement:** step-skip with the intermediate token, flip client-trusted responses, finalize-endpoint without an OTP event, factor checked only on the web path not the API.
- **Code hygiene:** reuse/expiry/cross-account/no-session-binding; infinite resend with the same code.
- **Trust token:** forge predictable/unbound remember-device tokens; JWT trust tokens -> `godmode-jwt`.
- **Factor downgrade (sanctioned):** force a weaker enrolled factor; AiTM user-agent spoofing so the IdP hides FIDO2 (Proofpoint), or rewriting the relayed prompt to drop the passkey option (Push Security, Tycoon kit); recovery-path downgrade. Passkey-only flows are not downgradable this way — report honestly.
- **WebAuthn implementation flaws:** origin/RP-ID/challenge/uv/attestation checks skipped, or enrollment via a pre-2FA token.

---

## Current Techniques & Recent CVEs

Verify any CVE/version against the vendor advisory before reporting.

| Date | Technique | Applies to | Notes / Source |
|---|---|---|---|
| 2025-08 | **FIDO2 downgrade by user-agent spoofing** — Evilginx phishlet presents a browser Entra ID does not support FIDO2 for (Safari on Windows), forcing a fallback method that is then relayed | Entra ID accounts with a non-FIDO method still enrolled | Proofpoint "Don't Phish, Let Me Down" (research PoC, not seen in the wild) |
| 2025-07 | **Passkey option stripped from relayed prompt** — AiTM kit edits the MFA choice page (Tycoon JS vs Google accounts) or selects the SSO password fallback | passkey deployments that keep weaker fallbacks | Push Security, "MFA downgrade attacks" |
| 2023+ | **Single-packet race beats OTP rate limits** — parallel codes before a non-atomic attempt counter persists (e.g. ~2500 req/s in testing) | OTP verify endpoints with lazy counters | PortSwigger (Kettle); Vaultwarden GHSA-v6pg-v89r-w8wr class |
| ongoing | **Step skipping / response manipulation** | apps trusting client-side 2FA outcome | HackerOne: inadequate logic -> MFA bypass + ATO |
| ongoing | **OTP brute via rate-limit bypass** (resend-resets-counter, concurrency; generic ladder in `godmode-api-abuse`) | OTP endpoints without robust throttling | Cobalt; PortSwigger labs |
| 2024 | **AiTM OTP relay & push fatigue** as primary MFA-bypass vectors; move to phishing-resistant MFA | SMS/TOTP/push deployments | CSA Singapore AD-2024-020; NIST 800-63B push limits |
| ongoing | **Remember-device token forgery / cross-account reuse** | long-lived trust tokens | treat as a second factor; must be bound + random |
| ongoing | **OTP reuse / non-expiry / missing binding** | custom OTP implementations | PortSwigger / OWASP |

Product-specific MFA-bypass CVEs appear regularly (VPNs, IdPs, admin panels) — check the vendor advisory and affected versions for the exact target.

---

## Proving Impact (Safe PoC)

- Demonstrate with **two accounts you control**: bypass the second factor into the second account and perform one read-only action. Screenshot the request/response showing the factor skipped or brute-forced.
- For brute-force, show the successful code within the attempt budget and the resulting session — don't run millions of requests against production.
- For AiTM/push/SIM, run only within an explicitly authorized social-engineering scope, against your own test identities or consenting test users; redact captured secrets.

## Detection / Defender View

- **In logs:** many OTP submissions per session/account (brute); post-2FA endpoints reached without a successful OTP event (step skipping); OTP validation succeeding for a code issued to a different session/account (missing binding); bursts of push requests to one user (MFA bombing); logins from AiTM infrastructure (new ASN/geo, impossible travel, session-cookie use from a new device right after login).
- **Signatures/queries:** alert on >N OTP attempts in a window regardless of forwarding headers (key on account+device, not just IP); detect `resend` loops; flag remember-device tokens used across accounts; alert on push-approval volume and on authentications lacking a matching factor event.
- **Hunt:** accounts whose MFA factor was enrolled from a new device just before suspicious access; SMS fallback used where stronger factors were enrolled; sessions established via reverse-proxy phishing patterns.

## Remediation

- **Enforce MFA server-side at the final transition**; never grant the full session until the factor is verified on the server — defeats skipping and response manipulation.
- **Rate-limit and lock out the OTP path** keyed on account+device (not just source IP), with backoff/CAPTCHA; apply the same to resend, recovery, and backup-code paths; cap resends.
- **OTP hygiene:** single-use, short expiry (30–60s/5min), bound to the session/transaction that requested it; invalidate on use; sufficient length/entropy.
- **Harden remember-device:** random, account-bound, revocable tokens set only after full MFA; treat as a factor.
- **Prefer phishing-resistant MFA** (FIDO2/WebAuthn/passkeys); use number-matching and push rate limits for push; limit SMS fallback (NIST 800-63B, CSA AD-2024-020).
- **Protect enrollment/recovery** with step-up auth so an attacker with only the first factor can't add a factor or disable MFA.

## Engagement Cheatsheet

```text
# 1. map first-factor -> intermediate token -> 2FA verify -> full session
# 2. skip: force-browse post-2FA with the intermediate token
# 3. manipulate: flip verify response booleans / 401->200
# 4. brute: Turbo Intruder over code space; rate-limit ladder in godmode-api-abuse
# 5. codes: reuse / expiry / cross-account / no-binding / backup-code brute
# 6. device trust: forge/reuse remember-device token
# 7. enroll/downgrade: add attacker factor via pre-2FA token; force SMS fallback
# 8. (authorized) AiTM relay / push fatigue / SIM swap
# 9. prove with two test accounts; report the missing server-side enforcement
```

## Pitfalls & OPSEC

- OTP brute-force locks out real users and alerts SOCs — stay within agreed limits and prefer logic bypass.
- A flipped client-side response isn't a finding until a subsequent request actually returns gated data as the authenticated user — confirm real access.
- OTP live windows are short; coordinate resend timing with your brute tooling or you'll chase expired codes.
- Push fatigue and SIM swap involve real people — only within explicit social-engineering authorization and legal scope; never harass.
- FIDO2/WebAuthn resists relay by design; don't report "AiTM works" against a passkey-only flow.

## Key References

- CWE-287, CWE-307 (excessive auth attempts), CWE-308 (single-factor); OWASP A07:2021/A07:2025, WSTG-ATHN-11 (Testing Multi-Factor Authentication, v4.2 stable; ATHN-10 in the latest draft); CAPEC-115; ATT&CK T1621, T1111, T1110.
- PortSwigger — 2FA / MFA bypass — https://portswigger.net/web-security/authentication/multi-factor
- MITRE ATT&CK — T1621 — https://attack.mitre.org/techniques/T1621/
- CSA Singapore — Defending Against MFA Bypass (AD-2024-020) — https://www.csa.gov.sg/alerts-advisories/Advisories/2024/ad-2024-020
- NIST SP 800-63B — Authentication guidelines — https://pages.nist.gov/800-63-3/sp800-63b.html
- Cobalt — MFA bypass techniques — https://www.cobalt.io/blog/bypassing-the-protections-mfa-bypass-techniques-for-the-win
- HackerOne — inadequate auth logic -> MFA bypass + ATO — https://www.hackerone.com/blog/how-inadequate-authentication-logic-led-mfa-bypass-and-account-takeover
- Proofpoint — Don't Phish, Let Me Down (FIDO downgrade, 2025-08-12) — https://www.proofpoint.com/us/blog/threat-insight/dont-phish-let-me-down-fido-authentication-downgrade
- Push Security — MFA downgrade attacks (2025-07-21) — https://pushsecurity.com/blog/mfa-downgrade-attacks
- Rate-limit bypass ladder (canonical): `godmode-api-abuse`
- PortSwigger — Bypassing rate limits via race conditions — https://portswigger.net/web-security/race-conditions/lab-race-conditions-bypassing-rate-limits
- Companion files: [`arsenal.md`](arsenal.md) (full attack set), [`bypasses.md`](bypasses.md) (rate-limit/enforcement/downgrade bypass playbook).
