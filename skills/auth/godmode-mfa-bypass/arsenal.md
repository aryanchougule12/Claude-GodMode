# MFA / 2FA Bypass Arsenal — `godmode-mfa-bypass`

Exhaustive, copy-paste set for authorized MFA testing. `SKILL.md` carries the curated subset and methodology. Use test accounts you control; keep OTP brute within agreed limits. Social-factor items (SIM swap, push fatigue) are methodology for **sanctioned social-engineering engagements only** — never harass real users or carriers.

---

## 1. Step skipping / forced browsing (highest value, lowest noise)

```text
POST /login (valid creds)        -> intermediate "password verified" token/cookie
# then jump past /2fa to the authenticated resource, reusing the intermediate token:
GET /account   GET /dashboard   GET /api/me   GET /settings   POST /checkout
# Or call the final-session-granting endpoint directly without the OTP step succeeding:
POST /session/finalize    GET /oauth/callback?...   POST /2fa/complete  (with no valid code)
```

## 2. Response / status manipulation (client-trusting flows)

```text
{"status":"failure","authenticated":false}  -> {"status":"success","authenticated":true}
{"mfa":"fail"}        -> {"mfa":"ok"}
{"verified":false}    -> {"verified":true}
{"require_2fa":true}  -> {"require_2fa":false}
HTTP/1.1 401          -> HTTP/1.1 200   (+ honor any Set-Cookie)
HTTP/1.1 302 /2fa     -> HTTP/1.1 200
```
Only a finding once a SUBSEQUENT request returns gated data as the fully authenticated user.

## 3. OTP brute-force (within the live window + attempt budget)

```text
# Burp / Turbo Intruder over the code space:
POST /2fa/verify   code=§000000§          # 6-digit numeric = 1,000,000 (often far fewer live)
# 4-digit = 10,000; alphanumeric widens it. Match the EXACT success signal (status/body/redirect).
# Turbo Intruder: race-single-packet-attack.py to fire many in one HTTP/2 packet (see bypasses.md).
```

## 4. Rate-limit / lockout bypass (see bypasses.md for the full ladder)

```text
- rotate X-Forwarded-For / X-Real-IP / True-Client-IP / CF-Connecting-IP per request
- re-trigger /2fa/resend to reset the attempt counter (if resend resets it)
- vary the account identifier casing/format to dodge per-account counters
- HTTP/2 single-packet / concurrency to beat a non-atomic counter (GHSA-v6pg-v89r-w8wr class:
  attempts not persisted correctly -> thousands of tries/sec)
- restart the flow for a fresh attempt budget each time
```

## 5. OTP code hygiene abuse

```text
# Reuse:       submit a used OTP again -> accepted = no single-use enforcement.
# Non-expiry:  an old OTP still valid long after issue.
# No binding:  OTP for account A validates for account B; OTP not bound to the requesting session
#              -> request in attacker session, deliver the code to the victim.
# Infinite resend with the SAME code -> larger effective brute window.
# Predictable OTP: time-seeded / sequential / short -> predict instead of brute.
```

## 6. Backup / recovery-code abuse

```text
# Backup codes with weak entropy/format, not invalidated after use, or brute-forceable
#   (recovery path often has NO rate limit even when the OTP path does).
# Recovery that disables MFA with only first-factor + a weak code -> MFA downgrade/removal.
```

## 7. Remember-device / trust-token flaws

```text
# The "remember this device" token is the whole second factor for N days. If it is:
- predictable / forgeable / not bound to the account -> forge it, skip MFA
- accepted cross-account -> use your trusted-device token for another account
- set BEFORE MFA actually completes -> capture it during a partial flow
# Check: is the trust token a signed JWT (-> godmode-jwt) or an opaque random value?
```

## 8. Enrollment / factor-downgrade

```text
# Enroll YOUR authenticator on the victim account if the enroll endpoint only needs the
#   intermediate (pre-2FA) token (overlaps godmode-auth-bypass).
POST /2fa/enroll   (with only the password-verified token) -> bind attacker TOTP seed / phone.
# Force a weaker factor: if SMS fallback exists, downgrade TOTP/WebAuthn -> SMS, then attack SMS.
```

## 9. Passkey / FIDO2 downgrade (modern; sanctioned testing)

```text
# WebAuthn/passkeys resist relay by DESIGN, but a FALLBACK to weaker MFA reopens the relay class.
# Observed/PoC techniques:
- AiTM phishlet detects the passkey prompt and steers the user to a weaker method (Tycoon 2FA-style JS).
- Offer "use another method" / "can't use your passkey?" -> SMS/TOTP/push, then AiTM-relay that factor.
- Cross-device (QR / hybrid) flow abuse as a fallback channel.
# Proofpoint "Don't Phish, Let Me Down" (phishlet downgrade); Push Security MFA-downgrade (Evilginx/commodity kits).
# If the flow is passkey-ONLY with no weaker fallback, downgrade/relay does NOT apply — report that honestly.
```

## 10. Real-time relay & social factors (sanctioned social-engineering scope ONLY)

```text
# AiTM OTP relay (evilginx-class reverse proxy): on an AUTHORIZED test target, relay password + OTP
#   in real time and capture the authenticated session cookie. Defeats SMS/TOTP/push-approval; FIDO2 resists.
# Push fatigue / MFA bombing: with a known password, repeatedly trigger push prompts until the user
#   approves. Number-matching + push rate limits mitigate (NIST 800-63B).
# SIM swap: social-engineer the carrier to port the victim number -> receive SMS OTP. ONLY within explicit
#   written social-engineering authorization and legal scope; never target real users/carriers otherwise.
```

## 11. WebAuthn/FIDO2 notes (the phishing-resistant control)

```text
# Properly implemented WebAuthn binds the assertion to the origin (RP ID) and a challenge -> AiTM relay fails.
# Test implementation flaws instead: RP ID / origin check missing, challenge reuse, user-verification flag
#   not enforced (uv=0 accepted), attestation not checked, registration of an attacker authenticator via a
#   pre-2FA token (enrollment bypass, Section 8).
```
