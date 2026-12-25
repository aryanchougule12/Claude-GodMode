# MFA Rate-Limit / Enforcement / Downgrade Bypass Playbook — `godmode-mfa-bypass`

Each bypass is tied to the control it defeats and the observable it leaves. Authorized testing only; stay within agreed rate limits and prefer logic bypass over brute. Social/relay items are for sanctioned social-engineering scope only.

---

## 1. OTP rate-limit bypass ladder (counter keyed wrongly / not atomic)

| Counter keyed on | Bypass |
|---|---|
| source IP | rotate `X-Forwarded-For`, `X-Real-IP`, `True-Client-IP`, `CF-Connecting-IP`, `Forwarded` |
| exact account string | vary case/format of the identifier |
| attempt count persisted lazily | **single-packet race** (HTTP/2): fire 20–30 codes before the counter writes (GHSA-v6pg-v89r-w8wr class — reached ~2500 req/s in testing) |
| the verify endpoint | hit an equivalent endpoint (mobile API, GraphQL mutation, legacy `/v1`) |
| counter reset by resend | call `/2fa/resend` to reset the attempt budget |
| per-flow budget | restart the whole login flow for a fresh budget |

```text
# Turbo Intruder single-packet template (HTTP/2):
#   race-single-packet-attack.py  -> queue(code) for code in 000000..000050; engine.openGate()
```

## 2. Enforcement bypasses (skip the factor entirely)

```text
# Step skipping: reuse the "password verified" intermediate token on the post-2FA resource.
# Response/status manipulation: flip {"verified":false}->true, 401->200 (client-trusting flows).
# Finalize-endpoint reachable without a successful OTP event.
# 2FA enabled but not enforced on the API/mobile path (only the web UI checks it).
```

## 3. Code-hygiene bypasses

```text
# Reuse a used code; use an expired code; use account A's code on account B.
# Request OTP for the victim but verify while in the attacker session (missing session binding).
# Infinite resend returning the SAME code -> larger brute window.
```

## 4. Remember-device / trust-token bypasses

```text
# Forge a predictable/unbound trust token; reuse one cross-account; capture one set before MFA completes.
# If it's a JWT -> godmode-jwt (alg confusion/none to forge a trusted-device claim).
```

## 5. Factor-downgrade bypasses (incl. passkey/FIDO2)

```text
# Offer/force a weaker enrolled factor:
- "use another method" / "can't use your passkey?" -> SMS/TOTP/push, then AiTM-relay that factor
- AiTM phishlet JS detects the passkey prompt and steers to a weaker flow (Tycoon 2FA-style)
- cross-device (QR/hybrid) fallback channel abuse
# Recovery-path downgrade: disable/replace MFA with only first-factor + a weak backup code.
# NOTE: passkey-ONLY flows with no weaker fallback are NOT downgradable this way — report honestly.
```

## 6. Real-time relay (sanctioned social-engineering scope ONLY)

```text
# AiTM reverse-proxy (evilginx-class) relays password + OTP live and captures the session cookie.
#   Defeats SMS/TOTP/push-approval. Properly-implemented WebAuthn resists (origin/RP-ID binding).
# Push fatigue: repeat push prompts until approval; number-matching + push limits mitigate.
```

## 7. WebAuthn/FIDO2 implementation-flaw bypasses (when the control itself is misbuilt)

```text
# origin / RP ID not checked -> relay works despite WebAuthn
# challenge reuse / not single-use -> replay an assertion
# user-verification (uv) flag not enforced (uv=0 accepted)
# attestation not validated -> register an attacker authenticator
# enrollment reachable with a pre-2FA token -> add attacker authenticator (Section 2 enrollment bypass)
```

## Detection note (for the report)
Tie the working bypass to the missing control: OTP counter keyed on a spoofable header / not atomic, factor not enforced server-side at the final transition, code reuse/non-binding, forgeable trust token, available weaker fallback, or a WebAuthn origin/challenge check skipped. Measurable tells: >N OTP attempts regardless of forwarding headers, post-2FA endpoints reached without an OTP event, push-approval volume spikes, logins from AiTM infrastructure (new ASN/geo, impossible travel).
