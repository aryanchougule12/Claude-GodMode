# Account Takeover Bypass Ladder — `godmode-account-takeover`

Defences around identity flows and the published ways they fail. Authorized testing only; accounts you own; stay inside the program's rate limits.

---

## 1. Rate limits on reset, login and code entry

**Defeats:** limits keyed on the exact identifier string or on the client IP.

| Rung | Variant |
|---|---|
| 1 | Case and whitespace: `V`, `v`, ` V`, `V ` (if trimmed after the limit check) |
| 2 | Provider aliasing that maps to the same account: `v+1@`, dots in Gmail local parts (only where the app canonicalizes after the limiter) |
| 3 | Unicode forms that NFKC-normalize to the same identifier (arsenal §3) |
| 4 | Parameter location: query vs body vs JSON, `email` vs `username` vs `login` |
| 5 | IP keyed limiter behind a proxy that trusts `X-Forwarded-For`, `X-Real-IP`, `True-Client-IP`, `CF-Connecting-IP` (only when the app trusts them; confirm with a single varied request) |
| 6 | Single-packet attack for codes checked without an atomic counter (see `godmode-race-condition`) |

Prove feasibility with a small sample; do not run full brute force on production.

## 2. Email validators

**Defeats:** regex or library validation before an MTA or IDN step that decodes differently.

| Validator accepts | Downstream decodes as |
|---|---|
| RFC 2047 encoded-word in local part | a different recipient (Ruby Mail gem decodes, including UTF-7) |
| quoted local-part with `@` | a different split point |
| `xn--` label | malformed Punycode decoding to punctuation or markup in vulnerable decoders |
| characters above U+00FF | mod-256 truncation to ASCII (Unicode overflow) |

Probe each with an OAST address; only a decoded delivery proves the gap (Heyes 2024-08-07).

## 3. Domain allow-lists

**Defeats:** `email.endsWith("@corp.example")` and suffix rules.

- `attacker@corp.example.attacker.test` (suffix without `@` anchor), `attacker@evilcorp.example` (missing dot anchor).
- Encoded-word or quoted forms that pass the suffix check but deliver elsewhere (§2).
- SSO-asserted email not verified by the IdP (nOAuth; key on `iss` + `sub` instead).

## 4. Verification gates

**Defeats:** "the new email must be verified" checks.

- Verification token bound to the session, not to the address: verify A, then switch the pending address to V.
- Verification link valid after the pending address changed.
- Email change applied immediately, with verification only for notifications.
- Login allowed with an unverified email (pre-ATO classic-federated merge).

## 5. Re-authentication prompts

**Defeats:** "enter current password to change email".

- Field present but not checked server-side: send it empty or remove it.
- Check done in a separate step whose result is a client-side flag (`"reauth":true`).
- Alternate endpoints (mobile API, GraphQL mutation, legacy `/v1/`) without the check.

## 6. Session revocation on reset

**Defeats:** "we log out other sessions on reset".

- Web sessions revoked but API tokens, refresh tokens or remembered-device cookies kept.
- Revocation keyed on the old password hash only for one session store (multiple regions or caches).
- Linked IdP identity kept, so A logs back in through the IdP after V's reset (trojan identifier).
