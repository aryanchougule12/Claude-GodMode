# AS-REP Roasting OPSEC & Detection-Evasion Playbook — `godmode-asreproasting`

No network WAF applies. The evasion game is: keep the **user-enumeration** phase from flooding the DC with failures, keep AS-REP requests realistic, and **do not roast a honeypot**. Each item is paired with the detection it defeats (or leaves). Authorized testing only.

---

## 1. User-enumeration noise control

The credential-less enum phase is the loudest part — a flood of `KDC_ERR_C_PRINCIPAL_UNKNOWN` (4768 failures) from one source is trivially alertable.

- **Curate the candidate list** (OSINT + known naming scheme) rather than brute-forcing a huge dictionary.
- **Throttle** Kerbrute (`--delay`), spread over time, and prefer a validated list before any AS-REP request.
- Enumerate from a **plausible source** — a host that would normally talk Kerberos.
- RID cycling via null/guest is quieter than Kerberos brute when it works (anonymous SMB), but leaves SMB logs instead — pick the channel the client monitors least.

```bash
kerbrute userenum -d domain.local --dc DC_IP users.txt --delay 200   # ms between tries
```

---

## 2. RC4 vs AES AS-REP realism

| AS-REP etype | Crack speed | Footprint |
|---|---|---|
| **RC4 (23)** | Fast (key = NT hash) | 4768 with `Encryption Type 0x17` for an AES-capable account = downgrade indicator |
| **AES (17/18)** | Slow (salted PBKDF2) | Blends with normal AES traffic |

You usually take whatever etype the account returns; where you can influence it, the same RC4-loud / AES-quiet trade as Kerberoasting applies. On a monitored domain, expect the RC4 AS-REP for an AES-capable account to stand out.

---

## 3. Honeypot / no-preauth-decoy awareness

A classic blue-team trap: an **enabled** account with pre-auth disabled, a strong random password, and a 4768-pre-auth-type-0 alert wired to it. Roasting it is a high-fidelity burn.

Fingerprint before roasting:
- Pre-auth disabled on an account that **otherwise looks modern** (recently created, no legacy reason).
- **Never logs on** but is enabled; odd/empty description; `adminCount=1` with no real membership.
- An account whose only distinguishing trait is "roast me."

```powershell
Get-DomainUser -PreauthNotRequired | select samaccountname,enabled,whencreated,lastlogontimestamp,description
```

---

## 4. 4768 pre-auth-type-0 cadence

- A **burst** of 4768 with pre-auth type 0 from one source is the AS-REP-roast signature. Pace requests; roast the triaged few, not the whole domain at once.
- There is no failed-logon noise from the crack itself (offline) — the request is the only on-wire signal.
- Clock skew >5 min breaks the AS request outright; sync first.

---

## 5. Targeted-flip cleanup (don't leave a weakness)

When you flip `DONT_REQ_PREAUTH` on a victim to roast it:
- **Restore the exact original UAC** immediately after roasting.
- The flip + unflip shows as **Event 4738** (user account changed) twice within minutes — a targeted-roast tell; it's unavoidable, so note it in the report as the detection the client *should* have.
- Leaving pre-auth disabled is both accidental persistence and a standing finding you created.

---

## 6. When there's nothing to roast

Modern domains often have **zero** no-preauth accounts — that's a good hygiene result. Pivot:
- **Kerberoasting** (`godmode-kerberoasting`) if you have any credential.
- **Low-and-slow spray** with the enumerated list (`godmode-netexec`), under the lockout threshold.
- **Coercion / relay / ACL** paths.

---

## 7. Detection note (for the report)

- **Event 4768** with `Pre-Authentication Type 0` — the core AS-REP-roast signal.
- `Encryption Type 0x17` (RC4) in 4768 for AES-capable accounts — downgrade.
- Many 4768 failures (`0x6` PRINCIPAL_UNKNOWN) from one source — enumeration.
- **Event 4738** toggling `Don't Require Preauth` — targeted roast.
- A **honeytoken** no-preauth account's 4768 — confirmed malicious.
- The roast succeeding under volume thresholds, from a plausible host, without hitting a decoy *is* the finding: it demonstrates the gap.
