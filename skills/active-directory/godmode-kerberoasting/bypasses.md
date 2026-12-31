# Kerberoasting OPSEC & Detection-Evasion Playbook — `godmode-kerberoasting`

Kerberoasting has no network WAF to bypass — the adversary game is **staying under the DC's detection thresholds** and **not roasting a honeypot**. Each technique below is paired with the detection it defeats (or fails to) and the observable it leaves. Authorized testing only; evasion is for realistic purple-team assessment, not to defeat a client's own blue team without their knowledge.

---

## 1. RC4 vs AES — the core decision

| Choice | Crack speed | Detection footprint | When to use |
|---|---|---|---|
| **RC4 (etype 23)** request | Very fast (key = NT hash, unsalted) | **Loud** if the account supports AES — "RC4 TGS requested for AES-capable account" is the #1 Kerberoasting signal in 4769 | Account is RC4-only, or the engagement is not testing detection |
| **AES (etype 17/18)** request | Slow (PBKDF2, 4096 iters, salted) | **Quiet** — matches normal Kerberos traffic for AES accounts | Mature SOC / Defender for Identity in play; accept the slow crack |
| **`/rc4opsec`** (Rubeus) | Fast | Quiet — only roasts accounts *already* supporting RC4, so no downgrade anomaly | Default stealth choice when RC4-only targets exist |

Rule of thumb: on a monitored domain, **`/rc4opsec` or `/aes`**, never a blanket RC4 request across AES-capable accounts.

---

## 2. Request cadence & volume

- **One account requesting many distinct SPNs in a short window** is the bulk-roast signature. Pace requests, or use `/stats` first and roast only the handful that matter (BloodHound-triaged).
- Roast from a **realistic source host** where possible — a workstation pulling dozens of unrelated service tickets stands out against its own baseline.
- Prefer **targeted single-account** roasts (`/user:` , `-request-user`) over domain-wide dumps when detection is in scope.
- Spread roasts over time rather than a single burst; 4769 volume spikes are trivially alertable.

---

## 3. Honeypot / decoy-SPN awareness

Blue teams plant **decoy service accounts** — an SPN on an account with a long random password and a 4769 alert wired to it. Roasting one is an instant high-fidelity burn.

Fingerprint before roasting:
- **Never logs on** (`lastLogonTimestamp` empty/ancient) yet has an SPN.
- **Disabled-but-SPN**, or an SPN that points to a host that doesn't exist.
- **Too-perfect** name/description ("svc_sql_admin", obvious bait), or recently created with no real service.
- `adminCount=1` set but no real group membership.

```powershell
# Flag suspicious SPN accounts before roasting
Get-DomainUser -SPN | select samaccountname,lastlogontimestamp,whencreated,description,enabled |
  ?{ -not $_.lastlogontimestamp -or -not $_.enabled }
```

---

## 4. Ticket-lifetime & realism

- Service ticket lifetimes are KDC policy (default 10h / 7d renew). Requesting a TGS is normal; it is the **etype** and **volume** that flag you, not the lifetime.
- Don't hold or replay roasted tickets — you only need the encrypted blob, extracted and cracked offline. The DC never sees the crack and logs **no failed logon** (the whole point).
- Clock skew >5 min breaks the request outright — sync to the DC first.

---

## 5. AES-enforced / Protected-Users realism

On hardened domains the roast may yield nothing crackable:
- **Protected Users** is *not* a reliable Kerberoasting control: it restricts RC4/DES only for the member's own Kerberos **pre-authentication** (the account acting as a client), and Microsoft says never to add service or computer accounts to it. The encryption type of a service ticket you request for a target is decided by that target's `msDS-SupportedEncryptionTypes`, so a service account can still hand you an **RC4** TGS even if someone added it to Protected Users. Check the target's supported-etypes, not its group membership.
- **gMSA/dMSA** accounts have 120-char machine-managed passwords — effectively uncrackable; skip them.
- Domain-wide **AES enforcement** (`msDS-SupportedEncryptionTypes` AES-only) kills RC4 downgrade.

A domain where Kerberoasting yields nothing is a **good finding** (report the hygiene), not a failure. Pivot to AS-REP roasting, spraying, or ACL paths.

---

## 6. Detection note (for the report)

Tie the chosen approach to what the client's monitoring did or didn't catch:
- **Event 4769** with `Ticket Encryption Type 0x17` (RC4), especially for AES-capable accounts — the canonical signal.
- A single principal requesting TGS for **many SPNs** quickly — bulk-roast.
- **Honeytoken SPN** 4769 — confirmed-malicious.
- **Event 5136** `servicePrincipalName` added-then-removed on a user within minutes — targeted-roast tell.
- The roast succeeding **silently** (no RC4 anomaly, under volume thresholds, no honeypot hit) *is itself the finding*: it shows the detection gap.
