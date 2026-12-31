# AD Persistence OPSEC, Ticket Hygiene & Removal Playbook — `godmode-ad-persistence`

Persistence has no "WAF" — the adversary game is **looking like legitimate Kerberos/directory activity** and **being fully removable**. Each item is tied to the detection it defeats (or trips) and the exact teardown. Authorized testing only; evasion is for realistic purple-team assessment, never to hide from a client's blue team without their knowledge.

---

## 1. Forged-ticket hygiene (avoid the golden-ticket signatures)

| Mistake (signature) | Fix |
|---|---|
| 10-year lifetime | use realistic lifetime (default 10h / 7d renew) |
| RC4 (etype 23) where AES is standard | forge with the **AES256** krbtgt key |
| Non-existent / "fakeadmin" username | use a **real** privileged username |
| Golden TGT with mimikatz-default PAC fields | use **Diamond** (modify a real TGT's PAC) or **Sapphire** (PAC sourced from a real privileged account) |
| TGS with no preceding AS/TGT (**4769 without 4768**) | Diamond/Sapphire start from a real AS exchange, so a 4768 exists |

Diamond/Sapphire exist specifically to defeat golden-ticket heuristics and Defender for Identity's golden/silver alerts — but **all** TGT-based forgeries die once krbtgt is rotated twice. Certs and ACL/SID persistence do not.

---

## 2. Detection per mechanism (what the blue team sees)

| Mechanism | Primary signal |
|---|---|
| Golden/Diamond/Sapphire | anomalous ticket lifetime, RC4 where AES standard, unknown SID/username; DfI golden-ticket alert |
| Silver | TGS use with no TGT request to the DC (quiet — often no DC log at all) |
| DCSync / replication ACE | **4662** DS-Replication-Get-Changes GUIDs from a **non-DC** principal |
| AdminSDHolder / DACL / SID history | **5136** (object modified) on AdminSDHolder & Tier-0; `sIDHistory` populated on normal accounts; BloodHound reveals the path |
| DSRM | `DsrmAdminLogonBehavior` registry change; DSRM account network logon to a DC |
| Skeleton Key | LSASS tampering on a DC (Sysmon/EDR); any-password logons |
| DCShadow | brief rogue DC registration (nTDSDSA/SPN add-then-remove), replication from a non-DC |
| Certificate | **4768** with certificate info for an account that normally uses a password |
| GPO/task | **5136/5137** on GPO objects, **4698** scheduled-task creation, gPCFileSysPath writes in SYSVOL |

The quietest are **Silver** (no DC contact) and **certificate** (looks like normal PKINIT) — but cert persistence is also the hardest for the blue team to remove, so flag it loudly in the report even while using it quietly.

---

## 3. Removal completeness — what each survives

- **Password reset of one user** does NOT remove: golden/diamond/sapphire, DCSync ACE, AdminSDHolder ACE, SID history, certificate, GPO.
- **krbtgt rotated twice** removes: golden/diamond/sapphire. Does NOT remove: silver (service key), DCSync/ACL, SID history, **certificate**, GPO, DSRM, skeleton key.
- **Reboot** removes: skeleton key only.
- **ADCS persistence** needs its own step, the most-missed one: revoke certificates the CA actually **issued** (by serial); a **forged** golden certificate is not in the CA database and cannot be revoked, so if the CA key was exposed the only eviction is rotating the CA key/certificate and removing the old CA cert from `NTAuthCertificates` (Certified Pre-Owned, BH USA 2021). Keep strong certificate mapping enforced (KB5014754).

A complete eviction therefore needs: krbtgt ×2 **and** ACL audit (AdminSDHolder + domain-head replication + Tier-0 objects) **and** sIDHistory clear **and** revocation of issued rogue certs plus, if the CA key was exposed, CA key/cert rotation with `NTAuthCertificates` cleanup **and** GPO/task review **and** DSRM reset. Hand the blue team this checklist.

---

## 4. Engagement OPSEC rules

- **One mechanism, documented.** Don't scatter backdoors — it is noisy and hard to clean, and risks leaving a real one behind. Pick the single least-detectable mechanism that proves the objective.
- **Realistic lifetimes/keys** on any forged ticket (see §1).
- **Log every artifact** (object, attribute, right, key, cert serial, GPO GUID, registry value, ticket lifetime) in the cleanup record as you create it, not from memory afterward.
- **Demonstrate re-entry once**, then stop. Re-entry is the proof; repeated use just adds detections.
- **DCShadow** to deliver §7–§9 changes avoids the normal object-modification log path — note that you used it so the blue team knows why the change may not be in the expected log.

---

## 5. Hardening that gates persistence (for remediation)

- **AES-only + Protected Users + Kerberos FAST/armoring** — breaks RC4 forgeries and raises the bar on ticket abuse.
- **Patch DCs** (PAC validation, sAMAccountName/noPac fixes) — validates forged-ticket assumptions.
- **Audit & alert on 5136** for AdminSDHolder and Tier-0 ACLs; alert on **4662** replication from non-DCs.
- **Lock down ADCS** (CA key in an HSM, CA roles/templates, enrollment monitoring, revoke rogue issued certs) — see `godmode-adcs-abuse`.
- **Tier-0 isolation + LAPS + no DA logon to lower tiers** — shrinks the blast radius that makes persistence valuable.
- **Incident playbook for krbtgt double-rotation** with the correct interval — so eviction is practiced, not improvised.
