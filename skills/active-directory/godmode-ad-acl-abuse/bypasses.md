# AD ACL Abuse OPSEC & Detection-Evasion Playbook — `godmode-ad-acl-abuse`

No network WAF — these abuses *write to the directory*, so every one leaves a 5136/4662/4728/4724/4738 trail. The game is picking the **least-detectable primitive that proves control**, and **restoring exactly**. Each item ties to its observable. Authorized engagements only; never leave a change in place.

---

## 1. Stealth ranking for user takeover

| Primitive | Noise | User impact | Leaves |
|---|---|---|---|
| **Shadow Credentials** (write msDS-KeyCredentialLink) | Low | None — user keeps working | 5136 on msDS-KeyCredentialLink (rare, high-fidelity if monitored) |
| **Targeted Kerberoast/AS-REP** (write SPN/UAC) | Low–med | None (recover real pw offline) | 5136 SPN/UAC add+remove; 4769/4768 roast |
| **ForceChangePassword** | High | Locks user out of their password | 4724 (admin reset) |

**Default order:** Shadow Credentials → roast → reset. Only reset when you can't PKINIT and don't need stealth.

---

## 2. Read-before-write / restore discipline

- Always **read the current DACL/owner/UAC/SPN** and save it before changing it (`dacledit -action read`, `owneredit -action read`, `bloodyAD get object`).
- Restore to the **exact** saved state, not a "sensible default" — a changed-then-wrong ACE is still a finding and can break the app.
- Verify the restore (re-read) before moving on.

---

## 3. Inheritance blast radius

- Writing an ACE on an **OU or container** can **cascade to every child** via inheritance — you may grant yourself (or leave) control over far more than intended.
- Scope OU/GPO edits tightly; prefer a single-object ACE over an inheriting one.
- After an OU abuse, confirm **what actually changed** on children, and strip inherited ACEs you introduced.

---

## 4. PKINIT prerequisite (Shadow Credentials)

- Shadow Creds needs **PKINIT** — a DC KDC certificate / AD CS. If PKINIT is absent, `certipy shadow auto` / Whisker fail; fall back to roasting or reset.
- `StrongCertificateBindingEnforcement` does **not** block Shadow Creds (you authenticate *as* the account with a valid key), but check AD CS is present first.

---

## 5. Honeytoken-object awareness

Blue teams plant **decoy privileged objects** with tight alerting:
- A canary admin-looking user/group wired to 5136/4728.
- A decoy with a monitored `msDS-KeyCredentialLink` — any write fires.
Fingerprint before abusing: too-perfect name, never-used, `adminCount=1` with no real membership. Don't be the one who writes a key credential to the bait.

---

## 6. Group-membership realism

- Adding yourself to a privileged group is **4728/4732/4756** — one of the most-watched events. Add, screenshot effective access, **remove immediately**.
- Nested membership: joining a low group that is nested into a high one inherits the privilege with a quieter event — prefer that path when it exists, and still clean up.

---

## 7. GPO abuse blast radius

- An editable GPO linked to many hosts is one-to-many takeover — and **T1484.001** is heavily monitored (gpttmpl/scheduled-task changes, SYSVOL writes).
- Use an **immediate, self-deleting** task scoped to a single host for PoC; remove the task and any ACE. Never leave a persistent GPO foothold outside an authorized persistence objective.

---

## 8. Detection map (for the report)

- **5136** directory object modification: msDS-KeyCredentialLink write (Shadow Creds), nTSecurityDescriptor/DACL change (WriteDACL), owner change (WriteOwner), SPN/UAC flips (targeted roast), msDS-AllowedToActOnBehalfOf… (RBCD).
- **4662** property access with replication GUIDs (DCSync grant at root).
- **4728/4732/4756** group member added.
- **4724** admin password reset; **4723** self change.
- **4738** user account changed (UAC/preauth flip).
- **4670** permissions on an object changed.
- The abuse working **without** a honeytoken hit and with a clean restore *is* the finding — it shows the ACE should never have existed. Tie each action to the event the client did or didn't catch.
