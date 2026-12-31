# AD CS OPSEC & Enforcement-Bypass Playbook — `godmode-adcs-abuse`

The AD CS evasion game is not a WAF — it is **knowing which ESC still works against the DC's current strong-mapping enforcement**, clearing EPA/binding prerequisites before relaying, getting the SID right, and cleaning up enrolled certs. Each item ties to the defense it defeats and the observable it leaves. Authorized engagements only; golden-cert/CA-key theft is out of scope by default.

---

## 1. Strong-mapping enforcement → viable ESC (the decision matrix)

Since **KB5014754** (CVE-2022-26923, "Certifried"), DCs embed the account SID in a security extension (`szOID_NTDS_CA_SECURITY_EXT`, OID `1.3.6.1.4.1.311.25.2`). `StrongCertificateBindingEnforcement`:

| Level | Behavior | ESC9/10/16 Scenario A (UPN) | Route under this level |
|---|---|---|---|
| **0** disabled | weak mapping | ✅ works freely | UPN manipulation |
| **1** compatibility | weak mapping if SID ext absent | ✅ often works | UPN manipulation |
| **2** full enforcement | weak UPN mapping blocked | ❌ dead | **ESC6 + SID SAN (Scenario B)** |

Rollout: **Feb 11 2025** moved patched DCs to Enforcement with an opt-out; the **opt-out ended ~Sept 2025**, so assume binding=2 on patched DCs. Always check the DC's level before choosing the scenario — don't burn time on a dead UPN path.

**Scenario B under binding=2:** combine with **ESC6** (or ESC1 with `-sid`) to put a valid SID into a SAN URL (`tag:microsoft.com,2022-09-14:sid:<SID>`) so a correct SID is present without the real extension.

---

## 2. Get the SID right

- Under strong mapping you **must** pass the correct `-sid`; a wrong or absent SID fails with an object-SID mismatch at PKINIT.
- Pull the target's `objectSid` during recon (`certipy find`, LDAP, BloodHound). For DC impersonation use the DC machine account's SID and `-dns` (not `-upn`).

---

## 3. ESC8/ESC11 relay prerequisites

Confirm before relaying, or the chain silently fails:
- **ESC8 (HTTP):** web enrollment accepts **NTLM** and **EPA/channel binding is OFF**. Server 2025 enables EPA by default for new installs; HTTPS endpoints *without* EPA are still relayable.
- **ESC11 (RPC):** `IF_ENFORCEENCRYPTICERTREQUEST` is **off** (RPC not encryption-enforced).
- You need a working **coercion** primitive (PetitPotam/PrinterBug/DFSCoerce/Coercer — see `godmode-delegation-abuse`); **SMB signing / LDAP signing** on the path can break the broader relay.
- **CVE-2025-33073** is an NTLM *reflection* bug (not a relay): the coerced authentication is reflected back to the victim's own SMB client for local SYSTEM. It works only against hosts **without SMB signing**; enforced SMB signing defeats it.

---

## 4. Enrolled-cert persistence hygiene

- A client-auth cert **survives password resets** and authenticates until it expires — that is accidental persistence if you leave it.
- **Record every serial** and ensure the client revokes; note the template and validity period.
- For ESC9/10/16 the victim-UPN change is transient — restore it immediately; the cert you got remains valid, so still track/revoke it.

---

## 5. Honeytoken-template / decoy-CA awareness

- Blue teams plant a **decoy enrollable template** or a monitored "golden" CA — any enrollment is high-fidelity.
- Treat a template that is *suspiciously* enrollable by low-priv with client-auth EKU and no approval as possible bait; corroborate with `certipy find` context before enrolling as a privileged identity.

---

## 6. PKINIT realism

- Clock skew >5 min breaks PKINIT — sync to the DC.
- `certipy auth` requesting a TGT via PKINIT for an account that **normally uses passwords** is the authentication tell (4768 PKINIT). Prefer `-ldap-shell` (acts over LDAP, no TGT) where it suffices for the PoC.

---

## 7. Detection map (for the report)

- **CA audit (enable Issued+Request auditing):** Event **4886** (request received), **4887** (cert issued) — client-auth certs to accounts that don't normally enroll, SAN/UPN ≠ requester. **4898/4899** template changes (ESC4).
- **Authentication:** **4768** TGT via **PKINIT** for a password-only account; cert subject ≠ account. **Kdcsvc Event 39/41** flags certs with no strong SID mapping.
- **ESC8/11 relay:** coercion RPC (MS-EFSRPC/MS-RPRN) to a DC, then inbound enrollment from the DC machine account; `/certsrv/` IIS NTLM from a machine account.
- **Directory (5136):** writes to `msPKI-*` template attrs, `altSecurityIdentities` (ESC14), `msDS-OIDToGroupLink` (ESC13), CA `DisableExtensionList` (ESC16).
- **Defensive tooling:** SpecterOps **PSPKIAudit**, Certipy `find` run defensively, BloodHound CE ADCS edges, Certify 2.0.
- A silent enrollment-to-DA chain that cleared enforcement and EPA checks *is* the finding — map it to the control that should have blocked it.
