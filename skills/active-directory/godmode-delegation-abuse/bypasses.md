# Kerberos Delegation OPSEC & Bypass Playbook — `godmode-delegation-abuse`

No WAF — the evasion game is cycling coercion methods as they get patched, clearing signing/EPA prerequisites before a relay, working around MAQ=0, avoiding honeypot delegation objects, and cleaning up exactly. Each item ties to the defense it defeats and the observable it leaves. Authorized engagements only.

---

## 1. Coercion-method fallback order (each patched individually)

Try in order; when one is blocked, move on:

1. **Coercer** (auto, tries all) — fastest triage of what's exposed.
2. **PetitPotam / MS-EFSRPC** (CVE-2021-36942) — often unauth on older DCs.
3. **PrinterBug / MS-RPRN** — spooler; disabled on hardened DCs.
4. **DFSCoerce / MS-DFSNM** — survives spooler/EFSRPC patches.
5. **ShadowCoerce / MS-FSRVP** — another RPC surface.

```bash
coercer scan -u user -p pass -d domain.local -t <target>     # see what's reachable first
```

A DC machine account authenticating **outbound** to a workstation is highly anomalous — the coercion itself is the loud part.

---

## 2. Signing / EPA gating (check before relying on a relay)

| Control | Breaks |
|---|---|
| **LDAP signing + channel binding** | relay-to-LDAP (RBCD via relay) |
| **SMB signing** | CVE-2025-33073 reflection; many relay paths |
| **EPA on AD CS web enrollment** | ESC8 relay |
| **RPC encryption (`IF_ENFORCEENCRYPTICERTREQUEST`)** | ESC11 relay |

Confirm these are **off** before committing to a relay chain. **CVE-2025-33073's June 2025 patch is incomplete** (Synacktiv bypassed it via RPC/DCOM and HTTP/WebClient paths) — so treat **SMB signing**, not the patch, as the real fix, and expect reflection to still work on unsigned targets.

---

## 3. MAQ=0 workaround

`ms-DS-MachineAccountQuota = 0` blocks attacker-created machine accounts (the usual RBCD `delegate-from`). Alternatives:
- **Shadow Credentials** on a computer you can write → get its hash → use it as `delegate-from` (`godmode-ad-acl-abuse`).
- An existing account/computer you already control.
- Relay-created computer via `ntlmrelayx --add-computer` (needs LDAP signing off).

---

## 4. Target-avoidance (these block S4U impersonation)

- **"Account is sensitive and cannot be delegated" (`NOT_DELEGATED`)** and **Protected Users** members cannot be impersonated via S4U — pick a different target.
- Don't waste time S4U-ing a Tier 0 account that is correctly marked sensitive; find an admin that isn't.

---

## 5. Alternate-service-name swap (don't give up on a "useless" SPN)

The sname of a service ticket is not encrypted or checked against the requested SPN, so a ticket for `cifs/target` swaps to `host/`, `http/`, `ldap/`, `mssql/`, `wsman/` on the same host. One allowed SPN often yields many usable services (e.g. `ldap/dc` → DCSync). Always try Rubeus `/altservice:ldap,host,cifs,http,mssql` (or one `getST.py -altservice <svc>/<host>` per service) before concluding an SPN is dead.

---

## 6. Honeypot delegation awareness

- A **non-DC with `TRUSTED_FOR_DELEGATION`** that appears out of nowhere may be a honeypot unconstrained host that alerts on any TGT it receives.
- A decoy computer with a monitored `msDS-AllowedToActOnBehalfOf…` fires on your RBCD write.
- Inventory delegation objects and corroborate they're real services before coercing a DC toward them.

---

## 7. Cleanup discipline

- Delete created machine accounts and dMSAs; **flush RBCD attributes**; remove configured delegation.
- A leftover `EVIL$` with delegation is persistence you introduced **and** a glaring detection.
- Record created SIDs so the client verifies removal.

---

## 8. Detection map (for the report)

- **Coercion:** inbound MS-RPRN / MS-EFSRPC / MS-DFSNM / MS-FSRVP to a DC from a non-admin host; DC machine account authenticating outbound.
- **S4U:** **4769** with `Transited Services` populated, a service account requesting tickets *as* privileged users; **4768/4769** for a just-created machine account.
- **RBCD:** **5136** writing `msDS-AllowedToActOnBehalfOfOtherIdentity`; **4741** computer account created (correlate within minutes).
- **Relay-to-LDAP:** sudden LDAP writes from a machine account after a coercion.
- **dMSA/BadSuccessor:** dMSA object creation + `msDS-ManagedAccountPrecededByLink` write; KERB-DMSA-KEY-PACKAGE issuance.
- A chain that cycled past a patched coercion method, cleared signing/EPA, and cleaned up *is* the finding — map it to the control that should have stopped it.
