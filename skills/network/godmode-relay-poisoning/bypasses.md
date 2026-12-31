# Relay/Coercion Defense-Gating & OPSEC Playbook — `godmode-relay-poisoning`

NTLM relay is entirely a game of **what is still relayable once signing and channel binding are in play**, plus **which coercion vector is unpatched**. Each item is tied to the defense that gates it and the observable it leaves. Authorized testing only.

---

## 1. The relayability matrix (memorize this)

| Target protocol | Relay succeeds unless… | Fallback when blocked |
|---|---|---|
| **SMB (445)** | target has **SMB signing required** | relay to a *different* signing-off host; relay to ADCS HTTP (ESC8) instead |
| **LDAP (389)** | DC enforces **LDAP signing** | try LDAPS (636); try ADCS |
| **LDAPS (636)** | DC enforces **channel binding (EPA)** | ADCS HTTP (ESC8); SMB if signing off |
| **ADCS web enrollment (HTTP, ESC8)** | enrollment uses **HTTPS + EPA**, or NTLM disabled on the endpoint, or web enrollment removed | ADCS RPC (ESC11) |
| **ADCS RPC / ICPR (ESC11)** | CA has **`IF_ENFORCEENCRYPTICERTREQUEST`** on (default ≥ Server 2012) | revert to another vector / crack captures |
| **MSSQL** | server requires encryption/EPA or the login lacks rights | SMB/LDAP/ADCS |

Test **both** LDAP (389) and LDAPS (636): a DC commonly enforces one and not the other. Use `nxc ldap -M ldap-checker` to read the posture before relaying.

**Source protocol matters for LDAP.** NTLM that arrives over **SMB** (Responder SMB, PetitPotam/PrinterBug to a UNC path) carries the client's signing-negotiation flags, protected by the MIC. Relayed to LDAP, those flags make the DC require a signed session that ntlmrelayx cannot provide, so SMB-to-LDAP(S) relay fails on patched hosts. It only works against hosts missing the June 2019 fix for **CVE-2019-1040** ("Drop the MIC", `ntlmrelayx --remove-mic`). For LDAP targets, feed the relay **HTTP-sourced** auth instead: WebClient/WebDAV coercion to an `http@` name or `mitm6` + WPAD (Dirk-jan Mollema, 2019-06-13).

---

## 2. HTTP beats SMB signing

SMB signing kills SMB relay but **does nothing to HTTP**. Two consequences:
- **AD CS web enrollment (ESC8)** over HTTP is relayable even in a fully SMB-signed estate — it is the most reliable password-less DA path.
- **WebClient/WebDAV coercion** converts a host's auth into an **HTTP** auth you can relay to ADCS/LDAP. Enumerate `nxc -M webdav`; trigger WebClient start via a `search-ms`/`.url`/`.library-ms` artifact or coerce to an `http@` name.

So: in a signed environment, pivot to the HTTP surface rather than concluding "relay is dead."

---

## 3. Coercion vector selection & patch map

| Vector | Protocol | Closed by | Note |
|---|---|---|---|
| **PetitPotam** | MS-EFSR | partial MS patches (some vectors persist) | null-session variant on old DCs |
| **PrinterBug** | MS-RPRN | disabling the **Print Spooler** | needs any domain cred |
| **DFSCoerce** | MS-DFSNM | RPC filters / patch | often still open after EFSR/RPRN fixed |
| **ShadowCoerce** | MS-FSRVP | VSS/RPC hardening | file-server VSS |
| **WebClient coercion** | MS-RPRN/EFSR → **HTTP** | disabling WebClient service | yields relayable HTTP auth |

`coercer scan` enumerates which are exposed; `coerce_plus` (NetExec v1.3.0+) fires all five in one module. If one is patched, another usually works — the catch-all mitigation is **RPC filters + EPA + signing**, which is why coercion chains stay viable.

---

## 4. CVE-2025-33073 — reflection despite the patch

- **What it is:** SMB client NTLM (and Kerberos) **reflection** — coercing a victim to authenticate to a crafted/marshalled name (`CredMarshalTargetInfo`) that reflects the auth back to the victim's own SMB, yielding **SYSTEM** on any host **not enforcing SMB signing**. Patched 2025-06-10; on CISA KEV; PoC bypasses of the narrow client-side fix have been reported.
- **Why it matters to relay:** it revives self-relay (previously killed by the generic NTLM-reflection mitigation) and is not limited to NTLM (affects Kerberos).
- **Gate:** the only robust defense is **SMB signing required**. Prove exposure by comparing the host build/UBR against the MSRC patch table *and* confirming signing is off — then report; don't run destructive exec to "prove" it.

---

## 5. OPSEC — what you trip, and how to be quiet

- **Analyze first (`-A`)** — report the exploitable state (LLMNR on + SMB signing off = "pre-owned") before touching anything.
- **Poison only, relay elsewhere:** turn Responder's SMB/HTTP **Off** so you don't consume the auth; this also halves the noise (no rogue-server hashes alongside the relay).
- **Coercing a DC** causes a **DC→you outbound auth** — a strong, high-fidelity signal. Time it, minimize repeats, and never loop it.
- **Prefer targeted coercion** of one in-scope host over broad poisoning when detection is in scope.
- **NetNTLMv1 downgrade** (static challenge `1122334455667788`) is loud (LM/ESS-disabled negotiation) but yields the NT hash (Mandiant 2026 rainbow tables for the no-ESS static-challenge case, or a `hashcat -m 14000` DES search); use only where v1 is already present.
- **Directory writes** (RBCD, Shadow Creds, new computer, DCSync ACE) are Event **5136** and persistent backdoors — log and revert every one.

---

## 6. Detection you will trip (for the report)

- **Poisoning:** LLMNR(5355)/NBT-NS(137)/mDNS(5353) answers from a non-infrastructure host; many NetNTLM auths to one new host; a workstation answering `wpad`.
- **Relay:** auth where the **source** host differs from where the account normally logs on; machine accounts binding LDAP/ADCS from odd hosts; ADCS enrollment (**4886/4887**) for machine/DC templates from unexpected requesters; 4624/4648 anomalies.
- **Coercion:** inbound MS-EFSR/MS-RPRN/MS-DFSNM/MS-FSRVP RPC to DCs; a DC authenticating **outbound** to a workstation; Defender for Identity has dedicated coercion/relay detections.
- **Hunt gaps:** NetNTLMv1 usage anywhere (should be zero); SMB signing "not required" inventory; LDAP binds without signing/channel binding; new `msDS-KeyCredentialLink`/`msDS-AllowedToActOnBehalfOfOtherIdentity`; sudden new machine accounts.

---

## 7. "It yielded nothing" is a finding

A domain with **SMB signing everywhere + LDAP signing + channel binding + ADCS HTTPS/EPA + Spooler off + RPC filters + LLMNR/NBT-NS disabled** defeats this chain. Report the hardening as a positive and pivot to Kerberos (roasting/delegation), spraying, or app paths.
