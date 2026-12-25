# IPv6 OPSEC & Defense-Gating Playbook — `godmode-ipv6-attacks`

IPv6 attacks have no network "WAF" — the adversary game is **answering client configuration quietly, staying inside what the switch and DC will accept, and reverting cleanly**. Each item below is paired with the defense that gates it and the observable it leaves. Authorized testing only.

---

## 1. What gates the primary-access step (DHCPv6/RA)

| Defense | Effect on you | Tell / check |
|---|---|---|
| **DHCPv6 Guard** on access ports | Drops your rogue Advertise/Reply at L2 — `mitm6` silently wins nothing | Clients never pick up your DNS; verify with a target `ipconfig /all` |
| **RA Guard** on access ports | Drops rogue RAs — THC `fake_router6` has no effect | `atk6-dump_router6` still shows only the legit router |
| **No DHCPv6 server + clients v6-on** | `mitm6` wins reliably (the common case) | Passive tcpdump shows Solicits with no server Reply |
| **IPv6 disabled by policy / filtered** | No v6 surface — fall back to IPv4 LLMNR/relay | No RS/RA/DHCPv6 traffic at all |

Rule: run `mitm6` **scoped** (`-d <domain>`, `-hw`/`-hb` host lists) so you touch only in-scope clients. RA flooding is the loud fallback and risks a segment outage — treat it as last resort and target a single MAC where possible.

---

## 2. What gates the relay payoff (DC-side)

| DC/service setting | Blocks | Still works |
|---|---|---|
| **LDAP signing** (port 389) enforced | Plain LDAP relay | LDAPS (636) if channel binding not enforced; ADCS/ESC8 |
| **LDAP channel binding / EPA** (636) enforced | LDAPS relay | ADCS HTTP enrollment (ESC8), SMB (if signing off) |
| **SMB signing required** on target | SMB relay to that host | LDAP(S)/ADCS relay; relay to a *different* signing-off host |
| **AD CS web enrollment on HTTPS + EPA** | ESC8 | ESC11 (ICPR/RPC) if `IF_ENFORCEENCRYPTICERTREQUEST` off; other hosts |
| **ADCS web enrollment removed / NTLM disabled** | ESC8 entirely | Non-ADCS relay targets |

Test both LDAP (389) and LDAPS (636) — a DC frequently enforces one but not the other. If everything is locked, a **read-only** `--dump-laps`/`--dump-gmsa`/`--dump-adcs` may still succeed and is the safest PoC.

---

## 3. Stealth ordering (quiet → loud)

1. **Passive recon only** (tcpdump, `dump_router6`, `alive6`) — zero footprint; often enough to report the misconfig.
2. **Scoped `mitm6`** against one in-scope client, relay to **read-only** LDAP dump — demonstrates the chain without writing to the directory.
3. **`mitm6` → LDAP write** (RBCD/Shadow Cred) on a lab/agreed object, then **revert**.
4. **RA/SLAAC flooding** only if DHCPv6 is filtered and an on-path position is required — accept the outage risk and warn the client.

---

## 4. Detection you will trip (tie to the report)

- **Rogue DHCPv6:** DHCPv6 Advertise/Reply (UDP 547) from a non-infrastructure host; clients suddenly using a **link-local DNS** (`fe80::…`) server. Fox-IT published Snort/Suricata signatures for rogue DHCPv6 + WPAD-over-IPv6.
- **RA spoofing:** unexpected ICMPv6 type 134 from a new MAC; new default routers/prefixes appearing on clients; Defender/EDR network sensors flag RA storms.
- **Relay writes:** Event **5136** (directory object modified) on `msDS-AllowedToActOnBehalfOfOtherIdentity` / `msDS-KeyCredentialLink`; machine accounts binding LDAP from odd hosts; ADCS enrollment (4886/4887) for machine/DC templates from unexpected requesters.
- **WebClient/WebDAV coercion** (a quieter trigger than Spooler): hosts with WebClient running authenticate to a attacker-supplied `http://` name — flagged by WebDAV connection auditing.

---

## 5. Realism / "it yielded nothing" is a finding

- A segment with **DHCPv6 Guard + RA Guard + LDAP signing + channel binding** defeats this whole chain — report the hardening as a *positive*, not a failure, and pivot to IPv4 or physical paths.
- Never recommend **blanket-disabling IPv6** as the fix (Microsoft discourages it and it breaks features). Recommend **RA Guard + DHCPv6 Guard at L2** and **LDAP EPA/signing + SMB signing** at the DC, plus **disabling WPAD** and migrating off NTLM.

---

## 6. Hygiene checklist before you stop

- Time-boxed the rogue server? (never leave `mitm6` running past the window)
- Reverted every `msDS-AllowedToActOnBehalfOfOtherIdentity` / `msDS-KeyCredentialLink`?
- Revoked any ESC8 certificate at the CA? (krbtgt rotation does NOT revoke certs)
- Logged each artifact (attribute, object, cert serial, ccache path) for the blue team?
- Clients recovered normal DNS/addressing at renew?
