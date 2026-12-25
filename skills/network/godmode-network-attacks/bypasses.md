# L2/L3 Defense Evasion Playbook — `godmode-network-attacks`

Each modern switch/segment defense, the attack it stops, how it is defeated or sidestepped when misconfigured, and the observable it leaves. Authorized, sanctioned-segment testing only. **Confirm the control is actually enforced before assuming it blocks you — most of these fail open on at least one port.**

Legend: 🔴 = disruptive, gate and schedule.

---

## 1. Dynamic ARP Inspection (DAI)

| | |
|---|---|
| Stops | ARP spoofing / MITM on DAI-enabled VLANs |
| Defeated when | DAI not enabled on the VLAN, or the attacker port is mistakenly **trusted**, or the DHCP-snooping binding table is empty (static hosts) so DAI has nothing to validate against |
| Sidestep | Attack a VLAN without DAI; use a static-ARP host that has no snooping binding; pivot to DHCP-based MITM (rogue DHCP + option 3/121) instead of ARP |
| Observable | `%SW_DAI-4-DHCP_SNOOPING_DENY` / ARP-ACL drops, per-port ARP-rate spikes |

## 2. DHCP Snooping

| | |
|---|---|
| Stops | Rogue DHCP server; starves the ARP-spoof prerequisite (binding table feeds DAI/IPSG) |
| Defeated when | Uplink/attacker port wrongly set **trusted**; snooping off on the VLAN; option-82 insertion not validated upstream |
| Sidestep | DHCP starvation (`dhcpstarve`/`yersinia`) to exhaust the real pool 🔴, then answer as the only server; or rogue DHCP on a non-snooped VLAN; IPv6 has its own path — use RA/DHCPv6 (`mitm6`) where v4 is locked |
| Observable | Snooping drops, pool exhaustion alerts, duplicate-server detection |

## 3. Port Security (MAC limiting / sticky MAC)

| | |
|---|---|
| Stops | CAM-table flooding (`macof`), unauthorized device on a port |
| Defeated when | High/zero max-MAC, `restrict` instead of `shutdown`, no sticky learning; voice+data port allows 2+ MACs |
| Sidestep | Clone an authorized MAC (observe, then `macchanger`); use the phone's data VLAN behind an IP phone (CDP/LLDP-advertised voice VLAN); stay under the MAC cap |
| Observable | `%PORT_SECURITY-2-PSECURE_VIOLATION`, err-disabled ports |

## 4. 802.1X / NAC

| | |
|---|---|
| Stops | Unauthenticated device joining the wired LAN |
| Defeated when | MAB (MAC Auth Bypass) fallback enabled, no supplicant on printers/IoT, no post-auth re-check |
| Sidestep | **MAB impersonation** — clone a MAB-authorized device MAC (printer/camera); **802.1X bridge** (e.g. `nac_bypass`/`fenrir`/silentbridge: transparent bridge behind an already-authenticated host, inject via the established session); Pi-in-the-middle between phone and switch |
| Observable | RADIUS auth logs, MAB on unexpected ports, bridge-induced MAC/timing anomalies, duplicate MAC on two ports |

## 5. BPDU Guard / Root Guard (STP)

| | |
|---|---|
| Stops | STP root-takeover (`yersinia`) and rogue switch injection |
| Defeated when | BPDU Guard only on access ports you're not on; a trunk-capable port with no guard |
| Sidestep | Find a port without BPDU Guard; attack FHRP (HSRP/VRRP/GLBP) for gateway takeover instead of STP; DTP trunk negotiation on a port left `dynamic auto/desirable` |
| Observable | BPDU-guard err-disable, root-bridge change traps, unexpected TCN flood |

## 6. VLAN controls (DTP off, native-VLAN hygiene)

| | |
|---|---|
| Stops | Switch-spoofing and double-tagging VLAN hopping |
| Defeated when | Access ports left `switchport mode dynamic`; native VLAN = a data VLAN; unused ports in VLAN 1 |
| Sidestep | DTP negotiate a trunk (`yersinia` → "enabling trunking"); **double-tag** (outer = native) for one-way hop to another VLAN 🔴; CDP/VTP abuse where enabled |
| Observable | Trunk formed on an access port, 802.1Q tags on an access edge, VTP revision jumps |

## 7. IP Source Guard (IPSG) / uRPF

| | |
|---|---|
| Stops | IP spoofing from an access port (relies on snooping bindings) |
| Defeated when | No DHCP-snooping binding (static hosts), IPSG not applied, loose-mode uRPF |
| Sidestep | Use your real bound IP for the MITM and rely on ARP/gateway tricks; spoof within your own binding; target a static segment with no bindings |
| Observable | IPSG drops, uRPF drop counters |

## 8. Private VLANs / segmentation

| | |
|---|---|
| Stops | Lateral L2 reach between isolated hosts |
| Defeated when | Promiscuous port reachable, PVLAN edge not enforced on all ports |
| Sidestep | **PVLAN proxy** — craft an L3 frame with the victim's IP but the **router's MAC**; the switch forwards L2 to the gateway, which routes it back to the "isolated" peer 🔴. Mitigated by a router ACL denying intra-subnet traffic |
| Observable | Intra-subnet flows crossing the gateway, ACL hits on the SVI |

## 9. Encryption / signing on upper layers

Even with a working MITM, modern upper-layer protections blunt it — fold this into reporting:
- **SMB signing / channel binding (EPA)** defeats relay (see `godmode-relay-poisoning`).
- **HSTS + cert pinning** breaks SSL-strip; expect only opportunistic downgrades.
- **DNSSEC / DoH/DoT** limits DNS spoofing value.
Report what the MITM could and could **not** achieve against these — the gaps are the finding.

---

## Detection note (for the report)
L2 attacks are loud by nature: gratuitous-ARP floods, CAM miss rates, DHCP server multiplicity, STP topology churn, duplicate MACs across ports, and RADIUS/MAB anomalies. The stealthiest paths above (MAC cloning under the port-security cap, 802.1X transparent bridge, PVLAN proxy via the gateway) still leave a duplicate-MAC-on-two-ports or an unexpected-gateway-flow tell — call those out as the detections that would have caught you.
