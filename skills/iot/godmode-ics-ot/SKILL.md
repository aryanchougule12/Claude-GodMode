---
name: godmode-ics-ot
description: "Industrial control system / OT security assessment for authorized, safety-gated engagements: SAFE discovery and enumeration of ICS/SCADA protocols (Modbus/TCP, DNP3, S7comm/S7comm-plus, EtherNet/IP + CIP, OPC-UA, BACnet, Profinet), PLC/RTU/HMI identification, passive-first methodology, throttled nmap NSE + Redpoint/scada-tools scanning, Shodan/Censys exposure mapping, and reading device identity without writing to live process. SAFETY-CRITICAL: active interrogation and any write/control action can disrupt physical processes and endanger people — lab-only for dangerous actions, never test live production control without explicit written sign-off and a control-room abort plan. Load for ICS/OT/SCADA/PLC assessments, OT network recon, or industrial protocol testing."
version: "1.2.0"
last_verified: "2026-12-25"
category: iot
surface: "ICS / OT / SCADA (industrial control networks)"
severity: critical
difficulty: expert
triggers:
  - "ics security"
  - "ot pentest"
  - "scada"
  - "plc enumeration"
  - "modbus"
  - "dnp3"
  - "s7comm"
  - "bacnet"
  - "opc-ua"
  - "ethernet/ip cip"
  - "industrial protocol"
tags:
  - iot
  - ics
  - ot
  - scada
  - safety-critical
mitre:
  - T0846
  - T1692.001
  - T0814
  - T0888
cwe:
  - CWE-306
  - CWE-284
  - CWE-321
  - CWE-1392
owasp:
  - "OWASP IoT Top 10 I2 Insecure Network Services"
  - "OWASP IoT Top 10 I9 Insecure Default Settings"
tools:
  - nmap
  - redpoint-nse
  - shodan
  - plcscan
  - wireshark
  - opcua-client
prerequisites:
  - godmode-rules-of-engagement
related:
  - godmode-firmware-analysis
  - godmode-hardware-interfaces
  - godmode-iot-protocols
authorization: required
sources:
  - title: "CISA — ICS Recommended Practices / Mitigations and Assessments"
    url: "https://www.cisa.gov/topics/industrial-control-systems"
    kind: standard
  - title: "NIST SP 800-82 Rev.3 — Guide to OT Security"
    url: "https://csrc.nist.gov/pubs/sp/800/82/r3/final"
    date: "2023-09"
    kind: standard
  - title: "Nmap NSE — modbus-discover"
    url: "https://nmap.org/nsedoc/scripts/modbus-discover.html"
    kind: docs
  - title: "Digital Bond / Redpoint — ICS enumeration NSE scripts"
    url: "https://github.com/digitalbond/Redpoint"
    kind: tool
  - title: "Orange Cyberdefense — Awesome Industrial Protocols"
    url: "https://github.com/Orange-Cyberdefense/awesome-industrial-protocols"
    kind: research
  - title: "MITRE ATT&CK for ICS"
    url: "https://attack.mitre.org/matrices/ics/"
    kind: standard
  - title: "CISA — CODESYS / Schneider PLC ICS advisory (ICSA-24-144-01)"
    url: "https://www.cisa.gov/news-events/ics-advisories"
    date: "2024"
    kind: advisory
  - title: "Cloud Security Alliance — CODESYS PLC2Shell pre-auth RCE (CVE-2026-127148)"
    url: "https://labs.cloudsecurityalliance.org/research/csa-research-note-codesys-plc2shell-cve-2026-127148-20261205/"
    date: "2026-12"
    kind: cve
  - title: "Wireshark — ICS protocol dissectors"
    url: "https://www.wireshark.org/docs/dfref/"
    kind: docs
  - title: "CODESYS Advisory 2025-09 — SysSocket out-of-bounds read (CVE-2025-41739)"
    url: "https://api-us.codesys.com/fileadmin/user_upload/CODESYS_Group/Ecosystem/Up-to-Date/Security/Security-Advisories/Advisory2025-09_CDS-94934.pdf"
    date: "2025"
    kind: advisory
  - title: "CODESYS Advisory 2025-05 — CmpDevice DoS (CVE-2025-41691)"
    url: "https://codesys.com/fileadmin/user_upload/CODESYS_Group/Ecosystem/Up-to-Date/Security/Security-Advisories/Advisory2025-05_VIS-5003.pdf"
    date: "2025"
    kind: advisory
  - title: "ISA/IEC 62443 — zones & conduits segmentation model"
    url: "https://www.isa.org/standards-and-publications/isa-standards/isa-iec-62443-series-of-standards"
    kind: standard
---

# ICS / OT Security Assessment (Safety-Gated)

> **Authorization:** Only test OT/ICS systems inside a written scope signed by the asset owner, with the operator's safety and engineering staff involved, or on your own lab or digital twin. Unauthorized interaction with control systems can cause physical harm and is a crime in most jurisdictions. See `godmode-rules-of-engagement`.

Industrial control systems run physical processes — motors, valves, breakers, pumps, chemical dosing. Unlike IT, the priority order is **Safety → Availability → Integrity → Confidentiality**, and a "harmless" scan can halt a line, trip a safety system, or create a hazard. Many ICS protocols (Modbus, DNP3, S7comm, EtherNet/IP, BACnet) were designed with **no authentication**, so once you reach the OT network the hard part isn't access — it's doing anything without causing harm. This skill is **discovery- and identity-focused**; control/write actions are lab-only.

> ## SAFETY-CRITICAL — READ BEFORE ANY ACTION
> - **Never run write/control functions, fuzzing, or aggressive scans against live production OT.** Modbus write coils/registers, DNP3 operate, S7 stop/start, CIP forward-open to I/O — these change physical state. Treat them as **lab-only** unless you have explicit, written, per-action sign-off.
> - **Active interrogation itself can crash fragile devices.** Old PLCs/RTUs have crashed from a single nmap probe or an unexpected packet. Default to **passive** (span/tap + Wireshark) first.
> - **Every live session needs:** a named control-room/engineering contact with authority to halt testing, agreed abort triggers, a rehearsed safe-state/recovery procedure, and a maintenance window. No contact, no test.
> - **Prefer a lab/digital-twin/vendor test rig** for anything beyond read-only identity. Legacy devices are irreplaceable and process upsets endanger people.
> - See `godmode-rules-of-engagement`; ICS engagements require an OT-specific ROE and scope.

## Quick Workflow (safety-ordered)

1. **Scope & safety setup** — asset owner sign-off, control-room contact, abort plan, window; confirm what is live vs. lab.
2. **Passive first** — span port / TAP, capture with Wireshark, let OT dissectors inventory devices and protocols with zero injected packets.
3. **Document the architecture** — Purdue levels, conduits, which segments are IT vs. OT, what's internet-exposed (Shodan/Censys, externally).
4. **Gentle active identity reads** (only if authorized, throttled) — read device identity/model/firmware via read-only function codes.
5. **Map to known CVEs** by vendor/model/firmware (CISA ICS advisories) — report risk without exploiting on live systems.
6. **Dangerous/exploit testing → lab only** (digital twin, spare device, vendor rig).
7. **Report** with safety-aware remediation (segmentation, authentication, monitoring).

---

## Passive Discovery (do this first, always safe)

Zero injected packets — mirror OT traffic and analyze:

```bash
# Capture from a span/TAP; ICS dissectors auto-identify protocols and endpoints
tshark -i eth0 -w ot.pcap
# Inventory talkers + protocols seen
tshark -r ot.pcap -q -z conv,tcp
tshark -r ot.pcap -Y 'modbus || s7comm || dnp3 || enip || bacnet || opcua' \
       -T fields -e ip.src -e ip.dst -e _ws.col.Protocol | sort -u
```

Passive capture reveals the PLCs, HMIs, engineering workstations, polling intervals, and function codes actually in use — often enough to build the asset inventory and risk picture without touching a device. NIST SP 800-82 and OT practitioners favor passive monitoring over active interrogation on live OT.

---

## Exposure Mapping (external, non-touch)

```text
# Shodan / Censys — find internet-exposed OT (reconnaissance, no direct probing of the target)
Shodan:  port:502 product:Modbus          port:102 (S7)      port:44818 (EtherNet/IP)
         port:47808 (BACnet)               port:20000 (DNP3)  port:4840 (OPC-UA)
         tag:ics     "Schneider Electric"  "Siemens, SIMATIC"
```

Internet-exposed ICS is itself a critical finding. Enumerate via Shodan/Censys data rather than scanning the live device directly where possible.

---

## Gentle Active Enumeration (authorized + throttled only)

If — and only if — active reads are authorized, in a window, with a control-room contact, throttle hard and use **read-only identity** functions. Rate-limit is a safety control, not an optimization.

```bash
# ICS-aware port sweep: TCP SYN + UDP, ICS ports only, very low rate, slow timing
#   BACnet/IP (47808) and EtherNet/IP implicit I/O (2222) are UDP, so they need -sU
sudo nmap -sS -sU -Pn --max-rate 10 -T1 \
  -p T:102,502,1911,4840,9600,20000,44818,U:2222,44818,47808 <target>

# Read-only identity via NSE (Nmap + Redpoint/Digital Bond scripts)
nmap -sV -p 502  --script modbus-discover <target>     # Modbus device id (FC 43)
nmap -sV -p 102  --script s7-info        <target>      # Siemens S7 module/firmware
sudo nmap -sU -p 44818 --script enip-info <target>    # EtherNet/IP identity (CIP); script usage is UDP 44818
sudo nmap -sU -p 47808 --script bacnet-info <target>  # BACnet device name/vendor/model (UDP)
```

Protocol notes (Orange "awesome-industrial-protocols"):

- **Modbus/TCP (502):** `modbus-discover` uses FC 43 (Read Device Identification) — read-only. Never send write coil/register (FC 5/6/15/16) to live gear.
- **S7comm (102):** `s7-info`/`plcscan` read CPU/firmware; `stop/start CPU` is a control action (lab-only).
- **EtherNet/IP + CIP (44818 TCP/UDP explicit, 2222/UDP implicit I/O):** `enip-info` reads the Identity object; forward-open to I/O affects the process.
- **DNP3 (20000):** read-only reads vs. `operate`/`direct operate` which actuate — treat operate as dangerous.
- **BACnet (47808/UDP):** `bacnet-info` and Who-Is/I-Am are read-only; present-value writes affect building systems.
- **OPC-UA (4840):** enumerate endpoints/security policies; many deployments allow `SecurityPolicy#None`/anonymous — a read-only browse of the address space is a strong, low-risk finding.

```bash
# OPC-UA: list endpoints + whether anonymous/None is allowed (read-only)
python3 -m asyncua.tools.uals -u opc.tcp://<target>:4840    # browse address space
```

`plcscan` and protocol-specific read tools exist, but validate every tool's behavior in a lab before pointing it at production — "read-only" claims must be verified.

---

## Known-CVE Mapping (report, don't exploit on live)

Identify vendor/model/firmware from passive+identity reads, then correlate to advisories — the deliverable is risk, not a crashed PLC:

- **CISA ICS advisories** are the authoritative source (e.g. the 2024 Schneider/CODESYS advisory ICSA-24-144-01 covering multiple PLC flaws). Look up each asset.
- **CODESYS runtime** underpins many multi-vendor PLCs — e.g. **CVE-2026-127148 "PLC2Shell"**, a pre-auth RCE in CODESYS Control runtimes (CSA/VDE-2026-169, Nov–Dec 2026); exposure of the runtime network service is the risk condition.
- **CODESYS Modbus TCP server** DoS (**CVE-2026-35227**, CVSS 5.9, versions < 4.6.0.0) — unauthenticated TCP resource exhaustion.

Never PoC an RCE/DoS against production control equipment. Demonstrate reachability + version match, and prove exploitation only on a lab/vendor rig.

---

## Exploitation — LAB ONLY

Control/write and exploit actions belong on a digital twin, spare device, or vendor test rig — never live process. In the lab you may:

- Issue Modbus write (FC 5/6/15/16) to show a coil/register can be changed without auth (CWE-306).
- Send DNP3 operate / S7 stop to demonstrate process manipulation / denial of control.
- Replay captured OT traffic to show no authentication/anti-replay.
- Run protocol fuzzers (e.g. with Scapy/`aegis`/vendor test suites) to find crashers.

Capture the lab PoC (pcap + before/after state) and map it to ATT&CK-ICS (e.g. T1692.001 Command Message (replaces revoked T0855 Unauthorized Command Message), T0831 Manipulation of Control, T0814 Denial of Service) for the report.

---

## Command Arsenal

> **SAFETY:** On live OT, use **only** the passive and read-only identity blocks below. Every write/operate/fuzz command is **LAB-ONLY** and marked. Rate-limit is a safety control, not an optimization. No control-room contact + abort plan = do not run even read-only active probes.

Curated below. The **exhaustive, copy-paste arsenal** — passive inventory, per-protocol read-only identity reads (Modbus/S7/EtherNet-IP/DNP3/BACnet/OPC-UA), Shodan/Censys exposure dorks, PCAP analysis, and a clearly fenced LAB-ONLY write/operate section — is in [`arsenal.md`](arsenal.md).

```bash
# --- PASSIVE (always safe: zero injected packets) ---
tshark -i eth0 -w ot.pcap                         # capture off a span/TAP
tshark -r ot.pcap -q -z conv,tcp                  # talkers
tshark -r ot.pcap -Y 'modbus||s7comm||dnp3||enip||bacnet||opcua' \
       -T fields -e ip.src -e ip.dst -e _ws.col.Protocol | sort -u

# --- READ-ONLY IDENTITY (authorized + throttled + windowed ONLY) ---
sudo nmap -sS -sU -Pn --max-rate 10 -T1 -p T:102,502,4840,20000,44818,U:47808 <target>
nmap -p 502  --script modbus-discover <target>    # FC 43 Read Device ID — read-only
nmap -p 102  --script s7-info        <target>     # S7 CPU/firmware — read-only
sudo nmap -sU -p 44818 --script enip-info <target>     # EtherNet/IP Identity object — read-only
sudo nmap -sU -p 47808 --script bacnet-info <target>   # BACnet device info (UDP) — read-only
python3 -m asyncua.tools.uals -u opc.tcp://<target>:4840    # OPC-UA address-space browse (read-only)

# --- EXTERNAL EXPOSURE (recon only, no direct probe) ---
# Shodan: port:502 / port:102 / port:44818 / port:47808 / port:20000 / port:4840  tag:ics
```

Deliverable on live systems is **risk** (reachability + version → CISA advisory match), never a crashed PLC. Write/operate/fuzz/RCE PoC belongs on a digital twin, spare device, or vendor rig only (`arsenal.md` LAB section).

---

## Current Techniques & Recent CVEs

| Date | Technique / CVE | Applies to | Notes / Source |
|---|---|---|---|
| 2026-12 | **CODESYS "PLC2Shell" CVE-2026-127148** — pre-auth RCE in multi-vendor CODESYS Control runtimes | Any PLC exposing the CODESYS runtime service | CSA/VDE-2026-169; mitigate via segmentation/firewall |
| 2026-05 | **CODESYS Modbus TCP server DoS CVE-2026-35227** (CVSS 5.9) | Projects with CODESYS Modbus TCP server < 4.6.0.0 | unauth remote TCP resource exhaustion |
| 2024 | **Schneider/CODESYS PLC advisory ICSA-24-144-01** — multiple flaws | Schneider PLCs / CODESYS-based devices | CISA; inventory + patch |
| ongoing | **Unauthenticated protocols by design** — Modbus/DNP3/S7/BACnet trust any peer on the segment | Legacy OT | segmentation + protocol-aware monitoring, not patching |
| ongoing | **OPC-UA SecurityPolicy=None / anonymous** — unauthenticated address-space browse/control | Misconfigured OPC-UA servers | enforce certificates + Sign&Encrypt |
| 2025 | **CODESYS CmpDevice DoS CVE-2025-41691** (CVSS 7.5) — unauthenticated crafted requests crash the runtime | CODESYS Control runtime (CmpDevice) | vendor Advisory 2025-05; exposure of the runtime service is the risk |
| 2025 | **CODESYS SysSocket OOB read CVE-2025-41739** — unauthenticated via socket communication (Linux/QNX) | CODESYS Control on Linux/QNX | vendor Advisory 2025-09 |
| 2025 | **CODESYS Visualization auth-bypass CVE-2025-2595** (CVSS 5.3) — unauth read of visualization template files | CODESYS WebVisu/Visualization | vendor advisory; verify affected versions |
| 2026-03 | **Festo Automation Suite — 128 CODESYS-component vulns (ICSA-26-076-01)** — bundled CODESYS flaws across many products | Festo products embedding CODESYS | CISA advisory; inventory + patch per vendor |

Always verify the CVE number, affected firmware/model, and advisory URL against **cisa.gov/ics-advisories** or the vendor PSIRT before citing — never invent CVE IDs or versions.

---

## Detection / Defender View

- **OT-aware monitoring (passive):** tools like Zeek + ICS parsers, Nozomi/Claroty/Dragos sensors baseline normal traffic and alert on new talkers, unexpected function codes (write/operate from a non-engineering host), engineering-workstation→PLC program downloads, and protocol anomalies.
- **Signals of assessment/attack:** port 502/102/44818/47808/20000 probes from an unusual source; Read Device Identification bursts; any write/operate/stop command outside a change window; OPC-UA anonymous sessions.
- **Hunt:** unauthorized program uploads/downloads to PLCs (T0843), new Modbus masters, replayed command sequences, firmware changes (compare against golden hashes per `godmode-firmware-analysis`).
- **Architecture signal:** any OT protocol seen on IT segments or egressing to the internet = segmentation failure.

## Remediation

- **Segmentation (highest-value):** enforce the Purdue model with firewalls/data diodes between IT and OT; no direct internet exposure of control protocols; jump-host + MFA for remote OT access (ISA/IEC 62443 zones & conduits).
- **Authentication where the protocol supports it:** OPC-UA with certificates and Sign&Encrypt (never `None`/anonymous); DNP3 Secure Authentication; vendor secure modes (e.g. S7 with access protection); disable unused services.
- **Compensating controls for unauthenticatable legacy protocols:** read-only/one-way where feasible, strict allowlists of master↔slave pairs, protocol-aware IDS, and physical/logical lockout of program-change modes (PLC keyswitch in RUN).
- **Patch via vendor process in maintenance windows** — map assets to CISA advisories; where patching isn't feasible, mitigate by isolation.
- **Monitoring + incident response** tailored to OT (safe-state procedures, not just "pull the plug").

## Engagement Cheatsheet

```bash
# 0. SAFETY: sign-off + control-room contact + abort plan + window. Live = read-only.
# 1. passive inventory (always safe)
tshark -i eth0 -w ot.pcap ; tshark -r ot.pcap -q -z conv,tcp
# 2. external exposure (Shodan, no direct probe)   port:502 / 102 / 44818 / 47808 / 4840
# 3. gentle identity reads (authorized + throttled ONLY)
sudo nmap -sS -sU -Pn --max-rate 10 -T1 -p T:102,502,4840,20000,44818,U:47808 <t>
nmap -p 502 --script modbus-discover <t> ; nmap -p 102 --script s7-info <t>
# 4. map model/firmware -> CISA advisories (report risk; DO NOT exploit live)
# 5. write/operate/fuzz/RCE PoC -> LAB / digital twin ONLY
```

## Pitfalls & OPSEC

- **A scan can crash a PLC.** Legacy OT stacks are fragile — passive first, and throttle active reads to a trickle.
- **"Read-only" tools can still be unsafe** on brittle devices — validate behavior in a lab and watch the process with the control room.
- **Never fuzz or send write/operate to live gear** — it changes physical state and can injure people or damage equipment.
- **No abort plan / control-room contact = don't test.** Process upset must be recoverable to a safe state on command.
- OT protocols lack authentication — a successful "attack" in a lab often just proves the protocol's design; frame findings as architecture/segmentation risk, not a novel exploit.
- Keep timing in approved windows; OT availability requirements are absolute.

## Key References

- CWE-306 (missing auth for critical function), CWE-284 (improper access control), CWE-321 (hardcoded key), CWE-1392 (use of default credentials); ATT&CK for ICS T0846/T1692.001/T0814/T0888; OWASP IoT Top 10 I2/I9.
- CISA ICS — https://www.cisa.gov/topics/industrial-control-systems and advisories https://www.cisa.gov/news-events/ics-advisories
- NIST SP 800-82 Rev.3 — https://csrc.nist.gov/pubs/sp/800/82/r3/final
- MITRE ATT&CK for ICS — https://attack.mitre.org/matrices/ics/
- Nmap NSE bacnet-info / enip-info (documented usage `-sU -p 47808` / `-sU -p 44818`) — https://nmap.org/nsedoc/scripts/bacnet-info.html ; https://nmap.org/nsedoc/scripts/enip-info.html
- Nmap NSE modbus-discover — https://nmap.org/nsedoc/scripts/modbus-discover.html ; Redpoint — https://github.com/digitalbond/Redpoint
- Orange Cyberdefense — Awesome Industrial Protocols — https://github.com/Orange-Cyberdefense/awesome-industrial-protocols
- CSA — CODESYS PLC2Shell (CVE-2026-127148) — https://labs.cloudsecurityalliance.org/research/csa-research-note-codesys-plc2shell-cve-2026-127148-20261205/
- CODESYS Security Advisories (CVE-2025-41691 / -41739 / -2595) — https://codesys.com/security/security-reports
- ISA/IEC 62443 (zones & conduits) — https://www.isa.org/standards-and-publications/isa-standards/isa-iec-62443-series-of-standards
- Full command set (passive/read-only + fenced LAB-ONLY): [`arsenal.md`](arsenal.md) in this folder
