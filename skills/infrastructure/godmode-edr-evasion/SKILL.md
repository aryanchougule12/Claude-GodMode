---
name: godmode-edr-evasion
description: "How modern EDR/AV works and the red-team evasion concepts tested against it, at a methodology + detection level for authorized engagements. Covers EDR sensor architecture (userland API hooks, kernel callbacks ObRegisterCallbacks/PsSetCreateProcessNotifyRoutine, ETW and ETW-Ti, AMSI, minifilters), and evasion CONCEPTS: userland unhooking, direct vs indirect syscalls (Hell's Gate/Halo's Gate/SysWhispers lineage), call-stack spoofing, PPID spoofing, and the Bring-Your-Own-Vulnerable-Driver (BYOVD) concept — each paired with the telemetry and hunts defenders use to catch it. Load when reasoning about why a payload is caught, planning evasion testing against a known EDR, or building EDR-tamper detections. No turnkey loaders or weaponized code."
version: "1.2.0"
last_verified: "2026-12-25"
category: infrastructure
surface: "Windows endpoint — EDR/AV sensor"
severity: high
difficulty: expert
triggers:
  - "edr evasion"
  - "edr bypass"
  - "unhooking"
  - "direct syscalls"
  - "indirect syscalls"
  - "hells gate"
  - "byovd"
  - "ppid spoofing"
  - "kernel callbacks"
  - "etw bypass"
  - "how does edr work"
tags:
  - edr
  - defense-evasion
  - windows
  - syscalls
  - byovd
  - purple-team
mitre:
  - TA0005
  - TA0112
  - T1685
  - T1106
  - T1055
  - T1620
  - T1068
  - T1014
  - T1134.004
  - T1574
  - T1027
cwe:
  - CWE-693
tools:
  - sysmon
  - loldrivers
  - processhacker
  - windbg
  - pe-sieve
prerequisites:
  - godmode-rules-of-engagement
related:
  - godmode-payload-development
  - godmode-shellcode
  - godmode-windows-defense-evasion
  - godmode-redteam-ops
authorization: required
sources:
  - title: "MITRE ATT&CK — Disable or Modify Tools (T1685; replaces revoked T1562, T1562.001, T1562.006 in v20)"
    url: "https://attack.mitre.org/techniques/T1685/"
    date: "2026-09"
    kind: standard
  - title: "Ceri Coburn (CCob) — In-Process Patchless AMSI Bypass (gist)"
    url: "https://gist.github.com/CCob/fe3b63d80890fafeca982f76c8a3efdf"
    date: "2022-04-17"
    kind: research
  - title: "Elastic Security Labs — Doubling down: ETW callstacks"
    url: "https://www.elastic.co/security-labs/doubling-down-etw-callstacks"
    kind: research
  - title: "Palo Alto Networks — A Deep Dive Into Malicious Direct Syscall Detection"
    url: "https://www.paloaltonetworks.com/blog/security-operations/a-deep-dive-into-malicious-direct-syscall-detection"
    date: "2024-02"
    kind: research
  - title: "CrowdStrike — Investigating the threat of patchless AMSI bypass attacks"
    url: "https://www.crowdstrike.com/en-us/blog/crowdstrike-investigates-threat-of-patchless-amsi-bypass-attacks"
    kind: research
  - title: "Cisco Talos — Exploring vulnerable Windows drivers (BYOVD)"
    url: "https://blog.talosintelligence.com/exploring-vulnerable-windows-drivers/"
    kind: research
  - title: "LOLDrivers — Living Off The Land Drivers project"
    url: "https://www.loldrivers.io/"
    kind: tool
  - title: "Sophos — It'll be back: attackers still abusing Terminator and variants (BYOVD)"
    url: "https://www.sophos.com/en-us/news/itll-be-back-attackers-still-abusing-terminator-tool-and-variants"
    kind: research
  - title: "klezvirus — SysWhispers is dead, long live SysWhispers (indirect syscalls)"
    url: "https://klezvirus.github.io/RedTeaming/AV_Evasion/NoSysWhisper/"
    kind: blog
  - title: "DEF CON 32 — Defeating EDR (hosted copy)"
    url: "https://cct.lsu.edu/~golden/Papers/defeating-edr-defcon2024.pdf"
    date: "2024"
    kind: talk
  - title: "Sophos — EDRKillShifter: RansomHub BYOVD EDR killer loader"
    url: "https://news.sophos.com/en-us/2024/08/14/edr-kill-shifter/"
    date: "2024-08"
    kind: research
  - title: "Trend Micro — How RansomHub Ransomware Uses EDRKillShifter to Disable EDR"
    url: "https://www.trendmicro.com/en_us/research/24/i/how-ransomhub-ransomware-uses-edrkillshifter-to-disable-edr-and-.html"
    date: "2024-09"
    kind: research
  - title: "Trend Micro — EDRSilencer: disrupting endpoint security via Windows Filtering Platform"
    url: "https://www.trendmicro.com/en_us/research/24/j/edrsilencer-disrupting-endpoint-security-solutions.html"
    date: "2024-10"
    kind: research
  - title: "Praetorian — ETW Threat Intelligence and Hardware Breakpoints (patchless AMSI/ETW detection)"
    url: "https://www.praetorian.com/blog/etw-threat-intelligence-and-hardware-breakpoints/"
    date: "2025-01"
    kind: research
  - title: "Singapore CSA — Advisory AD-2025-018: EDR killer tool used by multiple ransomware groups"
    url: "https://www.csa.gov.sg/alerts-and-advisories/advisories/ad-2025-018/"
    date: "2025-08"
    kind: advisory
---

# EDR Evasion — Concepts & Defender View

Evasion only makes sense if you understand the sensor you're evading. This skill explains **how a modern EDR actually sees the endpoint**, then walks the evasion concepts a red team tests against it — and, most importantly, exactly how defenders detect each one. It is deliberately **conceptual**: you will not find a turnkey loader, a compilable bypass, or novel tradecraft packaged for abuse here. What you get is the mental model and the purple-team detection story. Build mechanics live in `godmode-payload-development` and `godmode-shellcode`; userland security boundaries (AMSI/ETW/WDAC/CLM) are in `godmode-windows-defense-evasion`.

> **Authorization:** EDR evasion is for validating a specific client's detection stack on an authorized engagement. Tampering with security tooling can blind a production estate — do it only in scope, with the blue team deconflicted, and prefer collaborative purple-team testing. See `godmode-rules-of-engagement`.

## Quick Workflow

1. **Identify the EDR** present (vendor, version, which sensors are active) before touching it.
2. **Model its visibility** — which of the layers below it uses (userland hooks? kernel callbacks? ETW-Ti? AMSI?).
3. **Hypothesize the gap** — pick the single evasion concept that targets the layer you expect to be weak.
4. **Test one variable at a time** in a lab mirror or a deconfliction window — change one thing, observe the alert, record it.
5. **Capture the detection result** (fired/didn't, which telemetry) — the outcome is the deliverable, not the bypass.
6. **Report** the coverage gap and the detection that would close it.

---

## How Modern EDR Works (the sensor model)

An EDR is a multi-layer telemetry system. Evasion targets one layer at a time; mature products overlap layers so bypassing one still leaves a signal.

### Layer 1 — Userland API hooks
The sensor injects a DLL into each process and **hooks** hot functions in `ntdll.dll` (and sometimes `kernel32`/`kernelbase`) by overwriting the stub's first bytes with a `jmp` to its inspection routine. When the process calls `NtAllocateVirtualMemory`, `NtWriteVirtualMemory`, `NtCreateThreadEx`, etc., the EDR sees arguments before the real syscall runs. **Weakness:** it lives in the same user-mode address space as the attacker, so it can be inspected, reverted, or sidestepped (that's what unhooking and syscalls attack). **Strength as a tripwire:** when an EDR is active, *every* process carries its hooks — so an *absence* or *modification* of those hooks is itself an anomaly (DEF CON 32 "Defeating EDR").

### Layer 2 — Kernel callbacks
The sensor's driver registers kernel notification routines: `PsSetCreateProcessNotifyRoutine(Ex)`, `PsSetCreateThreadNotifyRoutine`, `PsSetLoadImageNotifyRoutine`, and `ObRegisterCallbacks` (to strip/limit handle access to protected processes). These fire in the kernel, **below** user-mode tampering, so they see process/thread/image creation regardless of userland tricks. This is why kernel-capable EDRs are far harder to evade from user mode — and why attackers move to BYOVD to reach the kernel.

### Layer 3 — ETW and ETW-Ti
Event Tracing for Windows feeds the sensor rich events. **ETW-Ti (Microsoft-Windows-Threat-Intelligence)** is a protected provider that reports sensitive operations (memory allocation/protection changes, `NtSetContextThread`, injection primitives) from the kernel side of the syscall transition — so user-mode "ETW patching" generally **cannot** suppress ETW-Ti (CrowdStrike; Elastic). Ordinary user-mode ETW (e.g. the .NET CLR provider) *can* be tampered with, which is what AMSI/ETW-patch techniques target.

### Layer 4 — AMSI
The Antimalware Scan Interface lets script hosts (PowerShell, VBScript, JScript, WSH, .NET, Office VBA) submit content to the registered AV for scanning before execution — the main defense against fileless script payloads. Lives in user mode (`amsi.dll`), hence a frequent evasion target (covered in depth in `godmode-windows-defense-evasion`).

### Layer 5 — Minifilters & sensor self-protection
File-system minifilter drivers (FileCreate/Write telemetry), registry callbacks, and PPL (Protected Process Light) self-protection so the sensor's own processes resist termination/injection. BYOVD exists largely to defeat Layer 5 from the kernel.

---

## Evasion Concepts (methodology level)

Each concept below is explained for *why it works and what it targets* — not as drop-in code — and is immediately followed by its detection in the Defender View.

### Userland unhooking (targets Layer 1)
Restore the original `ntdll` stub bytes the EDR overwrote, so later calls run un-inspected. Variants: copy a clean `ntdll` from a fresh mapping/disk/suspended process and re-map the `.text` section; or patch individual stubs back. **Concept, not a kit.** Fundamentally fragile: it needs a clean copy, it modifies protected memory, and it leaves the hooks looking different from the EDR's baseline.

### Direct syscalls (targets Layer 1)
Instead of calling the hooked `ntdll` export, invoke the `syscall` instruction directly with the right **system service number (SSN)** in `eax`. Because execution never enters the hooked stub, userland hooks never fire. The hard part is obtaining the correct, version-specific SSN: **Hell's Gate** resolves it dynamically from `ntdll`'s export table at runtime (no hardcoding); **Halo's/Tartarus' Gate** handle the case where the stub is hooked by reading neighboring clean stubs and computing the SSN by offset. **SysWhispers** generates the stubs. (am0nsec; klezvirus)

### Indirect syscalls (targets Layer 1, harder to detect than direct)
Same SSN resolution, but the `syscall` instruction is executed **inside `ntdll`'s address range** (jump to a real `syscall; ret` gadget) rather than from the attacker's own module. This defeats the classic "return address isn't in `ntdll`" detection that catches direct syscalls (Palo Alto). HellsHall = Hell's Gate + indirect. Still detectable by call-stack and SSN-ordering analysis.

### Call-stack spoofing (targets stack-based detection)
Because return-address/call-stack inspection is how many products catch syscall abuse, attackers forge a plausible call stack (fake frames, gadget returns) so a sensitive call *looks* like it came from legitimate code. An arms-race technique; Elastic's "ETW callstacks" work is the defender's answer.

### PPID spoofing (T1134.004)
Create a process with a **forged parent** (via `PROC_THREAD_ATTRIBUTE_PARENT_PROCESS`) so, e.g., a payload appears to be a child of `explorer.exe` instead of a suspicious parent — defeating naive parent-child heuristics. Conceptually simple, widely known, and now well-detected (the spoofing call itself is telemetry).

### BYOVD — Bring Your Own Vulnerable Driver (T1068 → T1685)
To reach the kernel (Layers 2 & 5) from user mode, load a **legitimately signed but vulnerable** driver and abuse its flaw to run kernel-level primitives — typically to unregister the EDR's kernel callbacks, strip its `ObRegisterCallbacks` protections, or terminate its protected processes. This is the dominant modern "EDR killer" pattern (Talos; Sophos "Terminator"/variants; Qilin "Killer Ultra" via Zemana driver CVE-2024-1853). **Concept and detection only here** — no driver-exploit code. The defensive artifacts (vulnerable driver hashes) are catalogued at LOLDrivers.

### Telemetry blinding — the "EDR killer" family (T1685)

Rather than evade the sensor, this class **silences** it. Three sub-patterns dominate modern intrusions; their observables are in the Technique Catalog table below, and the BYOVD/callback-removal class is also in section 1 of [`arsenal.md`](arsenal.md):

- **BYOVD process kill (EDRKillShifter / AuKill / Terminator-class):** a user-mode loader installs a signed-but-vulnerable driver as a service, then uses the driver's kernel R/W to terminate or suspend EDR processes and threads. EDRKillShifter (Sophos, RansomHub, May 2024) carries different drivers per incident (e.g. `RentDrv2`, `ThreatFireMonitor`). By August 2025 a Singapore CSA advisory tied an EDRKillShifter-derived killer to ≥8 ransomware crews (Qilin, Medusa, INC).
- **Callback removal (EDRSandblast-class):** same BYOVD entry, but instead of killing the process it enumerates the kernel `PsSet*NotifyRoutine` / `ObRegisterCallbacks` arrays and unregisters the EDR's callbacks, leaving the process alive but blind.
- **Comms blocking (EDRSilencer-class):** no driver — abuses the **Windows Filtering Platform (WFP)** to add persistent filters that drop the EDR agent's outbound telemetry to its cloud, so the console sees a silent host (Trend Micro, 2024). Also observed: DNS/host-file sinkholing of the EDR's management domains.

The unifying detection: **a managed host going quiet is itself the incident.** Alert on sensor-service stop, driver loads matching LOLDrivers, WFP filter additions naming security vendors, and event-volume cliffs — not on the specific tool.

---

## Technique Catalog & Detection

Consolidated view — each concept above, mapped to the sensor layer it targets, its primary defender observable, and the hardening that closes it. [`arsenal.md`](arsenal.md) groups the same classes, plus injection, footprint-reduction and network concealment, by detection and hardening; this table is the reference for the EDR-specific rows.

| Technique | ATT&CK | Targets layer | Primary observable | Detection | Hardening |
|---|---|---|---|---|---|
| Userland unhooking | T1685 | L1 hooks | `ntdll` `.text` written/restored; hooks missing vs baseline | In-memory `.text` vs disk diff (pe-sieve/Moneta); `NtProtectVirtualMemory` RW→RX on `ntdll` | Kernel-grounded EDR; hook-integrity self-check |
| Direct syscalls (Hell's/Halo's Gate) | T1106 / T1685 | L1 hooks | `syscall` return address outside `ntdll` | Return-address check; ETW-Ti sees real caller (Palo Alto) | ETW-Ti + kernel callbacks, not hooks alone |
| Indirect syscalls (HellsHall) | T1106 | L1 hooks + naive RA check | `syscall` runs in `ntdll` but stack is implausible | Call-stack validation at syscall time (Elastic ETW callstacks) | Full stack validation, not first-frame only |
| Call-stack spoofing | T1055 / T1685 | stack detection | unbacked/gadget frames; repeated return gadget | ETW-Ti call-stack frame-backing analysis | Stack-frame integrity; combine with memory scan |
| Hardware-breakpoint patchless AMSI/ETW | T1685 | L1/L4 (no bytes patched) | `NtSetContextThread` setting Dr0–Dr3 on self/thread | Kernel-Audit-API-Calls / ETW-Ti `NtSetContextThread` telemetry (Praetorian, CrowdStrike) | ETW-Ti consuming EDR; alert on debug-register writes |
| PPID spoofing | T1134.004 | L2 heuristics | reported parent ≠ real creator | Sysmon EID 1 parent attribute vs actual caller | Correlate true creator; don't trust PPID alone |
| BYOVD process kill (EDRKillShifter) | T1068 → T1685 | L2/L5 kernel | vulnerable driver service create + load; EDR proc death | Sysmon EID 6 driver-load hash vs LOLDrivers; sensor-stop alert | HVCI + MS blocklist + LOLDrivers hashes; PPL |
| Callback removal (EDRSandblast) | T1685 | L2 callbacks | driver load then callbacks unregister; sensor blind-not-dead | Kernel callback-array integrity; telemetry-gap hunt | HVCI; kernel-callback tamper detection |
| WFP comms blocking (EDRSilencer) | T1685 | telemetry egress | persistent WFP filters naming EDR binaries | Enumerate/alert on WFP filter adds (registry); agent heartbeat loss | Agent tamper-protection; cloud-side heartbeat alerting |

---

## Bypass Playbook

Defense-mapping only — technique → the control it defeats → how defenders still catch it. No implementations.

| Technique | Defeats | Caught by |
|---|---|---|
| Unhooking / fresh-`ntdll` remap | Userland API hooks (L1) | `ntdll` `.text` integrity diff; the missing-hook anomaly itself |
| Direct syscalls | Userland hooks + import-based detection | Non-`ntdll` syscall return address; kernel/ETW-Ti caller view |
| Indirect syscalls | Hooks + naive return-address check | Call-stack frame-backing validation (ETW-Ti) |
| Call-stack spoofing | Stack-walk detection | Repeated gadget / unbacked frame heuristics |
| Patchless HWBP AMSI/ETW | Byte-patch AMSI/ETW signatures | `NtSetContextThread` + debug-register telemetry |
| PPID spoofing | Parent-child heuristics | Real-creator correlation; the spoofing call is logged |
| BYOVD (kill/callback) | Kernel callbacks + sensor self-protection (L2/L5) | Driver-load hash hunting; sensor-silence = incident |
| WFP filter blocking | Telemetry exfil to cloud | WFP filter enumeration; agent heartbeat loss |

The recurring lesson: **every modern bypass trades a quiet execution for a louder meta-signal** (missing hooks, a vulnerable driver on disk, a silent agent). Report which of those the client's stack would have caught.

---

## Current Techniques & Recent CVEs

Verify every CVE against the vendor advisory before relying on it.

| Date | Technique / CVE | Applies to | Notes / Source |
|---|---|---|---|
| 2024-05 | **EDRKillShifter** — RansomHub BYOVD loader; per-incident drivers (`RentDrv2`, `ThreatFireMonitor`) terminate EDR processes | Kernel-capable EDR | Sophos (found May 2024); Trend Micro (Water Bakunawa) |
| 2025-08 | **EDRKillShifter-derived killers adopted by ≥8 ransomware crews** (Qilin, Medusa, INC) | EDR process termination | Singapore CSA AD-2025-018 |
| 2024-10 | **EDRSilencer** — abuses Windows Filtering Platform to drop EDR agent telemetry (persistent filters) | Agent→cloud telemetry | Trend Micro — seen in-the-wild integration attempts |
| 2022-04 → | **Patchless AMSI/ETW via hardware breakpoints** — Dr0–Dr3 + vectored-exception handler, no bytes patched; public since about 2022 (CCob in-process gist, 2022-04-17) | AMSI/ETW signature checks | Praetorian, CrowdStrike; detection via `NtSetContextThread` ETW-Ti |
| 2024 | **CVE-2024-1853** — Zemana anti-keylogger driver arbitrary process termination (Qilin "Killer Ultra") | EDR process termination | Verify vs. advisory before citing |
| 2023→ | **Terminator-class / AuKill EDR killers** via BYOVD (Zemana `zamguard`/`zam64`, `procexp`) | Kernel-capable EDR | Sophos; Sophos AuKill; sold on illicit markets |
| 2021 | **CVE-2021-21551** — Dell `dbutil_2_3.sys` kernel R/W (classic BYOVD primitive) | Kernel privilege / callback removal | Long-standing LOLDriver example |
| 2024→ | **Indirect syscalls + call-stack spoofing** to beat return-address checks | Userland-hook + first-frame stack detection | klezvirus; Palo Alto; DEF CON 32 / Volexity |
| ongoing | **ETW-Ti resilience** — user-mode ETW patching does not blind kernel-side Threat-Intel provider | Modern Defender/EDR | CrowdStrike; Elastic |

Do not invent driver CVEs or hashes — source them from LOLDrivers / vendor advisories. BYOVD kills need admin and a vulnerable driver on disk: both are high-signal.

---

## Proving Impact (Safe PoC)

- The proof is a **detection-coverage result**, not a dropped implant: "technique X executed in the deconfliction window; EDR produced/did-not-produce alert Y within Z seconds."
- Use benign test harnesses where possible (e.g. run a known-benign action through the evasion path and confirm telemetry) rather than live malware.
- Never leave a vulnerable driver loaded, never disable protection on a production host beyond the test, and restore all EDR hooks/state afterward. Inventory every artifact for cleanup.

---

## Detection / Defender View

The strongest section. How each concept is caught — build and report these.

### Detecting userland unhooking
- **In-memory integrity:** compare each process's in-memory `ntdll.dll` `.text` against the clean on-disk copy; mismatched prologues = patched/unhooked stubs (tools like `pe-sieve`, Moneta). The EDR's own hooks going missing is itself the anomaly (DEF CON 32).
- **Telemetry:** `NtProtectVirtualMemory` making `ntdll` `.text` writable then executable; reads of a fresh `\KnownDlls\ntdll.dll` or a suspended-process map used to source a clean copy.

### Detecting direct syscalls (Palo Alto)
- **Return-address check:** a `syscall` whose return address points **outside `ntdll.dll`** (into attacker code) is anomalous — legitimate syscalls return into `ntdll`. Kernel-mode interception (ETW-Ti / sensor driver) sees the real caller even when userland hooks are bypassed.
- **Stub-order / SSN anomalies:** calls whose SSN doesn't match the expected `ntdll` ordering.

### Detecting indirect syscalls / call-stack spoofing (Elastic)
- **Call-stack validation at syscall time:** ETW-Ti events carry call stacks; a sensitive op whose stack has unbacked/private memory frames, a single repeated gadget, or implausible return chain is flagged. Elastic's "ETW callstacks" details exactly this. Indirect syscalls beat the naive return-address test but not full stack validation.

### Detecting PPID spoofing (T1134.004)
- Sysmon **Event ID 1** parent/child plus the process-creation telemetry showing a `ParentProcessId` inconsistent with the actual creator; EDRs log the explicit parent-attribute assignment. Hunt for mismatches between reported parent and the process that actually called `CreateProcess`.

### Detecting BYOVD (the highest-value hunt)
- **Driver load telemetry:** Sysmon **Event ID 6 (DriverLoad)** and `Microsoft-Windows-Kernel-PnP` — alert on loads of known-vulnerable drivers by **hash** against the **LOLDrivers** list; flag drivers loaded from user-writable/temp paths, newly-signed-but-old drivers, and drivers with no business presence on the host.
- **Microsoft vulnerable-driver blocklist / HVCI (Memory Integrity):** blocks known-bad drivers at load — but the blocklist lags active exploitation, so pair it with hash-hunting.
- **Behavioral:** EDR kernel callbacks suddenly unregistered, protected processes terminated, or the sensor going silent — treat sensor "going dark" as an incident, not a glitch (Talos; Sophos).

### Detecting telemetry blinding / EDR killers (EDRKillShifter, EDRSandblast, EDRSilencer)
- **BYOVD kill/callback:** Sysmon **EID 6 (DriverLoad)** + `Microsoft-Windows-Kernel-PnP` — match driver hashes to LOLDrivers, flag a service created for a driver in a user-writable path immediately before an EDR process dies or stops reporting. Correlate with the sensor's own health/heartbeat telemetry.
- **WFP comms blocking (EDRSilencer):** enumerate WFP filters (`netsh wfp show filters`, or the filter registry) and alert on persistent filters whose app-ID names a security vendor binary; watch for an agent that stops checking in to its cloud console while the host is clearly still up (Trend Micro).
- **Patchless AMSI/ETW (hardware breakpoints):** `Microsoft-Windows-Kernel-Audit-API-Calls` / ETW-Ti `NtSetContextThread` events that set debug registers (Dr0–Dr3) on a thread — CrowdStrike and Praetorian key detections on exactly this, since the AMSI/ETW bytes are never touched.
- **The meta-signal:** treat *any* managed host that abruptly stops reporting, or whose sensor service stops/reconfigures, as an incident (T1685) — the "going dark" is more reliable than the specific tool.

### Cross-cutting
- **ATT&CK data sources:** Process, Module Load, Driver, Windows Registry, Command Execution, Sensor Health, Firewall. Alert on **EDR/AV service stop, config change, WFP filter add, or telemetry gap** (T1685) — a dip in a host's event volume is itself a signal.
- **Hunt:** any process writing to `ntdll` `.text`; syscall events with non-`ntdll` return addresses; driver loads matching LOLDrivers; a managed host that abruptly stops reporting.

---

## Remediation

Defensive hardening to resist and detect evasion (report these):
- **Prefer kernel-grounded EDR telemetry** (kernel callbacks + ETW-Ti) over userland-hook-only products, since userland hooks are inherently bypassable (Elastic, DEF CON 32).
- **Enable HVCI / Memory Integrity** and the **Microsoft vulnerable-driver blocklist**; supplement with **LOLDrivers hash-blocking** since the MS list lags.
- **WDAC / App Control** to allowlist drivers and binaries (stops unsigned/unknown loaders and most BYOVD drivers) — see `godmode-windows-defense-evasion`.
- **Protect the sensor:** run EDR as PPL, alert on any attempt to stop/modify it, and treat telemetry gaps as incidents.
- **Detection engineering:** deploy in-memory hook-integrity checks, syscall return-address/call-stack validation, PPID-mismatch analytics, and driver-load hunting; tune Sysmon (IDs 1, 6, 7, 8, 10) and ingest ETW-Ti.
- **Defense in depth:** least privilege (BYOVD and driver loading need admin), application control, and network detection (`godmode-redteam-ops`) so a blinded endpoint still leaves a network trail.

---

## Engagement Cheatsheet

```text
# 1. IDENTIFY the EDR (vendor/version/active sensors) before any evasion
# 2. MODEL its layers:  userland hooks? kernel callbacks? ETW-Ti? AMSI? PPL?
# 3. PICK ONE concept targeting the expected weak layer:
#      hooks weak      -> unhooking / direct->indirect syscalls / call-stack spoofing
#      heuristics weak -> PPID spoofing
#      kernel reach    -> BYOVD (concept; highest risk + highest detection value)
# 4. TEST one variable in a lab/deconfliction window; record alert fired? which telemetry?
# 5. RESTORE state (rehook, unload driver); inventory artifacts; never leave a host blind
# 6. REPORT the coverage gap + the detection (hook integrity / return-addr / LOLDrivers) that closes it
```

## Pitfalls & OPSEC

- **Kernel-capable EDR defeats most user-mode tricks** — unhooking/syscalls bypass Layer 1 but kernel callbacks and ETW-Ti still see you; don't assume a userland bypass = invisibility.
- **Indirect beats direct, but not call-stack validation** — return-address spoofing closed one gap; ETW-Ti call stacks reopened it. Know which detection the target runs.
- **Unhooking is itself a signal** — the absence/mutation of expected EDR hooks is detectable; "stealth" can be louder than doing nothing.
- **BYOVD is admin-only, loud in driver telemetry, and legally/operationally sensitive** — the sensor going dark is a top IR trigger. Treat as last resort, deconflicted, never left loaded.
- **Testing in production can blind a real estate** — mirror the environment or use tight deconfliction windows; restore all state.
- **Safety:** this skill is concepts + detection. Do not seek or paste turnkey loaders/driver exploits into an engagement; build mechanics (safely) belong in `godmode-payload-development`.

## Key References

- ATT&CK (v20): TA0005 Stealth, TA0112 Defense Impairment (v20 split of the old Defense Evasion tactic); T1685 (replaces revoked T1562, T1562.001, T1562.006), T1106, T1055, T1620, T1068, T1014, T1134.004, T1574, T1027. CWE-693.
- MITRE ATT&CK — Disable or Modify Tools (T1685) — https://attack.mitre.org/techniques/T1685/
- Elastic Security Labs — Doubling down: ETW callstacks — https://www.elastic.co/security-labs/doubling-down-etw-callstacks
- Palo Alto Networks — Malicious Direct Syscall Detection — https://www.paloaltonetworks.com/blog/security-operations/a-deep-dive-into-malicious-direct-syscall-detection
- CrowdStrike — Patchless AMSI bypass detection — https://www.crowdstrike.com/en-us/blog/crowdstrike-investigates-threat-of-patchless-amsi-bypass-attacks
- CCob — In-Process Patchless AMSI Bypass (2022-04-17) — https://gist.github.com/CCob/fe3b63d80890fafeca982f76c8a3efdf
- Cisco Talos — Exploring vulnerable Windows drivers — https://blog.talosintelligence.com/exploring-vulnerable-windows-drivers/
- LOLDrivers — https://www.loldrivers.io/
- Sophos — Terminator EDR-killer and variants — https://www.sophos.com/en-us/news/itll-be-back-attackers-still-abusing-terminator-tool-and-variants
- klezvirus — Indirect syscalls (NoSysWhisper) — https://klezvirus.github.io/RedTeaming/AV_Evasion/NoSysWhisper/
- DEF CON 32 — Defeating EDR — https://cct.lsu.edu/~golden/Papers/defeating-edr-defcon2024.pdf
