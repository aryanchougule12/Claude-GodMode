# EDR Evasion — Technique Catalog & Detection Matrix (`godmode-edr-evasion`)

**Concept + detection reference, not an implementation guide.** Each entry names a technique class, the sensor layer it targets, the defender observable, the detection logic, and the hardening that closes it. This is the level a red team uses to *plan and report* and a blue team uses to *detect* — it deliberately contains no turnkey evasion code. Authorized engagements only. Pair every planned technique with the detection it should trip, and report the gap.

Legend: layers — **UM** user-mode hooks, **KM** kernel callbacks, **ETW** Event Tracing for Windows, **AMSI** Antimalware Scan Interface, **FS/REG** file/registry, **NET** network telemetry.

---

## 1. Telemetry blinding (silence the sensor)

| Technique class | Layer | Defender observable | Detection logic | Hardening |
|---|---|---|---|---|
| AMSI patching/bypass (in-proc) | AMSI/UM | `amsi.dll` loaded then scan results stop; integrity of `AmsiScanBuffer` region changes | Monitor AMSI result telemetry gaps; memory-integrity checks on `amsi.dll`; PowerShell ScriptBlock logging still fires upstream of AMSI | Constrained Language Mode, WDAC, AMSI providers that log pre-bypass |
| ETW provider tampering (patch `EtwEventWrite`, disable providers) | ETW/UM | Sudden stop in user-mode DotNET / PowerShell provider events from a process (ETW-TI is not silenced this way) | Watch for provider enable/disable churn and per-process ETW gaps; ETW-TI is kernel-backed and harder to blind | PPL-protected sensors, ETW-TI consumption, kernel ETW |
| Unhooking (restore ntdll `.text` from disk/KnownDlls) | UM hooks | Process maps a fresh `ntdll`/overwrites hooked stubs; image-load of a second copy | Detect `.text` section writes to `ntdll`, duplicate module mapping, hook-integrity checks | Kernel callbacks (not just UM hooks), ETW-TI syscall visibility |
| Direct syscalls (bypass UM hooks) | UM→KM | Syscall issued from non-`ntdll` address; `Nt*` call with return address outside a loaded module (indirect syscalls: see SKILL.md) | ETW-TI `SYSCALL` origin analysis; stack-walk showing call not via `ntdll`; Hell's Gate/Halo's Gate/Syswhispers-style patterns | Kernel-mode callbacks, ETW-TI, call-stack telemetry |
| Kernel-callback removal / EDR process kill (usually **BYOVD**) | KM | Vulnerable signed driver loaded; EDR callbacks removed; sensor service dies | Driver-load auditing against the LOLDrivers blocklist; Microsoft vulnerable-driver blocklist; sensor-health heartbeats; tamper-protection alerts | HVCI/Memory Integrity, Microsoft vulnerable-driver blocklist, WDAC driver policy, PPL |

> **BYOVD note:** "bring your own vulnerable driver" is the dominant 2023–2025 kernel-kill vector. The detection that matters is *driver-load provenance* (hash/signer vs blocklist) and *sensor-process-death* alerting — document those, not a loader.

## 2. Execution-origin concealment

| Technique class | Layer | Observable | Detection logic | Hardening |
|---|---|---|---|---|
| Process injection (remote thread, APC, thread-hijack) | UM/KM | Cross-process `VirtualAllocEx`+`WriteProcessMemory`+`CreateRemoteThread`/`QueueUserAPC`; RWX or later-RX private memory | ETW-TI/Sysmon 8 (CreateRemoteThread), 10 (ProcessAccess) with sensitive access masks; unbacked executable memory scans | CFG, ACG, blocking untrusted DLLs, memory-scanning EDR |
| Process hollowing / herpaderping / doppelgänging / ghosting | UM/KM | Image mismatch between on-disk and mapped; section created from a transacted/deleted file | Image-load vs backing-file integrity; Sysmon 1 + image-tampering heuristics | ETW image-load, attack-surface-reduction rules |
| Reflective / manual-map DLL load (no `LoadLibrary`) | UM | Executable private memory with PE headers, no corresponding `Image Load` event | Unbacked-memory PE scanning; module-load vs memory discrepancy | Memory scanning, ACG |
| PPID spoofing / command-line spoofing | UM | Parent-child lineage implausible; CLI in telemetry differs from PEB | Sysmon 1 parent/child baselining; CLI vs PEB reconciliation | ETW process-create with true parent |
| LOLBins / living-off-the-land (`rundll32`, `regsvr32`, `mshta`, `msbuild`, signed proxies) | UM | Trusted binary with anomalous args/child/network | Behavioral baselining, LOLBAS arg patterns, ASR rules | ASR rules, WDAC, app allowlisting |

## 3. Artifact & footprint reduction

| Technique class | Layer | Observable | Detection logic | Hardening |
|---|---|---|---|---|
| In-memory-only execution (no file touch) | UM | Executable private memory, no FS write | Periodic memory scanning, unbacked-RX enumeration | Memory scanning, ACG |
| Sleep-mask / encrypted beacon-at-rest | UM | Beacon memory encrypted between callbacks; periodic RW→RX flips | Memory scan timing, jitter+beaconing NET analysis, RWX transitions | Network beacon detection, memory scanning |
| String/API obfuscation, delayed/indirect resolution | UM | Fewer static IOCs; resolved APIs at runtime | Behavioral > signature; API-resolution telemetry | Behavioral detection |
| Timestomping / log tampering / `wevtutil cl` | FS/REG | MFT vs `$STANDARD_INFORMATION` mismatch; Security log 1102 (log cleared) | FS journal analysis, 1102 alerting, immutable/forwarded logs | Log forwarding (WEF/SIEM), tamper protection |

## 4. Network / C2 concealment (plan + detect; see `godmode-redteam-ops`)

| Technique class | Observable | Detection logic |
|---|---|---|
| Domain fronting / CDN redirectors / malleable profiles | SNI vs Host mismatch; JA3/JA4 + beacon jitter | TLS-fingerprint + periodicity analysis, newly-seen-domain scoring |
| DNS / ICMP / HTTPS tunneling | High-entropy subdomains; abnormal record volume | DNS volume/entropy analytics, protocol-anomaly detection |

---

## How to use this in an engagement
1. Pick the **minimum** technique class that meets the objective; note its row.
2. Before executing in an approved window, state the **expected detection** (the "Detection logic" cell).
3. After execution, record whether that detection fired. **A technique that ran silently where its detection should have fired is the finding** — report the telemetry/hardening gap (missing ETW-TI consumption, no vulnerable-driver blocklist, UM-only hooking, no memory scanning), not a reusable payload.

## Key references
- MITRE ATT&CK (v20): Stealth (TA0005) and Defense Impairment (TA0112) — Process Injection (T1055), Disable or Modify Tools (T1685), Reflective Loading (T1620), System Binary Proxy Execution (T1218).
- Elastic Security & Microsoft Defender research on ETW-TI, AMSI, and BYOVD detection.
- LOLDrivers / Microsoft vulnerable-driver blocklist; LOLBAS project.
- unprotect.it technique taxonomy (for mapping names to detections).
