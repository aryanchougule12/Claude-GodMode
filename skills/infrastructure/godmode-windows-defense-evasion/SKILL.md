---
name: godmode-windows-defense-evasion
description: "How Windows security controls work and how authorized red teams test them — and, emphasized, how defenders detect each: AMSI (scan model and tamper classes incl. patchless hardware-breakpoint bypass), ETW (incl. ETW-TI and provider blinding), userland hook tampering, access-token manipulation and parent-PID spoofing, WDAC/AppLocker/Smart App Control application control, ASR rules, PowerShell Constrained Language Mode, Script Block Logging, and PPL/credential-guard boundaries. Each control paired with its Sysmon/ETW detection and hardening. Methodology + detection level, not a malware build kit. Load when planning or assessing evasion of Windows telemetry/controls on a sanctioned engagement, or when building detections for these techniques."
version: "1.2.0"
last_verified: "2026-12-25"
category: infrastructure
surface: "Windows defensive controls & telemetry"
severity: high
difficulty: advanced
triggers:
  - "amsi bypass"
  - "etw patching"
  - "wdac bypass"
  - "applocker bypass"
  - "constrained language mode"
  - "asr rules"
  - "defense evasion windows"
  - "patchless amsi"
  - "hardware breakpoint evasion"
  - "token manipulation"
  - "parent pid spoofing"
  - "lolbas"
tags:
  - defense-evasion
  - windows
  - edr
  - telemetry
  - purple-team
mitre:
  - T1685
  - T1059.001
  - T1127
  - T1218
  - T1134
  - T1134.001
  - T1134.004
  - T1140
  - T1620
  - T1112
cwe: []
capec:
  - CAPEC-578
tools:
  - sysmon
  - amsi
  - elastic-detection-rules
prerequisites:
  - godmode-rules-of-engagement
  - godmode-redteam-ops
related:
  - godmode-edr-evasion
  - godmode-payload-development
  - godmode-windows-privesc
authorization: required
sources:
  - title: "MITRE ATT&CK — T1685 Disable or Modify Tools (replaces revoked T1562 in v20)"
    url: "https://attack.mitre.org/techniques/T1685/"
    kind: standard
  - title: "Microsoft — Antimalware Scan Interface (AMSI) documentation"
    url: "https://learn.microsoft.com/en-us/windows/win32/amsi/antimalware-scan-interface-portal"
    kind: docs
  - title: "Microsoft — Windows Defender Application Control (WDAC)"
    url: "https://learn.microsoft.com/en-us/windows/security/application-security/application-control/windows-defender-application-control/"
    kind: docs
  - title: "Elastic Security — detection rules (ETW/AMSI tamper, LOLBAS)"
    url: "https://github.com/elastic/detection-rules"
    kind: research
  - title: "LOLBAS Project"
    url: "https://lolbas-project.github.io/"
    kind: tool
  - title: "Ceri Coburn (CCob) — In-Process Patchless AMSI Bypass (gist, first public in-process HWBP+VEH variant)"
    url: "https://gist.github.com/CCob/fe3b63d80890fafeca982f76c8a3efdf"
    date: "2022-04-17"
    kind: research
  - title: "CrowdStrike — Investigating the threat of patchless AMSI bypass attacks (hardware breakpoints / VEH)"
    url: "https://www.crowdstrike.com/en-us/blog/crowdstrike-investigates-threat-of-patchless-amsi-bypass-attacks"
    kind: research
  - title: "Praetorian — ETW Threat Intelligence and Hardware Breakpoints (patchless AMSI/ETW detection)"
    url: "https://www.praetorian.com/blog/etw-threat-intelligence-and-hardware-breakpoints/"
    date: "2025-01"
    kind: research
  - title: "Virus Bulletin 2025 — Evading in plain sight: how adversaries beat user-mode protection engines for over a decade"
    url: "https://www.virusbulletin.com/uploads/pdf/conference/vb2025/papers/Evading-in-plain-sight-how-adversaries-beat-user-mode-protection-engines-for-over-a-decade.pdf"
    date: "2025"
    kind: talk
  - title: "Trend Micro — EDRSilencer: disrupting endpoint security via Windows Filtering Platform"
    url: "https://www.trendmicro.com/en_us/research/24/j/edrsilencer-disrupting-endpoint-security-solutions.html"
    date: "2024-10"
    kind: research
  - title: "Microsoft Security — Exploitation of CLFS zero-day (CVE-2025-29824) leads to ransomware"
    url: "https://www.microsoft.com/en-us/security/blog/2025/04/08/exploitation-of-clfs-zero-day-leads-to-ransomware-activity/"
    date: "2025-04"
    kind: advisory
  - title: "Microsoft Learn — Recommended driver block rules (vulnerable-driver blocklist)"
    url: "https://learn.microsoft.com/en-us/windows/security/application-security/application-control/app-control-for-business/design/microsoft-recommended-driver-block-rules"
    kind: docs
---

# Windows Defense Evasion — Controls, Testing & Detection

Modern Windows attack-and-defend turns on a handful of telemetry and policy controls: **AMSI** (content scanning), **ETW** (the event firehose EDR consumes), **WDAC/AppLocker/Smart App Control** (what's allowed to run), **ASR** rules, and **PowerShell CLM + Script Block Logging**. This skill explains how each works, how a sanctioned red team validates whether they're effective, and — the part that makes it purple-team useful — exactly how to detect tampering. It stays at the concept/methodology level; it is not a loader/malware kit.

> **Authorization:** Red-team-only. Disabling or tampering with security telemetry on systems you don't own is both out of scope and likely illegal. Test only within a signed engagement, and tell the blue team afterward which controls you probed so detections can be tuned. See `godmode-rules-of-engagement`.

## Quick Workflow

1. **Fingerprint the controls** present (AMSI providers, Defender/3rd-party EDR, WDAC/AppLocker policy, language mode, ASR config).
2. Decide whether the objective actually needs evasion — often a LOLBAS/living-off-the-land path is quieter than any tamper.
3. If testing a control, use the **least invasive** method and record it.
4. Capture the resulting telemetry and verify whether the SOC detects it.
5. Report control gaps *and* detection gaps together.

---

## Control Fingerprinting

```powershell
$ExecutionContext.SessionState.LanguageMode        # FullLanguage vs ConstrainedLanguage
Get-AppLockerPolicy -Effective                     # AppLocker rules
# WDAC: check CodeIntegrity policies / event log Microsoft-Windows-CodeIntegrity/Operational
Get-MpComputerStatus; Get-MpPreference | Select AttackSurfaceReductionRules_Ids   # Defender + ASR
```

Enumerate before acting: the policy tells you which path is viable (e.g. CLM + WDAC together sharply limit script and binary options).

## AMSI (Antimalware Scan Interface)

**Model:** script hosts (PowerShell, WSH, VBA, .NET `Assembly.Load`) submit buffers to `AmsiScanBuffer`; the registered AV provider verdicts them. **Testing classes** red teams assess (conceptually): in-process patching of the scan function, provider/registration manipulation, and obfuscation that avoids known signatures. The point of the test is whether the EDR still catches execution *after* AMSI is neutralized.

- **Patchless / hardware-breakpoint variant (important, current):** instead of overwriting `AmsiScanBuffer` bytes (which byte-integrity checks catch), the technique sets a **CPU debug register (Dr0–Dr3)** via `NtSetContextThread` and installs a **vectored exception handler (VEH)** that intercepts the call and forces a clean verdict — *no AMSI bytes are ever modified*, defeating memory-patch signatures (CrowdStrike "VEH²"; Praetorian, Jan 2025). The same pattern blinds user-mode ETW without patching `EtwEventWrite`. **This is why detection has moved from byte-integrity to behaviour:** the `NtSetContextThread`/debug-register write is itself the signal.
- **Detection:** Script Block Logging (**4104**) capturing suspicious content before/after; AMSI providers that log scan requests; EDR alerting on writes to `amsi.dll` memory in-process (RWX transitions); **`Microsoft-Windows-Kernel-Audit-API-Calls` / ETW-TI `NtSetContextThread` events that set debug registers (Dr0–Dr3) on a thread** — the key detection for the patchless variant since no bytes are touched (CrowdStrike; Praetorian); Defender's own `Amsi/*` telemetry. Elastic/Sigma have AMSI-tamper rules.
- **Hardening:** keep AMSI providers current; enable PowerShell v5 Script Block + Module logging; run EDR that consumes ETW-TI and alerts on debug-register writes, not just byte patches; prefer app-control so unsigned scripts can't run at all.

## ETW (Event Tracing for Windows) & ETW-TI

**Model:** most EDR visibility rides on ETW providers (e.g. `Microsoft-Windows-Threat-Intelligence` for sensitive kernel events, .NET/PowerShell providers). Red teams test whether provider blinding (patching provider handles, disabling sessions) reduces detection.

- **Detection:** sudden provider/session stop, gaps in expected event streams, ETW-TI consumers alerting on their own tampering, EDR self-protection. A telemetry "silence" is itself a signal — hunt for abrupt drops.
- **Hardening:** EDR that uses kernel callbacks + ETW-TI (not only user-mode hooks), tamper protection, and alerting on logging-service manipulation (**T1685**).

## WDAC / AppLocker / Smart App Control

**Model:** application control allows only approved code (publisher/path/hash). Common *bypass test* classes: trusted LOLBAS that execute arbitrary logic (e.g. signed interpreters), writable allowed paths, policy misconfiguration, and DLL rules gaps.

- **Detection:** CodeIntegrity Operational log (block/audit events), AppLocker **8003/8004** (audit/enforced), process-create of known LOLBAS with unusual arguments (correlate with LOLBAS project), child processes of Office/script hosts.
- **Hardening:** enforce (not audit) WDAC with a curated allowlist incl. DLL rules; block the Microsoft-recommended blocklist (vulnerable drivers + bypass binaries); Smart App Control on modern Windows; least-privilege so policy can't be edited.

## PowerShell CLM & ASR

- **Constrained Language Mode** limits risky PowerShell; red teams test downgrade/escape paths (e.g. runspace tricks, older engine). Detect via **4103/4104** and language-mode logging; enforce CLM *with* WDAC (CLM alone is weak without app control).
- **ASR rules** block common offensive behaviors (Office child processes, credential theft from LSASS, obfuscated scripts). Enumerate configured rule GUIDs; test in a lab. Detect via Defender ASR events (**1121/1122**); enforce in block mode and monitor.

## Userland Hook Tampering, Token & Parent Manipulation

Three more control-adjacent concepts a red team tests; each pairs with its detection. Deep treatment of hook-unhooking and PPID spoofing against the EDR *sensor* is in `godmode-edr-evasion` — here they are framed as Windows-telemetry evasion.

- **Userland hook tampering (T1685):** EDR-injected `ntdll` hooks live in the process's own memory, so they can be restored (unhooking) to run later calls un-inspected. **Detection:** in-memory `ntdll` `.text` vs clean-on-disk diff; the *absence/mutation of expected hooks is itself the anomaly*; `NtProtectVirtualMemory` making `ntdll` `.text` writable.
- **Access-token manipulation (T1134 / .001):** steal or duplicate another process's token (`OpenProcessToken`→`DuplicateTokenEx`→`ImpersonateLoggedOnUser`/`CreateProcessWithTokenW`) to run as another user/integrity and blend into legitimate security context, or create a process with a stolen token. **Detection:** Sysmon **EID 10 (ProcessAccess)** with `PROCESS_QUERY_INFORMATION`/token rights to a higher-integrity process; token-duplication + `CreateProcessWithToken`/`SECURITY_IMPERSONATION` telemetry; new process whose token owner ≠ parent's.
- **Parent-PID spoofing (T1134.004):** create a process with a forged parent (`PROC_THREAD_ATTRIBUTE_PARENT_PROCESS`) so lineage heuristics misread it (e.g. payload "child of `explorer.exe`"). **Detection:** Sysmon **EID 1** reported parent vs the actual creator; the spoofing call is itself telemetry — hunt for a reported parent that never actually called `CreateProcess`.

## Technique Catalog & Detection

Consolidated view — each control/telemetry evasion class mapped to its ATT&CK ID, the defender observable, the detection logic (Sysmon EID / ETW provider / event ID), and the hardening that closes it. The exhaustive catalog (every AMSI/ETW tamper sub-class, LOLBAS binary family, token/parent-spoof API footprint, and the exact Elastic/Sigma rule family) is in [`arsenal.md`](arsenal.md); load it for the full matrix.

| Control / technique | ATT&CK | Defender observable | Detection | Hardening |
|---|---|---|---|---|
| AMSI byte-patch bypass | T1685 | `amsi.dll` `AmsiScanBuffer` region modified; scan results stop | in-proc `amsi.dll` memory-integrity (RWX transition); 4104 upstream | current AMSI providers; app control; ETW-TI EDR |
| Patchless AMSI/ETW (HWBP+VEH) | T1685 | `NtSetContextThread` sets Dr0–Dr3; no bytes patched | Kernel-Audit-API-Calls / ETW-TI debug-register writes (CrowdStrike; Praetorian) | ETW-TI-consuming EDR; alert on debug-register writes |
| ETW provider blinding | T1685 | abrupt stop in a per-process provider stream (DotNET/PowerShell) | provider enable/disable churn; per-process ETW gap hunt | PPL sensors; kernel ETW + ETW-TI (not user-mode only) |
| Userland hook unhooking | T1685 | `ntdll` `.text` restored; hooks missing vs baseline | in-memory `.text` vs disk diff; missing-hook anomaly | kernel-callback EDR; hook-integrity self-check |
| WDAC/AppLocker bypass (LOLBAS) | T1127 / T1218 | trusted signed interpreter with anomalous args/child | CodeIntegrity Operational log; AppLocker 8003/8004; LOLBAS arg patterns | enforce WDAC + DLL rules; MS blocklist; Smart App Control |
| CLM downgrade / escape | T1059.001 | PowerShell dropping to FullLanguage via runspace/older engine | 4103/4104; language-mode logging | enforce CLM *with* WDAC |
| ASR bypass | T1685 | blocked behavior re-routed around a rule | Defender ASR 1121/1122; audit-then-enforce gaps | enforce (not audit) in block mode; monitor |
| Access-token manipulation | T1134 / .001 | token stolen/duplicated; process token owner ≠ parent | Sysmon EID 10 token-rights access; `CreateProcessWithToken` telemetry | least privilege; Credential Guard; monitor token APIs |
| Parent-PID spoofing | T1134.004 | reported parent ≠ real creator | Sysmon EID 1 parent attribute vs actual caller | correlate true creator; don't trust PPID alone |
| Log clearing / audit tamper | T1685 / T1070 | Security log 1102; audit-policy change | 1102; 4719/4817 audit-policy-changed; off-host log forwarding | WEF/SIEM forwarding; tamper protection |

---

## Bypass Playbook

Defense-mapping only — technique → the control it defeats → how defenders still catch it. No implementations; the conceptual catalog is in [`arsenal.md`](arsenal.md).

| Technique | Defeats | Caught by |
|---|---|---|
| AMSI byte patch | script-content scanning | `amsi.dll` memory-integrity; 4104 logs content upstream of the bypass |
| Patchless AMSI/ETW (HWBP+VEH) | byte-integrity signatures on AMSI/ETW | `NtSetContextThread` + debug-register (Dr0–Dr3) telemetry (ETW-TI) |
| ETW provider blinding | user-mode ETW-based detection | ETW-TI is kernel-backed; abrupt provider silence is itself a signal |
| Unhooking `ntdll` | userland API hooks | `.text` integrity diff; the missing-hook anomaly |
| LOLBAS execution | app-control allowlists (signed binary) | anomalous args/child/network on a trusted binary; LOLBAS patterns |
| CLM downgrade | Constrained Language Mode | 4103/4104 language-mode logging; WDAC blocks the escape primitives |
| Token theft / impersonation | user/integrity-based heuristics | EID 10 token-rights access; token-owner ≠ parent |
| PPID spoofing | parent-child lineage heuristics | real-creator correlation; the spoofing call is logged |

The recurring lesson across this library: **telemetry tampering is itself high-signal** — "going dark" (an AMSI/ETW silence, a missing hook, a stopped sensor) trips modern SOCs more reliably than the specific bypass. Report which of those meta-signals the client's stack would have caught.

---

## Current Techniques & Recent CVEs

| Date | Technique / CVE | Applies to | Notes / Source |
|---|---|---|---|
| 2022-04 → | **Patchless AMSI/ETW via hardware breakpoints + VEH** — Dr0–Dr3 + vectored exception handler, no bytes patched; public in-process variant since CCob's gist (2022-04-17), still common | AMSI/ETW signature checks | CCob gist; detection write-ups by CrowdStrike and Praetorian — detect via `NtSetContextThread` debug-register ETW-TI telemetry |
| 2025 | **"Evading in plain sight"** — decade-long survey of user-mode protection-engine evasion; reinforces that user-mode-only engines are inherently bypassable | AMSI/user-mode AV | Virus Bulletin 2025 |
| 2024-10 | **EDRSilencer** — abuses Windows Filtering Platform (WFP) to drop EDR agent→cloud telemetry (persistent filters) | Agent egress telemetry (T1685) | Trend Micro — enumerate WFP filters naming security binaries |
| 2025-04 | **CVE-2025-29824** — CLFS LPE → SYSTEM (Storm-2460/PipeMagic → RansomEXX); used to escalate before deploying/disabling defenses | Windows LPE pre-evasion | Microsoft; Win11 24H2 not exploitable this way — verify vs advisory |
| 2025-03 | **CVE-2025-24983** — Win32k LPE (ESET; PipeMagic), privilege escalation leg for evasion/tamper | Windows LPE | Verify vs Microsoft advisory |
| ongoing | **Telemetry blinding is itself a signal** | AMSI/ETW silence | detections alert on AMSI/ETW silence, not just known bypass bytes (Elastic/Sigma) |
| ongoing | **LOLBAS over tampering** | app control | living-off-the-land binaries bypass app control without tripping tamper alerts — track the LOLBAS project |
| ongoing | **BYOVD vulnerable-driver blocklist** | kernel-capable EDR | Microsoft recommended driver/bypass blocklist closes many evasion paths — verify current list (see `godmode-edr-evasion`) |
| ongoing | **Kernel-telemetry EDR (ETW-TI + callbacks)** | user-mode bypasses | user-mode-only bypasses fail against it; purple teams should validate both layers |

Evasion efficacy is version- and product-specific — validate in a lab against the exact EDR/policy in scope rather than assuming a published bypass still works. Never invent CVE numbers; cite the vendor advisory and affected versions. Kernel BYOVD "EDR killer" tooling is covered in depth in `godmode-edr-evasion`.

## Proving Impact (Safe PoC)

- Demonstrate in a lab that a control can be neutralized or bypassed, capture the telemetry, and check whether the SOC alerts. The deliverable is the **control+detection gap**, not a weaponized tool.
- Use benign markers (e.g. EICAR, `AMSI Test Sample`) rather than real malware to validate scan/allow behavior.

## Detection / Defender View

The strongest section — most Windows-telemetry evasion is caught by watching the *act of tampering*, not the payload. Covered inline per control above; the cross-cutting picture:

### Key event sources
- **ETW providers:** `Microsoft-Windows-Threat-Intelligence` (ETW-TI, kernel-backed — resilient to user-mode blinding), `Microsoft-Windows-Kernel-Audit-API-Calls` (for `NtSetContextThread`/debug-register writes — the patchless-bypass detection), `Microsoft-Windows-PowerShell` and the .NET CLR providers (whose *absence* signals blinding).
- **Event IDs:** PowerShell **4103/4104** (module/script-block logging + language mode), Defender **ASR 1121/1122**, AppLocker **8003/8004**, CodeIntegrity Operational (WDAC block/audit), Security **1102** (log cleared), **4719/4817** (audit policy changed).
- **Sysmon:** EID 1 (process create incl. parent attribute + command line), 7 (image load), 10 (ProcessAccess — token rights / LSASS / `ntdll` touch), 13 (registry — policy keys), 12/14 (registry object/value).

### Behavioural hunts
- **Patchless AMSI/ETW:** any `NtSetContextThread` setting Dr0–Dr3 on a thread (especially self/in-process) with no debugger attached — CrowdStrike and Praetorian key detections here precisely because the AMSI/ETW bytes are never modified.
- **Telemetry gaps:** an abrupt stop in a process's expected ETW stream (PowerShell/.NET), an EDR agent that stops checking in while the host is clearly up (EDRSilencer-style WFP blocking — enumerate WFP filters naming security-vendor binaries), or a Security-log clear (1102).
- **Hook integrity:** in-memory `ntdll` `.text` differing from the clean on-disk copy; the *absence* of expected EDR hooks is itself the anomaly.
- **Token / lineage:** a new process whose token owner ≠ its parent's (token theft), and a reported parent that never actually called `CreateProcess` (PPID spoof).
- **LOLBAS:** a trusted signed binary (`rundll32`/`regsvr32`/`mshta`/`msbuild`) with anomalous arguments, child processes, or network — correlate against the LOLBAS project.

Map every finding to its ATT&CK **T1685/T1134.*/T1127/T1218** ID so detection owners can act.

## Remediation

Defensive hardening that closes each control-evasion class (report these):
- **Prefer kernel-grounded telemetry:** EDR using kernel callbacks + **ETW-TI**, not user-mode hooks alone, so patchless/unhooking/direct-syscall tricks still leave a kernel-side signal; tamper protection on; run the sensor as PPL.
- **Detect the tamper, not the tool:** alert on `NtSetContextThread`/debug-register writes (patchless AMSI/ETW), `amsi.dll` memory integrity, ETW provider silence, WFP filters naming security binaries (EDRSilencer), and `ntdll` hook-integrity mismatches.
- **Application control:** enforce (not audit) **WDAC** with DLL rules + the **Microsoft recommended driver/bypass blocklist**; CLM only *alongside* app control (CLM alone is weak); Smart App Control on modern Windows; ASR rules in block mode (audit first, then enforce).
- **Logging:** centralize logs off-host (WEF/SIEM) so local tampering can't erase evidence; alert on logging-service stops, 1102, and 4719/4817; enable PowerShell 4103/4104 and command-line process auditing.
- **Identity/token:** least privilege so policy/telemetry can't be edited by non-admins; Credential Guard + LSASS protection to blunt token theft; patch promptly to retain ETW-TI/PAC protections and close LPE legs (e.g. CLFS/Win32k) used to reach the privilege needed for tampering.

## Engagement Cheatsheet

```powershell
$ExecutionContext.SessionState.LanguageMode
Get-MpPreference | Select AttackSurfaceReductionRules_Ids
Get-AppLockerPolicy -Effective
# then: LOLBAS path first; test a control only if the objective needs it; log + check SOC detection
```

## Pitfalls & OPSEC

- Tampering with telemetry is high-signal and increasingly its own detection — "going dark" trips modern SOCs.
- Published AMSI/ETW bypasses are signatured quickly; a bypass that worked last quarter may be caught now.
- User-mode-only techniques fail against kernel-callback/ETW-TI EDR — don't assume.
- Always restore controls and report exactly what you touched.

## Key References

- ATT&CK (v20) T1685 Disable or Modify Tools (AMSI/AV and ETW tampering; replaces revoked T1562, T1562.001, T1562.006), T1059.001, T1127, T1218, T1134 (+.001/.004), T1140, T1620, T1112.
- Microsoft AMSI — https://learn.microsoft.com/en-us/windows/win32/amsi/antimalware-scan-interface-portal
- Microsoft WDAC — https://learn.microsoft.com/en-us/windows/security/application-security/application-control/windows-defender-application-control/
- Microsoft — Recommended driver block rules (vulnerable-driver blocklist) — https://learn.microsoft.com/en-us/windows/security/application-security/application-control/app-control-for-business/design/microsoft-recommended-driver-block-rules
- CCob — In-Process Patchless AMSI Bypass (2022-04-17) — https://gist.github.com/CCob/fe3b63d80890fafeca982f76c8a3efdf
- CrowdStrike — Patchless AMSI bypass (hardware breakpoints / VEH) — https://www.crowdstrike.com/en-us/blog/crowdstrike-investigates-threat-of-patchless-amsi-bypass-attacks
- Praetorian — ETW Threat Intelligence and Hardware Breakpoints — https://www.praetorian.com/blog/etw-threat-intelligence-and-hardware-breakpoints/
- Virus Bulletin 2025 — Evading in plain sight (user-mode protection engines)
- Trend Micro — EDRSilencer (WFP telemetry blocking) — https://www.trendmicro.com/en_us/research/24/j/edrsilencer-disrupting-endpoint-security-solutions.html
- Elastic detection-rules — https://github.com/elastic/detection-rules
- LOLBAS — https://lolbas-project.github.io/
- Companion: [`arsenal.md`](arsenal.md) — full control-evasion → Sysmon/ETW detection matrix.
