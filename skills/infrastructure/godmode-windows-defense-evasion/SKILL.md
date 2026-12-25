---
name: godmode-windows-defense-evasion
description: "How Windows security controls work and how authorized red teams test them — and, emphasized, how defenders detect each: AMSI (scan model and tamper classes), ETW (incl. ETW-TI and provider blinding), WDAC/AppLocker/Smart App Control application control, ASR rules, PowerShell Constrained Language Mode, Script Block Logging, and PPL/credential-guard boundaries. Methodology + detection level, not a malware build kit. Load when planning or assessing evasion of Windows telemetry/controls on a sanctioned engagement, or when building detections for these techniques."
version: "1.0.0"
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
tags:
  - defense-evasion
  - windows
  - edr
  - telemetry
  - purple-team
mitre:
  - T1562.001
  - T1562.006
  - T1059.001
  - T1127
  - T1218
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
  - title: "MITRE ATT&CK — T1562 Impair Defenses"
    url: "https://attack.mitre.org/techniques/T1562/"
    kind: standard
  - title: "Microsoft — Antimalware Scan Interface (AMSI) documentation"
    url: "https://learn.microsoft.com/en-us/windows/win32/amsi/antimalware-scan-interface-portal"
    kind: docs
  - title: "Microsoft — Windows Defender Application Control (WDAC)"
    url: "https://learn.microsoft.com/en-us/windows/security/application-security/application-control/windows-defender-application-control/"
    kind: docs
  - title: "MITRE ATT&CK — Attack Surface Reduction / Impair Command History & ETW"
    url: "https://attack.mitre.org/techniques/T1562/006/"
    kind: standard
  - title: "Elastic Security — detection rules (ETW/AMSI tamper, LOLBAS)"
    url: "https://github.com/elastic/detection-rules"
    kind: research
  - title: "LOLBAS Project"
    url: "https://lolbas-project.github.io/"
    kind: tool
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

- **Detection:** Script Block Logging (**4104**) capturing suspicious content before/after; AMSI providers that log scan requests; EDR alerting on writes to `amsi.dll` memory in-process (RWX transitions); Defender's own `Amsi/*` telemetry. Elastic/Sigma have AMSI-tamper rules.
- **Hardening:** keep AMSI providers current; enable PowerShell v5 Script Block + Module logging; run EDR that monitors AMSI integrity; prefer app-control so unsigned scripts can't run at all.

## ETW (Event Tracing for Windows) & ETW-TI

**Model:** most EDR visibility rides on ETW providers (e.g. `Microsoft-Windows-Threat-Intelligence` for sensitive kernel events, .NET/PowerShell providers). Red teams test whether provider blinding (patching provider handles, disabling sessions) reduces detection.

- **Detection:** sudden provider/session stop, gaps in expected event streams, ETW-TI consumers alerting on their own tampering, EDR self-protection. A telemetry "silence" is itself a signal — hunt for abrupt drops.
- **Hardening:** EDR that uses kernel callbacks + ETW-TI (not only user-mode hooks), tamper protection, and alerting on logging-service manipulation (**T1562.006**).

## WDAC / AppLocker / Smart App Control

**Model:** application control allows only approved code (publisher/path/hash). Common *bypass test* classes: trusted LOLBAS that execute arbitrary logic (e.g. signed interpreters), writable allowed paths, policy misconfiguration, and DLL rules gaps.

- **Detection:** CodeIntegrity Operational log (block/audit events), AppLocker **8003/8004** (audit/enforced), process-create of known LOLBAS with unusual arguments (correlate with LOLBAS project), child processes of Office/script hosts.
- **Hardening:** enforce (not audit) WDAC with a curated allowlist incl. DLL rules; block the Microsoft-recommended blocklist (vulnerable drivers + bypass binaries); Smart App Control on modern Windows; least-privilege so policy can't be edited.

## PowerShell CLM & ASR

- **Constrained Language Mode** limits risky PowerShell; red teams test downgrade/escape paths (e.g. runspace tricks, older engine). Detect via **4103/4104** and language-mode logging; enforce CLM *with* WDAC (CLM alone is weak without app control).
- **ASR rules** block common offensive behaviors (Office child processes, credential theft from LSASS, obfuscated scripts). Enumerate configured rule GUIDs; test in a lab. Detect via Defender ASR events (**1121/1122**); enforce in block mode and monitor.

## Current Techniques & Recent CVEs

| Date | Theme | Notes / Source |
|---|---|---|
| ongoing | **Telemetry blinding is itself a signal** | detections increasingly alert on AMSI/ETW silence, not just known bypass bytes (Elastic/Sigma) |
| ongoing | **LOLBAS over tampering** | living-off-the-land binaries bypass app control without tripping tamper alerts — track the LOLBAS project |
| ongoing | **BYOVD vulnerable-driver blocklist** | Microsoft recommended driver/ bypass blocklist closes many evasion paths — verify current list |
| ongoing | Kernel-telemetry EDR (ETW-TI + callbacks) | user-mode-only bypasses fail against it; purple teams should validate both layers |

Evasion efficacy is version- and product-specific — validate in a lab against the exact EDR/policy in scope rather than assuming a published bypass still works.

## Proving Impact (Safe PoC)

- Demonstrate in a lab that a control can be neutralized or bypassed, capture the telemetry, and check whether the SOC alerts. The deliverable is the **control+detection gap**, not a weaponized tool.
- Use benign markers (e.g. EICAR, `AMSI Test Sample`) rather than real malware to validate scan/allow behavior.

## Detection / Defender View

Covered inline per control above. Cross-cutting: enable Script Block Logging (4104), Sysmon (process create/image load/registry), ETW-TI-consuming EDR with tamper protection, and hunt for **telemetry gaps** and **4719/4817** (audit policy changed). Map every finding to its ATT&CK **T1562.*** sub-technique so detection owners can act.

## Remediation

- Defense in depth: EDR using kernel callbacks + ETW-TI, not user-mode hooks alone; tamper protection on.
- Enforce WDAC with DLL rules + the Microsoft blocklist; CLM only alongside app control; ASR rules in block mode.
- Centralize logs off-host (so local tampering doesn't erase evidence) and alert on logging-service stops.
- Least privilege so policy/telemetry can't be edited by non-admins; patch to retain ETW-TI/PAC protections.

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

- ATT&CK T1562 (.001 AMSI/AV, .006 indicator blocking/ETW), T1059.001, T1127, T1218.
- Microsoft AMSI — https://learn.microsoft.com/en-us/windows/win32/amsi/antimalware-scan-interface-portal
- Microsoft WDAC — https://learn.microsoft.com/en-us/windows/security/application-security/application-control/windows-defender-application-control/
- Elastic detection-rules — https://github.com/elastic/detection-rules
- LOLBAS — https://lolbas-project.github.io/
