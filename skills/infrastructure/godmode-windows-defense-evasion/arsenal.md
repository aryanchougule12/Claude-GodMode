# Windows Defense Evasion — Control-Evasion Catalog & Detection Matrix (`godmode-windows-defense-evasion`)

**Concept + detection reference, not a malware build kit.** Each entry names a Windows control-evasion technique class at the conceptual level, its ATT&CK ID, the defender observable it produces, the detection logic (Sysmon EID / ETW provider / event ID), and the hardening that closes it. This is the level a red team uses to *plan and report* control+detection gaps and a blue team uses to *detect* tampering — it deliberately contains no bypass code, loaders, or weaponized primitives. Authorized engagements only; always restore controls and tell the blue team what you probed. Proof is a **control+detection gap**, validated with benign markers (EICAR, `AMSI Test Sample`), never real malware.

Legend: ETW-TI = `Microsoft-Windows-Threat-Intelligence`; HWBP = hardware (debug-register) breakpoint; VEH = vectored exception handler; WFP = Windows Filtering Platform; EID = Sysmon Event ID.

---

## 1. AMSI (content scanning)

| Technique class | ATT&CK | Observable | Detection | Hardening |
|---|---|---|---|---|
| In-proc byte patch of `AmsiScanBuffer`/`AmsiOpenSession` | T1562.001 | `amsi.dll` region modified; scan results stop | in-proc `amsi.dll` memory-integrity (RWX transition); 4104 captures content upstream | current AMSI providers; app control; ETW-TI EDR |
| Patchless HWBP + VEH ("VEH²") | T1562.001 | `NtSetThreadContext` sets Dr0–Dr3; VEH forces clean verdict; **no bytes patched** | `Kernel-Audit-API-Calls`/ETW-TI debug-register writes (CrowdStrike; Praetorian) | ETW-TI-consuming EDR; alert on debug-register writes |
| Provider/registration manipulation | T1562.001 | AMSI provider deregistered/replaced | provider-registration change monitoring; scan-request gap | lock provider registration; app control |
| Obfuscation to dodge known signatures | T1027 / T1140 | content mutated to miss static rules | 4104 logs the deobfuscated content at runtime; behavioral | behavior > signature; ScriptBlock logging |

## 2. ETW (telemetry firehose)

| Technique class | ATT&CK | Observable | Detection | Hardening |
|---|---|---|---|---|
| Patch `EtwEventWrite` / `NtTraceEvent` | T1562.006 | per-process ETW stream stops (DotNET/PowerShell) | provider enable/disable churn; per-process ETW gap hunt | PPL sensors; kernel ETW + ETW-TI |
| Patchless ETW blind (HWBP+VEH) | T1562.006 | debug register set on the ETW write path; no bytes patched | ETW-TI `NtSetThreadContext`/debug-register telemetry | ETW-TI EDR; debug-register alerting |
| Session disable / provider-handle tamper | T1562.006 | tracing session stopped; handle manipulated | logging-service/session stop alerts; abrupt event-volume cliff | tamper protection; kernel-backed ETW-TI |

> **ETW-TI is kernel-backed** and generally cannot be blinded from user mode — it is the backstop for all the above.

## 3. Userland hook tampering

| Technique class | ATT&CK | Observable | Detection | Hardening |
|---|---|---|---|---|
| Unhook `ntdll` (restore `.text` from disk/KnownDlls) | T1562.001 | `ntdll` `.text` restored; hooks missing vs baseline | in-memory `.text` vs clean-disk diff; missing-hook anomaly | kernel-callback EDR; hook-integrity self-check |
| Fresh-`ntdll` remap | T1562.001 | second clean `ntdll` mapped | duplicate-module mapping; `NtProtectVirtualMemory` on `ntdll` | kernel/ETW-TI visibility (see `godmode-edr-evasion`) |

## 4. Access-token & lineage manipulation

| Technique class | ATT&CK | Observable | Detection | Hardening |
|---|---|---|---|---|
| Token theft / impersonation | T1134.001 | `OpenProcessToken`→`DuplicateTokenEx`→`ImpersonateLoggedOnUser` | EID 10 token-rights access to higher-integrity proc; token owner ≠ parent | least privilege; Credential Guard; monitor token APIs |
| Create process with token | T1134.002 | `CreateProcessWithTokenW`/`AsUser` with a stolen token | new process token owner ≠ creator; impersonation telemetry | restrict `SeImpersonate`/`SeAssignPrimaryToken` |
| Parent-PID spoofing | T1134.004 | `PROC_THREAD_ATTRIBUTE_PARENT_PROCESS` forged parent | EID 1 reported parent vs actual creator; spoof call logged | correlate true creator; don't trust PPID alone |

## 5. Application-control & command-execution evasion

| Technique class | ATT&CK | Observable | Detection | Hardening |
|---|---|---|---|---|
| LOLBAS / signed-binary proxy exec | T1218 / T1127 | `rundll32`/`regsvr32`/`mshta`/`msbuild`/`installutil` with odd args/child/net | CodeIntegrity Operational; AppLocker 8003/8004; LOLBAS arg patterns | enforce WDAC + DLL rules; MS blocklist; Smart App Control |
| Writable allowed path / policy gap | T1218 | execution from a path the policy allows but shouldn't | path-based allowlist review; EID 1 from writable allowed dirs | curate WDAC paths; remove writable allowed dirs |
| CLM downgrade / runspace escape | T1059.001 | PowerShell dropping to FullLanguage | 4103/4104; language-mode logging | enforce CLM *with* WDAC |
| ASR rule bypass | T1562.001 | blocked behavior re-routed around a rule | Defender ASR 1121/1122; audit-vs-enforce gaps | enforce (block mode); monitor |

## 6. Evidence tampering

| Technique class | ATT&CK | Observable | Detection | Hardening |
|---|---|---|---|---|
| Clear event logs (`wevtutil cl`) | T1070.001 | Security log 1102 (log cleared) | 1102 alerting; off-host forwarded logs | WEF/SIEM forwarding; tamper protection |
| Audit-policy change | T1562.001 | 4719/4817 audit policy changed | 4719/4817 alerting | lock audit policy; least privilege |
| EDR comms blocking (EDRSilencer, WFP) | T1562.006 | persistent WFP filters naming EDR binaries; agent stops checking in | enumerate WFP filters; cloud-side heartbeat loss (Trend Micro) | agent tamper-protection; heartbeat alerting |

---

## How to use this in an engagement
1. Fingerprint the controls present (AMSI providers, EDR, WDAC/AppLocker policy, language mode, ASR GUIDs) before acting — often a LOLBAS path is quieter than any tamper.
2. If testing a control, pick the **least invasive** class, state the **expected detection** (the "Detection" cell), execute in a lab/deconfliction window.
3. Record whether the SOC detected it. **A control neutralized where its detection should have fired is the finding** — report the control+detection gap (no ETW-TI, byte-only AMSI integrity, audit-mode ASR, no off-host logging), not a reusable bypass.
4. Restore every control and tell the blue team exactly what you touched.

## Key references
- MITRE ATT&CK — Impair Defenses (T1562 + .001/.006), Access Token Manipulation (T1134 + subs), System Binary Proxy Execution (T1218), Trusted Developer Utilities (T1127).
- CrowdStrike / Praetorian — patchless AMSI/ETW via hardware breakpoints and ETW-TI detection.
- Trend Micro — EDRSilencer (WFP). Virus Bulletin 2025 — user-mode protection-engine evasion.
- Microsoft AMSI / WDAC / recommended driver block rules; Elastic detection-rules; LOLBAS project.
- Cross-reference `godmode-edr-evasion` for the kernel sensor, BYOVD "EDR killer" tooling, and syscall/call-stack detection.
