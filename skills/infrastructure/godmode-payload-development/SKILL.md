---
name: godmode-payload-development
description: "Payload, loader, and stager concepts for authorized red-team work, with the process-injection TECHNIQUE TAXONOMY at its core: classic DLL injection (CreateRemoteThread+LoadLibrary), PE/shellcode injection, thread-execution hijacking, APC/early-bird injection, section-mapping injection, process hollowing, process doppelgänging/ghosting/herpaderping, module stomping, and threadless injection — each with its ATT&CK sub-technique ID, the Win32/NT APIs that characterize it, its OPSEC tradeoff, and the exact defender telemetry that detects it. Also covers loader staging models, DLL sideloading, and reflective loading at a methodology level. Load when choosing an injection technique, reasoning about a loader design, or building process-injection detections. Methodology, not a build kit."
version: "1.0.0"
last_verified: "2026-12-25"
category: infrastructure
surface: "Windows endpoint — payload loaders & process injection"
severity: high
difficulty: expert
triggers:
  - "process injection"
  - "process hollowing"
  - "apc injection"
  - "createremotethread"
  - "dll injection"
  - "reflective dll"
  - "loader development"
  - "stager"
  - "dll sideloading"
  - "early bird injection"
  - "threadless injection"
tags:
  - process-injection
  - loader
  - windows
  - defense-evasion
  - purple-team
mitre:
  - TA0005
  - T1055
  - T1055.001
  - T1055.002
  - T1055.003
  - T1055.004
  - T1055.011
  - T1055.012
  - T1055.013
  - T1620
  - T1027
  - T1105
  - T1106
  - T1574
  - T1574.002
cwe:
  - CWE-94
capec:
  - CAPEC-640
tools:
  - sysmon
  - pe-sieve
  - moneta
  - processhacker
  - windbg
  - msfvenom
prerequisites:
  - godmode-rules-of-engagement
related:
  - godmode-shellcode
  - godmode-edr-evasion
  - godmode-windows-defense-evasion
  - godmode-redteam-ops
authorization: required
sources:
  - title: "Elastic — Ten process injection techniques: a technical survey"
    url: "https://www.elastic.co/blog/ten-process-injection-techniques-technical-survey-common-and-trending-process"
    kind: research
  - title: "MITRE ATT&CK — Process Injection (T1055)"
    url: "https://attack.mitre.org/techniques/T1055/"
    kind: standard
  - title: "Wazuh — Detecting process injection attacks with Wazuh"
    url: "https://wazuh.com/blog/detecting-process-injection-attacks-with-wazuh/"
    kind: research
  - title: "ired.team — Code & Process Injection"
    url: "https://www.ired.team/offensive-security/code-injection-process-injection"
    kind: research
  - title: "MITRE ATT&CK — Reflective Code Loading (T1620)"
    url: "https://attack.mitre.org/techniques/T1620/"
    kind: standard
  - title: "MITRE ATT&CK — Hijack Execution Flow: DLL (T1574.002)"
    url: "https://attack.mitre.org/techniques/T1574/002/"
    kind: standard
  - title: "Elastic Security Labs — Doubling down: ETW callstacks"
    url: "https://www.elastic.co/security-labs/doubling-down-etw-callstacks"
    kind: research
---

# Payload Development — Loaders, Stagers & the Process-Injection Taxonomy

A loader's job is to get code running in a chosen process while leaving as little telemetry as possible; injection is how it crosses into another process's address space. This skill is a **decision taxonomy**: it names each injection technique, maps it to its ATT&CK sub-technique and the APIs that define it, states the OPSEC tradeoff, and — the point of the whole thing — gives the detection for each. It is methodology, not a build kit: there is no compilable loader here. Shellcode internals are in `godmode-shellcode`; evading the EDR sensor itself is in `godmode-edr-evasion`.

> **Authorization:** Injecting into processes on a target estate is high-impact and can destabilize hosts. Run only in scope, deconflicted, with safe PoCs. See `godmode-rules-of-engagement`.

## Quick Workflow

1. **Pick the host process** — one whose behavior plausibly covers your activity (network, child processes) and whose integrity level you can reach.
2. **Choose an injection technique** from the taxonomy below, matching the EDR present and the noise you can afford.
3. **Decide the execution trigger** — new thread, hijacked thread, APC, callback, or image-backed execution.
4. **Choose a staging model** — self-contained vs stager-fetched stage.
5. **Test one technique at a time** in a lab mirror / deconfliction window; observe which telemetry fires.
6. **Record the detection story** per technique for the report.

---

## Loader & Staging Concepts

- **Allocate → Write → Execute** is the canonical injection skeleton (`VirtualAllocEx`/`NtAllocateVirtualMemory` → `WriteProcessMemory`/`NtWriteVirtualMemory` → an execution primitive). Each step is a telemetry opportunity; techniques differ mainly in *how they execute* and *how they hide the written memory*.
- **Image-backed vs private memory:** private RWX memory is the loudest tell (see `godmode-shellcode` detection). Techniques like module stomping and hollowing exist to make executed code appear **backed by a legitimate module** and avoid RWX.
- **Staging models (see `godmode-shellcode`):** stageless (land the whole payload) vs staged (a tiny stager performs **Ingress Tool Transfer, T1105** to fetch the stage). Staging buys small footprint at the cost of a detectable network fetch and a fresh executable allocation.
- **DLL sideloading (T1574.002):** drop a malicious DLL next to a legitimate, signed executable that loads it by name from its own directory — execution rides a trusted binary's reputation. Hugely popular because the parent process is signed and expected. Detection: unusual DLL load path / unsigned DLL beside a signed EXE.
- **Reflective loading (T1620):** a loader maps and relocates a PE in memory without `LoadLibrary`, so there's no module-load event for the mapped image — detected by the *absence* of a backing file for executing code.

---

## Process-Injection Taxonomy

Each entry: concept → defining APIs → tradeoff → detection. (Elastic's "Ten process injection techniques" and ired.team are the canonical catalog.)

### Classic DLL injection — T1055.001
- **Concept:** write the path of a DLL on disk into the target, then start a remote thread at `LoadLibraryW` so the target loads your DLL normally.
- **APIs:** `OpenProcess` → `VirtualAllocEx` → `WriteProcessMemory` (the DLL path) → `CreateRemoteThread(..., LoadLibraryW, pathAddr)`.
- **Tradeoff:** simple and reliable, but the DLL must touch disk and the technique is the most heavily signatured of all.
- **Detection:** Sysmon **EID 8 (CreateRemoteThread)** with start address = `LoadLibraryW`; **EID 7 (ImageLoad)** of an unsigned/unusual DLL; **EID 10 (ProcessAccess)** `OpenProcess` with `PROCESS_VM_WRITE|CREATE_THREAD`.

### PE / shellcode injection — T1055.002
- **Concept:** write a full PE or raw shellcode (no disk file) into the target and execute it there.
- **APIs:** `VirtualAllocEx` (often RWX) → `WriteProcessMemory` → `CreateRemoteThread`/`NtCreateThreadEx`. Elastic notes the telltale copy loops before the `CreateRemoteThread` in PE injection.
- **Tradeoff:** no disk artifact, but leaves **private executable memory** — a loud in-memory signal.
- **Detection:** private RWX region with no backing file (pe-sieve/Moneta); EID 8 with start address in unbacked memory; `VirtualProtect` to RX after a write.

### Thread execution hijacking — T1055.003
- **Concept:** suspend an existing thread, point its context (`RIP`) at your code, resume — no new thread created.
- **APIs:** `OpenThread` → `SuspendThread` → `GetThreadContext` → `SetThreadContext` → `ResumeThread`.
- **Tradeoff:** avoids `CreateRemoteThread` telemetry; risks destabilizing the hijacked thread.
- **Detection:** `SetThreadContext` on a remote thread (ETW-Ti / EDR), especially with a target `RIP` in private memory; suspended-then-resumed thread anomalies.

### APC / Early-Bird injection — T1055.004
- **Concept:** queue an Asynchronous Procedure Call that runs when the target thread enters an alertable state. **Early Bird** queues the APC to a *suspended, newly-created* process before its main thread runs, so your code executes very early (often before the EDR fully instruments the process).
- **APIs:** `QueueUserAPC`/`NtQueueApcThread` → (thread resumes / enters alertable wait).
- **Tradeoff:** early-bird timing can beat userland hooks that aren't installed yet; relies on alertable state.
- **Detection:** `QueueUserAPC`/`NtQueueApcThread` to a remote thread; a process created **suspended** (`CREATE_SUSPENDED`) with cross-process writes before resume; EID 10 + EID 1 (suspended create) correlation.

### Extra Window Memory injection — T1055.011
- **Concept:** stash code/pointer in a window's "extra window memory" and trigger via a window callback (e.g. `SetWindowLongPtr` + a crafted message).
- **Tradeoff:** niche, evades thread-creation heuristics; limited size.
- **Detection:** `SetWindowLongPtr`/`SetClassLongPtr` writing executable pointers; behavioral callback anomalies.

### Process hollowing (RunPE) — T1055.012
- **Concept:** create a legitimate process **suspended**, unmap its original image, write a malicious image in its place, fix the context/entry point, and resume — so the process *looks* legitimate (right name/path) but runs attacker code.
- **APIs:** `CreateProcess(CREATE_SUSPENDED)` → `NtUnmapViewOfSection`/`ZwUnmapViewOfSection` → `VirtualAllocEx` → `WriteProcessMemory` → `SetThreadContext` → `ResumeThread`.
- **Tradeoff:** strong masquerade; but the image/memory mismatch is detectable, and newer Windows resists the unmap.
- **Detection:** Sysmon **EID 25 (ProcessTampering)**; image mismatch between the on-disk file and in-memory `.text` (Wazuh's hollowing example — the target image has been tampered with); a suspended-create → unmap → write → resume sequence; main module memory not matching the file.

### Process doppelgänging / ghosting / herpaderping — T1055.013 (family)
- **Concept:** abuse transactional NTFS (doppelgänging), delete-pending files (ghosting), or write-after-map races (herpaderping) so the file the OS/EDR inspects differs from what actually executes.
- **Tradeoff:** defeats file-scan-at-execution; complex and version-sensitive.
- **Detection:** transaction/`TxF` anomalies, image loads from deleted/pending files, discrepancy between scanned and executed image; modern EDRs instrument the map/execute path.

### Module stomping & threadless injection (modern, trending)
- **Module stomping ("DLL hollowing"):** load a legitimate DLL into the target, then overwrite its `.text` with payload so execution appears **image-backed** (no private RWX) — directly attacks the "unbacked executable memory" detection.
- **Threadless injection (CCob-style):** overwrite a hooked/exported function's bytes so the payload runs when the target *naturally calls that function*, avoiding `CreateRemoteThread`/APC entirely.
- **Detection:** write to a loaded module's `.text` (image memory modified after load); call-stack validation at syscall time (Elastic ETW callstacks) catches the stomped/hooked execution; integrity check of loaded modules vs disk.

---

## Current Techniques & Recent CVEs

| Date | Technique / trend | Applies to | Notes / Source |
|---|---|---|---|
| ongoing | **Module stomping** to make execution image-backed (defeat RWX detection) | EDR flagging unbacked RX memory | ired.team; Elastic |
| 2023→ | **Threadless injection** — execute via natural function call, no remote thread | `CreateRemoteThread`/APC heuristics | CCob ThreadlessInject |
| ongoing | **Early-bird APC** to run before EDR fully instruments a new process | Userland-hook EDR | MITRE T1055.004; Elastic |
| ongoing | **Call-stack spoofing** paired with injection to beat stack validation | ETW-Ti call-stack detection | Elastic ETW callstacks |

Injection itself isn't "CVE-driven"; CVEs enter via the exploited bug and privesc — verify those against advisories.

---

## Proving Impact (Safe PoC)

- Demonstrate injection with a **benign effect in the target** (a marker, a `MessageBox`, a canary file written as the host process) — enough to show cross-process code execution without a real implant.
- Prefer a sacrificial lab process; don't inject into critical production services to "prove it."
- Restore/terminate cleanly; log the technique and the telemetry it produced.

---

## Detection / Defender View

The strongest section — the taxonomy above each carries its own detection; here is the cross-cutting picture.

### Core Sysmon / EDR events
- **EID 10 (ProcessAccess):** `OpenProcess`/`OpenThread` with `PROCESS_VM_WRITE`, `PROCESS_VM_OPERATION`, `CREATE_THREAD`, or `PROCESS_SUSPEND_RESUME` — the cross-process handle is the first tell. Watch access to **LSASS** especially.
- **EID 8 (CreateRemoteThread):** remote thread with a start address outside a loaded module, or = `LoadLibrary`/`LdrLoadDll`.
- **EID 7 (ImageLoad):** unsigned/unusual DLLs, sideload-path mismatches (T1574.002).
- **EID 25 (ProcessTampering):** hollowing/herpaderping image replacement.
- **EID 1 (ProcessCreate):** `CREATE_SUSPENDED` creates (hollowing/early-bird), implausible parent-child (combine with PPID analysis from `godmode-edr-evasion`).

### Memory-integrity analytics
- Private **executable** memory with no backing file (classic injection/shellcode).
- A **loaded module whose in-memory `.text` differs from its disk image** (module stomping, hollowing) — the single most reliable modern injection signal (Wazuh; Elastic). Tools: pe-sieve, Moneta.
- **Call-stack validation** at syscall time flags execution from stomped/unbacked frames (Elastic ETW callstacks).

### ETW / kernel
- **ETW-Ti** (Microsoft-Windows-Threat-Intelligence) reports memory-allocation/protection changes, `NtSetThreadContext`, and remote-thread creation from the kernel side — resilient to userland tampering (see `godmode-edr-evasion`).

### Hunting ideas
- `OpenProcess(VM_WRITE|CREATE_THREAD)` followed by `CreateRemoteThread` to the same PID.
- Any thread whose start address isn't inside a mapped module.
- A signed process whose main-module memory doesn't match its file.
- `CREATE_SUSPENDED` process + cross-process write + `ResumeThread` sequence.
- Signed EXE loading an unsigned DLL from a user-writable directory (sideloading).

---

## Remediation

Defensive hardening (report these):
- **EDR with memory + ETW-Ti telemetry**, not userland hooks alone; deploy the injection analytics above (cross-process handles, remote threads, image-vs-memory mismatch, suspended-create sequences).
- **Harden against sideloading (T1574.002):** application control (WDAC) to allowlist signed DLLs and fixed load paths; set safe DLL search order; monitor DLLs loaded from user-writable dirs.
- **Process protections:** PPL for sensitive services, CFG/XFG and CET to constrain hijacked control flow, and LSASS protection (RunAsPPL / Credential Guard) to blunt credential-targeted injection.
- **Tune Sysmon** (IDs 1, 7, 8, 10, 25) with injection-focused config; ingest to SIEM and alert on the hunting patterns.
- **Fix injectable root causes** where applicable (CWE-94) and reduce the set of processes an attacker can reach with least privilege.

---

## Engagement Cheatsheet

```text
# 1. host process: plausible behavior cover + reachable integrity level
# 2. technique (match EDR + noise budget):
#     simplest/loudest  -> classic DLL inject (T1055.001)
#     no disk           -> PE/shellcode inject (T1055.002)   [private RWX = loud]
#     no new thread     -> thread hijack (.003) / threadless / EWM (.011)
#     run early         -> early-bird APC (.004)
#     masquerade        -> hollowing (.012) / doppel-ghost-herpaderp (.013)
#     image-backed exec -> module stomping   [defeats RWX detection]
#     trusted parent    -> DLL sideloading (T1574.002)
# 3. staging: stageless vs stager+T1105 fetch
# 4. test one technique; note telemetry: EID 10/8/7/25/1 + memory mismatch + call stack
```

## Pitfalls & OPSEC

- **Allocate→Write→Execute each emits telemetry** — the "quiet" techniques mostly hide the *execute* step (image-backed, hijacked thread, natural-call); they don't erase the cross-process write.
- **Private RWX is the loudest tell** — prefer image-backed execution if evasion matters, but know module stomping is itself now detected by image-integrity checks.
- **Hollowing/doppelgänging are version-fragile** — newer Windows resists unmap/transaction tricks; test on the target build.
- **ETW-Ti and call-stack validation** see through many userland tricks — an injection that beats hooks can still be caught in the kernel/at the stack.
- **Injecting critical services destabilizes hosts** — choose sacrificial processes, deconflict, and keep PoCs benign.
- **Safety:** this is a taxonomy + detection resource; it intentionally omits a compilable loader. Build mechanics stay in lab and in scope.

## Key References

- ATT&CK: TA0005; T1055 (+.001/.002/.003/.004/.011/.012/.013), T1620, T1027, T1105, T1106, T1574 (+.002). CWE-94; CAPEC-640.
- Elastic — Ten process injection techniques — https://www.elastic.co/blog/ten-process-injection-techniques-technical-survey-common-and-trending-process
- MITRE ATT&CK — Process Injection (T1055) — https://attack.mitre.org/techniques/T1055/
- Wazuh — Detecting process injection — https://wazuh.com/blog/detecting-process-injection-attacks-with-wazuh/
- ired.team — Code & Process Injection — https://www.ired.team/offensive-security/code-injection-process-injection
- MITRE ATT&CK — Reflective Code Loading (T1620) / DLL sideloading (T1574.002)
- Elastic Security Labs — Doubling down: ETW callstacks — https://www.elastic.co/security-labs/doubling-down-etw-callstacks
