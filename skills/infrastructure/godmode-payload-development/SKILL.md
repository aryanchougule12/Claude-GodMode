---
name: godmode-payload-development
description: "Payload, loader, and stager concepts for authorized red-team work, with the process-injection TECHNIQUE TAXONOMY at its core: classic DLL injection (CreateRemoteThread+LoadLibrary), PE/shellcode injection, thread-execution hijacking, APC/early-bird injection, thread-pool injection (PoolParty), Early Cascade injection, section-mapping injection, process hollowing, process doppelgänging/ghosting/herpaderping, module stomping, and threadless injection — each with its ATT&CK sub-technique ID, the Win32/NT APIs that characterize it, its OPSEC tradeoff, and the exact defender telemetry that detects it. Also covers loader staging models, DLL sideloading, and reflective loading at a methodology level. Load when choosing an injection technique, reasoning about a loader design, or building process-injection detections. Methodology, not a build kit."
version: "1.2.0"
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
  - "poolparty injection"
  - "thread pool injection"
  - "early cascade injection"
  - "module stomping"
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
  - T1574.001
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
  - title: "MITRE ATT&CK — Hijack Execution Flow: DLL (T1574.001; absorbs revoked T1574.002 DLL Side-Loading)"
    url: "https://attack.mitre.org/techniques/T1574/001/"
    kind: standard
  - title: "Elastic Security Labs — Doubling down: ETW callstacks"
    url: "https://www.elastic.co/security-labs/doubling-down-etw-callstacks"
    kind: research
  - title: "SafeBreach — The Pool Party You Will Never Forget: new thread-pool process-injection techniques"
    url: "https://www.safebreach.com/blog/process-injection-using-windows-thread-pools/"
    date: "2023-12"
    kind: research
  - title: "Outflank — Introducing Early Cascade Injection: from Windows process creation to stealthy injection"
    url: "https://www.outflank.nl/blog/2024/10/15/introducing-early-cascade-injection-from-windows-process-creation-to-stealthy-injection/"
    date: "2024-10"
    kind: research
  - title: "CCob — ThreadlessInject (threadless process injection)"
    url: "https://github.com/CCob/ThreadlessInject"
    kind: tool
  - title: "Elastic Security Labs — Finding truth in the shadows (hiding in process memory; module stomping detection)"
    url: "https://www.elastic.co/security-labs/finding-truth-in-the-shadows"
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
- **DLL sideloading (T1574.001):** drop a malicious DLL next to a legitimate, signed executable that loads it by name from its own directory — execution rides a trusted binary's reputation. Hugely popular because the parent process is signed and expected. Detection: unusual DLL load path / unsigned DLL beside a signed EXE.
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

### Thread-pool injection — "PoolParty" (T1055 family, modern)
- **Concept:** every Windows process has a user-mode **thread pool**. PoolParty (SafeBreach, Dec 2023 — eight variants) abuses the pool's internal structures of a *remote* process — the worker-factory start routine, the task queue, the I/O-completion queue, and the timer queue — to get the target's own pool worker threads to execute attacker memory, with **no `CreateRemoteThread`/`QueueUserAPC`** of the obvious kind. At disclosure it evaded several leading EDRs because it sidesteps the classic remote-thread/APC primitives they key on.
- **APIs (characterizing):** remote handle acquisition + `VirtualAllocEx`/`WriteProcessMemory` to plant the shellcode and to overwrite pool structures (e.g. `TP_POOL`/work-item/`TP_TIMER` fields) in the target.
- **Tradeoff:** avoids the loudest execution primitives; but still requires the cross-process write and the remote memory allocation — the universal injection tells remain.
- **Detection:** the cross-process `VirtualAllocEx`/write to another process's thread-pool structures (kernel behavior policy rather than a single API name — FortiEDR/BlackBerry describe catching the remote allocation); unbacked executable memory executed by a pool worker thread; ETW-Ti memory-write visibility; EID 10 remote handle with `VM_WRITE|VM_OPERATION`.

### Early Cascade injection (T1055 family, 2024)
- **Concept:** Outflank (Oct 2024) technique that fuses **Early Bird** timing with **EDR-preloading**: a process is created **suspended**, and attacker code overwrites values in `ntdll`'s *data* section (the shim/`g_ShimsEnabled`/`g_pfnSE_DllLoaded` path) so the payload executes during the target's own initialization — before many EDR user-mode hooks are fully armed, and **without queuing a cross-process APC**. It minimizes remote-process interaction, which is what makes it stealthier than classic early-bird.
- **Tradeoff:** very early, low-remote-interaction execution; but it relies on specific, version-fragile `ntdll` offsets and still begins with a `CREATE_SUSPENDED` create and remote writes.
- **Detection:** baseline process startup — `CREATE_SUSPENDED` create followed by cross-process memory allocation/write into `ntdll`'s data region before resume; memory scanning for anomalous modules/shellcode mapped during init; ETW-Ti memory-protection events on a suspended child (Outflank; general startup-anomaly hunting).

---

## Technique Catalog & Detection

Consolidated view — each technique above mapped to its ATT&CK sub-technique, defining API/primitive, defender observable, and detection. The exhaustive matrix (every variant, full Sysmon EID + ETW-Ti mapping, and the memory-integrity tool per technique) is in [`arsenal.md`](arsenal.md); load it when you need the full catalog for a specific EDR.

| Technique | ATT&CK | Defining primitive | Primary observable | Detection |
|---|---|---|---|---|
| Classic DLL injection | T1055.001 | `CreateRemoteThread(LoadLibraryW)` | DLL on disk + remote thread at `LoadLibrary` | Sysmon EID 8 start=`LoadLibraryW`; EID 7 odd DLL; EID 10 `VM_WRITE|CREATE_THREAD` |
| PE / shellcode injection | T1055.002 | `VirtualAllocEx`(RWX)+`WriteProcessMemory`+`CreateRemoteThread` | Private RWX with no backing file | Unbacked RX scan (pe-sieve/Moneta); EID 8 start in unbacked mem |
| Thread-execution hijacking | T1055.003 | `SetThreadContext` on existing thread | `RIP` repointed into private memory | ETW-Ti `NtSetContextThread`; suspend→setcontext→resume anomaly |
| APC / Early-bird | T1055.004 | `QueueUserAPC`/`NtQueueApcThread` | APC to remote thread; suspended-create pre-resume write | EID 10 + EID 1 (`CREATE_SUSPENDED`) correlation |
| Extra Window Memory | T1055.011 | `SetWindowLongPtr` + window message | Executable pointer in window memory | `SetWindowLongPtr`/`SetClassLongPtr` writing exec pointers |
| Process hollowing (RunPE) | T1055.012 | suspended create → unmap → write → setcontext | On-disk image ≠ in-memory `.text` | Sysmon EID 25 (ProcessTampering); image-vs-file mismatch |
| Doppelgänging/ghosting/herpaderping | T1055.013 | TxF / delete-pending / write-after-map race | Scanned image ≠ executed image | TxF anomalies; image load from deleted/pending file |
| Module stomping ("DLL hollowing") | T1055 | overwrite loaded DLL `.text` | Image memory modified after load (no private RWX) | In-memory `.text` vs disk diff; call-stack validation (Elastic) |
| Threadless injection | T1055 | overwrite exported/hooked function bytes | Payload runs on target's natural function call | Write to module `.text`; call-stack frame-backing analysis |
| Thread-pool (PoolParty) | T1055 | overwrite remote `TP_POOL`/work-item/timer structs | Pool worker thread runs unbacked memory | Remote alloc/write to pool structs (kernel behavior); unbacked exec by worker |
| Early Cascade | T1055 | overwrite `ntdll` shim data in suspended child | init-time exec without cross-process APC | `CREATE_SUSPENDED`→write-into-`ntdll`-data→resume; startup baselining |
| DLL sideloading | T1574.001 | signed EXE loads attacker DLL by name | unsigned DLL beside signed EXE in writable dir | EID 7 unsigned DLL from user-writable path; load-order mismatch |
| Reflective loading | T1620 | manual map (no `LoadLibrary`) | executing code with no image-load event | unbacked PE in memory; module-vs-memory discrepancy |

---

## Bypass Playbook

Defense-mapping only — technique → the detection/control it is meant to defeat → how defenders still catch it. No implementations; the conceptual catalog is in [`arsenal.md`](arsenal.md).

| Technique | Defeats | Caught by |
|---|---|---|
| PE/shellcode inject (private RWX) | import-based & on-disk detection | unbacked RX memory scan; EID 8 start in private memory |
| Thread hijacking / threadless / EWM | `CreateRemoteThread` heuristics | `SetThreadContext`/module-write telemetry; call-stack validation |
| Early-bird / Early Cascade APC-timing | userland hooks not yet armed on a new process | suspended-create→remote-write→resume lineage; ETW-Ti (kernel-side) |
| PoolParty thread-pool abuse | remote-thread & APC primitive detection | remote write to pool structs; unbacked exec by a pool worker |
| Module stomping | "unbacked executable memory" detection | in-memory `.text` ≠ disk image (image-integrity diff) |
| Hollowing / doppel-ghost-herpaderp | file-scan-at-execution | Sysmon EID 25; scanned-vs-executed image mismatch |
| DLL sideloading | signature/reputation (rides a signed parent) | unsigned DLL from writable dir beside signed EXE; load-path anomaly |
| Reflective loading | module-load eventing | executing code with no backing image; unbacked-PE scan |

The recurring lesson: **the "quiet" techniques mostly hide the *execute* step; they rarely erase the cross-process write or the unbacked/modified memory.** Report which of those meta-signals the client's stack would have caught.

---

## Current Techniques & Recent CVEs

| Date | Technique / trend | Applies to | Notes / Source |
|---|---|---|---|
| ongoing | **Module stomping** to make execution image-backed (defeat RWX detection) | EDR flagging unbacked RX memory | ired.team; Elastic |
| 2023→ | **Threadless injection** — execute via natural function call, no remote thread | `CreateRemoteThread`/APC heuristics | CCob ThreadlessInject |
| 2023-12 | **PoolParty** — eight thread-pool injection variants evading leading EDRs at disclosure | remote-thread/APC primitive detection | SafeBreach |
| 2024-10 | **Early Cascade injection** — Early-Bird + EDR-preloading via `ntdll` shim data in a suspended child | userland-hook EDR; APC heuristics | Outflank |
| ongoing | **Early-bird APC** to run before EDR fully instruments a new process | Userland-hook EDR | MITRE T1055.004; Elastic |
| ongoing | **Call-stack spoofing** paired with injection to beat stack validation | ETW-Ti call-stack detection | Elastic ETW callstacks |

Injection itself isn't "CVE-driven," but injected loaders are frequently paired with a kernel LPE for integrity escalation — recent examples used in intrusions include **CVE-2025-29824** (CLFS LPE → SYSTEM, Storm-2460/PipeMagic, patched 2025-04; Win11 24H2 not exploitable) and **CVE-2025-24983** (Win32k LPE, PipeMagic). Verify every CVE against its vendor advisory before use; the exploitation leg lives in the privesc skills.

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
- **EID 7 (ImageLoad):** unsigned/unusual DLLs, sideload-path mismatches (T1574.001).
- **EID 25 (ProcessTampering):** hollowing/herpaderping image replacement.
- **EID 1 (ProcessCreate):** `CREATE_SUSPENDED` creates (hollowing/early-bird), implausible parent-child (combine with PPID analysis from `godmode-edr-evasion`).

### Memory-integrity analytics
- Private **executable** memory with no backing file (classic injection/shellcode).
- A **loaded module whose in-memory `.text` differs from its disk image** (module stomping, hollowing) — the single most reliable modern injection signal (Wazuh; Elastic). Tools: pe-sieve, Moneta.
- **Call-stack validation** at syscall time flags execution from stomped/unbacked frames (Elastic ETW callstacks).

### ETW / kernel
- **ETW-Ti** (Microsoft-Windows-Threat-Intelligence) reports memory-allocation/protection changes, `NtSetContextThread`, and remote-thread creation from the kernel side — resilient to userland tampering (see `godmode-edr-evasion`).

### Hunting ideas
- `OpenProcess(VM_WRITE|CREATE_THREAD)` followed by `CreateRemoteThread` to the same PID.
- Any thread whose start address isn't inside a mapped module.
- A signed process whose main-module memory doesn't match its file.
- `CREATE_SUSPENDED` process + cross-process write + `ResumeThread` sequence (hollowing / early-bird / Early Cascade).
- Cross-process writes into another process's **thread-pool structures** or into `ntdll`'s data section of a suspended child (PoolParty / Early Cascade).
- A thread-pool **worker thread** executing from unbacked/private memory (PoolParty).
- Signed EXE loading an unsigned DLL from a user-writable directory (sideloading).

---

## Remediation

Defensive hardening (report these):
- **EDR with memory + ETW-Ti telemetry**, not userland hooks alone; deploy the injection analytics above (cross-process handles, remote threads, image-vs-memory mismatch, suspended-create sequences).
- **Harden against sideloading (T1574.001):** application control (WDAC) to allowlist signed DLLs and fixed load paths; set safe DLL search order; monitor DLLs loaded from user-writable dirs.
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
#     run early         -> early-bird APC (.004) / Early Cascade (ntdll shim data)
#     no classic prim   -> thread-pool injection / PoolParty (pool structs)
#     masquerade        -> hollowing (.012) / doppel-ghost-herpaderp (.013)
#     image-backed exec -> module stomping   [defeats RWX detection]
#     trusted parent    -> DLL sideloading (T1574.001)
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

- ATT&CK: TA0005; T1055 (+.001/.002/.003/.004/.011/.012/.013), T1620, T1027, T1105, T1106, T1574 (+.001). CWE-94; CAPEC-640.
- Elastic — Ten process injection techniques — https://www.elastic.co/blog/ten-process-injection-techniques-technical-survey-common-and-trending-process
- MITRE ATT&CK — Process Injection (T1055) — https://attack.mitre.org/techniques/T1055/
- Wazuh — Detecting process injection — https://wazuh.com/blog/detecting-process-injection-attacks-with-wazuh/
- ired.team — Code & Process Injection — https://www.ired.team/offensive-security/code-injection-process-injection
- MITRE ATT&CK — Reflective Code Loading (T1620) / DLL sideloading (T1574.001)
- Elastic Security Labs — Doubling down: ETW callstacks — https://www.elastic.co/security-labs/doubling-down-etw-callstacks
- SafeBreach — PoolParty thread-pool injection — https://www.safebreach.com/blog/process-injection-using-windows-thread-pools/
- Outflank — Early Cascade Injection — https://www.outflank.nl/blog/2024/10/15/introducing-early-cascade-injection-from-windows-process-creation-to-stealthy-injection/
- Companion: [`arsenal.md`](arsenal.md) — full injection-technique → API/telemetry matrix.
