# Payload Development — Injection-Technique Catalog & Detection Matrix (`godmode-payload-development`)

**Concept + detection reference, not a build kit.** Each entry names an injection/loader technique at the conceptual level, its ATT&CK sub-technique, the defining Win32/NT primitive, the defender observable, the detection logic, and the hardening that closes it. This is the level a red team uses to *choose and report* a technique and a blue team uses to *detect* it — it deliberately contains no compilable loader, shellcode, or weaponized primitive. Authorized engagements only, with benign PoCs into sacrificial processes.

Legend: EID = Sysmon Event ID; ETW-Ti = `Microsoft-Windows-Threat-Intelligence`; RWX = private `PAGE_EXECUTE_READWRITE`; unbacked = executable memory with no backing image file.

---

## 1. Classic cross-process injection

| Technique | ATT&CK | Defining primitive | Observable | Detection | Hardening |
|---|---|---|---|---|---|
| Classic DLL injection | T1055.001 | `OpenProcess`→`VirtualAllocEx`→`WriteProcessMemory`(path)→`CreateRemoteThread(LoadLibraryW)` | DLL on disk; remote thread at `LoadLibrary` | EID 8 start=`LoadLibraryW`; EID 7 odd DLL; EID 10 `VM_WRITE|CREATE_THREAD` | WDAC DLL rules; block unsigned DLLs; least privilege |
| PE / shellcode injection | T1055.002 | `VirtualAllocEx`(RWX)→`WriteProcessMemory`→`CreateRemoteThread`/`NtCreateThreadEx` | private RWX, no backing file | unbacked RX scan (pe-sieve/Moneta); EID 8 start in unbacked mem; RW→RX flip | memory-scanning EDR; CFG/ACG; ETW-Ti |
| Mapped-section injection | T1055 | `NtCreateSection`→`NtMapViewOfSection` (local+remote) | shared section mapped RX into target | section-create+remote-map correlation; unbacked exec | ETW-Ti; memory scanning |

## 2. Execution without a classic remote thread

| Technique | ATT&CK | Defining primitive | Observable | Detection | Hardening |
|---|---|---|---|---|---|
| Thread-execution hijacking | T1055.003 | `SuspendThread`→`SetThreadContext`→`ResumeThread` | `RIP` repointed into private memory | ETW-Ti `NtSetContextThread`; suspend→setcontext→resume anomaly | ETW-Ti; CET shadow stack |
| APC injection | T1055.004 | `QueueUserAPC`/`NtQueueApcThread` → alertable wait | APC queued to remote thread | EID 10 remote handle + APC telemetry | ETW-Ti; reduce reachable processes |
| Early-bird APC | T1055.004 | APC queued to a `CREATE_SUSPENDED` child before resume | suspended-create then cross-proc write then resume | EID 1 (`CREATE_SUSPENDED`) + EID 10 correlation | startup baselining; ETW-Ti |
| Early Cascade | T1055 | overwrite `ntdll` shim data (`g_ShimsEnabled`/`g_pfnSE_DllLoaded`) in suspended child | init-time exec, minimal remote interaction, no cross-proc APC | `CREATE_SUSPENDED`→write-into-`ntdll`-data→resume; memory scan during init (Outflank) | startup-anomaly analytics; ETW-Ti memory-protection events |
| Threadless injection | T1055 | overwrite an exported/hooked function's bytes | payload runs on target's natural call | module `.text` write; call-stack frame-backing analysis | module-integrity checks; call-stack validation |
| Extra Window Memory | T1055.011 | `SetWindowLongPtr`/`SetClassLongPtr` + message | executable pointer in window memory | writes of exec pointers via window APIs | behavioral callback anomaly detection |
| Thread-pool (PoolParty, 8 variants) | T1055 | remote write to `TP_POOL`/work-item/`TP_TIMER`/worker-factory structs | pool worker thread runs unbacked memory | remote alloc/write to pool structs (kernel behavior policy); unbacked exec by worker (SafeBreach; FortiEDR/BlackBerry) | kernel-behavior EDR; memory scanning; ETW-Ti |

## 3. Image masquerade (make execution look legitimate)

| Technique | ATT&CK | Defining primitive | Observable | Detection | Hardening |
|---|---|---|---|---|---|
| Process hollowing (RunPE) | T1055.012 | suspended create → `NtUnmapViewOfSection` → write → `SetThreadContext` → resume | on-disk image ≠ in-memory `.text` | Sysmon EID 25 (ProcessTampering); image-vs-file diff (Wazuh) | ASR; modern Windows resists unmap; image-integrity |
| Doppelgänging | T1055.013 | TxF transacted file → section from uncommitted tx | scanned image differs from executed | TxF/`NtCreateTransaction` anomalies | modern EDR instruments map/execute path |
| Ghosting | T1055.013 | delete-pending file → section before delete finalizes | image load from a delete-pending file | delete-pending image-load heuristics | code-integrity; EDR map/execute telemetry |
| Herpaderping | T1055.013 | write-after-map race (content changed post-map) | scanned ≠ executed image | map-then-modify race detection | EDR map/execute instrumentation |
| Module stomping / DLL hollowing | T1055 | load legit DLL then overwrite its `.text` | image-backed exec, no private RWX, `.text` modified after load | in-memory `.text` ≠ disk; call-stack validation (Elastic) | module-integrity checks; ACG |

## 4. Loader / staging & trusted-binary abuse

| Technique | ATT&CK | Defining primitive | Observable | Detection | Hardening |
|---|---|---|---|---|---|
| DLL sideloading | T1574.001 | signed EXE loads attacker DLL by name from its dir | unsigned DLL beside signed EXE in writable path | EID 7 unsigned DLL from user-writable dir; load-order mismatch | WDAC DLL allowlist; safe DLL search order |
| Reflective / manual-map load | T1620 | map+relocate PE without `LoadLibrary` | executing code with no image-load event | unbacked PE in memory; module-vs-memory discrepancy | memory scanning; ACG |
| Staged loader (stager + stage) | T1105 | tiny stager fetches stage over network | network fetch + fresh RWX allocation | egress to rare dest + unbacked RX allocation correlation | egress filtering; memory scanning |

---

## How to use this in an engagement
1. Pick the **minimum** technique that meets the objective; note its row and the EDR present.
2. Before executing in an approved window/lab mirror, state the **expected detection** (the "Detection" cell) — remote handle, remote write, unbacked memory, image mismatch, or startup anomaly.
3. After execution, record whether that detection fired. **A technique that ran silently where its detection should have fired is the finding** — report the telemetry/hardening gap (no ETW-Ti, no memory scanning, userland-hook-only EDR, no image-integrity check), not a reusable loader.

## Key references
- Elastic — Ten process injection techniques; Doubling down: ETW callstacks; Finding truth in the shadows.
- MITRE ATT&CK — Process Injection (T1055 + sub-techniques), Reflective Code Loading (T1620), Hijack Execution Flow: DLL (T1574.001).
- SafeBreach — PoolParty thread-pool injection (2023-12). Outflank — Early Cascade Injection (2024-10). CCob — ThreadlessInject.
- Wazuh — detecting process injection; pe-sieve / Moneta for in-memory integrity scanning.
