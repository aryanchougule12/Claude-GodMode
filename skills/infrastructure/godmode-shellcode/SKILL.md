---
name: godmode-shellcode
description: "Shellcode concepts for exploit development and authorized exploitation: position-independent code (PIC) principles, null-byte and bad-character avoidance, dynamic API resolution via PEB walking and API hashing (ROR13/djb2), Windows syscall stubs in shellcode, egg-hunters, encoders/decoder stubs (shikata-ga-nai lineage) and why they exist, and staged vs stageless tradeoffs. Educational/exploit-dev framing for crafting and fixing shellcode payloads in authorized exploit development and CTFs, paired throughout with how defenders detect shellcode in memory and at execution. Load when writing/debugging shellcode for an exploit, choosing an encoder or stager model, or building shellcode-execution detections. No weaponized droppers."
version: "1.0.0"
last_verified: "2026-12-25"
category: infrastructure
surface: "Exploit development / shellcode payloads"
severity: high
difficulty: expert
triggers:
  - "shellcode"
  - "position independent code"
  - "peb walk"
  - "api hashing"
  - "null free shellcode"
  - "bad characters"
  - "egg hunter"
  - "shikata ga nai"
  - "staged vs stageless"
  - "syscall shellcode"
tags:
  - shellcode
  - exploit-dev
  - windows
  - pic
  - encoders
  - purple-team
mitre:
  - TA0002
  - T1620
  - T1055
  - T1027
  - T1203
  - T1106
  - T1588.005
cwe:
  - CWE-94
  - CWE-787
  - CWE-120
capec:
  - CAPEC-35
tools:
  - nasm
  - msfvenom
  - pwntools
  - windbg
  - gdb
  - radare2
prerequisites:
  - godmode-rules-of-engagement
related:
  - godmode-payload-development
  - godmode-edr-evasion
  - godmode-windows-defense-evasion
  - godmode-redteam-ops
authorization: required
sources:
  - title: "Skape — Understanding Windows Shellcode"
    url: "https://www.hick.org/code/skape/papers/win32-shellcode.pdf"
    kind: research
  - title: "Corelan — Exploit writing tutorial part 1: stack-based overflows"
    url: "https://www.corelan.be/index.php/2009/07/19/exploit-writing-tutorial-part-1-stack-based-overflows/"
    kind: blog
  - title: "MITRE ATT&CK — Reflective Code Loading (T1620)"
    url: "https://attack.mitre.org/techniques/T1620/"
    kind: standard
  - title: "HITB 2023 AMS — Windows Syscalls in Shellcode (Bramwell Brizendine)"
    url: "https://conference.hitb.org/hitbsecconf2023ams/materials/D1T2%20-%20Windows%20Syscalls%20in%20Shellcode%20-%20Advanced%20Techniques%20for%20Malicious%20Functionality%20-%20Bramwell%20Brizendine.pdf"
    date: "2023"
    kind: talk
  - title: "NULL-Free Position-Independent Shellcode (Open Advanced Windows Exploitation)"
    url: "https://open-advanced-windows-exploitati.gitbook.io/open-advanced-windows-exploitation/custom-shellcode/writing-shellcode/null-free-position-independent-shellcode"
    kind: docs
  - title: "Malware Unicorn — Reverse Engineering 101 (PEB walk, API hashing)"
    url: "https://malwareunicorn.org/workshops/re101.html"
    kind: research
  - title: "ired.team — Red team / offensive security notes"
    url: "https://www.ired.team/"
    kind: research
---

# Shellcode — Exploit-Dev Concepts & Defender View

Shellcode is small, self-contained machine code that runs in the context of an exploited process. Writing it well is a constraints problem: it must be **position-independent** (it has no idea where it will land), often free of forbidden bytes, and able to find the APIs it needs with no import table. This skill teaches those principles for **authorized exploit development and CTFs**, and pairs every concept with how a defender spots shellcode. It stays educational: no weaponized droppers, no drop-in implant. Delivery, injection, and loader concepts are in `godmode-payload-development`; evasion against EDR is in `godmode-edr-evasion`.

> **Authorization:** Shellcode is only developed/run against targets you own, a lab, a CTF, or an in-scope authorized exploit. Running arbitrary code in a victim process is high-impact — keep PoCs minimal and non-destructive. See `godmode-rules-of-engagement`.

## Quick Workflow

1. **Define the constraints** — architecture (x86/x64), target process context, bad characters (what the vulnerable sink strips/stops on), size budget, and whether memory is RWX or needs staging.
2. **Pick the technique to reach APIs** — PEB walk + API hashing is the standard portable route; direct syscalls for a minimal kernel-facing payload.
3. **Write PIC** — no absolute addresses, resolve everything at runtime.
4. **Satisfy the byte constraints** — rewrite instructions to avoid bad chars, or encode with a decoder stub.
5. **Choose staged vs stageless** per size budget and egress.
6. **Test in a debugger** against the real constraint, iterate, and keep the PoC safe.
7. **Record detection** — what the shellcode looks like in memory/telemetry — for the purple-team write-up.

---

## Position-Independent Code (PIC)

Shellcode cannot assume where it is loaded, so it must never hardcode an address.

- **Get EIP/RIP ("get PC"):** classic x86 `call/pop` — a `call` to the next instruction pushes the return address (the current location) which you `pop` into a register to anchor relative data. x64 can use `lea reg, [rip+disp]`.
- **Everything relative:** strings and data are addressed off that anchor; control flow uses relative jumps.
- **Clean entry/exit:** align the stack, preserve/restore what the host expects, and return cleanly or terminate the thread so the exploited process doesn't crash (crashes are both a failed exploit and a loud signal). Corelan's tutorials and Skape's paper are the canonical grounding.

---

## Dynamic API Resolution (no imports)

Shellcode has no import table, so it must locate functions itself.

### PEB walk (concept)
On Windows x64, the TEB is at `gs:[0x30]` (x86: `fs:[0x18]`→`fs:[0x30]`), the PEB hangs off the TEB, and `PEB->Ldr` points to `PEB_LDR_DATA`, which holds doubly-linked lists of loaded modules (`InLoadOrder`/`InMemoryOrder`). Walk the in-memory-order list to find a module base (historically `kernel32.dll`), then parse its **PE export directory** to resolve function addresses by name — all with zero imports (Malware Unicorn RE101; Skape).

### API hashing (concept)
Instead of embedding readable strings like `"LoadLibraryA"` (which signature engines and analysts grep for), shellcode stores a **hash** of each needed export name and hashes export names at runtime until it matches. The classic scheme is a **ROR13** rolling hash (rotate accumulator right 13 bits, add each byte); djb2 and FNV variants are also common. Benefit: no plaintext API names in the payload. This is both an offensive size/obfuscation technique and a key **reversing** signal.

### Windows syscalls in shellcode
A payload can skip `ntdll` exports entirely and issue `syscall` with the right service number for a minimal, hook-light footprint (HITB 2023, Brizendine). SSN resolution concepts overlap with `godmode-edr-evasion` (Hell's Gate lineage). Version-fragile — handle SSN drift across builds.

---

## Byte Constraints & Encoders

### Bad-character / null-byte avoidance
The vulnerable sink dictates forbidden bytes — a `strcpy` overflow dies on `0x00`, many text protocols stop on `0x0a`/`0x0d`, and some filters strip non-alphanumeric. Techniques (concept level):
- Replace zeroing moves (`mov eax,0`) with `xor eax,eax`.
- Use small/negative immediates and arithmetic to build forbidden constants from allowed bytes.
- Choose instruction encodings whose byte representation avoids the bad set.
- Where the constraint is severe, use a **decoder stub** (below) so only the small stub must satisfy the byte rules (NULL-free PIC gitbook).

### Encoders and why they exist
An encoder transforms the payload into a benign-looking byte sequence prefixed by a tiny **decoder stub** that reverses the transform at runtime. Encoders solve **two different problems**, and it's important not to conflate them:
- **Byte-constraint satisfaction** (the legitimate original purpose) — e.g. produce NULL-free or alphanumeric output that survives the sink.
- **Signature evasion** — historically `shikata_ga_nai` (a polymorphic XOR feedback encoder) was used for AV evasion, but **modern EDR detects on behavior and in-memory artifacts, not the encoded bytes**, so encoders are largely *not* an evasion solution anymore. Treat encoding as a constraint tool first.

### Egg-hunters
When the exploit can only place a tiny amount of code but a larger payload exists elsewhere in the process, a small **egg-hunter** searches memory for a unique marker ("egg") prefixing the real payload and jumps to it — typically using a syscall (e.g. `NtAccessCheckAndAuditAlarm`/`NtDisplayString` probe) to validate addresses without faulting. A size-vs-reliability tradeoff (Skape; Corelan).

---

## Staged vs Stageless

| | Stageless (single) | Staged (stager + stage) |
|---|---|---|
| Size on target | Large | Tiny stager |
| Network | None required for payload body | Stager fetches the stage over the network |
| Use when | You can place the whole payload; want no callback for the body | Tight size budget (small overflow); OK with a fetch |
| Footprint | Bigger in-memory artifact | Network fetch + RWX stage allocation (both detectable) |
| Reliability | No dependency on egress | Depends on the C2 channel being reachable |

Choose by the size you can actually land and whether a network fetch is acceptable/possible in the target's egress posture.

---

## Current Techniques & Recent CVEs

CVEs reach shellcode work through the exploited bug (verify each against its advisory). Shellcode technique itself evolves more than it "CVEs."

| Date | Technique / trend | Applies to | Notes / Source |
|---|---|---|---|
| 2023 | **Syscalls directly in shellcode** for minimal, hook-light payloads | Windows x64 exploit dev | HITB 2023 (Brizendine) |
| ongoing | **API hashing moves beyond ROR13** (djb2/FNV/custom) to dodge static hash lists | Reversing + obfuscation | Malware Unicorn RE101 |
| ongoing | **Encoders ≠ evasion** — behavior/memory detection makes `shikata` ineffective vs EDR | Modern endpoints | pair with `godmode-edr-evasion` |
| ongoing | **PIC loaders / reflective loading (T1620)** keep code off disk | In-memory execution | MITRE T1620 |

---

## Proving Impact (Safe PoC)

- The classic safe proof that shellcode executes is a **benign, visible effect**: pop `calc.exe`/`MessageBox`, write a canary file, or print a marker — enough to show arbitrary code ran, nothing destructive.
- Keep CTF/exploit PoCs to the minimum that demonstrates control of execution; don't bolt on persistence or C2 to "prove" it.
- Ensure the exploited process survives or exits cleanly; a crash is a failed, noisy PoC.

---

## Detection / Defender View

The strongest section — shellcode is highly visible to memory-aware defenders.

### In-memory artifacts (the primary signal)
- **RWX / anomalous allocations:** private, executable memory not backed by an image file (classic shellcode home). EDR/scanners (Moneta, pe-sieve, `MemoryRanges`) flag private `PAGE_EXECUTE_READWRITE` regions, and `VirtualAlloc`/`NtAllocateVirtualMemory` + `VirtualProtect` making memory executable, then a thread starting there.
- **ATT&CK data source: Process (OS API Execution), Module Load.** `CreateThread`/`NtCreateThreadEx`/`QueueUserAPC` with a start address in unbacked memory; **Reflective Code Loading (T1620)** where a module runs without a corresponding image load event.

### Execution/call telemetry
- **Syscalls from non-`ntdll` memory** (shellcode issuing `syscall` directly) — return address outside `ntdll` (see `godmode-edr-evasion`, Palo Alto).
- **PEB-walk / export-parse patterns** are observable by behavioral sensors; API hashing removes strings but the *resolution loop* behavior remains.

### Static / scanning signal
- **YARA** on encoder decoder-stub patterns (e.g. `shikata` FPU `fnstenv` get-PC, XOR-feedback loops), get-PC `call$+5/pop` prologues, and known API-hash constants.
- **AMSI** for script-delivered shellcode (PowerShell/.NET loaders submit buffers for scan before execution) — see `godmode-windows-defense-evasion`.

### Sysmon / hunting
- Sysmon **Event ID 8 (CreateRemoteThread)**, **ID 10 (ProcessAccess)** for cross-process memory writes, and **ID 25 (ProcessTampering)** for hollowing-style image swaps.
- Hunt: private RX memory with no backing file; threads whose start address isn't inside a loaded module; `fnstenv`/get-PC byte patterns; a benign process spawning `calc`/`cmd` from injected memory.

---

## Remediation

Defensive hardening (report these):
- **Exploit mitigations:** DEP/NX, ASLR, CFG/XFG, CET shadow stacks, and stack canaries make reliable shellcode execution far harder — ensure all are enabled and that binaries opt in (`/DYNAMICBASE /HIGHENTROPYVA /guard:cf /CETCOMPAT`).
- **Memory protection:** EDR with in-memory scanning for unbacked executable regions and reflective loads; WDAC/code-integrity to limit what can run; HVCI.
- **Script surface:** keep AMSI enabled, PowerShell ConstrainedLanguage mode and ScriptBlock logging on, to catch script-delivered shellcode (`godmode-windows-defense-evasion`).
- **Fix the root bug:** shellcode only runs because of a memory-safety or injection flaw — remediate CWE-787/CWE-120/CWE-94 with safe APIs, bounds checks, and memory-safe languages; validate inputs at the sink.
- **Detection engineering:** deploy the YARA/behavioral rules above; alert on RWX private memory and threads starting in unbacked memory.

---

## Engagement Cheatsheet

```text
# 1. constraints:   arch? bad chars? size budget? RWX or stage? process context?
# 2. find APIs:     PEB walk -> parse exports -> resolve by HASH (no strings)   [or syscalls]
# 3. write PIC:     get-PC anchor, everything relative, clean exit (no crash)
# 4. bytes:         rewrite to avoid bad chars; else small decoder stub (NULL-free)
# 5. model:         stageless (land it all) vs staged (tiny stager fetches stage)
# 6. test:          debugger against the REAL sink; safe PoC = pop calc / canary file
# 7. detection note: private RX mem, thread in unbacked mem, get-PC/fnstenv bytes, API-hash loop
```

## Pitfalls & OPSEC

- **Encoders are not evasion** — `shikata_ga_nai` output is caught by behavior/memory detection; use encoding for byte constraints, not to beat EDR.
- **SSN/version fragility** — syscall-in-shellcode breaks across Windows builds; resolve dynamically.
- **Crashes are failures and alarms** — misaligned stack or bad return corrupts the host process; handle exit cleanly.
- **Plaintext API names** betray intent to both signatures and analysts — hash them, but know the resolution loop is still behavioral telemetry.
- **RWX is a billboard** — private executable memory with no backing file is one of the loudest shellcode tells; this is why loaders move toward image-backed/benign-looking execution (`godmode-payload-development`).
- **Safety:** keep PoCs to benign effects; this skill is concepts + detection, not a payload-generation service.

## Key References

- ATT&CK: TA0002; T1620, T1055, T1027, T1203, T1106, T1588.005. CWE-94, CWE-787, CWE-120; CAPEC-35.
- Skape — Understanding Windows Shellcode — https://www.hick.org/code/skape/papers/win32-shellcode.pdf
- Corelan — Exploit writing tutorial part 1 — https://www.corelan.be/index.php/2009/07/19/exploit-writing-tutorial-part-1-stack-based-overflows/
- MITRE ATT&CK — Reflective Code Loading (T1620) — https://attack.mitre.org/techniques/T1620/
- HITB 2023 — Windows Syscalls in Shellcode (Brizendine) — https://conference.hitb.org/hitbsecconf2023ams/materials/D1T2%20-%20Windows%20Syscalls%20in%20Shellcode%20-%20Advanced%20Techniques%20for%20Malicious%20Functionality%20-%20Bramwell%20Brizendine.pdf
- NULL-Free Position-Independent Shellcode — https://open-advanced-windows-exploitati.gitbook.io/open-advanced-windows-exploitation/custom-shellcode/writing-shellcode/null-free-position-independent-shellcode
- Malware Unicorn — RE101 (PEB walk, API hashing) — https://malwareunicorn.org/workshops/re101.html
- ired.team — https://www.ired.team/
