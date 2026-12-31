# Shellcode — Signal & Detection Matrix (`godmode-shellcode`)

**Concept + detection reference for authorized exploit development / CTF, not a payload generator.** Each entry names a shellcode construction or delivery choice at the conceptual level, the API/memory footprint it leaves, the defender observable, the detection logic, and the mitigation. It deliberately contains no position-independent code, no decoder stubs, and no copy-paste payloads — only the mental model and the purple-team detection story. Proof of execution is always a **benign** effect (pop `calc`/`MessageBox`, write a canary file, print a marker).

Legend: PIC = position-independent code; RWX = private `PAGE_EXECUTE_READWRITE`; unbacked = executable memory with no backing image file; get-PC = instruction sequence that recovers the current instruction pointer.

---

## 1. Reaching code execution (what the exploit hands the shellcode)

| Behaviour | ATT&CK | Footprint | Observable | Detection | Mitigation |
|---|---|---|---|---|---|
| Land + run in private RWX | T1203 / T1055 | exploit allocates RWX, redirects control | private `PAGE_EXECUTE_READWRITE`, no image backing | unbacked RX scan (pe-sieve/Moneta/Elastic); thread start in private mem | DEP/NX, ASLR, CFG (XFG not broadly shipped), CET shadow stacks, stack canaries |
| Reflective code loading | T1620 | manual map + relocate, no `LoadLibrary` | executing module with no image-load event | module-vs-memory discrepancy; unbacked-PE scan | memory scanning; WDAC/code integrity; HVCI |
| Egg-hunter (small→large payload) | T1055 | tiny scanner + syscall address-probe loop | repeated syscall probes; access-violation storms | behavioral probe-loop detection; AV-storm heuristics | the root memory-safety fix; mitigations above |

## 2. Finding APIs without an import table

| Behaviour | ATT&CK | Footprint | Observable | Detection | Mitigation |
|---|---|---|---|---|---|
| PEB walk | T1106 | `gs:[0x30]`(x64)/`fs:[0x30]`(x86) → PEB → `Ldr` → module list | export-directory parsing with no imports | behavioral export-parse telemetry | EDR API-resolution heuristics; memory scanning |
| API hashing (ROR13) | T1027 | stores 32-bit hash, rotates-right-13 + add per byte | no plaintext API names; classic ROR13 constants | YARA on known ROR13 constants; resolution-loop behaviour | behavioral > signature detection |
| API hashing (djb2/FNV/custom) | T1027 | alternative rolling/multiplicative hash | no plaintext names; non-ROR13 constants | updated hash-constant lists; resolution-loop behaviour | behavioral detection; keep hash lists fresh |
| Direct `syscall` stub | T1106 | `mov eax, SSN; syscall` from attacker memory | syscall return address outside `ntdll` | ETW-Ti / return-address check (Palo Alto) | ETW-Ti + kernel callbacks (see `godmode-edr-evasion`) |

## 3. Byte constraints & encoding (constraint tool, not evasion)

| Behaviour | ATT&CK | Footprint | Observable | Detection | Mitigation |
|---|---|---|---|---|---|
| Null-free / bad-char rewrite | T1027 | instruction selection to avoid forbidden bytes | atypical instruction encodings | low-signal alone; context-dependent | fix the vulnerable sink (bounds/safe APIs) |
| Decoder stub (XOR/arith) | T1140 | small stub decodes body at runtime; self-modifying `.text` | decoder-stub byte pattern; W^X violation | YARA on decode loops; self-modifying-code heuristics | W^X enforcement; memory scanning |
| `shikata_ga_nai` (polymorphic) | T1027 | `fnstenv` get-PC + XOR-feedback loop | `fnstenv`/FPU get-PC prologue; feedback loop | YARA on `fnstenv` get-PC and SGN loop shape | **not evasion vs EDR** — behavior/memory detection catches it anyway |
| get-PC prologue (`call $+5; pop`) | T1027 | recovers RIP/EIP to anchor relative data | `call $+5; pop reg` byte pattern | YARA on get-PC prologues | memory scanning; the root exploit fix |

## 4. Staging model

| Behaviour | ATT&CK | Footprint | Observable | Detection | Mitigation |
|---|---|---|---|---|---|
| Stageless (land whole payload) | T1027 | larger in-memory artifact | bigger unbacked region | memory scanning over the full region | memory-scanning EDR; mitigations above |
| Staged (tiny stager + fetch) | T1105 | stager performs ingress tool transfer | network fetch + fresh RWX stage allocation | egress-to-rare-dest + unbacked RX allocation correlation | egress filtering; network + memory detection |

---

## How to use this in exploit-dev / a CTF
1. Define the constraints (arch, bad chars, size, RWX vs stage, process context) — they dictate every choice below.
2. Choose the API-resolution route (PEB walk + hashing, or direct syscall) and the staging model for the size you can actually land.
3. Keep the PoC **benign and crash-free** — a clean exit proves control of execution without a destructive body.
4. Record the detection story: private RX memory, a thread in unbacked memory, get-PC/`fnstenv` byte patterns, the API-hash resolution loop, a non-`ntdll` syscall return address. **That telemetry is the deliverable for a purple-team write-up**, not a reusable payload.

## Key references
- Skape — Understanding Windows Shellcode; Corelan — exploit-writing tutorials (PIC, bad chars, egg-hunters).
- Malware Unicorn RE101 — PEB walk and API hashing (offense + reversing signal).
- HITB 2023 (Brizendine) — Windows syscalls in shellcode.
- Elastic Security Labs — hunting in memory; Hasherezade — pe-sieve; Moneta — in-memory integrity scanning.
- MITRE ATT&CK — Reflective Code Loading (T1620), Process Injection (T1055), Obfuscated/Deobfuscate (T1027/T1140).
