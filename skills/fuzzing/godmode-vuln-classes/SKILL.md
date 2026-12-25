---
name: godmode-vuln-classes
description: "Reference taxonomy of memory-safety and logic vulnerability classes for authorized vuln research and exploit triage: stack/heap buffer overflow, out-of-bounds read/write, use-after-free, double-free, type confusion, uninitialized memory, integer overflow/underflow/truncation/signedness, format string, off-by-one, and logic bugs (TOCTOU races, path traversal, command/SQL injection, auth bypass, deserialization, SSRF). For each class: how to recognize it in source and in crashing behavior, the CWE mapping, exploit primitives it yields, and a real-world CVE example. Load when classifying a crash, deciding exploitability, or mapping a code pattern to a bug class."
version: "1.0.0"
last_verified: "2026-12-25"
category: fuzzing
surface: "Any code under security review"
severity: high
difficulty: intermediate
triggers:
  - "vulnerability class"
  - "bug class"
  - "what kind of bug is this"
  - "use after free"
  - "type confusion"
  - "integer overflow"
  - "classify this crash"
  - "exploit primitive"
  - "cwe mapping"
  - "memory corruption"
  - "toctou race"
tags:
  - vuln-classes
  - memory-corruption
  - taxonomy
  - cwe
  - reference
mitre:
  - T1588.006
cwe:
  - CWE-787
  - CWE-416
  - CWE-125
  - CWE-190
  - CWE-843
  - CWE-367
tools:
  - gdb
  - asan
  - ghidra
  - rr
prerequisites:
  - godmode-rules-of-engagement
related:
  - godmode-fuzzing
  - godmode-vuln-research
authorization: required
sources:
  - title: "MITRE CWE — Common Weakness Enumeration"
    url: "https://cwe.mitre.org/"
    kind: standard
  - title: "CWE Top 25 Most Dangerous Software Weaknesses"
    url: "https://cwe.mitre.org/top25/archive/2024/2024_cwe_top25.html"
    kind: standard
  - title: "Google Project Zero blog (exploitation primitives, case studies)"
    url: "https://googleprojectzero.blogspot.com/"
    kind: research
  - title: "phrack.org — foundational memory-corruption papers"
    url: "http://phrack.org/"
    kind: research
  - title: "Azeria Labs — heap exploitation / memory corruption primers"
    url: "https://azeria-labs.com/"
    kind: blog
  - title: "LLVM AddressSanitizer (crash signatures)"
    url: "https://clang.llvm.org/docs/AddressSanitizer.html"
    kind: docs
  - title: "OWASP Testing Guide (logic/web bug classes)"
    url: "https://owasp.org/www-project-web-security-testing-guide/"
    kind: standard
---

# Vulnerability Classes — Recognition, Primitives & Exploitability

A crash or a suspicious code pattern is only useful once you know *which bug class* it is: the class tells you the exploit primitive (what the attacker gains), the exploitability, and the fix. This is a reference skill — use it to classify a finding from `godmode-fuzzing`/`godmode-vuln-research`, decide whether an ASAN report is exploitable, and map it to a CWE for reporting.

> **Authorization:** Use this to analyze findings in authorized scope only. Exploit-primitive discussion is for triage and reporting, not for building weaponized exploits against systems you don't own. See `godmode-rules-of-engagement`.

## Quick Workflow

1. **Read the crash signature.** ASAN/GDB tells you the operation (read vs write), the location (heap/stack/global), and the access (OOB vs freed). That's 80% of the classification.
2. **Map to a class** using the tables below.
3. **Determine the primitive:** does the attacker control *what* is written, *where*, and *how much*? Write-what-where > OOB write > OOB read > info leak.
4. **Assess reachability & controllability** from an attacker input (see `godmode-vuln-research`).
5. **Rate exploitability** honestly (controlled write / freed-object reuse = likely; fixed OOB read of a few bytes = often info-leak only).
6. **Map to CWE and report** with the minimal safe PoC.

---

## Reading a Crash (the fast triage)

| ASAN report | Likely class | First question |
|---|---|---|
| `heap-buffer-overflow ... WRITE` | heap OOB write / overflow | is size or index attacker-controlled? → write primitive |
| `heap-buffer-overflow ... READ` | heap OOB read | does the read reach attacker-visible output? → info leak |
| `heap-use-after-free` | use-after-free | can attacker reallocate the freed chunk between free and use? |
| `double-free` / `invalid free` | double-free | leads to allocator metadata corruption |
| `stack-buffer-overflow` | stack overflow | saved return address / canary reachable? |
| `SEGV on unknown address` (near-null) | null deref (often from UAF/type confusion upstream) | what produced the bad pointer? |
| `SEGV` wild address | type confusion / uninit pointer / OOB | trace the pointer's origin |
| `use-of-uninitialized-value` (MSAN) | uninitialized memory | does it flow to a pointer/size/output? |

The *write vs read* and *controlled vs fixed* axes decide severity more than the class name.

---

## Memory-Safety Classes

### Stack buffer overflow — CWE-787 / CWE-121
- **Recognize (code):** fixed-size local array filled by `strcpy`/`memcpy`/`sprintf`/`gets`/a loop with no upper bound on attacker length.
- **Recognize (crash):** `stack-buffer-overflow WRITE`, corrupted saved RIP/canary abort.
- **Primitive:** overwrite saved return address → control flow (ROP), or local vars/canary. Mitigated by stack canaries, ASLR, NX — modern exploitation chains an info leak.
- **Example class:** countless `sprintf`-into-stack-buffer CVEs in network daemons and IoT firmware.

### Heap buffer overflow — CWE-787 / CWE-122
- **Recognize (code):** `malloc(n)` then write `> n`; size computed by arithmetic that can be wrong; mismatch between allocation size and copy length.
- **Primitive:** corrupt adjacent heap object (function pointer, length field, vtable) or allocator metadata → often write-what-where via heap grooming.
- **Example class:** Heartbleed (CVE-2014-0160) is the OOB *read* cousin; write variants drive most browser/kernel heap exploits.

### Out-of-bounds read — CWE-125
- **Recognize (code):** index/length used without upper bound; read of `buf[i]` where `i` can exceed length; missing length check on parsed field.
- **Primitive:** information disclosure (leak heap/stack addresses to defeat ASLR, or secrets like keys). Often the *leak* half of a two-bug chain.
- **Example:** Heartbleed — a trusted length field leaked up to 64 KB of server memory (CVE-2014-0160).

### Use-after-free — CWE-416
- **Recognize (code):** pointer used after `free()`; object freed on one path but a dangling reference remains; refcount bug; iterator invalidation; callback frees an object still on the stack.
- **Recognize (crash):** `heap-use-after-free`, non-deterministic SEGV, works-then-crashes.
- **Primitive:** reallocate the freed chunk with attacker data (heap grooming) → control the object's fields/vtable → often full control. Dominant class in browsers/kernels.
- **Example class:** innumerable browser DOM/JS-engine UAFs; mitigations include MarkUS/MTE, delayed free, pointer auth.

### Double-free — CWE-415
- **Recognize (code):** two `free()` on one pointer (error paths, cleanup run twice); freeing a non-owning alias.
- **Primitive:** corrupt allocator freelist → arbitrary-write via subsequent allocations (classic glibc tcache/fastbin attacks).

### Type confusion — CWE-843
- **Recognize (code):** object cast to an incompatible type (C unions misused, C++ downcasts without RTTI check, JS engine assuming a value's type, polymorphic deserialization).
- **Recognize (crash):** wild-pointer SEGV where a field is interpreted as a pointer that isn't one.
- **Primitive:** interpret attacker data as a pointer/length → read/write primitive or control-flow hijack. Major browser/engine class.

### Uninitialized memory — CWE-457 / CWE-908
- **Recognize (code):** struct/stack buffer used before all fields set; `malloc` (not `calloc`) then partial init; error path returns a partially-built object.
- **Recognize (crash):** MSAN `use-of-uninitialized-value`; info leaks of stale stack/heap contents.
- **Primitive:** info leak (stale pointers/secrets) or control if an uninitialized pointer/length is used.

### Integer bugs — CWE-190 (overflow) / CWE-191 (underflow) / CWE-197 (truncation) / CWE-195 (signedness)
- **Recognize (code):** `malloc(a * b)` or `len - x` with attacker-controlled operands; `int` length cast to `size_t`; `short`/`int` holding a size; subtraction that can go negative → huge unsigned.
- **Primitive:** usually a *precursor* — a wrong size feeds an undersized allocation then overflow, or a negative length becomes a giant copy. Always ask "what does this integer size/index later?"
- **Example class:** Expat integer-overflow CVE cluster (CVE-2022-22822…22827) — size arithmetic overflow in XML parsing.

### Off-by-one — CWE-193
- **Recognize (code):** `<=` where `<` was meant; `len+1`/`len-1` confusion; forgetting the NUL terminator's byte.
- **Primitive:** single-byte overflow — surprisingly often exploitable (null-byte poisoning of heap metadata / adjacent length byte).

### Format string — CWE-134
- **Recognize (code):** `printf(user_input)` / `syslog(prio, user_input)` — user data as the *format* argument.
- **Primitive:** `%x`/`%s` info leak and `%n` arbitrary write. Rare in modern code (compilers warn) but still appears in logging wrappers.

---

## Logic & Application Classes

### TOCTOU / race conditions — CWE-367 / CWE-362
- **Recognize (code):** check then use on a resource that can change in between (`access()` then `open()`; verify-then-use a file/symlink; double-fetch of a user-space pointer in a syscall).
- **Primitive:** win the race to swap the resource (symlink swap for privesc, double-fetch for kernel memory corruption). See `godmode-fuzzing` for race-aware harnessing.

### Path traversal — CWE-22
- **Recognize (code):** user input concatenated into a filesystem path without canonicalization; `../` not stripped after decoding; archive extraction trusting entry names (Zip Slip).
- **Primitive:** read/write arbitrary files → secret disclosure, config/webshell write.

### OS command injection — CWE-78
- **Recognize (code):** user input in `system`/`popen`/`exec` with a shell; unescaped args in a command string.
- **Primitive:** code execution. (Web/app-layer detail in `godmode-rce` where present.)

### SQL injection — CWE-89
- **Recognize (code):** string-concatenated queries. Full methodology in `godmode-sqli`.

### Insecure deserialization — CWE-502
- **Recognize (code):** `pickle.loads`, Java `ObjectInputStream`, PHP `unserialize`, Ruby `Marshal.load`, YAML `load` on untrusted data.
- **Primitive:** gadget-chain RCE. (ML-specific pickle risk in `godmode-ml-security`.)

### Authentication/authorization bypass — CWE-287 / CWE-862 / CWE-639
- **Recognize (code):** missing authz check on an endpoint; IDOR (object id from user, no ownership check); trusting client-side role; comparison flaws (type juggling, timing).
- **Primitive:** access other users' data/actions. Highest-value logic class in web/API.

### SSRF — CWE-918
- **Recognize (code):** server fetches a user-supplied URL without allowlisting. See `godmode-ssrf`.

---

## From Class to Exploitability

Rate honestly — this is what a report's severity rests on:

| Primitive | Typical ceiling |
|---|---|
| Controlled write-what-where | code execution (critical) |
| OOB write, limited offset | code execution with grooming (high) |
| UAF with reallocation control | code execution (high/critical) |
| OOB read reaching output | info leak / ASLR defeat (medium–high; chains to RCE) |
| Fixed OOB read, not exposed | often DoS only (low–medium) |
| Integer overflow with no downstream unsafe use | not a vuln by itself |
| TOCTOU with winnable window | privesc/corruption (high) |

Exploitability also depends on mitigations in play: ASLR, NX/DEP, stack canaries, CFI/CFG, PAC/MTE (ARM), heap hardening (tcache checks), and sandboxing. Note which are present when rating.

---

## Current Techniques & Recent CVEs

| Date | Theme | Applies to | Notes / Source |
|---|---|---|---|
| ongoing | **UAF remains the dominant exploited class** in browsers/kernels | C/C++ attack surfaces | Project Zero case studies; drives MTE/PAC adoption |
| ongoing | **Integer→heap-overflow chains** from size arithmetic | parsers, codecs | e.g. Expat CVE-2022-22822… cluster |
| ongoing | **Type confusion in JIT/JS engines & deserializers** | browsers, language runtimes | high-value, frequently in-the-wild |
| ongoing | **Mitigation-aware triage** (MTE, PAC, CFI change exploitability) | ARMv8.5+, modern OSes | a bug's ceiling now depends heavily on target hardening |

Confirm any specific CVE and its affected versions against the vendor/NVD advisory before citing — never invent CVE numbers.

---

## Detection / Defender View

- **Compile-time:** enable `-Wall -Wextra -Wconversion`, `-fsanitize` in test builds, FORTIFY_SOURCE, and static analyzers (CodeQL/Semgrep) targeting these classes.
- **Runtime hardening that converts exploitation attempts into crashes/alerts:** ASLR, NX/DEP, stack canaries, CFI/CFG, PAC/MTE, heap hardening, and sandboxing — each raises the bar and generates telemetry on failed exploitation (unexpected aborts, canary failures, CFI violations).
- **Logs/telemetry:** repeated service crashes with memory-fault signatures under malformed input indicate probing/exploitation; symlink-swap patterns and double-fetch anomalies indicate TOCTOU attempts.

## Remediation

- **Prefer memory-safe languages/APIs** (Rust, bounds-checked containers) for new parsers; where C/C++ is required, use safe wrappers (`std::span`, checked arithmetic `__builtin_*_overflow`, `calloc`).
- **Validate before use:** bound every index and length, use unsigned/`size_t` consistently, null-check and nullify freed pointers, and initialize all memory.
- **Fix the class, not the instance** — variant-analyze (see `godmode-vuln-research`) and add a static-analysis rule + regression test.
- **Logic bugs:** canonicalize paths, parameterize queries, avoid native deserialization of untrusted data, enforce server-side authz on every object, and eliminate check-then-use races with atomic operations (`openat`/`O_NOFOLLOW`).

## Engagement Cheatsheet

```text
crash → read ASAN line (read/write? heap/stack? OOB/freed?)
      → map to class (tables above)
      → control test: do I control size / index / contents / freed-chunk reuse?
      → primitive: write-what-where > OOB write > UAF-reuse > OOB read/leak > DoS
      → account for mitigations (ASLR/NX/canary/CFI/PAC/MTE)
      → map CWE, write minimal safe PoC, report with remediation
```

## Pitfalls & OPSEC

- **A crash is not a vulnerability.** Many OOB reads are non-exploitable DoS; confirm attacker control and impact before rating.
- **Non-determinism = UAF/uninit/race**, not "flaky" — re-run under ASAN/MSAN/`rr` to pin it down.
- **Integer bugs rarely stand alone** — follow the tainted size/index to its unsafe use; the integer op alone may be harmless.
- **Mitigations change the verdict** — the same bug is "critical" on an old target and "DoS-only" on a hardened one; state the assumptions.
- **Don't over-claim.** Report the proven primitive and reachability; building a full weaponized chain is often out of scope and unnecessary for the finding.

## Key References

- MITRE CWE & CWE Top 25 — https://cwe.mitre.org/ (CWE-787/416/125/190/843/367 and others above)
- Google Project Zero blog — https://googleprojectzero.blogspot.com/
- Phrack — https://phrack.org/ ; Azeria Labs — https://azeria-labs.com/
- LLVM AddressSanitizer (crash signatures) — https://clang.llvm.org/docs/AddressSanitizer.html
- OWASP Web Security Testing Guide (logic/web classes) — https://owasp.org/www-project-web-security-testing-guide/
