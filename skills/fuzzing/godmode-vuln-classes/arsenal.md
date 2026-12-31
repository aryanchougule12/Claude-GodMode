# Vulnerability-Class Catalog — `godmode-vuln-classes`

Exhaustive per-class reference for authorized triage and code review. Each class: **signature** (code + crash), **where** it shows up, **how to find** it (grep/weggli/CodeQL/Semgrep + sanitizer/fuzzing), **CWE**, **primitive**, and a **dated real-world example**. `SKILL.md` carries the fast-triage tables and the mitigation cheat-sheet — this file is the full catalog. Classify honestly; a crash is not a vulnerability until attacker control + impact are proven.

Legend: PoC = minimal safe proof only; exploit-primitive text is for triage/reporting, not weaponization.

---

## A. Memory-safety classes

### A1. Stack buffer overflow — CWE-121 / CWE-787
- **Signature (code):** fixed local array filled by `strcpy`/`strcat`/`sprintf`/`gets`/scanf `%s`/unbounded loop on attacker length.
- **Signature (crash):** ASAN `stack-buffer-overflow WRITE`; `*** stack smashing detected ***` (canary); corrupted saved RIP.
- **Where:** CLI arg/env parsing, network daemons, IoT/firmware, format converters.
- **How to find:** `weggli '{ char $b[_]; strcpy($b,_); }'`; `rg -n '\b(gets|strcpy|strcat|sprintf)\s*\('`; fuzz with ASAN + `-fstack-protector`.
- **Primitive:** overwrite saved return address → ROP/ret2libc; or local vars/canary. Modern chains need an info leak (ASLR).
- **Example:** endless `sprintf`-to-stack CVEs in routers/VoIP; stack smashing classics.

### A2. Heap buffer overflow — CWE-122 / CWE-787
- **Signature (code):** `malloc(n)` then write `>n`; size from wrong arithmetic; alloc-size ≠ copy-len.
- **Signature (crash):** ASAN `heap-buffer-overflow WRITE`.
- **Where:** length-prefixed parsers, codecs, string/env handling.
- **How to find:** `weggli '{ $p=malloc($n); memcpy($p,_,$m); }'` (n≠m); CodeQL tainted-size→`memcpy` dataflow; fuzz+ASAN.
- **Primitive:** corrupt adjacent object (fn ptr, length, vtable) or allocator metadata → write-what-where via grooming.
- **Example:** Looney Tunables (CVE-2023-4911, 2023) — glibc `ld.so` GLIBC_TUNABLES overflow → local root.

### A3. Out-of-bounds read — CWE-125
- **Signature (code):** index/length used without upper bound; `buf[i]` where `i` can exceed length; trusted length field.
- **Signature (crash):** ASAN `heap/global/stack-buffer-overflow READ`.
- **Where:** parsers reading a declared length, image/font decoders, protocol fields.
- **How to find:** CodeQL "read with tainted index, no guard"; fuzz+ASAN; audit every length field for a bound check.
- **Primitive:** info disclosure — leak heap/stack addresses (defeat ASLR) or secrets. Usually the *leak* half of a 2-bug chain.
- **Example:** Heartbleed (CVE-2014-0160) — trusted length leaked up to 64 KB server memory.

### A4. Use-after-free — CWE-416
- **Signature (code):** pointer used after `free()`; dangling reference after free-on-one-path; refcount bug; iterator invalidation; callback frees an object still referenced.
- **Signature (crash):** ASAN `heap-use-after-free`; non-deterministic SEGV; works-then-crashes.
- **Where:** browsers (DOM/JS engines), kernels, any object graph with manual lifetime, event loops.
- **How to find:** `weggli '{ free($p); _($p); }'`; lifetime/ownership review; fuzz+ASAN; `rr` for non-det repro.
- **Primitive:** reallocate the freed chunk with attacker data (grooming) → control fields/vtable → often full control. Dominant exploited class.
- **Example:** innumerable browser/kernel UAFs; drives MTE/MarkUS/delayed-free adoption.

### A5. Double-free — CWE-415
- **Signature (code):** two `free()` on one pointer (error paths, cleanup twice); freeing a non-owning alias.
- **Signature (crash):** ASAN `attempting double-free` / `invalid free`.
- **Where:** error-handling/cleanup paths, shared-ownership code.
- **How to find:** `weggli '{ free($p); free($p); }'`; audit goto-error ladders; fuzz+ASAN.
- **Primitive:** corrupt allocator freelist → arbitrary write via later allocations (glibc tcache/fastbin dup).

### A6. Type confusion — CWE-843
- **Signature (code):** object cast to incompatible type — C union misuse, C++ downcast without RTTI, JS engine assuming a value type, polymorphic deserialization.
- **Signature (crash):** wild-pointer SEGV where a non-pointer field is dereferenced as a pointer.
- **Where:** JIT/JS engines, serializers/deserializers, plugin/COM interfaces, variant types.
- **How to find:** audit casts/`reinterpret_cast`/union reads; CodeQL for downcast-without-check; differential fuzzing of type handling.
- **Primitive:** interpret attacker data as pointer/length → read/write or control-flow hijack. Major browser class.

### A7. Uninitialized memory — CWE-457 / CWE-908
- **Signature (code):** struct/buffer used before all fields set; `malloc` (not `calloc`) + partial init; error path returns partial object.
- **Signature (crash):** MSAN `use-of-uninitialized-value`; leaks of stale stack/heap contents.
- **Where:** struct-returning APIs, serialization, IPC buffers copied to userspace.
- **How to find:** MSAN build (instrument all deps); CodeQL uninit-field; `-ftrivial-auto-var-init` diff.
- **Primitive:** info leak (stale pointers/secrets) or control if an uninitialized pointer/length is used.

### A8. Integer overflow/underflow/truncation/signedness — CWE-190 / 191 / 197 / 195
- **Signature (code):** `malloc(a*b)` / `len - x` with attacker operands; `int` length cast to `size_t`; `short`/`int` holding a size; subtraction going negative → huge unsigned.
- **Where:** allocation-size math, length validation, index computation.
- **How to find:** `weggli '{ $p=malloc($a*$b); }'`; `rg -n '\bint\b.*len'`; UBSAN (`-fsanitize=integer`); read declarations, not just comparisons.
- **Primitive:** precursor — wrong size → undersized alloc then overflow, or negative length → giant copy. Always ask "what does this integer later size/index?"
- **Example:** Expat integer-overflow cluster (CVE-2022-22822…22827) — XML size arithmetic.

### A9. Off-by-one — CWE-193
- **Signature (code):** `<=` where `<` meant; `len+1`/`len-1` confusion; forgetting the NUL byte.
- **How to find:** review loop bounds and terminator handling; fuzz boundary lengths.
- **Primitive:** single-byte overflow — often exploitable (null-byte poisoning of heap metadata / adjacent length byte).

### A10. Format string — CWE-134
- **Signature (code):** `printf(user)` / `syslog(prio, user)` / `fprintf(f, user)` — user data as the *format* argument.
- **How to find:** `rg -n 'printf\s*\([a-zA-Z_][a-zA-Z0-9_]*\s*\)'`; `-Wformat-security` warnings.
- **Primitive:** `%x`/`%s` info leak; `%n` arbitrary write. Rare in modern code (compilers warn) but lives in logging wrappers.

### A11. Null-pointer dereference — CWE-476
- **Signature (code):** unchecked return of `malloc`/`lookup`/`find`; result of a UAF/type-confusion upstream.
- **Signature (crash):** SEGV on near-null address.
- **Primitive:** usually DoS; occasionally a symptom of a deeper bug — trace the pointer's origin before dismissing.

---

## B. Concurrency classes

### B1. TOCTOU / check-then-use race — CWE-367 / CWE-362
- **Signature:** `access()` then `open()`; `realpath`/verify then use; double-fetch of a user pointer in a syscall.
- **Where:** setuid helpers, file utilities, container path resolution, kernel syscall arg copies.
- **How to find:** grep paired check+use on a path/handle; look for two reads of the same user pointer; `rr` chaos / race-aware fuzzing. Full workflow: `godmode-toctou`.
- **Primitive:** swap the resource mid-window — symlink swap (privesc), double-fetch (kernel corruption).

### B2. Signal-handler / async reentrancy — CWE-364 / CWE-362 / CWE-416
- **Signature:** handler (esp. `SIGALRM`/timeout) calls async-signal-unsafe functions (`malloc`/`free`/`syslog`/stdio) that can run mid-allocation.
- **How to find:** enumerate `signal`/`sigaction` handlers; audit each for non-reentrant calls (`free(`/`malloc(` reachable from handler).
- **Primitive:** reenter the allocator → heap corruption/UAF → potentially RCE.
- **Example:** regreSSHion (CVE-2024-6387, 2024) — OpenSSH SIGALRM handler → unauth RCE on glibc Linux.

### B3. Data race / missing lock — CWE-362
- **Signature:** shared state mutated from multiple threads without synchronization; benign-looking torn reads.
- **How to find:** TSAN build; audit lock discipline; stress tests.
- **Primitive:** inconsistent state → logic bypass, double-use, or memory corruption.

---

## C. Injection & input-handling classes

### C1. OS command injection — CWE-78
- **Signature:** user input in `system`/`popen`/`exec*` with a shell; unescaped args in a command string.
- **How to find:** `rg -n '(system|popen|exec[lv]p?)\s*\('` then taint; Semgrep taint rule source→sink.
- **Primitive:** code execution. (App-layer methodology in `godmode-rce`.)

### C2. SQL injection — CWE-89
- **Signature:** string-concatenated queries. Full methodology in `godmode-sqli`.
- **How to find:** grep string-built SQL; Semgrep taint (request→query).

### C3. Path traversal / Zip Slip — CWE-22
- **Signature:** user input concatenated into a filesystem path without canonicalization; `../` not stripped after decode; archive entry names trusted on extract.
- **How to find:** audit path joins and archive extractors; test `../`, encoded, absolute, and symlink entries.
- **Primitive:** read/write arbitrary files → secret disclosure, config/webshell write.

### C4. Insecure deserialization — CWE-502
- **Signature:** `pickle.loads`, Java `ObjectInputStream`, PHP `unserialize`, Ruby `Marshal.load`, `yaml.load` on untrusted data.
- **How to find:** `rg -n '(pickle\.loads|yaml\.load|ObjectInputStream|Marshal\.load|unserialize)\('`; look for gadget classes on the classpath.
- **Primitive:** gadget-chain RCE. (ML pickle risk in `godmode-ml-security`.)

### C5. SSRF — CWE-918
- **Signature:** server fetches a user-supplied URL without allowlisting. See `godmode-ssrf`.
- **Primitive:** reach internal services, cloud metadata (169.254.169.254), file:// reads.

### C6. XXE — CWE-611
- **Signature:** XML parser with external-entity resolution enabled on untrusted input.
- **How to find:** audit parser factory config (`setFeature` disabling DTDs); test `<!ENTITY>` payloads.
- **Primitive:** file read, SSRF, DoS (billion laughs).

---

## D. Logic & access-control classes

### D1. Auth/authz bypass & IDOR — CWE-287 / CWE-862 / CWE-639
- **Signature:** missing authz check on an endpoint; object id from user with no ownership check; trusting client-side role; comparison flaws (type juggling, timing).
- **How to find:** enumerate endpoints and map the authz check for each; diff "what the user can request" vs "what the server verifies."
- **Primitive:** access other users' data/actions — highest-value logic class in web/API.

### D2. Weak comparison / type juggling — CWE-697
- **Signature:** `==` loose comparison (PHP `0 == "abc"`), magic-hash collisions, timing-unsafe secret compare.
- **Primitive:** auth bypass; secret extraction via timing.

### D3. Business-logic / state-machine abuse
- **Signature:** steps skippable/reorderable; negative quantities/prices; race on balance checks (double-spend).
- **How to find:** model the intended state machine; test every transition out of order and concurrently.
- **Primitive:** financial/privilege abuse — no memory signature, no sanitizer; pure reasoning + `godmode-race-condition`.

---

## E. From class → exploitability (rate honestly)

| Primitive | Typical ceiling | Caveat |
|---|---|---|
| Controlled write-what-where | code execution (critical) | needs leak under ASLR; CFI/PAC may constrain targets |
| OOB write, limited offset | RCE with grooming (high) | heap hardening raises bar |
| UAF with reallocation control | RCE (high/critical) | MTE makes it probabilistic (1/16 tag) |
| OOB read reaching output | info leak / ASLR defeat (med–high) | chains to RCE |
| Fixed OOB read, not exposed | often DoS (low–med) | confirm no exposure first |
| Integer bug, no unsafe downstream use | not a vuln alone | follow the tainted size/index |
| TOCTOU/signal race, winnable window | privesc/corruption/RCE (high) | reliability depends on window size |
| IDOR / authz bypass | data/account compromise (high) | often trivially reliable |

Always state the mitigations in play (ASLR/NX/canary/RELRO/CFI/PAC/MTE/heap hardening/sandbox) — the same bug is "critical" on an old target and "DoS-only" on a hardened one.
