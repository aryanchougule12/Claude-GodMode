---
name: godmode-fuzzing
description: "Coverage-guided fuzzing for authorized vulnerability research: build and tune harnesses for libFuzzer, AFL++ (fork/persistent mode, CMPLOG/RedQueen, LAF-INTEL, QEMU/Frida/Nyx modes), honggfuzz, and LibAFL; instrument with ASAN/UBSAN/MSAN/TSAN; write structure-aware grammars with libprotobuf-mutator, FuzzedDataProvider, and Rust arbitrary; build and minimize corpora, extract dictionaries, triage crashes, and integrate with OSS-Fuzz. Covers in-process vs out-of-process, snapshot (Nyx)/kernel (syzkaller)/differential/network fuzzing, LLM-assisted harness generation (OSS-Fuzz-Gen), and Atheris/cargo-fuzz/Jazzer for Python/Rust/Java. Load when fuzzing a parser, library, protocol, file format, or any attacker-reachable input to find memory-safety and logic bugs. Companion arsenal.md carries the full harness/command set."
version: "1.2.0"
last_verified: "2026-12-25"
category: fuzzing
surface: "Native/library/parser code under test"
severity: high
difficulty: advanced
triggers:
  - "fuzzing"
  - "coverage guided fuzzing"
  - "libfuzzer"
  - "afl++"
  - "aflplusplus"
  - "honggfuzz"
  - "fuzz harness"
  - "write a fuzzer"
  - "corpus minimization"
  - "structure aware fuzzing"
  - "oss-fuzz"
  - "sanitizer crash triage"
tags:
  - fuzzing
  - memory-safety
  - vuln-research
  - sanitizers
  - harness
mitre:
  - T1588.006
  - T1587.004
cwe:
  - CWE-787
  - CWE-416
  - CWE-125
  - CWE-190
tools:
  - afl++
  - libfuzzer
  - honggfuzz
  - libafl
  - nyx
  - syzkaller
  - clang
  - asan
  - oss-fuzz
  - oss-fuzz-gen
  - libprotobuf-mutator
  - cargo-fuzz
  - atheris
  - jazzer
prerequisites:
  - godmode-rules-of-engagement
related:
  - godmode-vuln-research
  - godmode-vuln-classes
authorization: required
sources:
  - title: "AFL++ — Fuzzing in depth"
    url: "https://aflplus.plus/docs/fuzzing_in_depth/"
    kind: docs
  - title: "AFL++ — Best practices"
    url: "https://aflplus.plus/docs/best_practices/"
    kind: docs
  - title: "AFL++ GitHub (CMPLOG, persistent mode, instrumentation)"
    url: "https://github.com/AFLplusplus/AFLplusplus"
    kind: tool
  - title: "LLVM libFuzzer documentation"
    url: "https://llvm.org/docs/LibFuzzer.html"
    kind: docs
  - title: "google/honggfuzz"
    url: "https://github.com/google/honggfuzz"
    kind: tool
  - title: "Google OSS-Fuzz documentation"
    url: "https://google.github.io/oss-fuzz/"
    kind: docs
  - title: "Clang AddressSanitizer"
    url: "https://clang.llvm.org/docs/AddressSanitizer.html"
    kind: docs
  - title: "google/fuzzing — structure-aware fuzzing with libprotobuf-mutator"
    url: "https://github.com/google/fuzzing/blob/master/docs/structure-aware-fuzzing.md"
    kind: research
  - title: "google/atheris — Python fuzzer"
    url: "https://github.com/google/atheris"
    kind: tool
  - title: "rust-fuzz/cargo-fuzz"
    url: "https://github.com/rust-fuzz/cargo-fuzz"
    kind: tool
  - title: "AFLplusplus/LibAFL — composable fuzzer framework"
    url: "https://github.com/AFLplusplus/LibAFL"
    kind: tool
  - title: "Nyx snapshot fuzzing (LibAFL book)"
    url: "https://aflplus.plus/libafl-book/advanced_features/nyx.html"
    kind: docs
  - title: "google/syzkaller — kernel fuzzer / syzbot"
    url: "https://github.com/google/syzkaller"
    kind: tool
  - title: "google/oss-fuzz-gen — LLM fuzz-target generation"
    url: "https://github.com/google/oss-fuzz-gen"
    date: "2024"
    kind: tool
  - title: "Google Security Blog — AI-powered fuzzing (LLM targets)"
    url: "https://security.googleblog.com/2023/08/ai-powered-fuzzing-breaking-bug-hunting.html"
    date: "2023-08"
    kind: research
  - title: "Project Zero — From Naptime to Big Sleep (AI found SQLite bug fuzzing missed)"
    url: "https://projectzero.google/2024/10/from-naptime-to-big-sleep.html"
    date: "2024-10"
    kind: research
  - title: "google/fuzztest — FuzzTest / Centipede in-process framework"
    url: "https://github.com/google/fuzztest"
    kind: tool
  - title: "honggfuzz cmdline.c (-P persistent, -z instrument)"
    url: "https://github.com/google/honggfuzz/blob/master/cmdline.c"
    kind: tool
  - title: "AFL++ afl-fuzz.c usage (-L MOpt, -P strategy, -p schedule)"
    url: "https://github.com/AFLplusplus/AFLplusplus/blob/stable/src/afl-fuzz.c"
    kind: tool
---

# Coverage-Guided Fuzzing — Harnesses, Sanitizers, Corpora

Fuzzing is the highest-ROI bug-finding technique for native code that parses untrusted input. A coverage-guided engine mutates inputs, keeps the ones that reach new code, and hammers the target millions of times a second while a sanitizer turns silent corruption into a hard, debuggable crash. The engagement value is almost entirely in **harness quality, instrumentation, and corpus** — a bad harness finds nothing; a good one finds the bug the vendor missed.

> **Authorization:** Fuzz only code you are authorized to test — your own targets, an in-scope engagement asset, or OSS you may research. Report crashes responsibly via the vendor's disclosure or an OSS-Fuzz-style process. Do not weaponize or publish exploitable PoCs outside coordinated disclosure. See `godmode-rules-of-engagement`.

## Quick Workflow

1. **Pick the input boundary.** Identify the smallest function that consumes attacker-controlled bytes (a `parse()`, `decode()`, `load()`), ideally with no I/O or global state.
2. **Write an in-process harness** (`LLVMFuzzerTestOneInput`) — it is the de-facto standard and runs under libFuzzer, AFL++, and honggfuzz alike.
3. **Build with coverage + sanitizers** (`-fsanitize=fuzzer,address,undefined`). Add MSAN in a *separate* build (it needs all deps instrumented).
4. **Seed a corpus** from real, valid inputs; **extract a dictionary** of magic bytes/tokens; minimize with `afl-cmin`/`-merge`.
5. **Run with the right modes** — AFL++ persistent + CMPLOG, parallel `-M`/`-S`, dictionaries, deterministic-off for speed.
6. **Watch coverage, not just crashes.** Stalled coverage = harness/corpus problem, not "no bugs."
7. **Triage** crashes: reproduce, minimize (`-minimize_crash`/`afl-tmin`), dedup by stack, classify exploitability, write up.

---

## Harness Design (the part that matters most)

The libFuzzer entry point is portable across all three engines:

```c
// harness.c — fuzz a hypothetical image parser
#include <stdint.h>
#include <stddef.h>
#include "parser.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 4) return 0;                 // skip inputs too small to be meaningful
    img_ctx *ctx = img_new();               // no persistent global state across calls
    img_parse(ctx, data, size);             // the function under test
    img_free(ctx);                          // free everything so ASAN/LSAN see leaks
    return 0;                               // non-zero is reserved; always return 0
}
```

Rules that decide whether you find bugs:

- **One logical operation per call.** Reset all state inside the function so each input is independent — otherwise coverage feedback is noise and crashes won't reproduce.
- **No slow I/O.** Never write temp files per iteration; fuzz the in-memory API. If the target only takes a path, use an in-memory fs or `FuzzedDataProvider` split.
- **Feed the whole input into decisions.** Use `FuzzedDataProvider` (C++/`fuzzed_data_provider.h`) or Rust's `arbitrary` to carve bytes into typed parameters so the fuzzer can steer flags, lengths, and enums:

```cpp
#include <fuzzer/FuzzedDataProvider.h>
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  FuzzedDataProvider fdp(data, size);
  int level  = fdp.ConsumeIntegralInRange<int>(0, 9);    // steer a config knob
  bool strict = fdp.ConsumeBool();
  std::string blob = fdp.ConsumeRemainingBytesAsString(); // rest is the payload
  decompress(blob, level, strict);
  return 0;
}
```

- **Add `LLVMFuzzerInitialize`** for one-time, expensive setup (loading a schema, `setenv`) so it doesn't run per iteration.
- **Make bugs loud.** Add `assert()`s on invariants the code assumes but doesn't check — a violated assert is a reported crash under the fuzzer.

---

## Building with Sanitizers

Sanitizers convert undefined behavior into crashes. Choose per bug class; never expect one build to catch everything.

```bash
# ASAN + UBSAN + libFuzzer (the default combo for heap/stack/global OOB, UAF, int UB)
clang -g -O1 -fsanitize=fuzzer,address,undefined \
      -fsanitize-address-use-after-scope \
      harness.c parser.c -o fuzz_parser

# MSAN (uninitialized reads) — needs EVERY dependency instrumented, so build separately
clang -g -O1 -fsanitize=fuzzer,memory -fsanitize-memory-track-origins \
      harness.c parser.c -o fuzz_parser_msan
```

| Sanitizer | Catches | Notes |
|---|---|---|
| **ASAN** | heap/stack/global OOB, use-after-free, use-after-return, double-free, leaks (LSAN) | ~2x slowdown; the workhorse. `ASAN_OPTIONS=detect_leaks=1:abort_on_error=1` |
| **UBSAN** | signed overflow, shift UB, misaligned access, bad casts, `nullptr` deref | cheap; combine with ASAN. Use `-fno-sanitize-recover=all` so UB aborts |
| **MSAN** | reads of uninitialized memory | must instrument all libs or you get false positives; separate build |
| **TSAN** | data races | for threaded targets; not combinable with ASAN |

ASAN is intentionally *not* a security boundary — it's a detector. Always pair it with `-fno-omit-frame-pointer -g` for readable stacks.

---

## AFL++ — Modes and Tuning

AFL++ is the mutation powerhouse. Build the target with its compilers so you get instrumentation:

```bash
# 1. compile target with AFL++ instrumentation (LTO mode = best coverage when LLVM>=11)
export CC=afl-clang-lto CXX=afl-clang-lto++
export AFL_LLVM_CMPLOG=1              # build a second binary with CMPLOG for RedQueen
afl-clang-lto -fsanitize=address harness.c parser.c -o target
AFL_LLVM_CMPLOG=1 afl-clang-lto harness.c parser.c -o target.cmplog

# 2. run: -c = CMPLOG binary (solves magic-byte/checksum comparisons automatically)
afl-fuzz -i corpus/ -o out/ -c target.cmplog -- ./target @@
```

Key mechanisms:

- **Persistent mode** gives a 2x–20x speedup by looping in-process instead of fork/exec per input. The libFuzzer harness above already is persistent under AFL++ — wrap manual harnesses with `__AFL_LOOP(10000)` and `__AFL_INIT()`. If stability drops below ~90% vs non-persistent, the target is leaking state between iterations — fix the reset or fuzz without persistent mode.
- **CMPLOG / RedQueen** (`-c`) logs comparison operands and feeds them back, so the fuzzer discovers magic numbers, length checks, and (weak) checksums without a dictionary. Turn this on for any format with headers/signatures.
- **LAF-INTEL** (`AFL_LLVM_LAF_ALL=1` at build time) splits multi-byte and string comparisons into nested branches so coverage can "climb" them.
- **Binary-only targets:** no source? Use `-Q` (QEMU mode) or `-O` (FRIDA mode) to fuzz closed-source binaries, or `AFL_FRIDA_PERSISTENT_ADDR` for persistent binary fuzzing.
- **Parallel fuzzing:** one main `-M main`, many secondaries `-S sec1 -S sec2`, each optionally with a different mutator/schedule (`-p explore|exploit|fast`). Different builds (ASAN vs non-ASAN, CMPLOG vs not) in the same `-o` dir cross-pollinate finds.
- **Power schedules & mutators:** `-p` picks the power schedule (`explore`, `fast`, `exploit`, `rare`, `mmopt`, ...); MOpt is `-L 0` on AFL++ 4.x and plain `-L` on AFL++ 5.x (a trailing number is ignored with a warning); `-P explore|exploit` fixes the mutation strategy; custom mutators via `AFL_CUSTOM_MUTATOR_LIBRARY` for protocol-aware mutation.

Health check: `afl-whatsup out/` and the TUI's **stability** and **map density**. Stalled `paths` + high `pending` = starved; stalled with nothing pending = harness/corpus ceiling.

---

## honggfuzz and libFuzzer runtime

```bash
# honggfuzz (hardware-feedback via Intel PT/BTS, or SanitizerCoverage); same harness
hfuzz-clang -fsanitize=address harness.c parser.c -o hf_target
honggfuzz -i corpus/ -P -- ./hf_target        # -P/--persistent (auto-detected for LLVMFuzzerTestOneInput builds); -z is compile-time instrumentation, already the default

# libFuzzer runtime directly (in-process, fastest for pure-source targets)
./fuzz_parser corpus/ -dict=fmt.dict -max_len=4096 -jobs=8 -workers=8
./fuzz_parser -merge=1 corpus_min/ corpus/     # corpus minimization
./fuzz_parser -minimize_crash=1 -runs=100000 crash-abcd  # shrink a repro
```

honggfuzz has no corpus-syncing like AFL++/libFuzzer, so when running it alongside other engines, restart it periodically or share the corpus dir manually.

---

## Corpus and Dictionaries

Coverage is bounded by inputs you give it. Invest here before buying more CPU.

```bash
# seed with real, diverse, VALID samples (many small files > one big file)
cp samples/*.png corpus/

# dictionary: tokens/magic the parser branches on → lets the fuzzer type keywords
#   keyword="PNG"
#   hdr="\x89PNG\r\n\x1a\n"
afl-fuzz -x png.dict -i corpus -o out -- ./target @@

# minimize the corpus to the smallest set preserving coverage (do this regularly)
afl-cmin -i corpus -o corpus_min -- ./target @@      # unique-coverage subset
afl-tmin -i crash-input -o crash-min -- ./target @@  # shrink a single input
```

Mine dictionaries from the source (string literals, `memcmp`/`strcmp` constants) or let CMPLOG/LAF-INTEL substitute for one. Keep seeds small — a 50-byte seed that hits the parser beats a 5 MB sample that spends the budget on memcpy.

---

## Structure-Aware Fuzzing

Random byte flips never produce a valid protobuf, PDF xref, or TLS record. For deeply structured input, fuzz the *structure*, not the bytes:

```cpp
// libprotobuf-mutator: mutate a protobuf message, then serialize to the real format
#include "src/libfuzzer/libfuzzer_macro.h"
#include "config.pb.h"
DEFINE_PROTO_FUZZER(const my::Config& cfg) {
  std::string serialized = SerializeToCustomFormat(cfg);   // your proto->format shim
  load_config(serialized.data(), serialized.size());
}
```

Options: **libprotobuf-mutator** (define grammar as a `.proto`), Rust's **`arbitrary`** derive for typed inputs, or a custom AFL++ mutator. Structure-aware fuzzing trades raw exec speed for reaching logic behind strict validators — the right call for anything with checksums, length prefixes, or nested framing you can't CMPLOG past.

---

## Language-Specific Engines

```bash
# Python — Atheris (libFuzzer-backed), finds exceptions + native-ext memory bugs
pip install atheris
# fuzz_json.py: atheris.Setup + TestOneInput that calls json.loads(data)
python fuzz_json.py -atheris_runs=1000000

# Rust — cargo-fuzz (libFuzzer under the hood; ASAN on nightly)
cargo install cargo-fuzz && cargo fuzz init
cargo fuzz run parse_target -- -max_len=2048

# Java/JVM — Jazzer (libFuzzer-based, catches RCE/deserialization/SSRF sinks)
jazzer --cp=app.jar --target_class=FuzzTarget
```

---

## OSS-Fuzz Integration

For in-scope OSS, OSS-Fuzz gives free continuous fuzzing, multi-sanitizer builds, and coordinated disclosure with a 90-day deadline.

```bash
# local reproduce of an OSS-Fuzz issue (and harness dev) via the helper
python infra/helper.py build_fuzzers --sanitizer address <project>
python infra/helper.py run_fuzzer <project> <fuzz_target>
python infra/helper.py reproduce <project> <fuzz_target> testcase
```

Add a project with a `project.yaml`, `Dockerfile`, and `build.sh` that compiles your harnesses with `$CFLAGS/$LIB_FUZZING_ENGINE`. ClusterFuzz handles corpus growth, minimization, dedup, and bisection automatically.

---

## Modern Fuzzing Frontiers

Beyond the classic in-process loop, these are the techniques that reach the bugs AFL++/libFuzzer alone miss. The exhaustive recipes (build flags, harness skeletons, run lines) are in [`arsenal.md`](arsenal.md) — the high-signal map is here.

### LibAFL — build your own fuzzer

LibAFL (Rust, by the AFL++ team) is not a fuzzer but a library of composable components — observers, feedbacks, mutators, stages, schedulers — so you assemble a fuzzer tuned to the target instead of bending a monolith. Reach for it when you need: a custom feedback (e.g. a domain-specific coverage metric), multi-machine scaling (`LlmpRestartingEventManager`), or an engine the stock tools don't ship (differential, grammar, concolic via SymCC). The `libafl_libfuzzer` crate is a drop-in that runs an existing `LLVMFuzzerTestOneInput` harness with LibAFL's engine — a zero-rewrite upgrade path.

### Snapshot fuzzing — Nyx / Nyx-Net

Nyx is hypervisor-based: a modified QEMU/KVM takes and **resets a full VM snapshot thousands of times per second**, so you fuzz stateful, hard-to-reset targets (hypervisors, bootloaders, kernels, services with heavy init) as if each input were a fresh boot. `libafl_nyx` is the LibAFL front-end (Linux only); targets are bundled into a VM image with the `packer`. Source-instrumented mode needs a modern kernel; binary-only Intel-PT mode needs a 6th-gen+ Intel CPU. **Nyx-Net** extends snapshots to network servers, selectively emulating traffic for up to ~300x throughput over naive network fuzzing — the right tool for protocol daemons that hold session state.

### Kernel fuzzing — syzkaller / syzbot

`syzkaller` is the de-facto coverage-guided kernel fuzzer: it generates sequences of syscalls from declarative `syscall descriptions` (`*.txt`), runs them in VMs under KCOV coverage + KASAN/KMSAN, and auto-reports+bisects. `syzbot` runs it continuously (13,500+ bugs since 2017). Modern additions worth knowing: **Rust kernel fuzzing** (`CONFIG_RUST=y`, 2025), **`syzbot ci`** which fuzzes incoming patch series *during review* (50+ series flagged by late 2025), **KFuzzTest** to target internal (non-syscall) kernel functions directly, and **SYZOS** for KVM/guest fuzzing. For a kernel engagement, write/extend syscall descriptions for the driver/subsystem in scope rather than fuzzing blind.

### LLM-assisted harness generation

The current research frontier (and a real productivity lever):

- **OSS-Fuzz-Gen** (Google, open source) uses an LLM to *write and iteratively repair* fuzz targets for C/C++/Java/Python projects, benchmarked on the OSS-Fuzz platform. It lifted `tinyxml2` from 38%→69% line coverage with no human edits and found 30+ new bugs unreachable by existing targets — including CVE-2024-9143, an OOB read/write in OpenSSL. Use it to bootstrap harnesses for an unfamiliar API, then hand-tune for state-reset and `FuzzedDataProvider` steering.
- **Big Sleep** (Project Zero + DeepMind, evolved from Project Naptime) is an LLM *agent* that reads code and reasons about bugs rather than mutating bytes. In Oct 2024 it found an exploitable stack buffer underflow in SQLite that **traditional fuzzing had missed**; in mid-2025 it found a SQLite bug (fixed in 3.50.2) reportedly before in-the-wild exploitation. Lesson for the operator: treat LLM-agent analysis and coverage fuzzing as complementary — agents probe deep conditional logic and "variant of a recent fix" hypotheses; fuzzers grind breadth.

> **Honest framing:** LLM harness generation is high-variance — it hallucinates APIs, writes stateful harnesses, and fixes only compile (not runtime) errors. Always read the generated harness against this skill's rules before trusting a coverage number.

### Differential & network/API fuzzing

- **Differential:** feed one input to two implementations (two JSON parsers, two TLS stacks, encoder vs decoder round-trip) and diff outputs/return codes. Finds logic and parsing-divergence bugs that have no memory-safety signature and no sanitizer to catch them. Harness asserts `impl_a(x) == impl_b(x)`.
- **Network/stateful:** for protocol servers use `AFLNet` (state-machine-aware, replays request sequences and tracks response codes as a state feedback), `Nyx-Net`, or a persistent harness that feeds the fuzzer-controlled buffer straight into the packet-handling function (skip the socket). Model the protocol state machine or you fuzz only the first handshake message.
- **API/library sequences:** when a single call is shallow, use `FuzzedDataProvider` to carve the input into a *sequence of typed API calls* (op-code + args), so the fuzzer explores call-ordering bugs (UAF via use-after-close, double-init). `FuzzTest`/`Centipede` and LibAFL support this natively.

---

## Command Arsenal

The curated builds/runs above cover the common path. The **full, copy-paste arsenal** — libFuzzer/AFL++/honggfuzz/LibAFL harness skeletons, every sanitizer build line, structure-aware (protobuf/arbitrary/grammar) templates, corpus/dictionary/minimization, Nyx snapshot packaging, syzkaller descriptions, AFLNet network fuzzing, OSS-Fuzz `build.sh`, and per-language (Atheris/cargo-fuzz/Jazzer) recipes, each annotated with when/why — is in [`arsenal.md`](arsenal.md) in this skill folder. Load it when you need the exhaustive set for a specific engine or target class.

```bash
# the 90% build+run: ASAN+UBSAN+fuzzer, a CMPLOG twin, seed+dict, AFL++ main + libFuzzer secondary
clang -g -O1 -fsanitize=fuzzer,address,undefined harness.c tgt.c -o t
AFL_LLVM_CMPLOG=1 afl-clang-lto harness.c tgt.c -o t.cmplog
afl-cmin -i raw -o corpus -- ./t @@
afl-fuzz -i corpus -o out -x fmt.dict -c t.cmplog -M main -- ./t @@   # CMPLOG main
./t corpus -dict=fmt.dict -jobs=8 -workers=8                          # libFuzzer secondary, same out/ cross-pollinates
afl-health out/            # v5.02c+ campaign health check (deeper than afl-whatsup)
```

---

## Getting Past Validators & Anti-Fuzzing

A stalled campaign is usually a *gate* the mutator can't pass, not an absence of bugs. Each barrier has a defeat, tied to the observable (coverage plateau at the checker):

| Barrier (where coverage stalls) | Defeat |
|---|---|
| Magic bytes / signature (`\x89PNG`) | `-dict` entry, CMPLOG/RedQueen (`-c`), or hardcode the header in the harness and fuzz the body |
| Length prefix / size field checks | CMPLOG + LAF-INTEL (`AFL_LLVM_LAF_ALL=1`); or compute the field in the harness from the remaining bytes |
| **Checksum / CRC / hash gate** | Patch the check to always-pass in the fuzz build (`#ifdef FUZZING`), or recompute the checksum in the harness post-mutation (libFuzzer `LLVMFuzzerCustomMutator`) |
| Nested framing / strict grammar | Structure-aware fuzzing (libprotobuf-mutator / `arbitrary` / grammar mutator) — don't fight it byte-wise |
| Compression/encryption wrapper | Fuzz the *inner* API after decompress/decrypt, or feed plaintext and compress in the harness |
| Anti-fuzzing (detects AFL env, inserts fake paths, slows under coverage) | Strip the detection in the fuzz build; diff coverage maps for suspicious fan-out; prefer binary-only QEMU/Nyx so the target can't see instrumentation env vars |

The rule: **move the gate out of the fuzzer's path** (harness-side) rather than hoping mutation guesses a CRC. Document any `#ifdef FUZZING` patch so the finding is reproducible against the real, unpatched binary.

---

## Current Techniques & Recent CVEs

| Date | Technique | Applies to | Notes / Source |
|---|---|---|---|
| 2024-10 | **OSS-Fuzz-Gen LLM-generated target** found OOB read/write (CVE-2024-9143) in OpenSSL — unreachable by existing targets | C/C++ libraries with APIs no human harnessed | Google OSS-Fuzz-Gen; 30+ new bugs reported |
| 2024-10 | **Big Sleep (LLM agent) found a SQLite stack buffer underflow that traditional fuzzing missed** | deep conditional logic past a fuzzing saturation point | Project Zero "From Naptime to Big Sleep" |
| 2025-06 | **Big Sleep found a SQLite bug (fixed in 3.50.2)** reportedly ahead of in-the-wild exploitation | LLM-agent variant-of-recent-fix hunting | Google / Project Zero 2025 |
| 2025 | **AFL++ v5.x** (AGPL since v5.00c) adds `afl-health` campaign health checker; v5.01c halts on UBSAN when `AFL_USE_UBSAN=1` | all AFL++ campaigns | AFL++ releases — recompile persistent targets for v5 |
| 2025 | **syzbot CI fuzzes patch series during review** (50+ flagged); Rust kernel fuzzing (`CONFIG_RUST=y`); KFuzzTest for internal funcs | Linux kernel | syzkaller/syzbot (LPC 2025) |
| ongoing | **CMPLOG/RedQueen + LAF-INTEL** defeat magic-byte/length/checksum gates without a dictionary | any binary format with headers | AFL++ docs; replaces most hand-written dictionaries |
| ongoing | **FRIDA/QEMU/Nyx persistent binary-only & snapshot fuzzing** (`AFL_FRIDA_PERSISTENT_ADDR`, `libafl_nyx`) | closed-source libs, firmware, hypervisors, stateful servers | AFL++/LibAFL/Nyx — fuzz without source or across heavy state; Nyx-Net ~300x for network |
| ongoing | **Differential fuzzing** — feed one input to two implementations, diff outputs | parsers, crypto, serializers | finds logic/parsing-divergence bugs sanitizers can't |
| ongoing | **Continuous OSS-Fuzz** finds thousands of CVEs/year in C/C++ OSS | upstream libraries | google.github.io/oss-fuzz — reproduce locally before reporting |

Verify any specific CVE and affected versions against the vendor/OSS-Fuzz issue before citing it — never invent an OSS-Fuzz issue ID or CVE number. (CVE-2024-9143 and the Big Sleep SQLite findings are cited from the linked Google/Project Zero advisories.)

---

## Detection / Defender View

Fuzzing is a *development/research* activity, but from a target-owner's view the defensive move is to **out-fuzz the attacker on your own code**:

- **Fuzz your own code first, continuously.** Integrate OSS-Fuzz (free for eligible OSS) or a CI fuzzing job so bugs are caught before attackers find them. Two complementary cadences:
  - *Per-PR smoke fuzzing* — run each `LLVMFuzzerTestOneInput` for a short budget (seconds–minutes) seeded from the committed corpus, so a regression that reintroduces a crash blocks the merge. ClusterFuzzLite does this for non-OSS-Fuzz repos.
  - *Continuous deep fuzzing* — long-running campaigns (OSS-Fuzz/ClusterFuzz, or self-hosted AFL++/LibAFL) with multi-sanitizer builds (ASAN, MSAN, UBSAN separately) and automatic corpus growth, minimization, dedup, and regression bisection.
- **Adopt LLM-assisted harnessing defensively** — run OSS-Fuzz-Gen against your own hard-to-harness APIs to close the coverage gaps an attacker's agent would target, and review generated harnesses for state-reset correctness.
- **Commit the corpus and every crash as a regression seed** so fixed bugs can never silently return and coverage is portable across CI runs.
- **Crash telemetry on production:** repeated SIGSEGV/SIGABRT with memory-fault signatures under malformed input indicates someone is fuzzing a live endpoint — rate-limit, alert on malformed-input/error-rate spikes, and capture a minimized repro from the WAF/app logs.
- **Harden the build:** ship with stack canaries (`-fstack-protector-strong`), FORTIFY_SOURCE=3, CFI/CFG, ASLR/PIE, RELRO, `-ftrivial-auto-var-init=zero` (kills uninit-memory leaks), and on ARMv8.5+ enable PAC/MTE — each converts a class of exploitation attempt into a crash + alert. Compile *fuzz* builds with sanitizers so your own testing surfaces the bug the attacker would.

## Remediation

- **Fix the root cause, not the crash:** validate lengths before use, use checked arithmetic (`__builtin_add_overflow`), bounds-check all indexing, and prefer memory-safe languages/wrappers for parsers.
- **Add the crashing input as a regression seed** so it can never return.
- **Adopt sanitizers in CI** (ASAN/UBSAN unit tests) and a continuous fuzzing job — the single most effective control against the bug classes fuzzing finds.
- **Reduce attack surface:** disable unused codecs/parsers, sandbox parsing (seccomp, separate process), and treat all external input as hostile.

## Engagement Cheatsheet

```bash
# 1. harness: LLVMFuzzerTestOneInput, stateless, FuzzedDataProvider for params
# 2. build (ASAN+UBSAN+fuzzer) and a CMPLOG twin
clang -g -O1 -fsanitize=fuzzer,address,undefined harness.c tgt.c -o t
AFL_LLVM_CMPLOG=1 afl-clang-lto harness.c tgt.c -o t.cmplog
# 3. seed + dict + minimize
afl-cmin -i raw -o corpus -- ./t @@ ; # build fmt.dict from magic/strings
# 4. run (AFL++ CMPLOG main + libFuzzer secondary cross-pollinating)
afl-fuzz -i corpus -o out -x fmt.dict -c t.cmplog -M main -- ./t @@
# 5. triage
./t -minimize_crash=1 -runs=100000 out/default/crashes/id*   # shrink
#    reproduce under gdb, dedup by top frames, classify, write up safely
```

## Pitfalls & OPSEC

- **No coverage growth ≠ no bugs.** Almost always a harness that reaches too little, a corpus with no valid seeds, or a validator the mutator can't pass — fix inputs/structure before adding CPU.
- **Non-reproducible crashes** usually mean persistent-mode state leakage, uninstrumented threads, or randomness/time in the target — make the harness deterministic (`srand(0)`, mock clocks).
- **MSAN false positives** come from uninstrumented dependencies — build *everything* with MSAN or skip it.
- **ASAN is not an exploit** — a detected OOB read may be unreachable or non-exploitable in a release build. Confirm reachability from an actual attacker input before claiming impact.
- **Resource footprint:** fuzzing is loud and heavy — never fuzz a shared production host; use isolated lab infra and disclose crashes responsibly.

## Key References

- CWE-787 (OOB write), CWE-416 (UAF), CWE-125 (OOB read), CWE-190 (integer overflow); ATT&CK T1588.006, T1587.004.
- Full harness/command set: [`arsenal.md`](arsenal.md) in this skill folder.
- AFL++ — Fuzzing in depth & Best practices — https://aflplus.plus/docs/
- LLVM libFuzzer — https://llvm.org/docs/LibFuzzer.html
- google/honggfuzz — https://github.com/google/honggfuzz
- Google OSS-Fuzz — https://google.github.io/oss-fuzz/ ; OSS-Fuzz-Gen (LLM targets) — https://github.com/google/oss-fuzz-gen
- Project Zero — From Naptime to Big Sleep (2024) — https://projectzero.google/2024/10/from-naptime-to-big-sleep.html
- Clang AddressSanitizer — https://clang.llvm.org/docs/AddressSanitizer.html
- Structure-aware fuzzing (google/fuzzing) — https://github.com/google/fuzzing/blob/master/docs/structure-aware-fuzzing.md
- Atheris — https://github.com/google/atheris ; cargo-fuzz — https://github.com/rust-fuzz/cargo-fuzz ; Jazzer — https://github.com/CodeIntelligenceTesting/jazzer
- LibAFL — https://github.com/AFLplusplus/LibAFL ; Nyx snapshot fuzzing — https://aflplus.plus/libafl-book/advanced_features/nyx.html
- syzkaller / syzbot (Linux kernel) — https://github.com/google/syzkaller ; FuzzTest/Centipede — https://github.com/google/fuzztest
- honggfuzz cmdline.c (-P persistent, -z instrument) — https://github.com/google/honggfuzz/blob/master/cmdline.c
- AFL++ afl-fuzz.c usage (-L MOpt, -P strategy, -p schedule) — https://github.com/AFLplusplus/AFLplusplus/blob/stable/src/afl-fuzz.c
