# Fuzzing Command & Harness Arsenal — `godmode-fuzzing`

Exhaustive, copy-paste harness skeletons and command set. Authorized/research use only; fuzz only code you may test and disclose crashes responsibly. `SKILL.md` carries the curated path and methodology — this file is the long tail. Pick by engine, language, and target class.

Legend: `tgt.c` = target source; `harness.c` = your entry point; `@@` = AFL++ input-file placeholder; replace paths/names.

---

## 1. Harness skeletons (the part that decides whether you find bugs)

### 1a. Portable C entry point (runs under libFuzzer, AFL++, honggfuzz)

```c
#include <stdint.h>
#include <stddef.h>
#include "parser.h"
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 4) return 0;          // skip inputs too small to matter
    ctx *c = ctx_new();              // fresh state EVERY call — no globals carried over
    parse(c, data, size);            // the function under test
    ctx_free(c);                     // free all so ASAN/LSAN see leaks
    return 0;                        // non-zero is reserved; always 0
}
// optional one-time setup (schema load, setenv) — runs once, not per input
int LLVMFuzzerInitialize(int *argc, char ***argv) { return 0; }
```

### 1b. FuzzedDataProvider — carve typed parameters so the fuzzer steers flags/lengths/enums

```cpp
#include <fuzzer/FuzzedDataProvider.h>
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  FuzzedDataProvider fdp(data, size);
  int  level  = fdp.ConsumeIntegralInRange<int>(0, 9);   // config knob
  bool strict = fdp.ConsumeBool();
  auto n      = fdp.ConsumeIntegralInRange<size_t>(0, 64);
  std::vector<uint8_t> key = fdp.ConsumeBytes<uint8_t>(n);
  std::string blob = fdp.ConsumeRemainingBytesAsString(); // rest is payload
  decompress(blob, level, strict, key);
  return 0;
}
```

### 1c. API-sequence harness — explore call-ordering bugs (UAF via use-after-close, double-init)

```cpp
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *d, size_t s) {
  FuzzedDataProvider fdp(d, s);
  Handle *h = nullptr;
  while (fdp.remaining_bytes() > 0) {
    switch (fdp.ConsumeIntegralInRange<int>(0, 4)) {
      case 0: h = api_open(); break;
      case 1: if (h) api_write(h, fdp.ConsumeBytes<uint8_t>(16)); break;
      case 2: if (h) api_read(h); break;
      case 3: if (h) { api_close(h); h = nullptr; } break;   // close
      case 4: if (h) api_write(h, {});  break;               // maybe use-after-close
    }
  }
  if (h) api_close(h);
  return 0;
}
```

### 1d. Differential harness — two implementations, diff behaviour (logic/parsing-divergence bugs)

```cpp
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *d, size_t s) {
  auto a = parse_impl_A(d, s);          // e.g. fast path / optimized
  auto b = parse_impl_B(d, s);          // e.g. reference / spec
  if (a.ok != b.ok || (a.ok && a.value != b.value))
      __builtin_trap();                 // divergence == the finding (no sanitizer needed)
  return 0;
}
```

### 1e. AFL++ manual persistent-mode harness (for non-libFuzzer targets)

```c
#include <unistd.h>
__AFL_FUZZ_INIT();
int main(void) {
    __AFL_INIT();                                  // defer forkserver until after heavy init
    unsigned char *buf = __AFL_FUZZ_TESTCASE_BUF;  // shared-memory input
    while (__AFL_LOOP(10000)) {                     // loop in-process: 2x–20x speedup
        int len = __AFL_FUZZ_TESTCASE_LEN;
        ctx *c = ctx_new(); parse(c, buf, len); ctx_free(c);  // reset state each iter
    }
    return 0;
}
```
If stability drops below ~90%, state is leaking between iterations — fix the reset or drop persistent mode.

---

## 2. Sanitizer build matrix

```bash
# ASAN + UBSAN + libFuzzer — heap/stack/global OOB, UAF, UAR, double-free, int UB (the default combo)
clang -g -O1 -fsanitize=fuzzer,address,undefined \
      -fsanitize-address-use-after-scope -fno-sanitize-recover=all \
      -fno-omit-frame-pointer harness.c tgt.c -o fuzz

# MSAN — uninitialized reads; needs EVERY dependency instrumented → separate build
clang -g -O1 -fsanitize=fuzzer,memory -fsanitize-memory-track-origins harness.c tgt.c -o fuzz_msan

# TSAN — data races in threaded targets; NOT combinable with ASAN
clang -g -O1 -fsanitize=fuzzer,thread harness.c tgt.c -o fuzz_tsan
```

| Sanitizer | Catches | Run-time env |
|---|---|---|
| ASAN (+LSAN) | heap/stack/global OOB, UAF, UAR, double-free, leaks | `ASAN_OPTIONS=detect_leaks=1:abort_on_error=1:detect_stack_use_after_return=1` |
| UBSAN | signed overflow, shift UB, misaligned, bad cast, null deref | `UBSAN_OPTIONS=print_stacktrace=1:halt_on_error=1` |
| MSAN | reads of uninitialized memory | needs all libs instrumented or false positives |
| TSAN | data races | threaded targets only |

---

## 3. AFL++ — compile + run

```bash
# instrument (LTO mode = best coverage, LLVM>=11). Build a CMPLOG twin for RedQueen.
export CC=afl-clang-lto CXX=afl-clang-lto++
afl-clang-lto -fsanitize=address harness.c tgt.c -o target
AFL_LLVM_CMPLOG=1   afl-clang-lto harness.c tgt.c -o target.cmplog
AFL_LLVM_LAF_ALL=1  afl-clang-lto harness.c tgt.c -o target.laf   # split multi-byte cmps

# single run with CMPLOG (solves magic/length/weak-checksum gates automatically)
afl-fuzz -i corpus/ -o out/ -c target.cmplog -x fmt.dict -- ./target @@

# parallel: 1 main + N secondaries, different schedules cross-pollinate in one out/ dir
afl-fuzz -i corpus -o out -M main        -c target.cmplog -- ./target @@
afl-fuzz -i corpus -o out -S sec1 -p explore               -- ./target @@
afl-fuzz -i corpus -o out -S sec2 -p exploit                -- ./target.laf @@
afl-fuzz -i corpus -o out -S sec3 -L 0                      -- ./target @@   # MOpt (AFL++ 4.x; on 5.x use plain -L)

# binary-only (no source)
afl-fuzz -Q -i corpus -o out -- ./closed_bin @@             # QEMU mode
afl-fuzz -O -i corpus -o out -- ./closed_bin @@             # FRIDA mode
AFL_FRIDA_PERSISTENT_ADDR=0x... afl-fuzz -O ...             # FRIDA persistent

# health & status
afl-whatsup out/          # classic overview
afl-health out/           # v5.02c+ deeper campaign analysis (stability, map density, tips)
```

Env worth knowing: `AFL_CUSTOM_MUTATOR_LIBRARY=mut.so` (protocol-aware mutation), `AFL_PRELOAD` (hook libc), `AFL_AUTORESUME=1`, `AFL_IMPORT_FIRST=1`.

---

## 4. libFuzzer & honggfuzz runtime

```bash
# libFuzzer in-process (fastest for pure-source targets)
./fuzz corpus/ -dict=fmt.dict -max_len=4096 -jobs=8 -workers=8 -rss_limit_mb=4096
./fuzz -merge=1 corpus_min/ corpus/            # corpus minimization
./fuzz -minimize_crash=1 -runs=100000 crash-id # shrink a repro
./fuzz -runs=0 corpus/                         # just measure coverage of a corpus
# custom mutator to fix checksums post-mutation:
#   size_t LLVMFuzzerCustomMutator(uint8_t*, size_t, size_t, unsigned seed)

# honggfuzz (hardware feedback via Intel PT/BTS, or SanitizerCoverage); same harness
hfuzz-clang -fsanitize=address harness.c tgt.c -o hf_target
honggfuzz -i corpus/ -P -- ./hf_target         # -P = persistent mode (auto-detected); -z = SanCov instrumentation (default)
honggfuzz --linux_perf_ipt_block -i corpus -- ./hf_target   # Intel PT block coverage
```

---

## 5. Corpus & dictionaries

```bash
cp samples/*.png corpus/                         # seed with REAL, diverse, VALID, small files
afl-cmin -i corpus -o corpus_min -- ./target @@  # smallest coverage-preserving subset
afl-tmin -i crash-input -o crash-min -- ./target @@   # shrink a single input
# dictionary (tokens/magic the parser branches on):
#   keyword="PNG"
#   hdr="\x89PNG\r\n\x1a\n"
afl-fuzz -x png.dict -i corpus -o out -- ./target @@
# mine a dictionary from the binary's string/cmp constants:
strings -n 4 tgt.o | sort -u > auto.dict
```
Keep seeds tiny: a 50-byte seed that hits the parser beats a 5 MB sample that burns the budget in `memcpy`. CMPLOG/LAF-INTEL can substitute for a hand dictionary.

---

## 6. Structure-aware fuzzing

```cpp
// libprotobuf-mutator: mutate a protobuf, serialize to the real format
#include "src/libfuzzer/libfuzzer_macro.h"
#include "config.pb.h"
DEFINE_PROTO_FUZZER(const my::Config& cfg) {
  std::string s = SerializeToCustomFormat(cfg);   // your proto->format shim
  load_config(s.data(), s.size());
}
```
```rust
// Rust: typed inputs via `arbitrary` derive (cargo-fuzz)
#[derive(arbitrary::Arbitrary, Debug)]
struct Input { level: u8, strict: bool, body: Vec<u8> }
fuzz_target!(|i: Input| { let _ = decompress(&i.body, i.level, i.strict); });
```
Options: libprotobuf-mutator (grammar as `.proto`), Rust `arbitrary`, Nautilus/Grammarinator (grammar fuzzers), or a custom AFL++ mutator. Trade raw exec speed for reaching logic behind strict validators (checksums, length prefixes, nested framing).

---

## 7. Snapshot fuzzing — Nyx / Nyx-Net (stateful & network targets)

```bash
# 1. build target + agent, package into a Nyx VM image
python3 nyx_packer.py ./target /tmp/nyx_target -spec_type bin   # bundle into VM image
python3 nyx_config_gen.py /tmp/nyx_target Kernel                # generate config
# 2. fuzz with the LibAFL front-end (Linux only)
#    cargo run --release -- -i corpus -o out --nyx-dir /tmp/nyx_target
# source-instrumented: modern kernel; binary-only Intel-PT: 6th-gen+ Intel CPU + special kernel
```
Nyx resets a full VM snapshot thousands of times/sec — fuzz hypervisors, bootloaders, services with heavy init. **Nyx-Net** selectively emulates network traffic (~300x over naive network fuzzing) for session-stateful protocol servers.

---

## 8. Kernel fuzzing — syzkaller

```txt
# syscall description (sys/linux/dev_foo.txt) — teach syzkaller the ioctl grammar
resource fd_foo[fd]
openat$foo(fd const[AT_FDCWD], path ptr[in, string["/dev/foo"]], flags flags[open_flags]) fd_foo
ioctl$FOO_SET(fd fd_foo, cmd const[FOO_SET], arg ptr[in, foo_req])
foo_req { len int32; buf ptr[in, array[int8]] }
```
```bash
# build + run syzkaller against a KASAN/KCOV kernel in a VM (config: enable_syscalls to focus surface)
syz-manager -config my.cfg
# modern: CONFIG_RUST=y (Rust drivers), KFuzzTest (internal funcs), syzbot-ci (patch-series review)
```
Write/extend descriptions for the in-scope driver/subsystem instead of fuzzing blind. syzbot auto-reports, bisects, and tracks fixes.

---

## 9. Network / protocol fuzzing — AFLNet

```bash
# state-machine-aware: replays request sequences, uses response codes as state feedback
afl-clang-fast -o server_afl server.c
aflnet-replay / afl-fuzz -d -i in -o out -N tcp://127.0.0.1/8554 \
  -P RTSP -D 10000 -q 3 -s 3 -E -K -R -- ./server_afl @@
# -P = protocol parser (RTSP/FTP/SMTP/DNS/...); -N = target netinfo; -K = kill server between runs
```
For library-level protocol fuzzing, prefer a persistent harness that feeds the fuzzer buffer straight into the packet-handling function (skip the socket) and models the state machine.

---

## 10. Language-specific engines

```bash
# Python — Atheris (libFuzzer-backed); catches exceptions + native-ext memory bugs
pip install atheris
# fuzz_json.py: atheris.Setup([...], TestOneInput); TestOneInput calls json.loads(data)
python fuzz_json.py -atheris_runs=1000000 corpus/

# Rust — cargo-fuzz (libFuzzer; ASAN on nightly)
cargo install cargo-fuzz && cargo fuzz init
cargo fuzz add parse_target
cargo fuzz run parse_target -- -max_len=2048 -jobs=8
cargo fuzz tmin parse_target crash-file        # minimize

# Java/JVM — Jazzer (libFuzzer-based); catches RCE/deserialization/SSRF/SQLi sinks + memory bugs in JNI
jazzer --cp=app.jar --target_class=FuzzTarget --instrumentation_includes=com.target.**
# FuzzTarget.fuzzerTestOneInput(FuzzedDataProvider data) { ... }

# Go — native: func FuzzParse(f *testing.F){ f.Fuzz(func(t *testing.T, b []byte){ Parse(b) }) }
go test -fuzz=FuzzParse -fuzztime=5m
```

---

## 11. OSS-Fuzz & LLM-assisted targets

```bash
# local reproduce / harness dev via the OSS-Fuzz helper
python infra/helper.py build_fuzzers --sanitizer address <project>
python infra/helper.py run_fuzzer <project> <fuzz_target>
python infra/helper.py reproduce <project> <fuzz_target> testcase
python infra/helper.py coverage <project>      # line-coverage report → find the gaps
```
```bash
# OSS-Fuzz-Gen: LLM writes + iteratively repairs targets, benchmarked on OSS-Fuzz
#   git clone https://github.com/google/oss-fuzz-gen && follow run_all_experiments.py
#   feed it the project + an API to harness; it compiles, fixes build errors, measures coverage.
# Review generated harnesses for: fabricated APIs, missing state reset, no FuzzedDataProvider steering.
```
A `project.yaml` + `Dockerfile` + `build.sh` compiling harnesses with `$CFLAGS/$LIB_FUZZING_ENGINE` onboards a project; ClusterFuzz/ClusterFuzzLite then run corpus growth, minimization, dedup, bisection. Use `infra/helper.py coverage` to find uncovered code an attacker (or their LLM agent) would target next.

---

## 12. Crash triage

```bash
# reproduce under the sanitizer, read the first ASAN/UBSAN line (op? heap/stack? OOB/freed?)
ASAN_OPTIONS=abort_on_error=1 ./fuzz crash-id
# minimize
./fuzz -minimize_crash=1 -runs=100000 crash-id        # libFuzzer
afl-tmin -i crash-id -o crash-min -- ./target @@      # AFL++
# dedup by top stack frames; record-replay non-deterministic bugs
rr record ./fuzz crash-id && rr replay                # time-travel debug UAF/race
# classify exploitability → hand to godmode-vuln-classes; report with a minimal safe PoC
```
Make the harness deterministic before triage (`srand(0)`, mock clocks, single-threaded) or crashes won't reproduce.
