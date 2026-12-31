# Vulnerability-Research Query & Diffing Arsenal — `godmode-vuln-research`

Exhaustive, copy-paste recipe set for authorized source/binary audit, variant analysis, and n-day work. `SKILL.md` carries the methodology and the curated loop — this file is the long tail. Authorized/in-scope code only; disclose responsibly. Every tool hit is a *candidate* — confirm by reading the code path and proving reachability.

---

## 1. Recon — map the sinks (ripgrep)

```bash
# memory-unsafe C/C++ sinks
rg -n --type c '\b(memcpy|memmove|strcpy|strcat|stpcpy|sprintf|vsprintf|alloca|gets|scanf)\s*\(' .
rg -n --type c '\b(malloc|calloc|realloc|alloca)\s*\([^)]*[*+-]' .         # size arithmetic
rg -n --type c '\b(system|popen|exec[lv]e?p?|posix_spawn)\s*\(' .          # command exec
# language-level dangerous sinks
rg -n '\b(pickle\.loads|yaml\.load|Marshal\.load|ObjectInputStream|unserialize|eval|new Function)\s*\(' .
rg -n '(subprocess\.(call|run|Popen)|os\.(system|popen)).*shell\s*=\s*True' .
# Rust soundness holes
rg -n '\b(unsafe|transmute|from_raw_parts|get_unchecked|set_len|assume_init)\b' .
# entry points / trust boundaries
rg -n '\b(recv|recvfrom|read|ioctl|mmap|copy_from_user|ReadFile|WSARecv)\s*\(' .
rg -n '(def |@app\.route|@RequestMapping|http\.HandleFunc|addEventListener)' .
```

---

## 2. weggli — semantic C/C++ structural patterns (per bug class)

```bash
# OOB: memcpy where size is an unchecked subtraction (underflow → huge copy)
weggli '{ memcpy(_, _, $n - _); }' ./src
# integer→heap-overflow: malloc sized by a multiply
weggli '{ $p = malloc($a * $b); }' ./src
# alloc size ≠ copy length
weggli '{ $p = malloc($n); memcpy($p, _, $m); }' ./src
# use-after-free: free then use the same pointer
weggli '{ free($p); not: $p = _; _($p); }' ./src
# double-free
weggli '{ free($p); not: $p = _; free($p); }' ./src
# missing bounds check: array indexed by a variable with no preceding guard
weggli '{ _[$i] = _; }' ./src
# format string: user var as the format arg
weggli '{ printf($x); }' ./src
# signed length compared then used (signedness bug)
weggli '{ int $len; $len = _; memcpy(_, _, $len); }' ./src
# missing return-value check on malloc (null deref)
weggli '{ $p = malloc(_); not: if (_) _; $p->_; }' ./src
# unchecked copy into a fixed stack buffer
weggli '{ char $b[_]; strcpy($b, _); }' ./src
```
weggli matches the AST, so patterns look like C and ignore formatting. `-R` for regex on identifiers, `-X` to print matching functions. The maintained fork lives at `weggli-rs/weggli`.

---

## 3. Semgrep — cross-language rules + taint mode

```yaml
# command injection: Flask request → os.system, sanitized by shlex.quote
rules:
  - id: taint-cmd-injection
    mode: taint
    pattern-sources: [{ pattern: "flask.request.$ANY" }]
    pattern-sinks:   [{ pattern: "os.system(...)" }]
    pattern-sanitizers: [{ pattern: "shlex.quote(...)" }]
    message: user input reaches os.system without shlex.quote
    severity: ERROR
    languages: [python]
```
```yaml
# SSRF: user-controlled URL into requests.get with no allowlist
rules:
  - id: taint-ssrf
    mode: taint
    pattern-sources: [{ pattern: "request.$M(...)" }]
    pattern-sinks:   [{ pattern: "requests.get($URL, ...)" }]
    message: user-controlled URL fetched server-side (SSRF)
    severity: WARNING
    languages: [python]
```
```bash
semgrep --config auto .                 # community ruleset first
semgrep --config ./myrule.yaml .        # then your root-cause rule
semgrep --sarif --output out.sarif ...  # for CI / code scanning
```

---

## 4. CodeQL — interprocedural dataflow + MRVA

```bash
# build a database (compiled langs need the build command)
codeql database create db --language=cpp --command="make -j$(nproc)"
codeql database analyze db codeql/cpp-queries --format=sarifv2.1.0 --output=res.sarif
codeql query run myquery.ql -d db
```
```ql
/**
 * @name memcpy size derived from remote input
 * @kind path-problem
 * @problem.severity warning
 * @id cpp/custom/memcpy-remote-size
 */
import cpp
import semmle.code.cpp.security.FlowSources        // RemoteFlowSource (recv, read on sockets, ...)
import semmle.code.cpp.ir.dataflow.TaintTracking
import MemcpySizeFlow::PathGraph

module MemcpySizeConfig implements DataFlow::ConfigSig {
  predicate isSource(DataFlow::Node source) { source instanceof RemoteFlowSource }

  predicate isSink(DataFlow::Node sink) {
    exists(FunctionCall fc |
      fc.getTarget().hasGlobalOrStdName("memcpy") and
      sink.asExpr() = fc.getArgument(2)
    )
  }
}

module MemcpySizeFlow = TaintTracking::Global<MemcpySizeConfig>;

from MemcpySizeFlow::PathNode source, MemcpySizeFlow::PathNode sink
where MemcpySizeFlow::flowPath(source, sink)
select sink.getNode(), source, sink, "memcpy size depends on $@.", source.getNode(), "remote input"
```
Run it from a query pack whose `qlpack.yml` lists `dependencies: {codeql/cpp-all: "*"}` (`codeql pack install` once), then `codeql query run memcpy_size.ql -d db` or `codeql database analyze db memcpy_size.ql --format=sarifv2.1.0 -o res.sarif`. Add a barrier (`isBarrier`) for the project's own bounds-check helper to cut false positives.
- **MRVA (multi-repository variant analysis):** from the VS Code CodeQL extension, run one query across up to ~1,000 GitHub repos — the scaling move for ecosystem-wide variant hunting (forks, vendored copies).
- Use the standard query packs (`codeql/cpp-queries`, `codeql/java-queries`, ...) as a baseline, then write a precise query encoding your confirmed root cause.

---

## 5. joern — code property graphs (any language)

```scala
// joern (CPGQL): parameters reaching a memcpy size argument
importCode("/path/to/src")
cpg.call("memcpy").argument(3)
   .reachableBy(cpg.method.parameter)
   .l
// list all callers of a dangerous function
cpg.call("system").method.caller.name.l
```
joern fuses AST+CFG+PDG into one queryable graph — reach for it when you need control+data flow together or there's no CodeQL extractor for the language.

---

## 6. Source-available patch diffing (git)

```bash
git log --oneline -p <fix_commit>      # read the fix: removed/added guard IS the bug
git show <fix_commit> --stat           # scope → the vulnerable function
git log -S'suspicious_func' --oneline  # when was a guard added/removed
git diff <tag_vuln>..<tag_fixed> -- path/to/file.c
# then: is the guard complete? which sibling callers did the patch miss? (→ variant analysis)
```
Read the patch as "what did they stop trusting?" An added bounds check reveals the overflow; a new `if (ptr)` reveals the null/UAF; a type change (`int`→`size_t`) reveals the integer bug.

---

## 7. Binary patch diffing (closed-source n-day)

```text
workflow:
1. acquire pre-patch and post-patch binaries (e.g. Patch Tuesday before/after, or two firmware images)
2. load both into Ghidra/IDA; export databases
3. BinDiff or Diaphora → match functions, rank by similarity, highlight changed ones
4. focus on functions with ADDED comparisons/bounds/null checks reachable from untrusted input
5. decompile both, diff the logic, recover the vulnerable precondition
6. confirm reachability from an attacker-controlled entry point
```
```bash
# Ghidra headless to batch-import for diffing
analyzeHeadless /proj PatchDiff -import pre.bin  -postScript ExportFunctions.java
analyzeHeadless /proj PatchDiff -import post.bin -postScript ExportFunctions.java
# then BinDiff the two .BinExport files, or run Diaphora across the two IDBs
```
Ignore refactors and compiler churn (BinDiff similarity scores and call-graph matching help). Prioritize changed functions on an unauth path.

---

## 8. Variant analysis loop (one bug → many)

```text
1. ROOT-CAUSE the confirmed bug to its exact precondition
   e.g. "len is int, copied into fixed buffer with no upper-bound check"
2. GENERALIZE to a query (weggli for structure, Semgrep/CodeQL for dataflow)
   — match the precondition, not the specific line
3. RUN broadly: same file → module → codebase → forks → similar projects (CodeQL MRVA)
4. TRIAGE: separate true VARIANTS (same pattern elsewhere)
   from INSUFFICIENT PATCHES (fix didn't address root cause) — both are findings
```
Example (Semgrep, 2025): start from a published advisory + its patch diff, derive the root cause, write a rule, rediscover later variants — demonstrated on the Expat integer-overflow CVE cluster.

---

## 9. Responsible-disclosure report template

```markdown
# [Component vX.Y] <bug class> in <function> (<CWE-xxx>)
## Summary
One-paragraph: what, where, impact ceiling, who is affected (versions).
## Affected / Fixed
Affected: vA.B – vC.D (and forks/vendored copies X, Y).  Fixed-in: <if known>.
## Root cause
The code/precondition; link the exact source line/commit. Bug class → godmode-vuln-classes.
## Reachability / trigger
Entry point → path to sink; guard conditions; auth level required.
## Proof of concept (minimal, non-destructive)
Smallest input that demonstrates the primitive. No live-target data. (PoC hash: <sha256>)
## Impact
Proven primitive + realistic ceiling given mitigations in play.
## Suggested remediation
The specific fix + a variant-analysis note (check siblings) + a regression test/rule.
## Disclosure
Reported: <date> via <PSIRT/security.txt/bounty/CERT>. Proposed deadline: <date, ~90d>.
```
Keep PoCs private until a fix ships and users can patch. Record dates, contacts, and the PoC hash. Never test outside written scope; never publish a working exploit for an unpatched issue.
