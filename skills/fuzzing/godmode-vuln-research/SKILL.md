---
name: godmode-vuln-research
description: "Manual vulnerability research and bug hunting for authorized security work: target selection, source-and-sink / taint analysis, attack-surface mapping and reduction, static analysis with CodeQL (incl. multi-repo variant analysis), Semgrep, weggli, and joern, variant analysis (find siblings of a known bug), n-day/1-day work via patch diffing with BinDiff/Diaphora/Ghidra and git patch analysis, LLM-assisted code audit (Big Sleep/Naptime-style agents), and responsible disclosure. Covers reading code for bug classes, writing custom queries to scale a single finding across a codebase, spotting insufficient patches, and prioritizing reachable, attacker-controlled sinks. Load when auditing source or binaries for 0-day/n-day, triaging a patch, or turning one bug into many via variant analysis. Companion arsenal.md carries the full query/diffing recipe set."
version: "1.2.0"
last_verified: "2026-12-25"
category: fuzzing
surface: "Source code and compiled binaries under review"
severity: high
difficulty: expert
triggers:
  - "vulnerability research"
  - "bug hunting"
  - "source code audit"
  - "variant analysis"
  - "codeql query"
  - "semgrep rule"
  - "weggli"
  - "patch diffing"
  - "n-day"
  - "bindiff"
  - "find similar bugs"
  - "taint analysis"
tags:
  - vuln-research
  - static-analysis
  - code-audit
  - variant-analysis
  - patch-diffing
mitre:
  - T1588.006
  - T1587.004
cwe:
  - CWE-20
  - CWE-787
  - CWE-416
  - CWE-78
tools:
  - codeql
  - semgrep
  - weggli
  - joern
  - ghidra
  - bindiff
  - diaphora
  - ripgrep
prerequisites:
  - godmode-rules-of-engagement
related:
  - godmode-fuzzing
  - godmode-vuln-classes
authorization: required
sources:
  - title: "CodeQL documentation (writing queries, variant analysis)"
    url: "https://codeql.github.com/docs/"
    kind: docs
  - title: "GitHub — Multi-repository variant analysis"
    url: "https://github.blog/security/vulnerability-research/multi-repository-variant-analysis-a-powerful-new-way-to-perform-security-research-across-github/"
    date: "2023-03"
    kind: research
  - title: "Semgrep — Finding More Zero Days Through Variant Analysis"
    url: "https://semgrep.dev/blog/2025/finding-more-zero-days-through-variant-analysis"
    date: "2025"
    kind: research
  - title: "weggli-rs/weggli — semantic C/C++ code search"
    url: "https://github.com/weggli-rs/weggli"
    kind: tool
  - title: "Semgrep documentation (taint mode, custom rules)"
    url: "https://semgrep.dev/docs/"
    kind: docs
  - title: "joernio/joern — code property graph query engine"
    url: "https://github.com/joernio/joern"
    kind: tool
  - title: "zynamics BinDiff"
    url: "https://github.com/google/bindiff"
    kind: tool
  - title: "Google Project Zero blog (methodology, n-day analysis)"
    url: "https://googleprojectzero.blogspot.com/"
    kind: research
  - title: "Trail of Bits — variant analysis methodology"
    url: "https://trailofbits.com/skills/variant-analysis/"
    kind: research
  - title: "Project Zero — From Naptime to Big Sleep (LLM-agent code audit)"
    url: "https://projectzero.google/2024/10/from-naptime-to-big-sleep.html"
    date: "2024-10"
    kind: research
  - title: "google/oss-fuzz-gen — LLM-assisted target generation (CVE-2024-9143)"
    url: "https://github.com/google/oss-fuzz-gen"
    date: "2024"
    kind: tool
  - title: "Diaphora — binary diffing for IDA"
    url: "https://github.com/joxeankoret/diaphora"
    kind: tool
  - title: "CISA/CERT — Coordinated Vulnerability Disclosure process"
    url: "https://www.cisa.gov/coordinated-vulnerability-disclosure-process"
    kind: standard
  - title: "CodeQL TaintedPath.ql (reference TaintTracking::Global path query, C/C++)"
    url: "https://github.com/github/codeql/blob/main/cpp/ql/src/Security/CWE/CWE-022/TaintedPath.ql"
    kind: tool
---

# Vulnerability Research — Manual Bug Hunting & Variant Analysis

Fuzzing finds crashes; manual research finds the bugs fuzzers can't reach — logic flaws, auth bypasses, reachable sinks behind validation, and the *siblings* of a bug someone already fixed. The craft is reading code (or decompiled binaries) with a bug-class hypothesis, mapping attacker-controlled data to dangerous sinks, and then **scaling one finding into many** with query-based variant analysis. N-day research inverts this: start from a patch, recover the bug, and find who hasn't patched (or who patched it wrong).

> **Authorization:** Audit only code/binaries you are licensed to analyze — your own, in-scope engagement assets, or OSS you may research. Disclose findings responsibly (vendor PSIRT, bug bounty, or coordinated disclosure). Do not publish working exploits for unpatched issues outside a disclosure process. See `godmode-rules-of-engagement`.

## Quick Workflow

1. **Map the attack surface.** Where does untrusted input enter? (network parsers, file formats, IPC, IOCTLs, env/args, deserialization, privileged APIs.) Rank by reachability and privilege.
2. **Pick a bug-class hypothesis** per surface (see `godmode-vuln-classes`) — e.g. "length field trusted before copy," "user-controlled path reaches `exec`."
3. **Reconnaissance grep** (ripgrep) for the dangerous sinks, then read the few interesting hits.
4. **Trace source→sink** (taint) by hand or with Semgrep taint mode / CodeQL dataflow.
5. **Confirm reachability & controllability** of the sink from an external input; note the guard conditions in the way.
6. **Variant-analyze:** turn the confirmed pattern into a query and run it across the whole codebase (and siblings).
7. **For n-day:** diff the patch, recover root cause, check for insufficient fixes and unpatched forks/versions.
8. **Prove & report** minimally and safely.

---

## Target Selection

Before reading a line, pick where your hours pay off. Rank candidate targets/components by:

- **Exposure × privilege.** Remote-unauth code in a default-on feature beats an admin-only parser. Map which code is *reachable* and *trusted*.
- **Input richness.** Hand-rolled parsers of complex formats (media, fonts, archives, ASN.1, protocols) over simple CRUD — more states, more edge cases.
- **Memory-unsafe surface.** C/C++, `unsafe` Rust, native extensions (JNI/CGo/N-API), old codecs. Memory-safe app logic shifts you toward logic/authz bugs instead.
- **Change velocity / recency.** Freshly added or recently refactored code is under-reviewed; `git log --since` and churn metrics point at it. New features ship bugs.
- **Audit history.** Code never fuzzed or never run through CodeQL is greenfield; code with a recent CVE almost certainly has siblings (→ variant analysis).
- **Diff-ability for n-day.** If patches ship as readable diffs or you can get pre/post binaries, the patch-to-exploit window is a target in itself.

```bash
git log --since="6 months ago" --numstat | awk 'NF==3{f[$3]+=$1+$2} END{for(x in f)print f[x],x}' | sort -rn | head  # churn hotspots
```

---

## Attack-Surface Mapping & Reduction

You cannot read everything. Spend budget where attacker data reaches privileged code.

- **Enumerate entry points:** network listeners, file/format parsers, `recv`/`read` paths, IPC/RPC/dbus endpoints, setuid binaries, kernel syscalls/IOCTLs, browser IPC, deserialization endpoints, template engines, and any `system`/`exec`/`eval` in the tree.
- **Rank by trust boundary crossed:** remote-unauth > remote-auth > local-cross-privilege > local-same-privilege. A UAF behind admin-only config matters far less than one in an unauth parser.
- **Build a call graph to the sink** (joern/CodeQL) so you know which entry points can actually reach a candidate bug — unreachable bugs are not findings.
- **Reduce surface in your head:** which features are compiled in? which codecs enabled by default? Default-reachable code is the real surface.

```bash
# fast recon: find the dangerous sinks, then read the handful that take variable input
rg -n --type c '\b(memcpy|memmove|strcpy|strcat|sprintf|alloca|system|exec[lv]p?)\s*\(' .
rg -n '\b(pickle\.loads|yaml\.load|Marshal\.load|ObjectInputStream|eval|Function)\(' .
rg -n '(unsafe|transmute|from_raw_parts|get_unchecked)' .   # Rust soundness holes
```

---

## Source-and-Sink (Taint) Analysis

A bug is reachable attacker data flowing to a dangerous operation with no adequate sanitizer in between.

- **Source:** where untrusted input originates (request body, file bytes, IOCTL buffer, env var).
- **Sink:** where it becomes dangerous (buffer copy, SQL/command string, index, allocation size, path).
- **Sanitizers/guards:** the checks that must be *absent, wrong, or bypassable* for the bug to exist.

Read for the gap: is the length validated *after* it's used? is the bound signed (negative → huge unsigned)? is the check on a different variable than the one used? does an early `return` skip cleanup (double-free/UAF)? Semgrep taint mode and CodeQL dataflow automate the trace once you've defined source/sink/sanitizer.

---

## Static Analysis Tooling

Start cheap and broad, finish deep and precise. A good ordering: **ripgrep → weggli/Semgrep (iterate fast) → CodeQL/joern (interprocedural dataflow).**

### weggli — semantic C/C++ grep

weggli pattern-matches on the AST, so queries look like C and ignore formatting. Ideal for structural patterns in large C/C++ trees.

```bash
# calls to memcpy where the size is an unchecked subtraction (classic underflow→huge copy)
weggli '{ memcpy(_, _, $n - _); }' ./src
# a malloc sized by a value that is also used as a loop bound later (int overflow candidates)
weggli '{ $p = malloc($n * _); }' ./src
# missing bounds check: array indexed by a variable with no preceding if-guard
weggli '{ _[$i] = _; }' ./src
```

### Semgrep — fast cross-language rules + taint mode

```yaml
# semgrep taint rule: user input reaching os.system (command injection)
rules:
  - id: taint-cmd-injection
    mode: taint
    pattern-sources:
      - pattern: flask.request.$ANY
    pattern-sinks:
      - pattern: os.system(...)
    pattern-sanitizers:
      - pattern: shlex.quote(...)
    message: user input reaches os.system without shlex.quote
    severity: ERROR
    languages: [python]
```

Run with `semgrep --config auto` for the community ruleset, then iterate your own rules against the real finding.

### CodeQL — interprocedural dataflow & variant analysis at scale

CodeQL models the codebase as a database you query in a declarative language. It is the strongest tool for precise, whole-program dataflow and for running one query across many repos (multi-repository variant analysis runs a query against up to 1,000 repos).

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

### joern — code property graphs for any language

joern combines AST+CFG+PDG into one queryable graph (Scala/CPGQL), good when you need control+data-flow together or have no CodeQL extractor for the language.

---

## Variant Analysis — one bug → many

The highest-leverage move in VR: when you find (or read about) a bug, assume the same mistake was made elsewhere. The method (per Semgrep's and GitHub's guidance): **root-cause the one bug, express the root cause as a query, run it across the codebase and its siblings, triage the hits.**

1. **Root-cause** the confirmed bug — the *exact* precondition (e.g. "`len` is `int`, copied into fixed buffer without upper bound").
2. **Generalize to a query** (weggli for structure, Semgrep/CodeQL for dataflow) that matches the precondition, not the specific line.
3. **Run broadly:** same file, same module, same codebase, then forks and similar projects (CodeQL MRVA for GitHub-wide).
4. **Triage:** separate true **variants** (same pattern elsewhere) from **insufficient patches** (the fix didn't address the root cause) — both are findings.

> Example methodology (Semgrep, 2025): start from a published advisory and its patch diff, derive the root cause, write a rule, and rediscover later variants — demonstrated on the Expat integer-overflow CVE cluster.

---

## N-Day Research & Patch Diffing

When a patch ships, the diff *is* the vulnerability disclosure. Recover it, then find who's exposed.

### Source-available (git) patch diffing

```bash
git log --oneline -p <fix_commit>        # read the fix; the removed/added guard IS the bug
git show <fix_commit> --stat             # scope of change points at the vulnerable function
# then: is the guard complete? are there sibling callers the patch missed? (variant analysis)
```

Read the patch as "what did they stop trusting?" An added bounds check reveals the overflow; a new `if (ptr)` reveals the null/UAF; a changed type (`int`→`size_t`) reveals the integer bug.

### Binary patch diffing (closed-source n-day)

When only patched/unpatched binaries exist, diff them to localize the fix:

```text
# workflow
1. acquire pre-patch and post-patch binaries (e.g. Patch Tuesday before/after)
2. BinDiff or Diaphora over Ghidra/IDA databases → match functions, highlight changed ones
3. focus on functions with added comparisons/bounds checks (the patch)
4. decompile both, diff logic, recover the vulnerable precondition
5. check reachability from an attacker-controlled entry point
```

- **Ghidra** (free) or IDA for disassembly/decompilation; **BinDiff** or **Diaphora** for function-level matching across the two builds.
- Prioritize changed functions reachable from untrusted input; ignore refactors and compiler churn (BinDiff similarity scores help).

### N-day → 1-day

Converting a public patch into a working understanding (and detecting unpatched fleets) within the patch-to-exploit window:

1. **Acquire** the patch (git diff, or pre/post binaries from a vendor update).
2. **Localize** the fix (changed guard/type/bounds check = the bug).
3. **Reconstruct** the vulnerable precondition and a trigger path from an attacker entry point.
4. **Check completeness** — did the fix cover all callers/variants? (very often not → fresh 0-day around the patch).
5. **Prove minimally and safely**; for defensive work, build a *detection* (version check, behavioural signature) for unpatched instances rather than a weaponized exploit.

---

## LLM-Assisted Vulnerability Research

LLM agents are now a real part of the VR toolkit, complementary to (not a replacement for) fuzzing and manual review:

- **Agentic code audit (Big Sleep / Project Naptime).** Project Zero + DeepMind's agent reads code, forms bug hypotheses, and uses tools (debugger, code browser) to confirm them. In Oct 2024 it found an exploitable SQLite stack buffer underflow that **traditional fuzzing had missed**, and in mid-2025 found a SQLite bug (fixed in 3.50.2) reportedly ahead of in-the-wild exploitation. The winning pattern: give the agent a *starting point* — a recently patched bug — and ask it to find **variants**, exactly the variant-analysis loop below but driven by reasoning over semantics instead of a syntactic query.
- **LLM-assisted harness generation (OSS-Fuzz-Gen).** Writes/repairs fuzz targets to reach code no human harnessed (found CVE-2024-9143 in OpenSSL) — pairs with `godmode-fuzzing`.
- **Query/rule drafting.** Use an LLM to draft a first CodeQL/Semgrep/weggli query from a described root cause, then *verify every hit by reading the code* — LLM-drafted queries are a starting point, not an oracle.

> **Discipline:** LLM output hallucinates sinks, misjudges reachability, and over-claims exploitability. Treat every agent/LLM finding as a *candidate* requiring the same source→sink + reachability proof as any other. Never feed proprietary/in-scope-only code to a third-party model without authorization.

---

## Technique Arsenal

The queries and workflows above cover the common path. The **full, copy-paste arsenal** — weggli structural patterns per bug class, Semgrep taint rules (multi-language), CodeQL dataflow + MRVA setup, joern CPG queries, ripgrep sink maps, git and binary patch-diffing workflows (BinDiff/Diaphora/Ghidra headless), and a responsible-disclosure template — is in [`arsenal.md`](arsenal.md) in this skill folder. Load it when you need the exhaustive recipe for a specific tool or bug class.

```bash
# the 90% loop: recon sinks → structural pass → dataflow → variant-analyze
rg -n '(memcpy|strcpy|system|exec|pickle\.loads|ObjectInputStream)\s*\(' .
weggli '{ memcpy(_, _, $n - _); }' ./src          # underflow→huge copy
semgrep --config auto .                            # then a taint rule for the real finding
#   CodeQL: build db → dataflow query → MRVA across forks/ecosystem
```

---

## Responsible Disclosure

VR findings only create value safely through coordinated disclosure. Default playbook:

- **Route to the right channel:** vendor PSIRT / `security.txt` / bug-bounty program (HackerOne/Bugcrowd), or a CNA/CERT (CISA CVD, CERT/CC) if the vendor is unresponsive or multiple vendors are affected.
- **Report content:** affected versions, root-cause class (→ `godmode-vuln-classes`), reachability/trigger conditions, a **minimal non-destructive PoC**, and remediation guidance. No live-target data.
- **Timeline:** agree a disclosure deadline (90 days is the Project Zero/industry norm; +14-day grace for an imminent fix). Keep PoCs private until a fix ships and users can reasonably patch.
- **Keep records:** dates, contacts, and a hash of the PoC — disputes over timelines are common.
- **Never** test a recovered n-day or a new finding against systems outside your written scope, and never publish a working exploit for an unpatched issue.

---

## Current Techniques & Recent CVEs

| Date | Technique | Applies to | Notes / Source |
|---|---|---|---|
| 2024-10 | **LLM-agent code audit (Big Sleep)** found a SQLite stack buffer underflow that fuzzing missed | deep logic past fuzzing saturation | Project Zero "From Naptime to Big Sleep" |
| 2024-10 | **LLM-generated fuzz target** (OSS-Fuzz-Gen) found OOB read/write CVE-2024-9143 in OpenSSL | un-harnessed library APIs | Google OSS-Fuzz-Gen |
| 2025 | **Big Sleep found a SQLite bug (fixed 3.50.2)** via "variant of a recent fix" hunting | agentic variant analysis | Google / Project Zero 2025 |
| 2023 | **Multi-repository variant analysis (CodeQL MRVA)** — run one query over up to 1,000 GitHub repos | OSS ecosystems, forks | GitHub Security Lab — scale a single bug org-wide |
| 2025 | **Advisory→rule variant analysis** — derive a Semgrep/weggli rule from a CVE patch, rediscover variants | C/C++ parsers, sibling code | Semgrep "Finding More Zero Days Through Variant Analysis" |
| ongoing | **Insufficient-patch hunting** — the fix doesn't address root cause; re-exploit around it | any patched CVE | Project Zero methodology — check every patch for completeness |
| ongoing | **Binary diffing Patch Tuesday** (BinDiff/Diaphora) to recover n-days within hours of release | Windows/closed-source | race the patch-to-exploit window; detect unpatched fleets |

Verify every CVE number and affected-version range against the vendor advisory before citing — never invent CVE IDs or commit hashes. (CVE-2024-9143 and the Big Sleep SQLite findings are cited from the linked Google/Project Zero advisories.)

---

## Detection / Defender View

- **For defenders, run the same tooling inward:** CodeQL/Semgrep in CI, treat new high-severity findings as release blockers, run MRVA (or OSS-Fuzz-Gen / an LLM-agent audit) on your *own* code, and do variant analysis on *your own* fixes before shipping so you don't leave siblings.
- **Close the patch gap:** attackers diff your patches within hours — minimize the window between patch release and fleet rollout, keep an SBOM so you know which forks/vendored copies carry a fixed bug, and assume n-day exploitation of anything slow to deploy. Backport fixes to all supported branches at once so a diff of one branch doesn't reveal an unpatched sibling.
- **Do not rely on obscuring fixes:** hiding a security fix inside refactors or stripped binaries does not stop binary diffing and slows downstream maintainers and auditors. Publish clear advisories and shorten the rollout window instead.
- **Telemetry:** VR itself is offline, but exploitation of a researched bug shows as the usual crash/anomaly signatures of its bug class (see `godmode-vuln-classes`). Monitor for probing of recently patched code paths and for scanners enumerating your version to find unpatched hosts.

## Remediation

- **Fix the root cause and all variants together.** A patch that fixes one caller but not its siblings invites immediate re-exploitation — run variant analysis on your own fix.
- **Add a regression test and a CodeQL/Semgrep rule** encoding the root cause so the pattern can't recur.
- **Reduce attack surface:** compile out unused features, sandbox parsers, and enforce least privilege so even a reachable bug has limited impact.
- **Ship patches fast and visibly** and backport to supported branches/forks, shortening the n-day window.

## Engagement Cheatsheet

```bash
# 1. map surface + recon sinks
rg -n '(memcpy|strcpy|system|exec|pickle.loads|ObjectInputStream)\(' .
# 2. structural pass (C/C++)
weggli '{ memcpy(_, _, $n - _); }' ./src
# 3. dataflow pass
semgrep --config auto .        # then write a taint rule for the real finding
#    CodeQL: build db, run dataflow query, use MRVA for ecosystem-wide variants
# 4. n-day
git show <fix_commit> -p       # or BinDiff pre/post binaries → changed funcs
# 5. variant-analyze the confirmed pattern across codebase + forks; triage; report
```

## Pitfalls & OPSEC

- **Reachability is everything.** A perfect bug in dead/unreachable code is not a finding — always prove an attacker-controlled path to the sink.
- **Static-analysis false positives** are the norm; tools rank candidates, humans confirm. Don't report a Semgrep hit without reading the code path.
- **Signedness and width** bugs hide in plain sight — a check on an `int` that's used as `size_t` is the classic miss; read the declarations, not just the comparison.
- **Patches can be decoys or incomplete** — always verify the fix actually closes the root cause before concluding an n-day is dead.
- **Disclosure discipline:** keep PoCs private, follow the program/vendor timeline, and never test a recovered n-day against systems outside scope.

## Key References

- CWE-20 (improper input validation), CWE-787/416/78; ATT&CK T1588.006, T1587.004.
- Full query/diffing/disclosure recipe set: [`arsenal.md`](arsenal.md) in this skill folder.
- CodeQL docs & variant analysis — https://codeql.github.com/docs/
- GitHub — Multi-repository variant analysis — https://github.blog/security/vulnerability-research/multi-repository-variant-analysis-a-powerful-new-way-to-perform-security-research-across-github/
- Semgrep — Finding More Zero Days Through Variant Analysis (2025) — https://semgrep.dev/blog/2025/finding-more-zero-days-through-variant-analysis
- weggli — https://github.com/weggli-rs/weggli ; joern — https://github.com/joernio/joern
- BinDiff — https://github.com/google/bindiff ; Diaphora — https://github.com/joxeankoret/diaphora ; Ghidra — https://ghidra-sre.org/
- Google Project Zero blog — https://googleprojectzero.blogspot.com/ ; From Naptime to Big Sleep (2024) — https://projectzero.google/2024/10/from-naptime-to-big-sleep.html
- OSS-Fuzz-Gen (LLM targets) — https://github.com/google/oss-fuzz-gen
- Trail of Bits — variant analysis — https://trailofbits.com/skills/variant-analysis/
- CISA — Coordinated Vulnerability Disclosure — https://www.cisa.gov/coordinated-vulnerability-disclosure-process
- CodeQL TaintedPath.ql (reference TaintTracking::Global path query, C/C++) — https://github.com/github/codeql/blob/main/cpp/ql/src/Security/CWE/CWE-022/TaintedPath.ql
