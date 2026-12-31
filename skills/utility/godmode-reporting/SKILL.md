---
name: godmode-reporting
description: "Professional pentest, red-team, and bug-bounty reporting: scoring findings with complete CVSS 4.0 vectors (and 3.1 where required), writing clear reproduction steps and evidence with good hygiene, structuring an executive summary and technical findings, narrating the attack chain, a bug bounty report layout (title formula, summary, steps, PoC, impact, VRT and CVSS, remediation) gated by godmode-bb-submission-gate, and actionable remediation plus retest and coordinated disclosure. Load when writing up a finding or a full report, building a finding template, or preparing a bug-bounty submission or disclosure. Do not use for picking a VRT node (use godmode-vrt-severity) or deciding whether a bug qualifies (use godmode-bb-submission-gate)."
version: "1.1.0"
last_verified: "2026-12-31"
category: utility
surface: "Findings, reports, and disclosure"
severity: info
difficulty: intermediate
triggers:
  - "write a report"
  - "pentest report"
  - "bug bounty report"
  - "cvss score"
  - "cvss 4.0"
  - "severity rating"
  - "finding template"
  - "remediation writeup"
  - "coordinated disclosure"
  - "bugcrowd report"
  - "hackerone report"
tags:
  - reporting
  - cvss
  - disclosure
  - remediation
  - methodology
owasp:
  - "WSTG-INFO"
tools:
  - cvss-calculator
  - markdown
prerequisites:
  - godmode-rules-of-engagement
related:
  - godmode-engagement-workflow
  - godmode-fast-checking
  - godmode-bb-submission-gate
  - godmode-vrt-severity
  - godmode-bb-program-intake
authorization: required
sources:
  - title: "FIRST — CVSS v4.0 Specification Document"
    url: "https://www.first.org/cvss/v4.0/specification-document"
    date: "2023-11"
    kind: standard
  - title: "FIRST — CVSS v3.1 Specification Document"
    url: "https://www.first.org/cvss/v3.1/specification-document"
    date: "2019-06"
    kind: standard
  - title: "FIRST — CVSS v4.0 online calculator"
    url: "https://www.first.org/cvss/calculator/4.0"
    kind: tool
  - title: "PTES — Reporting"
    url: "http://www.pentest-standard.org/index.php/Reporting"
    kind: standard
  - title: "OWASP Risk Rating Methodology"
    url: "https://owasp.org/www-community/OWASP_Risk_Rating_Methodology"
    kind: standard
  - title: "disclose.io — coordinated disclosure terms & safe harbor"
    url: "https://disclose.io/"
    kind: standard
  - title: "NIST SP 800-115 — Technical Guide to Information Security Testing"
    url: "https://csrc.nist.gov/pubs/sp/800/115/final"
    date: "2008-09"
    kind: standard
  - title: "FIRST CVSS v4.0 calculator source (cvss-v4-calculator)"
    url: "https://github.com/FIRSTdotorg/cvss-v4-calculator"
    kind: tool
  - title: "Bugcrowd Docs: Reporting a Bug"
    url: "https://docs.bugcrowd.com/researchers/reporting-managing-submissions/reporting-a-bug/"
    date: "2026-12-29"
    kind: docs
  - title: "Bugcrowd Docs changelog: CVSS v4.0 Support Added"
    url: "https://docs.bugcrowd.com/changelog/customers/cvss-v4/"
    date: "2026-04-29"
    kind: docs
  - title: "Bugcrowd VRT CHANGELOG (v1.19.1)"
    url: "https://github.com/bugcrowd/vulnerability-rating-taxonomy/blob/master/CHANGELOG.md"
    date: "2026-07-08"
    kind: docs
  - title: "HackerOne Code of Conduct (effective Dec 10, 2026)"
    url: "https://www.hackerone.com/node/457"
    date: "2026-12-10"
    kind: docs
  - title: "Intigriti Triage Standards (v1.3)"
    url: "https://kb.intigriti.com/en/articles/10335710-intigriti-triage-standards"
    date: "2026-01-28"
    kind: docs
---

# Reporting — Findings, Scoring, and Disclosure

The report is the product. A brilliant exploit that is written up unclearly, scored wrongly, or delivered without actionable remediation fails the client and (in bug bounty) your payout. This skill turns findings into a credible, reproducible, prioritized report: correct CVSS, clean evidence, a crisp executive summary, and remediation someone can actually implement — then retest and disclose.

> **Authorization:** Reports contain sensitive findings and sometimes real data. Handle per the engagement's data-handling terms: redact secrets/PII, encrypt the deliverable, and share only with authorized recipients. See `godmode-rules-of-engagement`.

## Quick Workflow

1. **Capture as you test** — request/response, commands+output, screenshots, timestamps — so the writeup isn't a reconstruction.
2. **Score each finding** with a complete CVSS 4.0 vector (and 3.1 if the client mandates it); sanity-check against business impact. Bug bounty: pass `godmode-bb-submission-gate` first, then take the VRT node and vector from `godmode-vrt-severity`.
3. **Write the finding**: title, severity, affected asset, description, reproduction, evidence, impact, remediation, references.
4. **Assemble the report**: executive summary (non-technical), methodology/scope, findings (by severity), attack-chain narrative, appendices.
5. **Deliver securely**, offer a readout, and schedule **retest** of fixes.
6. **Disclose** (bug bounty / CVD) following the program policy or a coordinated timeline.

---

## Severity Scoring with CVSS

### CVSS 4.0 (current — released Nov 2023)

CVSS 4.0 restructures the metrics into **Base (CVSS-B)**, **Threat (CVSS-BT)**, **Environmental (CVSS-BE)**, and **Supplemental** groups and adds finer-grained Base metrics. Key Base metrics:

```text
# Exploitability (Base)
AV  Attack Vector        : Network / Adjacent / Local / Physical
AC  Attack Complexity    : Low / High
AT  Attack Requirements  : None / Present      <-- new in 4.0
PR  Privileges Required  : None / Low / High
UI  User Interaction     : None / Passive / Active   <-- expanded in 4.0

# Impact is split into Vulnerable System (VC/VI/VA) and Subsequent System (SC/SI/SA)
VC/VI/VA : Conf/Integ/Avail impact to the vulnerable system
SC/SI/SA : Conf/Integ/Avail impact to subsequent (downstream) systems  <-- replaces 3.1 Scope
```

- The old 3.1 **Scope** metric is gone; 4.0 models blast radius via **Vulnerable vs Subsequent system** impact.
- Use **Threat** metrics (e.g., Exploit Maturity) and **Environmental** metrics to tailor the score to the client's real context — a nominal "high" may be lower in their environment, or higher.
- Produce the **full vector string** and the computed score; never report a number without the vector. All 11 base metrics are mandatory and ordered: `CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N` scores 9.3 (Critical) with FIRST's calculator code. A vector without `SC/SI/SA`, or with 3.1's `S:`, is invalid.
- Name the score by the groups used: **CVSS-B** (base only), CVSS-BT, CVSS-BE, CVSS-BTE. Optional metrics follow the base in fixed order (`E`, then `CR IR AR MAV ... MSA`, then `S AU R V RE U`).
- Worked bug bounty vectors and VRT mappings live in `godmode-vrt-severity`.

### CVSS 3.1 (still widely required)

Many clients, NVD entries, and tooling still use 3.1. If the client mandates it, score both and label each clearly. 3.1 Base = AV/AC/PR/UI/**S (Scope)**/C/I/A. Do not mix 4.0 and 3.1 metric names in one vector.

### Scoring discipline

- **Score the demonstrated impact**, not the theoretical worst case — but note realistic escalation in the narrative.
- **Chain-aware:** a low-severity finding that is a step in a critical chain should be reported at its own severity *and* called out in the attack-chain narrative (the chain's impact is the headline).
- **Business context overrides a raw number** in the executive summary: a "medium" CVSS on the crown-jewel system may be the top priority. Use CVSS for consistency, business risk for prioritization.
- For bug bounty, the **program's own rating/tiering** is what pays: on Bugcrowd that is the VRT Technical Severity (P1-P5); HackerOne and Intigriti mostly use CVSS plus their platform rules. Map with `godmode-vrt-severity`.

---

## Finding Template

```markdown
### [SEVERITY] <Concise, specific title — what + where>
- **Severity:** Critical (CVSS-B 9.3, CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N)
- **Affected:** <asset / endpoint / parameter / component + version>
- **CWE / OWASP:** CWE-89 · A03:2021 (A05:2025 Injection)
- **Status:** Open

**Summary.** <2-3 sentences: the flaw, how it's reached, and the impact, in plain terms.>

**Reproduction.**
1. <Exact, numbered steps from a clean state — a competent engineer can replay them.>
2. <Include the exact request / payload / command, and the expected observation.>

```http
POST /api/search HTTP/1.1
...
```

**Evidence.** <Screenshot / response excerpt / extracted canary value, with timestamp. Redact real secrets/PII.>

**Impact.** <What an attacker gains: data exposed, accounts, privilege, downstream systems. Tie to business risk.>

**Remediation.** <Concrete, prioritized fix with a secure-code/config example. Primary fix + defense-in-depth.>

**References.** <CWE/OWASP/vendor advisory/CVE links used.>
```

### Evidence hygiene

- **Reproducible from zero:** state preconditions (account/role, feature flag, data state). "It worked on my session" is not a repro.
- **Minimal sensitive exposure:** prove with a **planted canary** or schema, not a PII dump; redact tokens, keys, customer data in screenshots.
- **Timestamps + source IP** on evidence so the client can deconflict against their logs.
- **One finding per issue** — don't bundle unrelated bugs; split so each can be tracked and fixed independently.

---

## Report Structure

```text
1. Executive Summary     - non-technical: posture, top risks, business impact, trend
2. Scope & Methodology   - what was tested, when, from where, standards used, limits
3. Findings Summary      - table: ID | title | severity | CVSS | status
4. Technical Findings    - full template per finding, ordered by severity
5. Attack-Chain Narrative- how low/medium issues combined into real impact (story)
6. Remediation Roadmap   - prioritized, with effort/owner suggestions and quick wins
7. Retest Results        - (after fixes) what was verified closed
8. Appendices            - tool output, full request logs, out-of-scope notes
```

- **Executive summary first, written last.** One page, no jargon: are they okay, what are the top 3 risks, what's the trend vs last test.
- **Attack-chain narrative** is what distinguishes a senior report: show how recon → a medium IDOR → a low info-leak → chained to full account takeover. The chain's impact is the story leadership remembers.
- **Remediation roadmap** groups fixes by priority and calls out **quick wins** vs strategic changes.

---

## Current Techniques & Recent CVEs

Reporting standards and platform rules shift; keep this current on each refresh (no CVEs apply to this process skill).

| Date | Change / standard | Impact on reporting | Source |
|---|---|---|---|
| 2023-11 | **CVSS 4.0 released** (Base/Threat/Environmental/Supplemental; Scope replaced by Vulnerable/Subsequent impact; AT and expanded UI added) | Prefer 4.0; dual-score where client/NVD still need 3.1 | FIRST |
| ongoing | **NVD/vendor dual-scoring** — many ecosystems still publish 3.1 | Label each score's version; don't conflate vectors | FIRST / NVD |
| ongoing | **Safe-harbor / CVD norms** via disclose.io adopted broadly | Follow program policy; agree disclosure timeline | disclose.io |
| ongoing | **Bug-bounty programs use their own severity tiers** | Map CVSS to the program's payout table | program policy |
| 2026-01-28 | **Intigriti Triage Standards v1.3** | Severity from the PoC by default; chains scored on final impact; no hoarding over 48 hours | Intigriti KB |
| 2026-04-29 | **Bugcrowd adds CVSS 4.0** to its calculator (opt-in per program, alongside 3.1) | Provide a full 4.0 vector when the program enables it; VRT stays the Technical Severity field | Bugcrowd Docs |
| 2026-07-08 | **Bugcrowd VRT 1.19.1** (1.19 added AD nodes and rewrote SSRF variants) | Re-check node names in templates | VRT CHANGELOG |
| 2026-12-10 | **HackerOne Code of Conduct**: no fully autonomous hackbots, human validation of every finding, accurate severity at submission | Every AI-assisted report is human-verified before filing | HackerOne |

Always compute CVSS with the official FIRST calculator and cite the vector; never assert a CVE number/score from memory — verify against the vendor advisory or NVD.

---

## Bug Bounty Report

Run `godmode-bb-submission-gate` first. Do not write or score a bounty report for a finding that has not passed it (scope, eligibility, evidence, claim, duplicate and AI gates). Missing raw request/response, replay steps or own-account impact proof means the report is not ready. Scope and rules come from `godmode-bb-program-intake`; the VRT node and CVSS vector come from `godmode-vrt-severity`.

**Title formula:** `<Vulnerability class> in <component/endpoint> allows <attacker type> to <demonstrated impact>`. Example: `IDOR in GET /api/v2/invoices/{id} allows any logged-in user to read other customers' invoices`. Bugcrowd asks for the bug type, where it was found and its impact in the summary title.

```markdown
## Summary
<2-3 sentences: flaw, location, who can exploit it, demonstrated impact. No speculation.>

## Target and severity
- Target: <exact host / target group as listed in the brief>
- VRT: <Category > Subcategory > Variant> (baseline P<n>; Varies -> state the factors)
- CVSS: CVSS:4.0/AV:../AC:../AT:../PR:../UI:../VC:../VI:../VA:../SC:../SI:../SA:.. = <score> (or 3.1 if the program uses it)

## Steps to reproduce
Preconditions: attacker account A (<role>), victim account B (<role>), both owned by the reporter.
1. Log in as B, note object id <id> (canary value `bb-canary-...`).
2. Log in as A, send the request below.
3. Observe B's canary in the response.

## Proof of concept
<raw request and response, trimmed but not retyped; script or PoC page if needed; UTC timestamps>

## Impact
Observed: <what you actually showed>. Scope of exposure: <what the evidence supports, e.g. IDs are sequential>.
Not demonstrated: <optional, clearly labelled; never used for severity>.

## Remediation
<root-cause fix, e.g. enforce object ownership server-side on every read; one sentence of defence in depth>

## References
<CWE, vendor advisory, platform rule or research you relied on>
```

- One root cause, one report: list every affected endpoint that one fix covers in the same report.
- Write for a triager who knows less about the bug than you: no skipped steps, no unexplained jargon.
- Keep the report private; Bugcrowd reports cannot be edited after submission (recall to draft within 3 minutes), so proofread before sending.
- AI assistance is allowed on HackerOne and Bugcrowd, but you re-run every step and own every sentence. Never include hidden text or instructions aimed at triage tools.

## Coordinated Disclosure

- **Bug bounty:** follow the program policy exactly: scope, required evidence, severity tiering, disclosure policy, and whether PoC/exploit code is wanted. One clear finding with crisp repro beats a noisy dump.
- **Coordinated Vulnerability Disclosure (CVD):** report privately to the vendor, agree a remediation/disclosure timeline, and honor safe-harbor terms (disclose.io). Don't publicize before the agreed date.
- **No extortion, no leverage.** Reports are to fix, not to pressure. Keep PoCs non-destructive and don't retain client data.

## Engagement Cheatsheet

```text
[ ] Evidence captured live (req/resp, cmd+output, screenshot, timestamp, source IP)
[ ] Each finding: title, severity+CVSS vector, asset, repro-from-zero, impact, fix, refs
[ ] CVSS 4.0 computed via FIRST calculator; 3.1 added if client requires
[ ] Attack-chain narrative ties low/med findings into headline impact
[ ] Exec summary: 1 page, non-technical, top-3 risks + trend
[ ] Remediation roadmap: quick wins vs strategic, prioritized
[ ] Secrets/PII redacted; deliverable encrypted; sent to authorized recipients only
[ ] Retest scheduled; disclosure per policy/CVD timeline
[ ] Bug bounty: passed godmode-bb-submission-gate; VRT node + full CVSS vector from godmode-vrt-severity
```

## Pitfalls & OPSEC

- **A number without a vector is useless**: always publish the full CVSS vector string and the version (4.0 vs 3.1); a 4.0 vector needs all 11 base metrics including SC/SI/SA.
- **Theoretical impact inflation** erodes trust; score what you proved, narrate realistic escalation separately.
- **Un-reproducible findings get dropped** — preconditions and exact payloads are mandatory.
- **PII in screenshots** is a data-handling incident; redact before the report leaves your machine.
- **Bundled findings** can't be tracked or fixed cleanly — one issue per finding.
- **Prioritize by business risk, not raw CVSS**, in the executive summary — the crown-jewel "medium" may outrank a peripheral "high."

## Key References

- FIRST — CVSS v4.0 Specification — https://www.first.org/cvss/v4.0/specification-document · v3.1 — https://www.first.org/cvss/v3.1/specification-document · calculator — https://www.first.org/cvss/calculator/4.0
- PTES — Reporting — http://www.pentest-standard.org/index.php/Reporting
- OWASP Risk Rating Methodology — https://owasp.org/www-community/OWASP_Risk_Rating_Methodology
- disclose.io — coordinated disclosure & safe harbor — https://disclose.io/
- NIST SP 800-115 — https://csrc.nist.gov/pubs/sp/800/115/final
- FIRST CVSS v4.0 calculator source — https://github.com/FIRSTdotorg/cvss-v4-calculator
- Bugcrowd Reporting a Bug — https://docs.bugcrowd.com/researchers/reporting-managing-submissions/reporting-a-bug/
- Bugcrowd CVSS v4.0 support — https://docs.bugcrowd.com/changelog/customers/cvss-v4/
- Bugcrowd VRT CHANGELOG — https://github.com/bugcrowd/vulnerability-rating-taxonomy/blob/master/CHANGELOG.md
- HackerOne Code of Conduct — https://www.hackerone.com/node/457
- Intigriti Triage Standards v1.3 — https://kb.intigriti.com/en/articles/10335710-intigriti-triage-standards
- Related skills: `godmode-bb-submission-gate`, `godmode-vrt-severity`, `godmode-bb-program-intake`
