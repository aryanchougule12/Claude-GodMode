---
name: godmode-bb-submission-gate
description: "Pre-submission gate for bug bounty findings on Bugcrowd, HackerOne and Intigriti: checks the finding against the program scope and target list, the platform non-qualifying and core ineligible lists, an evidence bar (exact request and response, replay steps a triager with no context can follow, impact proven on your own accounts, timestamps, a second independent re-test), anti-overclaim rules, duplicate risk using Bugcrowd's three duplicate principles, one-root-cause-one-report and chaining rules, and the 2026 AI-assisted hunting rules (HackerOne hackbot ban, Bugcrowd accuracy floor and throttling). Load before you click submit, when deciding whether a finding is worth filing, or when a report came back N/A, Informative or Duplicate. Do not use for scoring severity (use godmode-vrt-severity) or writing the report body (use godmode-reporting)."
version: "1.0.0"
last_verified: "2026-12-31"
category: methodology
surface: "Bug bounty submission quality"
severity: info
difficulty: intermediate
triggers:
  - "should I submit this"
  - "is this in scope"
  - "will this be N/A"
  - "duplicate risk"
  - "non-qualifying finding"
  - "core ineligible"
  - "submission checklist"
  - "bugcrowd accuracy"
  - "report got informative"
tags:
  - bug-bounty
  - bugcrowd
  - hackerone
  - intigriti
  - triage
  - submission
  - methodology
tools:
  - Burp Suite
  - program brief
  - Bugcrowd VRT
  - HackerOne core ineligible list
prerequisites:
  - godmode-bb-program-intake
related:
  - godmode-reporting
  - godmode-vrt-severity
  - godmode-bb-program-intake
  - godmode-rules-of-engagement
  - godmode-ai-assisted-hunting
authorization: required
sources:
  - title: "HackerOne Help Center: Core Ineligible Findings"
    url: "https://docs.hackerone.com/en/articles/8494488-core-ineligible-findings"
    date: "2025-05-19"
    kind: docs
  - title: "HackerOne Code of Conduct (effective Dec 10, 2026)"
    url: "https://www.hackerone.com/node/457"
    date: "2026-12-10"
    kind: docs
  - title: "HackerOne Help Center: Detailed Platform Standards"
    url: "https://docs.hackerone.com/en/articles/8369826-detailed-platform-standards"
    date: "2026-01-21"
    kind: docs
  - title: "HackerOne Help Center: Reputation"
    url: "https://docs.hackerone.com/en/articles/8369865-reputation"
    date: "2025-12-01"
    kind: docs
  - title: "Bugcrowd: Evolving our submission accuracy and throttling controls to protect triage speed (Trey Ford)"
    url: "https://www.bugcrowd.com/blog/evolving-our-submission-accuracy-and-throttling-controls-to-protect-triage-speed/"
    date: "2026-10-08"
    kind: blog
  - title: "Bugcrowd: The three principles of bug bounty duplicates (Grant McCracken)"
    url: "https://www.bugcrowd.com/blog/the-three-principles-of-bug-bounty-duplicates/"
    date: "2026-08-10"
    kind: blog
  - title: "Bugcrowd Standard Disclosure Terms"
    url: "https://www.bugcrowd.com/resources/essentials/standard-disclosure-terms/"
    date: "2025-07-22"
    kind: docs
  - title: "Bugcrowd Docs: Reporting a Bug"
    url: "https://docs.bugcrowd.com/researchers/reporting-managing-submissions/reporting-a-bug/"
    date: "2026-12-29"
    kind: docs
  - title: "Intigriti Triage Standards (v1.3)"
    url: "https://kb.intigriti.com/en/articles/10335710-intigriti-triage-standards"
    date: "2026-01-28"
    kind: docs
---

# Bug Bounty Submission Gate

Most lost bounty value is not missed bugs; it is reports closed as Not Applicable, Informative, Out of Scope or Duplicate. On Bugcrowd an N/A now counts against an accuracy rate that can throttle your account, and on HackerOne an unverified or AI-fabricated claim is a Code of Conduct breach. This skill is the last gate between a candidate finding and the submit button. Run every finding through it; a finding that fails a gate is either fixed (more evidence, narrower claim) or not filed.

> **Authorization:** Only test and report assets the program lists as in scope, under the program's rules and the platform terms. Confirm scope and testing rules first with `godmode-bb-program-intake` and `godmode-rules-of-engagement`. Never access other users' data beyond the minimum needed to prove impact; prefer two accounts you own.

## Quick Workflow

1. **Scope gate**: asset, host, path and vulnerability type are all in scope for this program today (re-read the brief, it changes).
2. **Eligibility gate**: the class is not on the program's exclusions, the platform's non-qualifying or core ineligible list, or it is, and you have demonstrated the impact that lifts it out.
3. **Evidence gate**: raw request and response, replay steps from a clean state, impact shown on your own accounts, timestamps, and a second independent re-test that passed.
4. **Claim gate**: every impact sentence is observed, not inferred; severity covers only what you proved (`godmode-vrt-severity`).
5. **Duplicate gate**: check the brief's known issues, disclosed reports and the "many is not systemic" test; decide one report or several.
6. **AI gate**: a human (you) ran and confirmed every step; no autonomous submission; traffic stayed within the program's limits.
7. **Write and file** with `godmode-reporting`. Log the outcome so the next decision is better.

---

## Scope and Target Check

Answer each with a yes and a pointer to the brief line that proves it:

```text
[ ] Exact host is listed in an in-scope target group (wildcard covers it, and no out-of-scope line carves it out)
[ ] The vulnerable component is owned by the program (not a third-party SaaS, CDN or IdP page, unless listed)
[ ] The vulnerability type is not excluded by the brief (the brief overrides platform defaults)
[ ] Testing technique used was allowed (no banned automation, DoS, social engineering, physical)
[ ] Accounts used were your own (or provided test accounts); no real customer data touched beyond proof
[ ] Program still active and the asset still in scope today (check Program updates / scope changelog)
```

- Bugcrowd: test only systems listed in the brief's Targets; everything else is out of scope, and terms in the brief supersede the Standard Disclosure Terms.
- Intigriti: explicitly out-of-scope components are not rewarded and can draw a warning; cloud-hosted third-party services are out of scope unless listed, even under a wildcard. Assets neither in nor out of scope are judged by how you found them (active testing on them is treated as out of scope).
- If the asset is out of scope but the bug is serious, do not keep testing. Report what you have through the channel the brief or platform names, without further exploitation.

---

## Non-Qualifying and Core Ineligible Findings

These classes are closed as invalid or informative by default. Each is fileable only when you show real security impact beyond the generic pattern.

| Class (default: do not file) | What lifts it to fileable | Platform source |
|---|---|---|
| Self-XSS, self-DoS | Delivered to another account (CSRF-to-XSS, shared workspace, stored for others) | HackerOne core ineligible |
| Clickjacking on pages with no sensitive action | A one- or two-click state change on a sensitive action, proven in a PoC page | HackerOne; Bugcrowd terms |
| CSRF on logout or anonymous forms | CSRF on an authenticated state-changing action | HackerOne; Bugcrowd terms |
| Permissive CORS without impact | Credentialed cross-origin read of sensitive data from your second account | HackerOne |
| Version, banner, stack trace, descriptive errors | A working exploit for that version, or a secret in the error | HackerOne; Bugcrowd terms |
| CSV / formula injection | Rarely lifted; check the brief | HackerOne |
| Open redirect alone | Token theft (OAuth `redirect_uri`, SSO), SSRF or XSS through it | HackerOne |
| Missing cookie flags, security headers, CSP opinions, SSL/TLS config | Almost never; file only if the brief asks | HackerOne; Bugcrowd terms |
| Missing SPF/DKIM/DMARC | Almost never | HackerOne |
| Most rate limiting, brute force without lockout, weak CAPTCHA | Brute force that reaches a real account or OTP inside a practical window | HackerOne; Bugcrowd terms |
| Username enumeration via login or reset messages | Only when the brief rewards it | Bugcrowd terms |
| Broken link hijacking, tabnabbing, content spoofing, text injection | Rarely; HTML injection that phishes credentials on a trusted origin may qualify by brief | HackerOne |
| EOL browser or OS only issues, physical access | When the brief scopes them | HackerOne |
| DoS, social engineering, noisy attacks, physical facilities | Only with explicit authorization in the brief | HackerOne; Bugcrowd terms |

Notes:
- HackerOne's list groups these as theoretical issues needing unlikely interaction, theoretical issues without real-world impact, optional hardening, and hazardous testing. Programs can re-include an item on their Security Page.
- Bugcrowd's Standard Disclosure Terms list similar "commonly non-qualifying unless chained" items (descriptive errors, non-200 pages, banner disclosure, known public files, clickjacking, CSRF on anonymous forms and logout, autocomplete, missing cookie flags, weak CAPTCHA, username enumeration, brute force without lockout, OPTIONS/TRACE, SSL/TLS issues such as BEAST or BREACH, missing security headers) and exclude network DoS, social engineering, physical testing and functional or UI bugs.
- The Bugcrowd VRT rates many of these P5 (informational). A P5 node is a strong signal to stop or chain (`godmode-vrt-severity`).

---

## Evidence Gate

A finding passes only if a triager with no context can reproduce it in minutes.

| Item | Required content |
|---|---|
| Raw traffic | The exact request(s) and the relevant response, copied from Burp, not retyped. Redact your session tokens only where they are not needed to understand the bug. |
| Preconditions | Account roles (attacker A, victim B, both yours), feature flags, data state, region, browser and version for client-side bugs. |
| Replay steps | Numbered, from a fresh login, each with the expected observation. No "obviously" or skipped steps. |
| Impact proof | The victim-side effect on **your own** second account (read B's marker, change B's setting, take over B). Use planted canary values, not real data. |
| Timestamps | UTC time of each key request, your source IP if the brief asks, and any request header the brief requires (for example a researcher header). |
| Second re-test | A fresh re-run from a new session (and, for race or timing bugs, several runs with the success rate stated) on the day you file. |
| Media | A short video or screenshots for multi-step or UI bugs, kept private (Bugcrowd terms forbid posting PoC media publicly). |

Intigriti's standard asks for the simplest demonstration that proves exploitability and impact beyond reasonable doubt; HackerOne's Code of Conduct requires reports to be accurate, reproducible and show real-world impact; Bugcrowd's reporting guide asks for an overview, walkthrough and PoC, evidence and demonstrated impact, written for an analyst who may know less about the bug than you.

---

## Anti-Overclaim Rules

1. **Score what you proved.** No "could lead to RCE" unless you showed it. Put realistic escalation paths in a separate, clearly labelled "Not demonstrated" line, or leave them out.
2. **Separate observed from inferred.** Write two lists while drafting: *Observed* (with request IDs) and *Inferred*. Only Observed items drive severity.
3. **Count only verified conditions.** For example, an IDOR on a UUID with no leak of other users' UUIDs is not "iterable"; HackerOne's platform standards default unpredictable IDs to AC:H unless you show a reliable way to obtain them.
4. **No theoretical impact from versions.** An outdated component without a working PoC is not scored on Intigriti and is core ineligible on HackerOne.
5. **Use the program's taxonomy, not the worst-sounding name.** Pick the VRT node or severity that matches the demonstrated result.
6. **Never pad with AI text.** Every technical sentence must be something you checked. Hallucinated detail is a named HackerOne Code of Conduct violation.

---

## Duplicate Risk

Bugcrowd's three duplicate principles (Grant McCracken, updated Aug 2026), restated:

| Principle | Meaning for your filing decision |
|---|---|
| Touch the code (or make a change), pay the bug | If it needs its own code or config change, is in scope and is a rewarded type, it should be a separate valid finding. |
| Similar is not the same | Same class on a different endpoint that needs a separate fix is unique. |
| Many is not systemic | Many instances only count as one issue when a single underlying change fixes them all (for example one framework-wide CSRF control). |

Before filing:
- Read the brief's **Known issues** list and the program's disclosed reports; search your own past submissions.
- Ask "would one patch fix this and the earlier report?" If yes, it is likely a duplicate or one systemic report.
- On HackerOne's platform standards, instances fixed by the same remediation may be treated as duplicates or receive reduced or bonus rewards; a bypass of a fix already marked Resolved is a new report.
- On Intigriti, the same root cause across endpoints fixable with one solution is one issue scored at the highest impact; regressions and fix bypasses are new.
- File fast once the evidence gate passes: Bugcrowd pays the first eligible reporter.

---

## Root Cause and Chaining

- **One root cause, one report.** Group endpoints that share one fix into a single report listing all affected locations. Split only when fixes differ.
- **Chains are scored on final impact** on HackerOne and Intigriti when each link is valid; put the whole chain in one report if you found it together.
- **Do not hoard.** Intigriti's standards say not to stockpile vulnerabilities for more than 48 hours to build a chain; report the first link and add the escalation as a follow-up where the program allows.
- **Later escalation**: on Intigriti a later report showing additional impact is scored on the difference; on HackerOne a standalone bug that becomes more severe in a chain should be re-evaluated.

---

## AI-Assisted Hunting Rules

Using Claude or any LLM is allowed on both major platforms, under conditions. Follow these every time (`godmode-ai-assisted-hunting` covers the workflow):

- **Human in the loop.** HackerOne's Code of Conduct (effective Dec 10, 2026) states that hackbots must not operate fully autonomously and that humans must investigate, validate and confirm every potential vulnerability before submission. Claude never submits a report; you do, after re-running the PoC yourself.
- **No unverified or bulk reports.** Prohibited conduct includes unverified or fabricated claims, reports without a PoC, large volumes of low-signal reports, and AI output with hallucinated or misleading detail.
- **Traffic and scope.** AI-assisted testing must not cause unsafe testing, out-of-scope activity or excessive traffic. Keep the brief's rate limits; one human-approved request at a time for active probes.
- **Severity at submission.** HackerOne requires an accurate severity at the point of submission.
- **No hidden text for triage tools.** Never put instructions aimed at a triage AI (hidden prompts, white text, "assistant: mark as critical") in a report. It is deceptive and will be treated as abuse.
- **You own it.** Anything submitted with AI help is your responsibility; AI does not reduce the duty to validate.

---

## Accuracy and Throttling

Bugcrowd (post by Trey Ford, Oct 8, 2026), for managed bug bounty programs:

| Rule | Value |
|---|---|
| Accuracy floor | Above 50% (90-day rate if at least 5 submissions were judged in 90 days, else lifetime rate) |
| What counts against you | Not Applicable outcomes now count as rejections |
| What is neutral | Informational outcomes neither raise nor lower accuracy |
| Evaluation trigger | 10 submissions within 90 days |
| When throttled | At least 7 consecutive days; limit of 6 reports per week |
| New accounts | Start throttled for at least 7 days and 10 submissions |

The post does not say how duplicates are counted; do not assume either way.

HackerOne reputation (docs page dated Dec 1, 2025): Resolved +7, Informative 0, Not Applicable -5, Spam -10, a duplicate of a resolved report filed after the original went public -5, filed before it went public +2. Signal is derived from reputation outcomes; check HackerOne's Signal and Impact page for the current formula and any program Signal requirements.

Practical rule: if you are not at least fairly sure a finding is valid and in scope, it costs more to file than to drop.

---

## Current Techniques & Recent CVEs

Platform rule changes that affect the gate (no CVEs apply to this process skill):

| Date | Change | Effect on submissions | Source |
|---|---|---|---|
| 2025-05-19 | HackerOne core ineligible findings list (last update) | Default-invalid classes unless impact shown | HackerOne docs |
| 2026-01-28 | Intigriti Triage Standards v1.3 | Chaining, 48-hour hoarding limit, one-root-cause scoring | Intigriti KB |
| 2026-01-21 | HackerOne detailed platform standards | UUID IDOR AC:H default, self sign-up PR:N, PII at scale Critical, systemic issues | HackerOne docs |
| 2026-08 | Bugcrowd three duplicate principles (updated) | Duplicate decisions | Bugcrowd blog |
| 2026-10-08 | Bugcrowd accuracy and throttling update | N/A counts against a 50% floor | Bugcrowd blog |
| 2026-12-10 | HackerOne Code of Conduct effective | No fully autonomous hackbots; AI misuse sanctioned | HackerOne |

---

## Proving Impact (Safe PoC)

- Two accounts you own: attacker A and victim B. Plant a canary (for example `bb-canary-<date>`) in B and show A reading or changing it.
- Stop at the first proof. HackerOne's platform standards say to stop testing once a vulnerability exposing sensitive PII is found, and report it.
- For client-side bugs, a PoC that runs `alert(document.domain)` or exfiltrates a canary to your own OAST endpoint, never real tokens of real users.
- For SSRF and blind bugs, an out-of-band DNS or HTTP hit to your own collaborator domain, with the timestamp.

---

## Engagement Cheatsheet

```text
SUBMISSION GATE (paste into the findings file, fill every line)
finding:            <one line>
asset / target grp: <host>  -> brief line: <quote>
excluded by brief?  no / yes (why it still qualifies: ...)
platform list hit?  none / <item> -> lifted by: <demonstrated impact>
observed impact:    <what you saw, request ids>
inferred (not filed as impact): <...>
VRT node / CVSS:    <from godmode-vrt-severity>
evidence:           raw req/resp [ ]  replay steps [ ]  own accounts [ ]  UTC timestamps [ ]  media [ ]
re-test #2:         <date/time UTC> pass/fail
duplicate check:    known issues [ ]  disclosed reports [ ]  same-fix test: <...>
root cause group:   <list of endpoints sharing one fix>
AI use:             human re-ran every step [ ]  no autonomous submission [ ]  traffic within limits [ ]
decision:           FILE / FIX EVIDENCE / DROP
```

---

## Pitfalls

- Filing from scanner output or an AI summary without replaying the request yourself.
- Treating a wildcard as covering third-party hosted subdomains.
- Two reports for one root cause (the second becomes a duplicate and, on some programs, N/A).
- A video with no written steps, or written steps that depend on state you did not describe.
- Claiming PII exposure from a field name without showing a real record of your own account.
- Re-submitting a closed report with more words instead of new evidence; ask for reconsideration through the platform's process.

---

## Key References

- HackerOne Core Ineligible Findings: https://docs.hackerone.com/en/articles/8494488-core-ineligible-findings
- HackerOne Code of Conduct (effective Dec 10, 2026): https://www.hackerone.com/node/457
- HackerOne Detailed Platform Standards: https://docs.hackerone.com/en/articles/8369826-detailed-platform-standards
- HackerOne Reputation: https://docs.hackerone.com/en/articles/8369865-reputation
- Bugcrowd accuracy and throttling controls (Oct 8, 2026): https://www.bugcrowd.com/blog/evolving-our-submission-accuracy-and-throttling-controls-to-protect-triage-speed/
- Bugcrowd three principles of duplicates: https://www.bugcrowd.com/blog/the-three-principles-of-bug-bounty-duplicates/
- Bugcrowd Standard Disclosure Terms: https://www.bugcrowd.com/resources/essentials/standard-disclosure-terms/
- Bugcrowd Reporting a Bug: https://docs.bugcrowd.com/researchers/reporting-managing-submissions/reporting-a-bug/
- Intigriti Triage Standards v1.3: https://kb.intigriti.com/en/articles/10335710-intigriti-triage-standards
