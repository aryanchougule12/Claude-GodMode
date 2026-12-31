---
name: godmode-bb-program-intake
description: "Bug bounty program intake for Bugcrowd, HackerOne and Intigriti: reading a brief (in-scope and out-of-scope targets, target groups, wildcards, bounty eligibility and max severity per asset), extracting testing rules (banned tests, automation and rate limits, own accounts only, required headers, test-account aliases, stop if a target degrades), resolving platform terms versus the brief (Bugcrowd Standard Disclosure Terms, HackerOne platform standards), parsing HackerOne tab-separated scope exports with case-sensitive asset types (Url, Wildcard, Cidr), and filling a scope file Claude checks before every active step. Load when starting a program, when a brief changes, or before any tool touches a host. Do not use for deciding whether a bug is worth filing (use godmode-bb-submission-gate) or for pentest contracts (use godmode-rules-of-engagement)."
version: "1.0.0"
last_verified: "2026-12-31"
category: methodology
surface: "Bug bounty program scope and rules"
severity: info
difficulty: beginner
triggers:
  - "new bug bounty program"
  - "read this program brief"
  - "parse the scope"
  - "hackerone scope csv"
  - "bugcrowd brief"
  - "what am I allowed to test"
  - "scope file"
  - "program rules"
tags:
  - bug-bounty
  - scope
  - bugcrowd
  - hackerone
  - intigriti
  - intake
  - methodology
tools:
  - Burp Suite target scope
  - HackerOne scope export
  - Bugcrowd target groups
prerequisites:
  - godmode-rules-of-engagement
related:
  - godmode-rules-of-engagement
  - godmode-asset-discovery
  - godmode-bb-submission-gate
  - godmode-engagement-workflow
  - godmode-vrt-severity
authorization: required
sources:
  - title: "Bugcrowd Standard Disclosure Terms"
    url: "https://www.bugcrowd.com/resources/essentials/standard-disclosure-terms/"
    date: "2025-07-22"
    kind: docs
  - title: "Bugcrowd Docs: Reviewing Bounty Briefs"
    url: "https://docs.bugcrowd.com/researchers/participating-in-program/reviewing-bounty-briefs/"
    date: "2026-12-29"
    kind: docs
  - title: "Bugcrowd Docs: Reporting a Bug"
    url: "https://docs.bugcrowd.com/researchers/reporting-managing-submissions/reporting-a-bug/"
    date: "2026-12-29"
    kind: docs
  - title: "HackerOne Help Center: Asset Details and Scoping"
    url: "https://docs.hackerone.com/en/articles/8593105-asset-details-and-scoping"
    date: "2026-09-09"
    kind: docs
  - title: "HackerOne Help Center: Hacker Email Alias"
    url: "https://docs.hackerone.com/en/articles/8404308-hacker-email-alias"
    date: "2026-11-30"
    kind: docs
  - title: "HackerOne Help Center: Core Ineligible Findings"
    url: "https://docs.hackerone.com/en/articles/8494488-core-ineligible-findings"
    date: "2025-05-19"
    kind: docs
  - title: "HackerOne Help Center: Detailed Platform Standards"
    url: "https://docs.hackerone.com/en/articles/8369826-detailed-platform-standards"
    date: "2026-01-21"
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

# Bug Bounty Program Intake

A bounty brief is the contract. Out-of-scope testing earns warnings or bans, banned techniques void findings, and a brief that changed last week can turn a payout into an N/A. This skill turns a brief into a scope file that Claude reads before every active step, so scope is checked by the workflow and not by memory.

> **Authorization:** The brief plus the platform terms are your only authorization. Nothing here permits testing outside them. If a rule is unclear, ask the program through the platform's support or comments channel before testing, and record the answer. See `godmode-rules-of-engagement`.

## Quick Workflow

1. **Get the source text**: copy the full brief (or HackerOne security page and scope table) and, if offered, the scope export file. Note the date and the program's last update.
2. **Extract targets** into in-scope and out-of-scope lists, keeping each asset's type, bounty eligibility, maximum severity and reward band.
3. **Extract rules**: banned tests, automation and rate limits, required headers or user agents, account rules, data rules, disclosure policy, safe harbour statement.
4. **Resolve precedence**: brief over platform defaults; note any gaps the platform terms fill.
5. **Write `scope.md`** (template below) in the engagement folder. Claude re-reads it before every active request and refuses hosts that do not match.
6. **Load the scope into Burp** (Target > Scope, advanced regex for wildcards; exclude out-of-scope hosts) and into any recon tool configs.
7. **Re-check weekly** and whenever the platform notifies a scope or reward change.

---

## Reading a Brief

| Section | What to extract | Watch for |
|---|---|---|
| Targets / In scope | Every host, wildcard, app, API, mobile app ID, CIDR, source repo | A wildcard may come with an out-of-scope list of subdomains; third-party SaaS under the wildcard is usually not the program's |
| Out of scope targets | Hosts and paths you must not touch | Staging, corporate IT, acquisitions, partner portals |
| Target groups and rewards | Reward band per group (Bugcrowd shows ranges per severity per group) | Groups with points only or no cash; VDPs no longer give points on Bugcrowd |
| Max severity / eligibility | Per-asset maximum severity and bounty eligibility (HackerOne Scope tab) | Assets "eligible for submission" but not for bounty |
| Excluded vulnerability types | Program-specific non-qualifying list | It adds to, and can override, platform defaults |
| Testing rules | Rate limits, banned tools, required headers, test windows, accounts | "No automated scanning", "max N requests/second", "use header X" |
| Known issues | Already-reported problems | Do not re-report them; Bugcrowd lists them on the brief (sign-in needed on public programs) |
| Disclosure | Nondisclosure, coordinated or custom | Applies even to duplicates and N/A reports on Bugcrowd |
| Program updates | Scope and reward history | Date of last change; re-read before filing |

Bugcrowd's brief layout (Docs, Dec 29, 2026): company overview, header, targets and scope (target groups with definitions, technology, docs links and reward ranges), reward ranges, program rules, program updates, statistics, known issues and Hall of Fame.

---

## Testing Rules

Record each rule as an enforceable line in the scope file:

- **Banned tests** by default on Bugcrowd: physical testing, social engineering, network-level DoS/DDoS, and anything affecting integrity or availability. HackerOne's core ineligible list flags DoS, excessive traffic, social engineering, noisy attacks and physical attacks as hazardous testing that needs explicit authorization.
- **Automation and rate limits**: copy the brief's numbers exactly (requests per second, concurrency, banned scanners). If none are given, stay conservative (single-digit requests per second for active probes) and use the tool's rate flag (`nuclei -rl`, `httpx -rl`, `ffuf -rate`).
- **Stop if a target degrades**: Bugcrowd's terms say to stop all automated tools immediately on noticing performance degradation. Write this as a hard stop.
- **Own accounts only**: Bugcrowd's terms say to create your own test accounts unless the brief says otherwise. Use two accounts per role for access-control tests. HackerOne gives every hacker an alias `<username>@wearehackerone.com` with `+tag` addressing for extra test accounts; use the address or domain a brief requires.
- **Required headers or user agents**: some briefs require an identifying header or user agent on all traffic. Add it in Burp (Proxy > Match and replace, or a session handling rule) and in every CLI tool (`-H` in httpx and nuclei, `-H` in ffuf).
- **Data rules**: stop at the minimum proof; never download bulk data. HackerOne's platform standards say to stop testing once sensitive PII exposure is found and report it.
- **AI and automation**: HackerOne's Code of Conduct (effective Dec 10, 2026) forbids fully autonomous hackbots and requires a human to validate every finding; AI-assisted testing must not cause out-of-scope activity or excessive traffic. Record whether the brief adds its own AI rules.
- **Confidentiality**: do not disclose private program details or post PoC media publicly (Bugcrowd terms).

---

## Platform Terms vs the Brief

| Question | Rule |
|---|---|
| Brief and platform terms conflict | Bugcrowd: terms in the program brief supersede the Standard Disclosure Terms. Intigriti: program instructions in the description or scope override platform standards. |
| Brief is silent | Platform defaults apply (Bugcrowd Standard Disclosure Terms; HackerOne core ineligible list and platform standards; Intigriti triage standards). |
| Asset neither in nor out of scope | Intigriti: active-testing findings on it are treated as out of scope. Treat it as out of scope everywhere until the program confirms in writing. |
| Wildcard covers a third-party host | Intigriti: cloud-hosted third-party services are out of scope unless explicitly listed. Ask before testing. |
| Eligibility | Bugcrowd: first eligible reporter of a previously unknown issue that triggers a code or config change; monetary rewards need age 18 or the local age of majority; one account per person. |
| Employer approval | Bugcrowd terms: by participating you confirm any needed approvals, including from your employer. Check your employment contract if you test while employed. |

---

## Scope File Formats

### HackerOne scope export

HackerOne's scope import and "Export Assets CSV" use a **tab** separator (semicolon and comma files are still accepted for import). Asset type identifiers are case-sensitive:

| Platform asset type | Identifier |
|---|---|
| URL | `Url` |
| Wildcard | `Wildcard` |
| Domain | `Domain` |
| CIDR | `Cidr` |
| IP Address | `IpAddress` |
| Android .apk / Play Store | `AndroidApk` / `AndroidPlayStore` |
| iOS .ipa / App Store / Testflight | `IosIpa` / `IosAppStore` / `IosTestflight` |
| Source code | `SourceCode` |
| Executable | `Executable` |
| Hardware/IoT | `Hardware` |
| AI Model | `AiModel` |
| Smart contract | `SmartContract` |
| Windows Microsoft Store | `WindowsMicrosoftStore` |
| Other | `OtherAsset` |

The docs page names an `asset_tags` column but does not list every column header; read the header row of the file you download rather than assuming names. Bounty eligibility and maximum severity per asset appear on the Scope tab.

Parse it without guessing columns:

```python
# scope_parse.py - print the header, then in-scope web assets; adjust column names to the header you see
import csv, sys
rows = list(csv.DictReader(open(sys.argv[1], newline=""), delimiter="\t"))
print("columns:", list(rows[0].keys()) if rows else "none")
for r in rows:
    t = next((r[k] for k in r if k.lower() in ("asset_type", "type")), "")
    if t in ("Url", "Wildcard", "Domain", "Cidr", "IpAddress"):
        print(t, next((r[k] for k in r if "identifier" in k.lower()), ""), r)
```

### Bugcrowd

Bugcrowd briefs list targets by target group on the program page. Copy each target with its group name, reward range and any per-target notes into the scope file. Use the Known issues list as the first duplicate filter.

### Burp scope

Add in-scope hosts with "Use advanced scope control" and anchored regexes (for `*.example.com`: host `^(.+\.)?example\.com$`), then add every out-of-scope host as an exclude rule. Turn on "Drop all out-of-scope requests" in Proxy options when the brief is strict.

---

## Intake Checklist (scope.md)

Claude fills this before any active testing and re-reads it before each active step. Any blank line means "ask, do not test".

```markdown
# scope.md - <program name> on <platform>
- brief URL: <url>           retrieved: <YYYY-MM-DD>   program last updated: <date>
- program type: bounty / VDP / private invite         disclosure: none / coordinated / custom

## In scope (type | asset | max severity | bounty eligible | reward band | notes)
- Wildcard | *.example.com | Critical | yes | P1 $x-$y | excludes: status.example.com
- Url | https://api.example.com | High | yes | ... | REST + GraphQL

## Out of scope (never send traffic)
- status.example.com, *.corp.example.com, third-party: <list>

## Excluded vulnerability types (brief + platform defaults that apply)
- <copy brief list>; platform: <Bugcrowd terms / HackerOne core ineligible>

## Testing rules
- rate limit: <n req/s, concurrency>   banned tools: <...>   test window: <...>
- required header / UA: <exact string or "none">
- accounts: own only; aliases: <alias format>; roles needed: <A/B per role>
- banned tests: DoS, social engineering, physical, <brief additions>
- data: stop at minimum proof; stop at first sensitive PII; never bulk download
- AI use: human approves every active step; no autonomous submission; brief AI rules: <...>
- hard stop: target slows or errors -> stop all automation, note time, tell the program if needed

## Open questions sent to the program (date, channel, answer)
- <...>

## Change log
- <date>: <scope or reward change>
```

---

## Current Techniques & Recent CVEs

Recent platform changes that affect intake (no CVEs apply to this process skill):

| Date | Change | Intake impact | Source |
|---|---|---|---|
| 2025-07-22 | Bugcrowd Standard Disclosure Terms (last modified) | Brief supersedes terms; stop automation on degradation | Bugcrowd |
| 2026-01-28 | Intigriti Triage Standards v1.3 | Program instructions override platform standards; third-party cloud services out unless listed | Intigriti KB |
| 2026-09-09 | HackerOne asset details and scoping | Tab-separated scope CSV; case-sensitive asset identifiers (`Url`, `Wildcard`, `Cidr`, `AiModel`) | HackerOne docs |
| 2026-12-10 | HackerOne Code of Conduct | No fully autonomous hackbots; record AI rules in scope.md | HackerOne |
| 2026-12-29 | Bugcrowd brief and reporting docs refreshed | Brief layout; VDPs no longer give points | Bugcrowd Docs |

---

## Proving Impact (Safe PoC)

Intake sets the limits every PoC must respect: copy the brief's data rules into scope.md and design PoCs around two owned accounts, planted canary values and out-of-band callbacks to your own domain. If a PoC would need a banned technique (for example a DoS to show impact), do not run it; describe the condition and ask the program.

---

## Engagement Cheatsheet

```bash
# 1. save the brief text and export, then build scope.md from the template above
python3 scope_parse.py scope_export.tsv > scope_assets.txt
# 2. keep only in-scope hosts for tools; drop out-of-scope ones explicitly
grep -vFf out_of_scope.txt candidates.txt > targets.txt
# 3. every tool gets the brief's rate limit and required header
httpx -l targets.txt -silent -rl 5 -H "X-Example-Researcher: <handle>" -o live.txt
nuclei -l live.txt -rl 5 -H "X-Example-Researcher: <handle>" -tags exposure -s high,critical
# (header name above is a placeholder; use the exact one the brief requires, or none)
```

---

## Pitfalls

- Testing a subdomain because it resolves under the wildcard while the brief lists it as out of scope.
- Assuming a HackerOne column name; read the file's header row.
- Forgetting the required header in one tool (often the browser or a one-off curl).
- Using a personal or work email for test accounts instead of the platform alias or the brief's required domain.
- Not re-reading the brief before filing; scope and exclusions change.
- Treating the platform's default exclusions as the full list; the brief usually adds more.

---

## Key References

- Bugcrowd Standard Disclosure Terms: https://www.bugcrowd.com/resources/essentials/standard-disclosure-terms/
- Bugcrowd Docs, Reviewing Bounty Briefs: https://docs.bugcrowd.com/researchers/participating-in-program/reviewing-bounty-briefs/
- Bugcrowd Docs, Reporting a Bug: https://docs.bugcrowd.com/researchers/reporting-managing-submissions/reporting-a-bug/
- HackerOne Asset Details and Scoping: https://docs.hackerone.com/en/articles/8593105-asset-details-and-scoping
- HackerOne Hacker Email Alias: https://docs.hackerone.com/en/articles/8404308-hacker-email-alias
- HackerOne Core Ineligible Findings: https://docs.hackerone.com/en/articles/8494488-core-ineligible-findings
- HackerOne Detailed Platform Standards: https://docs.hackerone.com/en/articles/8369826-detailed-platform-standards
- HackerOne Code of Conduct: https://www.hackerone.com/node/457
- Intigriti Triage Standards v1.3: https://kb.intigriti.com/en/articles/10335710-intigriti-triage-standards
