---
name: godmode-<surface-or-bug-class>
description: "<80-900 chars (the schema caps at 900; claude.ai and the Skills API cap at 1024). Dense, specific trigger-matching paragraph. State the attack surface, the concrete techniques covered, the key tools, and exactly when Claude should load this skill. No marketing language. Pack in the terms an operator would actually say. End with one routing sentence that names the neighbouring skills it is NOT for, e.g. Do not use for object-level IDOR (use godmode-idor) or login bypass (use godmode-auth-bypass).>"
version: "1.0.0"
last_verified: "YYYY-MM-DD"
category: <one of the 24 enum categories>
surface: "<human label, e.g. Web application>"
severity: <info|low|medium|high|critical>
difficulty: <beginner|intermediate|advanced|expert>
triggers:
  - "<phrase an operator says that should load this>"
  - "<another trigger>"
  - "<at least 3>"
tags:
  - <kebab-tag>
mitre:
  - T0000
cwe:
  - CWE-0
owasp:
  - "A00:2021"
capec:
  - CAPEC-0
tools:
  - <tool>
prerequisites:
  - godmode-<skill>
related:
  - godmode-<skill>
authorization: required
sources:
  - title: "<real source title>"
    url: "https://..."
    date: "YYYY-MM"
    kind: <advisory|cve|research|talk|docs|tool|blog|standard|writeup>
---

<!-- Keep SKILL.md at or under 500 lines (CI enforces it). Put long payload lists in arsenal.md and
     bypass ladders in bypasses.md next to this file, and link them with a relative link such as
     [arsenal](arsenal.md) so Claude reads them on demand. Detection / Defender View and Remediation
     need at least 40 words each (methodology and utility skills are exempt). -->

# <Short Skill Title>

<One-paragraph framing: what this surface is, why it matters, and what makes exploitation here distinct. Keep it operator-focused.>

> **Authorization:** Only run these techniques against systems within a written, authorized scope (signed engagement, bug-bounty program policy, your own lab, or a CTF). Confirm scope and rules of engagement before acting. See `godmode-rules-of-engagement`.

## Quick Workflow

1. <Ordered, field-ready steps an operator follows, recon → detect → exploit → escalate → prove impact.>
2. ...

---

## Reconnaissance & Surface Mapping

<How to find and fingerprint this surface. Concrete commands.>

```bash
# annotate the why, not just the command
```

---

## Detection & Triage

<Low-noise probes to confirm the vuln exists before heavy exploitation. Decision tree: what each response tells you.>

---

## Exploitation

<The core techniques. Grouped by variant/engine/stack. Copy-pasteable payloads and commands with the reasoning. Prefer current (dated) techniques; note version/CVE applicability.>

### <Variant / technique cluster>

```<lang>
```

---

## Current Techniques & Recent CVEs

<What changed recently and still works in modern targets. Dated. Each item cites a source from the frontmatter. This section is what keeps the skill current — update it on every refresh.>

| Date | Technique / CVE | Applies to | Notes |
|---|---|---|---|

---

## WAF / Filter / Defense Bypass

<Where applicable: encoding, mutation, protocol tricks to get past defenses in-scope. Authorized testing only.>

---

## Proving Impact (Safe PoC)

<The minimum, non-destructive demonstration that proves the finding for a report. No destructive defaults.>

---

## Detection / Defender View

<Mandatory. What this looks like in logs/telemetry, the signatures/queries defenders use, and how a blue team catches it. Makes the skill purple-team useful.>

---

## Remediation

<Mandatory. The fix, concretely, with secure-code or config examples. This is what goes in the report.>

---

## Engagement Cheatsheet

```bash
# A short, copy-paste-ready end-to-end sequence summarizing the methodology.
```

---

## Pitfalls & OPSEC

<Common false positives, things that break the technique, and noise/footprint considerations for authorized ops.>

---

## Key References

- MITRE ATT&CK / CWE / OWASP / CAPEC IDs (mirror the frontmatter)
- Canonical research, advisories, CVEs, conference talks, tool docs, each with a URL and a date
- Every source cited here or anywhere in the body must also be listed in `sources:` in the frontmatter. CI checks the shape of `sources:` and that cited CVE ids exist; it does not cross-check body links against `sources:`, so reviewers do
