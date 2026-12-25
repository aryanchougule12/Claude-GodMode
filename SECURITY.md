# Security Policy

`claude-godmode` is an offensive-security knowledge library. Its content describes attack methodologies for **authorized** red teamers, penetration testers, and security researchers.

## Intended use

These skills are for:

- Authorized penetration tests with documented scope and rules of engagement.
- Bug-bounty programs, within the program's written policy and scope.
- CTF competitions and training labs you control.
- Independent research with responsible disclosure.

They are **not** for accessing systems you neither own nor have explicit, written permission to test. Misuse may violate computer-misuse law — the CFAA (US), the Computer Misuse Act (UK), and equivalents elsewhere.

The [`godmode-rules-of-engagement`](skills/methodology/godmode-rules-of-engagement/SKILL.md) skill makes scope/authorization the first step of any workflow.

## Reporting an issue in this repository

If you find a problem in the repo itself — a malicious payload accidentally committed, a credential leaked in an example, an unsafe default in `install.sh`, a real victim domain in a sample — please open a private report rather than a public issue, via GitHub Security Advisories on this repository.

Please include affected files + commit hash, impact, reproduction, and any suggested fix.

## Reporting a vulnerability found *using* this library

Follow the affected vendor's responsible-disclosure process. If none is published: try `security@<vendor-domain>`, then their PSIRT page; for ICS/OT escalate via [CISA](https://www.cisa.gov/). Allow at least 90 days before public disclosure unless active exploitation warrants faster action. The [`godmode-reporting`](skills/utility/godmode-reporting/SKILL.md) skill covers evidence handling and disclosure.

## Scope

| In scope | Out of scope |
|---|---|
| Issues in repo content (skills, scripts, index) | Vulnerabilities in third-party tools mentioned in skills |
| Malicious payloads committed to examples | The Claude platform itself (report to Anthropic) |
| Unsafe install/tooling defaults | Bugs you find in targets using this library |
| Leaked credentials / real targets in examples | Your own implementation of a described technique |
