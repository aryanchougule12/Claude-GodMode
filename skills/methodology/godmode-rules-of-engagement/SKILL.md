---
name: godmode-rules-of-engagement
description: "Pre-engagement gate and operating discipline for every offensive task: confirm authorization, scope, and rules of engagement before any active testing, and run engagements safely and professionally. Load this at the start of any pentest, red-team op, bug-bounty session, or CTF, and whenever a request would touch a system the operator may not be authorized to test. Covers scope validation, in/out-of-scope boundaries, destructive-action gating, deconfliction, evidence handling, and emergency stop."
version: "1.0.0"
last_verified: "2026-12-25"
category: methodology
surface: "Engagement governance"
severity: info
difficulty: beginner
triggers:
  - "rules of engagement"
  - "am I authorized"
  - "is this in scope"
  - "start a pentest"
  - "start a red team engagement"
  - "bug bounty scope"
  - "authorization to test"
tags:
  - methodology
  - authorization
  - scope
  - roe
  - ethics
mitre:
  - TA0043
owasp:
  - "WSTG-INFO"
tools:
  - scope-checklist
authorization: required
sources:
  - title: "PTES — Pre-engagement Interactions"
    url: "http://www.pentest-standard.org/index.php/Pre-engagement"
    kind: standard
  - title: "OWASP Web Security Testing Guide — Introduction & Methodology"
    url: "https://owasp.org/www-project-web-security-testing-guide/"
    kind: standard
  - title: "NIST SP 800-115 — Technical Guide to Information Security Testing and Assessment"
    url: "https://csrc.nist.gov/pubs/sp/800/115/final"
    date: "2008-09"
    kind: standard
  - title: "disclose.io — Safe Harbor / core terms for vulnerability disclosure"
    url: "https://disclose.io/"
    kind: standard
---

# Rules of Engagement — Authorization Gate

This is the first skill every offensive workflow loads. Offensive techniques are only legitimate against systems you own or are **explicitly, in writing** authorized to test. This skill makes confirming that a prerequisite, not an afterthought, and keeps the operation safe and professional.

> **Hard rule:** If authorization and scope are not confirmed, do not run active techniques. Help the operator get authorization sorted first.

## Quick Workflow

1. **Confirm authorization exists** — signed SOW/engagement letter, bug-bounty program policy, your own lab/asset, or a CTF you entered.
2. **Pin the scope** — exact in-scope assets (domains, IP ranges/CIDRs, apps, accounts, AD forests, cloud accounts/subscriptions), and what is explicitly out.
3. **Pin the rules** — allowed techniques, test window, rate limits, data-handling rules, whether social engineering / DoS / physical are permitted (usually not unless named).
4. **Set up deconfliction** — point of contact, test-source IPs to allowlist, a "stop" signal, and how to report a live/critical issue immediately.
5. **Gate destructive actions** — anything irreversible or availability-affecting needs explicit written approval, even if the asset is in scope.
6. **Proceed**, logging what you do with timestamps for the report and for deconfliction.

---

## Authorization Checklist

Before active testing, you must be able to answer **yes** to all:

- [ ] There is written authorization covering these exact assets and this time window.
- [ ] The person who gave it had the authority to authorize testing of those assets.
- [ ] The technique I'm about to use is within the allowed-techniques list (or not excluded).
- [ ] I am testing from an agreed/allowlisted source where required.
- [ ] I know who to contact and how to stop immediately.

If any answer is **no or unknown**, stop and resolve it. "It's probably fine" is not authorization.

## Scope Boundaries

| Usually in scope (if named) | Usually out of scope unless explicitly authorized |
|---|---|
| Listed domains/apps/IP ranges | Third-party/SaaS the client doesn't own (check the provider's policy too) |
| Test/staging matching prod | Production data destruction, mass account lockout |
| Provided test accounts | Other tenants in shared infrastructure |
| The target's own cloud accounts | DoS/stress testing, physical, social engineering |

Subdomains, acquisitions, and cloud assets are a frequent gray area — confirm, don't assume. In bug bounty, the **program policy is the contract**: wildcard scope, excluded assets, prohibited techniques (automated scanning, DoS), and safe-harbor terms all bind you.

## Destructive-Action Gate

Require a separate, explicit go/no-go for anything that is irreversible or affects availability/integrity: deleting/modifying data, DoS, exploiting into production kernels, Domain Admin "prove it" actions, ransomware-style simulations, sending real phishing to real staff, or anything that could cascade. Prefer a **safe proof of concept** that demonstrates impact without causing it (read a benign canary record, not drop a table).

## Evidence & Data Handling

- Capture enough to prove each finding (request/response, screenshot, command + output, timestamps) and no more.
- Minimize exposure of real sensitive data; redact in reports; store artifacts encrypted; destroy per the engagement's data-handling terms.
- Never exfiltrate real customer data beyond what proves the finding.

## Detection / Defender View

Not applicable (process skill). During authorized ops, coordinate with the blue team per the engagement type: black-box/red-team ops stay quiet and are revealed at readout; collaborative/purple engagements share telemetry in real time. Always keep your own activity log so defender alerts can be deconflicted against your actions.

## Remediation

Not applicable (process skill). Remediation guidance for specific findings lives in each technique skill and in `godmode-reporting`.

## Emergency Stop

If you cause an outage, trip something unexpected, or find evidence of a prior real compromise: **stop active testing, preserve state, and notify the engagement contact immediately.** A pre-existing breach is an incident, not a finding — escalate it.

## Key References

- PTES — Pre-engagement Interactions — http://www.pentest-standard.org/index.php/Pre-engagement
- OWASP WSTG — https://owasp.org/www-project-web-security-testing-guide/
- NIST SP 800-115 — https://csrc.nist.gov/pubs/sp/800/115/final
- disclose.io safe-harbor terms — https://disclose.io/
