---
name: godmode-rules-of-engagement
description: "Pre-engagement gate and operating discipline for every offensive task: confirm authorization, scope, and rules of engagement before any active testing, and run engagements safely and professionally. Load this at the start of any pentest, red-team op, bug-bounty session, or CTF, and whenever a request would touch a system the operator may not be authorized to test. Covers scope validation, in/out-of-scope boundaries, destructive-action gating, deconfliction, evidence handling, emergency stop, and the legal basis for authorized testing (India IT Act 2000 sections 43 and 66, US CFAA and the DOJ 2022 good-faith research policy, UK Computer Misuse Act 1990). Do not use for parsing a bug bounty brief into a scope file (use godmode-bb-program-intake) or as legal advice."
version: "1.1.0"
last_verified: "2026-12-31"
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
tools:
  - Burp Suite target scope
  - nmap --excludefile
related:
  - godmode-bb-program-intake
  - godmode-engagement-workflow
  - godmode-bb-submission-gate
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
  - title: "Information Technology Act, 2000, section 43 (Penalty and compensation for damage to computer, computer system, etc.)"
    url: "https://incometaxindia.gov.in/Acts/Information%20Technology%20Act,%202000/102120000000005390.htm"
    kind: standard
  - title: "Information Technology Act, 2000 (as amended), full text incl. section 66, via PRS Legislative Research"
    url: "https://prsindia.org/files/bills_acts/bills_parliament/2021/IT%20Act,%202000.pdf"
    kind: standard
  - title: "18 U.S.C. 1030, Fraud and related activity in connection with computers (CFAA)"
    url: "https://www.law.cornell.edu/uscode/text/18/1030"
    kind: standard
  - title: "US DOJ: Department of Justice Announces New Policy for Charging Cases under the Computer Fraud and Abuse Act"
    url: "https://www.justice.gov/opa/pr/department-justice-announces-new-policy-charging-cases-under-computer-fraud-and-abuse-act"
    date: "2022-05-19"
    kind: advisory
  - title: "US Justice Manual 9-48.000, Computer Fraud and Abuse Act"
    url: "https://www.justice.gov/jm/jm-9-48000-computer-fraud"
    date: "2022-05"
    kind: standard
  - title: "Van Buren v. United States, 593 U.S. (2021), No. 19-783"
    url: "https://www.supremecourt.gov/opinions/20pdf/19-783_k53l.pdf"
    date: "2021-06-03"
    kind: standard
  - title: "UK Computer Misuse Act 1990 (legislation.gov.uk)"
    url: "https://www.legislation.gov.uk/ukpga/1990/18/contents"
    kind: standard
  - title: "Bugcrowd Standard Disclosure Terms"
    url: "https://www.bugcrowd.com/resources/essentials/standard-disclosure-terms/"
    date: "2025-07-22"
    kind: docs
  - title: "HackerOne Code of Conduct (effective Dec 10, 2026)"
    url: "https://www.hackerone.com/node/457"
    date: "2026-12-10"
    kind: docs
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

Subdomains, acquisitions, and cloud assets are a frequent gray area: confirm, don't assume. In bug bounty, the **program policy is the contract**: wildcard scope, excluded assets, prohibited techniques (automated scanning, DoS), and safe-harbor terms all bind you. On Bugcrowd, terms in the program brief supersede the platform's Standard Disclosure Terms. Turn the brief into a scope file with `godmode-bb-program-intake` before testing.

Enforce scope in tools, not memory: Burp Target > Scope with "Drop all out-of-scope requests", `nmap --excludefile out_of_scope.txt`, and a filtered target list for every CLI tool.

## Legal Basis (why written authorization matters)

Unauthorized access is a crime or civil wrong in most jurisdictions, and testing someone else's system without permission is unauthorized access regardless of intent. Written authorization from someone entitled to give it is what separates a security test from an offence. This is orientation, not legal advice; when in doubt, ask counsel before testing.

| Jurisdiction | Law | What it covers | Point for testers |
|---|---|---|---|
| India | Information Technology Act, 2000, **section 43** | Civil liability to pay compensation for acts done *without permission of the owner or person in charge*: accessing a computer, downloading or extracting data, introducing contaminants, damage, disruption, denial of access, assisting others' access, altering or deleting information, tampering with source code | "Permission of the owner" is the hinge: keep the signed scope or program brief |
| India | IT Act, 2000, **section 66** | Doing any section 43 act *dishonestly or fraudulently*: imprisonment up to three years, fine up to five lakh rupees, or both | A civil wrong becomes a criminal offence with dishonest or fraudulent intent |
| US | Computer Fraud and Abuse Act, **18 U.S.C. 1030** | Accessing a computer without authorization or exceeding authorized access to obtain information ((a)(2)); causing damage to protected computers ((a)(5)); civil action for damage or loss ((g), two-year limit) | Applies to almost any internet-connected system |
| US | *Van Buren v. United States* (June 3, 2021) | "Exceeds authorized access" means obtaining information from areas of a computer (files, folders, databases) that are off-limits to you, not misusing access you have | Narrowed one CFAA prong; accessing areas outside your authorization is still covered |
| US | DOJ CFAA charging policy (May 19, 2022), Justice Manual 9-48.000 | Federal prosecutors should not charge good-faith security research: access solely for good-faith testing, investigation or correction of a flaw, done to avoid harm, with results used mainly to improve security | A charging policy, not immunity; does not bind state prosecutors or civil claims; "research" used for extortion is not good faith |
| UK | Computer Misuse Act 1990 | s.1 unauthorised access to computer material; s.2 with intent to commit further offences; s.3 unauthorised acts impairing operation; s.3ZA acts causing serious damage; s.3A making, supplying or obtaining articles for use in those offences | No statutory research defence: authorization is the only safe basis |

Practical consequences:
- Keep the authorization artifact (signed engagement letter, program brief snapshot with date) with the evidence.
- Bug bounty safe-harbor language helps but only covers testing done within the program's rules; Bugcrowd's terms also have you confirm any third-party approvals you need, including your employer's.
- Third-party systems (SaaS, CDN, cloud provider infrastructure) need their owner's permission too; the client cannot authorize what it does not own.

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

## Current Techniques & Recent CVEs

Dated changes to the rules that govern authorized testing (no CVEs apply to this process skill):

| Date | Change | Effect | Source |
|---|---|---|---|
| 2021-06-03 | *Van Buren v. United States* | Narrowed CFAA "exceeds authorized access" | US Supreme Court |
| 2022-05-19 | DOJ good-faith security research charging policy | Federal prosecutors should not charge good-faith research | DOJ, Justice Manual 9-48.000 |
| 2025-07-22 | Bugcrowd Standard Disclosure Terms (last modified) | Brief supersedes terms; stop automation on degradation | Bugcrowd |
| 2026-12-10 | HackerOne Code of Conduct effective | No fully autonomous hackbots; human validates every finding; AI testing must stay in scope and within traffic limits | HackerOne |

## Emergency Stop

If you cause an outage, trip something unexpected, or find evidence of a prior real compromise: **stop active testing, preserve state, and notify the engagement contact immediately.** A pre-existing breach is an incident, not a finding — escalate it.

## Key References

- PTES — Pre-engagement Interactions — http://www.pentest-standard.org/index.php/Pre-engagement
- OWASP WSTG — https://owasp.org/www-project-web-security-testing-guide/
- NIST SP 800-115 — https://csrc.nist.gov/pubs/sp/800/115/final
- disclose.io safe-harbor terms — https://disclose.io/
- India IT Act 2000, s.43 — https://incometaxindia.gov.in/Acts/Information%20Technology%20Act,%202000/102120000000005390.htm · full Act incl. s.66 — https://prsindia.org/files/bills_acts/bills_parliament/2021/IT%20Act,%202000.pdf
- 18 U.S.C. 1030 (CFAA) — https://www.law.cornell.edu/uscode/text/18/1030
- DOJ CFAA charging policy (May 19, 2022) — https://www.justice.gov/opa/pr/department-justice-announces-new-policy-charging-cases-under-computer-fraud-and-abuse-act · Justice Manual 9-48.000 — https://www.justice.gov/jm/jm-9-48000-computer-fraud
- Van Buren v. United States — https://www.supremecourt.gov/opinions/20pdf/19-783_k53l.pdf
- UK Computer Misuse Act 1990 — https://www.legislation.gov.uk/ukpga/1990/18/contents
- Bugcrowd Standard Disclosure Terms — https://www.bugcrowd.com/resources/essentials/standard-disclosure-terms/
- HackerOne Code of Conduct — https://www.hackerone.com/node/457
