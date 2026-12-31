---
name: godmode-vrt-severity
description: "Severity mapping for bug bounty findings: Bugcrowd Vulnerability Rating Taxonomy (VRT 1.19.1, released 2026-07-08) structure of categories, subcategories and variants, P1 to P5 baseline priorities and context-dependent Varies nodes, choosing the right node for a demonstrated finding, the VRT repo's CVSS v3 and CVSS v4 mapping files, Bugcrowd's opt-in CVSS 4.0 calculator (Apr 2026), writing a complete FIRST CVSS 4.0 base vector (AV AC AT PR UI VC VI VA SC SI SA) and its score, and HackerOne platform scoring rules (unpredictable IDs AC:H, self sign-up PR:N, PII at scale Critical). Load when picking the Technical Severity on Bugcrowd, scoring CVSS for HackerOne or Intigriti, or arguing a severity change. Do not use for deciding whether a finding qualifies at all (use godmode-bb-submission-gate) or for writing the report (use godmode-reporting)."
version: "1.0.0"
last_verified: "2026-12-31"
category: utility
surface: "Bug bounty severity rating"
severity: info
difficulty: beginner
triggers:
  - "vrt"
  - "which vrt category"
  - "bugcrowd priority"
  - "p1 p2 p3"
  - "cvss 4.0 vector"
  - "what severity is this"
  - "technical severity"
  - "hackerone severity"
tags:
  - bug-bounty
  - vrt
  - bugcrowd
  - cvss
  - severity
  - triage
tools:
  - Bugcrowd VRT JSON and mappings/
  - FIRST CVSS 4.0 calculator
related:
  - godmode-reporting
  - godmode-bb-submission-gate
  - godmode-bb-program-intake
authorization: required
sources:
  - title: "Bugcrowd Vulnerability Rating Taxonomy repository (Apache-2.0)"
    url: "https://github.com/bugcrowd/vulnerability-rating-taxonomy"
    date: "2026-07-08"
    kind: standard
  - title: "Bugcrowd VRT CHANGELOG"
    url: "https://github.com/bugcrowd/vulnerability-rating-taxonomy/blob/master/CHANGELOG.md"
    date: "2026-07-08"
    kind: docs
  - title: "Bugcrowd Docs changelog: CVSS v4.0 Support Added"
    url: "https://docs.bugcrowd.com/changelog/customers/cvss-v4/"
    date: "2026-04-29"
    kind: docs
  - title: "Bugcrowd Docs: Reporting a Bug"
    url: "https://docs.bugcrowd.com/researchers/reporting-managing-submissions/reporting-a-bug/"
    date: "2026-12-29"
    kind: docs
  - title: "FIRST CVSS v4.0 Specification Document"
    url: "https://www.first.org/cvss/v4.0/specification-document"
    date: "2023-11"
    kind: standard
  - title: "FIRST CVSS v4.0 calculator source (cvss-v4-calculator)"
    url: "https://github.com/FIRSTdotorg/cvss-v4-calculator"
    kind: tool
  - title: "HackerOne Help Center: Detailed Platform Standards"
    url: "https://docs.hackerone.com/en/articles/8369826-detailed-platform-standards"
    date: "2026-01-21"
    kind: docs
  - title: "CVE-2025-5777 record (CVSS 4.0 example)"
    url: "https://www.cve.org/CVERecord?id=CVE-2025-5777"
    date: "2025-06-17"
    kind: cve
---

# VRT and CVSS Severity Mapping

Bugcrowd pays by the priority of the VRT node you pick, adjusted by the triager for demonstrated impact; HackerOne and Intigriti mostly score with CVSS. Picking the wrong node, or a CVSS vector that claims conditions you did not prove, is the fastest way to a downgrade. This skill maps a demonstrated finding to the right VRT node and to a complete, defensible CVSS 4.0 vector.

> **Authorization:** Severity work happens on findings from authorized, in-scope testing only. Score what you demonstrated on your own accounts. See `godmode-rules-of-engagement` and `godmode-bb-submission-gate`.

## Quick Workflow

1. Write the demonstrated impact in one sentence (who, what, how much, which accounts).
2. Find the VRT category, then the subcategory, then the variant that matches that sentence (not the bug's name).
3. Read the node's baseline priority. If it is "Varies", decide the priority from the demonstrated impact and say why in the report.
4. Build the CVSS 4.0 base vector from observed conditions; compute the score in the FIRST calculator; cross-check against the VRT repo's cvss_v4 mapping for that node.
5. Apply platform rules (HackerOne platform standards) and the brief's own severity table.
6. Put node, priority, vector and score in the report (`godmode-reporting`).

---

## VRT Structure

The taxonomy lives in `vulnerability-rating-taxonomy.json` in the Bugcrowd repo (Apache-2.0, copyright Bugcrowd). Current version **1.19.1**, released **2026-07-08** (repo metadata and CHANGELOG checked 2026-12-31; the CHANGELOG's Unreleased section adds generated CVSS 4 mappings for newer nodes).

| Level | Meaning | Example (id path) |
|---|---|---|
| Category | Broad class | `broken_access_control` |
| Subcategory | Specific weakness | `broken_access_control.idor` |
| Variant | Impact or context | `broken_access_control.idor.view_sensitive_information_iterable_object_identifiers` |

- Each entry has an `id` (lower-case, underscores), a human `name`, a `priority` and optional `children`.
- Priority runs **P1 (Critical) to P5 (Informational)**. A `null` priority is shown as **Varies**: the rating depends on context.
- The 1.19.1 file has 37 top-level categories (including `active_directory`, added in 1.19, and `ai_application_security`) and 437 leaf nodes.
- `deprecated-node-mapping.json` maps retired node ids to their replacements; use it when an old report or tool cites a removed node.

Baseline priority is a starting point. Bugcrowd's reporting docs note that the suggested rating may change once impact is considered.

---

## Mapping a Finding to a VRT Node

Choose by demonstrated impact. A few nodes from 1.19.1 (names as in the taxonomy, priorities as baseline):

| Finding as proven | VRT node | Baseline |
|---|---|---|
| Read and modify other users' sensitive data via sequential IDs | Broken Access Control > IDOR > Modify/View Sensitive Information (Iterable Object Identifiers) | P1 |
| Read others' sensitive data via sequential IDs | ... > IDOR > View Sensitive Information (Iterable Object Identifiers) | P3 |
| Modify or view sensitive data, but IDs are GUID/UUID | ... > IDOR > Modify/View Sensitive Information (Complex Object Identifiers GUID/UUID) | P4 |
| IDOR exposing only non-sensitive data | ... > IDOR > View Non-Sensitive Information | P5 |
| Stored XSS by a normal user that fires for anyone | Cross-Site Scripting (XSS) > Stored > Non-Privileged User to Anyone | P2 |
| Self stored XSS | Cross-Site Scripting (XSS) > Stored > Self | P5 |
| SQL injection | Server-Side Injection > SQL Injection | P1 |
| RCE | Server-Side Injection > Remote Code Execution (RCE) | P1 |
| SSRF reading internal secrets | Server Security Misconfiguration > SSRF > Internal Secrets Exposure | P2 |
| SSRF reading internal data | ... > SSRF > Internal Data Exposure | P3 |
| SSRF port scan only | ... > SSRF > Internal Port Scan Only | P4 |
| SSRF, external DNS query only | ... > SSRF > External - DNS Query Only | P5 |
| CSRF on an authenticated action | CSRF > Action-Specific > Authenticated Action | Varies |
| Logout CSRF | CSRF > Action-Specific > Logout | P5 |
| Clickjacking on a sensitive click action | Server Security Misconfiguration > Clickjacking > Sensitive Click-Based Action | P4 |
| GET-based open redirect | Unvalidated Redirects and Forwards > Open Redirect > GET-Based | P4 |
| Subdomain takeover | Server Security Misconfiguration > Misconfigured DNS > Subdomain Takeover | P3 |
| Account takeover through OAuth misconfiguration | Server Security Misconfiguration > OAuth Misconfiguration > Account Takeover | P2 |
| Unsafe CORS | Server Security Misconfiguration > Unsafe Cross-Origin Resource Sharing | Varies |

Rules of thumb:
- Pick the **deepest** node that fits. Do not choose a parent when a variant matches.
- If two nodes fit, the one matching the **demonstrated** impact wins (a stored XSS that only fires in your own view is Self, P5, whatever the payload could do).
- For a Varies node, state the factors you used (data sensitivity, number of users reachable, privileges gained, interaction required).
- Chains: rate the final demonstrated impact (for example open redirect used to steal an OAuth code is rated as the account takeover it produced) and list the links.
- Pull the current tree yourself rather than trusting a cached table:

```bash
# list leaf nodes with priority from the official file (read-only; nothing executed from the download)
mkdir -p ~/vrt && cd ~/vrt && curl -sO https://raw.githubusercontent.com/bugcrowd/vulnerability-rating-taxonomy/master/vulnerability-rating-taxonomy.json
python3 -I -c "
import json
d=json.load(open('vulnerability-rating-taxonomy.json')); print(d['metadata'])
def w(n,p):
    p=p+[n['id']]
    if 'children' in n:
        for c in n['children']: yield from w(c,p)
    else: yield '.'.join(p), n.get('priority') or 'Varies'
for c in d['content']:
    for i,pr in w(c,[]): print(pr, i)
" | grep -i idor
```

---

## VRT to CVSS 3.1 and 4.0

The repo ships mapping folders, each with a schema and a JSON keyed by VRT `id`:

| Mapping | File |
|---|---|
| CVSS v3 | `mappings/cvss_v3/cvss_v3.json` |
| CVSS v4 | `mappings/cvss_v4/cvss_v4.json` |
| CWE | `mappings/cwe/cwe.json` |
| Remediation advice | `mappings/remediation_advice/remediation_advice.json` |

- The mappings give a baseline vector per node, and each file's metadata sets an all-None default. Varies nodes have no entry in the v3 mapping (removed in 1.16) and carry an all-None placeholder vector in the v4 file, so for those you build the vector yourself.
- Example from the v4 file: `server_side_injection.sql_injection` maps to `CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:L/VA:N/SC:N/SI:N/SA:N` (8.8 with FIRST's calculator code). Adjust PR, UI and impact to what you proved (an authenticated injection is PR:L).
- Bugcrowd added CVSS 4.0 to its CVSS calculator on 2026-04-29, alongside 3.1. It is **opt-in per program** (Program Settings > Submissions); when enabled, new submissions default to 4.0. The changelog does not say CVSS replaces VRT; on Bugcrowd the VRT Technical Severity remains the field you pick when reporting.

---

## CVSS 4.0 Base Vector (FIRST)

All 11 base metrics are mandatory, in this order, after the `CVSS:4.0/` prefix:

| Metric | Values |
|---|---|
| AV Attack Vector | N, A, L, P |
| AC Attack Complexity | L, H |
| AT Attack Requirements | N, P |
| PR Privileges Required | N, L, H |
| UI User Interaction | N, P (passive), A (active) |
| VC / VI / VA Vulnerable system C/I/A | H, L, N |
| SC / SI / SA Subsequent system C/I/A | H, L, N |

Optional groups follow in fixed order: Threat (`E`), Environmental (`CR IR AR MAV MAC MAT MPR MUI MVC MVI MVA MSC MSI MSA`), Supplemental (`S AU R V RE U`). Omitted metrics are Not Defined (X). Name the score by what you used: CVSS-B (base), CVSS-BT, CVSS-BE, CVSS-BTE. Severity bands: None 0.0, Low 0.1-3.9, Medium 4.0-6.9, High 7.0-8.9, Critical 9.0-10.0.

Worked vectors (scores computed with FIRST's published calculator code, `cvss_score.js`, on 2026-12-31):

| Finding | CVSS 4.0 vector | Score |
|---|---|---|
| Unauthenticated RCE, no impact beyond the host | `CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N` | 9.3 Critical |
| Same, with low impact on subsequent systems (as the CNA scored CVE-2025-5777, NetScaler memory overread) | `CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:L/SI:L/SA:L` | 9.3 Critical |
| IDOR, any logged-in user reads others' sensitive records, sequential IDs | `CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N` | 7.1 High |
| Same IDOR with UUIDs and no leak of IDs (HackerOne AC:H rule) | `CVSS:4.0/AV:N/AC:H/AT:N/PR:L/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N` | 6.0 Medium |
| Stored XSS by a low-privilege user, victim views a page (impact in the browser = subsequent system) | `CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:P/VC:N/VI:N/VA:N/SC:L/SI:L/SA:N` | 5.1 Medium |

A 3.1 vector has 8 base metrics with Scope (`AV AC PR UI S C I A`); never mix 3.1 and 4.0 metric names in one string.

Check a vector before filing:

```bash
python3 -c "
import re,sys
v=sys.argv[1]
ok=re.fullmatch(r'CVSS:4\.0/AV:[NALP]/AC:[LH]/AT:[NP]/PR:[NLH]/UI:[NPA]/VC:[HLN]/VI:[HLN]/VA:[HLN]/SC:[HLN]/SI:[HLN]/SA:[HLN](/.+)?',v)
print('base vector well-formed' if ok else 'INVALID: missing or misordered base metric')
" 'CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N'
```

The regex checks form only; compute the score in the FIRST calculator (https://www.first.org/cvss/calculator/4.0).

---

## Platform Scoring Rules

HackerOne detailed platform standards (Jan 21, 2026), as stated there:

- **Unpredictable IDs**: IDORs with GUIDs are valid; default to **AC:H**. Lower to AC:L only when the report shows a reliable way to get the IDs (leaked in other responses, HTML, errors, or an enumerable pattern).
- **Self sign-up**: if anyone can register and no other privileges are needed, set **PR:N**.
- **PII at scale**: an unprivileged attacker directly accessing sensitive PII of many users, reaching a substantial part of the user base over the internet, is rated **Critical**, not by CVSS alone. Stop testing once such exposure is found and report.
- **Data deletion without loss of operation**: Availability None; Integrity reflects the deletion scope.
- **Chains** are rated on overall impact; a standalone bug that becomes worse in a chain is re-evaluated.
- HackerOne's Code of Conduct requires accurate severity at submission and lets HackerOne escalate or de-escalate.

Intigriti scores on the proof of concept by default; program owners may score by vulnerability type instead (Triage Standards v1.3).

---

## Recent VRT Changes (1.15 to 1.19.1)

| Version | Date | Notable changes |
|---|---|---|
| 1.15 | 2025-02-12 | Decentralized application (DeFi, marketplace) nodes |
| 1.15.1 | 2025-03-11 | Server Security Misconfiguration > Cache Deception (Varies) |
| 1.16 | 2025-06-23 | AI Application Security rebuilt (prompt injection system prompt leakage P2, model extraction, RCE nodes); GraphQL introspection P5; password-confirmation bypass P4; CVSS removed for Varies nodes |
| 1.17 | 2025-08-19 | Cloud Security category (IAM, storage, network, debug interfaces); Exposed Portal split (Admin Portal P1, Non-Admin P3, Protected P5) |
| 1.18 | 2026-03-09 | CVSS v4 scoring support in the taxonomy |
| 1.19 | 2026-06-24 | Active Directory category (Kerberoasting P2, AS-REP roasting P2, unconstrained delegation P1, ADCS and DACL Varies, SCCM nodes); SSRF variants rewritten (Internal Secrets Exposure P2 ... External DNS Query Only P5); JWT lifetime and info nodes P5 |
| 1.19.1 | 2026-07-08 | Deprecated-node mapping fix for the removed SSRF nodes |

---

## Pitfalls

- Choosing a node by the bug class name instead of the proven impact.
- Treating a baseline priority as final; triagers adjust for impact and the brief's own table.
- CVSS 4.0 vectors missing SC/SI/SA, or using 3.1's `S:` metric; both are invalid.
- Claiming AC:L on a UUID IDOR without showing how IDs leak.
- Copying VRT JSON or remediation text into a report or repo without the Apache-2.0 notice; reference node names and ids instead.

---

## Key References

- Bugcrowd VRT repository (Apache-2.0): https://github.com/bugcrowd/vulnerability-rating-taxonomy
- VRT CHANGELOG: https://github.com/bugcrowd/vulnerability-rating-taxonomy/blob/master/CHANGELOG.md
- Bugcrowd CVSS v4.0 support (Apr 29, 2026): https://docs.bugcrowd.com/changelog/customers/cvss-v4/
- Bugcrowd Reporting a Bug: https://docs.bugcrowd.com/researchers/reporting-managing-submissions/reporting-a-bug/
- FIRST CVSS v4.0 Specification: https://www.first.org/cvss/v4.0/specification-document
- FIRST CVSS v4.0 calculator source: https://github.com/FIRSTdotorg/cvss-v4-calculator
- HackerOne Detailed Platform Standards: https://docs.hackerone.com/en/articles/8369826-detailed-platform-standards
- CVE-2025-5777 record: https://www.cve.org/CVERecord?id=CVE-2025-5777
