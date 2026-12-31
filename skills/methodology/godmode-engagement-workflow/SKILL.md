---
name: godmode-engagement-workflow
description: "The orchestration map for the whole GodMode library: given a target type (external web/app and API, bug bounty program, internal network/AD, cloud, red-team operation, wireless, mobile, device, AI) and a phase (scope, recon, access, escalation, lateral movement, objectives, reporting), it routes to the right godmode-* skills in order, and gives a guided web/API bug bounty path from program intake to submission with a findings file Claude keeps and a human approving every active step. Load at the start of an authorized engagement to plan the kill chain, or mid-engagement to decide what to do next. Do not use for exploiting a specific bug (load the technique skill it routes to) or for scope decisions (use godmode-rules-of-engagement or godmode-bb-program-intake)."
version: "1.1.0"
last_verified: "2026-12-31"
category: methodology
surface: "Engagement orchestration"
severity: info
difficulty: beginner
triggers:
  - "where do I start"
  - "engagement plan"
  - "which skill should I use"
  - "pentest methodology"
  - "kill chain"
  - "what next in the engagement"
  - "start bug bounty hunting"
  - "guided web test"
  - "findings file"
tags:
  - methodology
  - orchestration
  - planning
  - kill-chain
mitre:
  - TA0043
  - TA0001
  - TA0004
  - TA0008
tools:
  - bloodhound
prerequisites:
  - godmode-rules-of-engagement
related:
  - godmode-fast-checking
  - godmode-reporting
  - godmode-asset-discovery
  - godmode-bb-program-intake
  - godmode-bb-submission-gate
  - godmode-vrt-severity
  - godmode-ai-assisted-hunting
authorization: required
sources:
  - title: "PTES — Penetration Testing Execution Standard"
    url: "http://www.pentest-standard.org/"
    kind: standard
  - title: "MITRE ATT&CK — Enterprise tactics (kill chain)"
    url: "https://attack.mitre.org/tactics/enterprise/"
    kind: standard
  - title: "OWASP Web Security Testing Guide"
    url: "https://owasp.org/www-project-web-security-testing-guide/"
    kind: standard
  - title: "NIST SP 800-115"
    url: "https://csrc.nist.gov/pubs/sp/800/115/final"
    date: "2008-09"
    kind: standard
  - title: "HackerOne Code of Conduct (effective Dec 10, 2026)"
    url: "https://www.hackerone.com/node/457"
    date: "2026-12-10"
    kind: docs
---

# Engagement Workflow — The Kill-Chain Router

This skill ties the library together. It doesn't exploit anything itself: it tells you, for the target and phase in front of you, which `godmode-*` skill to load next. Start here (after confirming scope) and return to it whenever you're deciding the next move.

> **Authorization first.** Always run `godmode-rules-of-engagement` (and for bug bounty `godmode-bb-program-intake`) before any active step: scope, written authorization, lockout/rate limits, and destructive-action gating. Nothing below starts until that's confirmed.

## Universal Phase Flow

```
Scope/ROE → Recon → Enumerate → Gain Access → Escalate (local) →
Credential Access → Lateral Movement → Escalate (domain/cloud) →
Objectives (prove impact) → Persist (if authorized) → Collect evidence → Report → Retest
```

Map each phase to ATT&CK tactics (TA0043→TA0040) so findings and the report speak the same language the blue team uses.

## Guided Web / API Bug Bounty Path

A step-by-step path from a program brief to a filed report. Claude proposes each active step and waits for the hunter's go-ahead before sending any traffic; passive reading and note-taking need no approval. HackerOne's Code of Conduct (effective Dec 10, 2026) forbids fully autonomous hackbots and requires a human to validate every finding, so this path never submits anything itself.

| Step | Skill | Output | Human approval |
|---|---|---|---|
| 0. Intake | `godmode-bb-program-intake` | `scope.md` (targets, exclusions, rate limit, required header, account rules) | Hunter confirms scope.md |
| 1. Passive recon | `godmode-osint-methodology`, `godmode-osint` | Candidate assets, tech notes | None (no target traffic) |
| 2. Asset discovery | `godmode-asset-discovery`, `godmode-subdomain-takeover` | Live in-scope hosts filtered against scope.md | Approve each tool run |
| 3. First pass | `godmode-fast-checking` | Leads list, quick wins | Approve each scan and its rate |
| 4. Stack-specific | `godmode-nextjs-rsc`, `godmode-graphql`, `godmode-websocket-security`, `godmode-edge-misconfiguration`, `godmode-info-disclosure` | Framework and edge leads | Approve each probe |
| 5. Access control | `godmode-idor`, `godmode-access-control`, `godmode-business-logic`, `godmode-api-security`, `godmode-api-abuse`, `godmode-race-condition` | Two-account test results | Approve each request set |
| 6. Auth | `godmode-auth-bypass`, `godmode-account-takeover`, `godmode-session-attacks`, `godmode-jwt`, `godmode-oauth`, `godmode-saml`, `godmode-mfa-bypass`, `godmode-host-header` | Auth findings | Approve each probe |
| 7. Injection and server-side | per-class skills below | Confirmed or rejected leads | Approve each payload batch |
| 8. Client-side | per-class skills below | Confirmed or rejected leads | Approve each probe |
| 9. Gate | `godmode-bb-submission-gate` | FILE / FIX EVIDENCE / DROP per finding | Hunter decides |
| 10. Severity | `godmode-vrt-severity` | VRT node, full CVSS vector | Hunter confirms |
| 11. Report | `godmode-reporting` | Report draft | Hunter re-runs PoC and submits |

AI-specific discipline across the path: `godmode-ai-assisted-hunting`.

### Findings file (findings.md)

Claude creates `findings.md` next to `scope.md` at step 0 and updates it after every approved step. Claude re-reads scope.md before proposing any active step and refuses hosts that do not match.

```markdown
# findings.md - <program> (scope.md retrieved <date>)
## Log (append-only, UTC)
- 2026-12-31T10:05Z step 3 approved: nuclei -l live.txt -tags exposure -rl 5 (hunter: yes)

## Leads (unconfirmed)
| id | host / endpoint | class | signal | next skill | status |
|----|-----------------|-------|--------|------------|--------|
| L1 | api.example.com /v2/invoices/{id} | IDOR | 200 with other user's id | godmode-idor | testing |

## Findings (confirmed, two-account proof)
| id | lead | evidence files | VRT node / CVSS | gate result | submitted (date, id) |
|----|------|----------------|-----------------|-------------|----------------------|

## Dropped (with reason)
- L4 missing HttpOnly flag: non-qualifying per brief
```

## Pick Your Path by Target Type

### External web app / API (bug bounty, external pentest)
1. Scope: `godmode-rules-of-engagement` (pentest) or `godmode-bb-program-intake` (bug bounty)
2. Recon: `godmode-osint-methodology` → `godmode-osint` → `godmode-asset-discovery` → `godmode-subdomain-takeover`
3. Triage fast: `godmode-fast-checking`
4. Server-side and injection: `godmode-sqli`, `godmode-nosql-injection`, `godmode-orm-leak`, `godmode-ssti`, `godmode-xxe`, `godmode-rce`, `godmode-deserialization`, `godmode-ssrf`, `godmode-path-traversal`, `godmode-file-upload`, `godmode-crlf-injection`, `godmode-niche-injection` (LDAP, XPath, ESI, CSV), `godmode-request-smuggling`, `godmode-web-cache-poisoning`, `godmode-host-header`, `godmode-edge-misconfiguration`, `godmode-info-disclosure`, `godmode-nextjs-rsc`
5. Access and logic: `godmode-idor`, `godmode-access-control`, `godmode-business-logic`, `godmode-race-condition`, `godmode-parameter-pollution`, `godmode-graphql`
6. Client-side: `godmode-xss`, `godmode-dom-vulns`, `godmode-cspt`, `godmode-xs-leaks`, `godmode-prototype-pollution`, `godmode-csrf`, `godmode-cors`, `godmode-open-redirect`, `godmode-clickjacking`
7. Auth layer: `godmode-auth-bypass`, `godmode-account-takeover`, `godmode-jwt`, `godmode-oauth`, `godmode-saml`, `godmode-session-attacks`, `godmode-mfa-bypass`
8. API-specific: `godmode-api-security`, `godmode-api-abuse`, `godmode-websocket-security`
9. Defenses in the way: `godmode-waf-bypass`
10. Bug bounty close-out: `godmode-bb-submission-gate` → `godmode-vrt-severity` → `godmode-reporting`; pentest: `godmode-reporting`

### Internal network / Active Directory
1. Map: `godmode-ad-recon` (+ `godmode-netexec` sweep), BloodHound
2. No creds yet: `godmode-relay-poisoning`, `godmode-network-attacks`, `godmode-ipv6-attacks`
3. Get creds: `godmode-kerberoasting`, `godmode-asreproasting`, spray via `godmode-netexec`
4. Escalate: `godmode-ad-acl-abuse`, `godmode-adcs-abuse`, `godmode-delegation-abuse`, `godmode-windows-privesc` / `godmode-linux-privesc`
5. Creds + move: `godmode-credential-access`, `godmode-lateral-movement`
6. Domain takeover: `godmode-dcsync-dcshadow` → (authorized) `godmode-ad-persistence`
7. Evade/validate telemetry: `godmode-windows-defense-evasion`, `godmode-edr-evasion`

### Red-team operation (objective-based, written authorization for each phase)
Plan and run the operation with `godmode-redteam-ops` (objectives, deconfliction, OPSEC log). Entry: `godmode-initial-access`, `godmode-phishing`, `godmode-social-engineering`. Tooling and infrastructure: `godmode-c2-frameworks`, `godmode-payload-development`, `godmode-shellcode`. After access: `godmode-persistence`, `godmode-credential-access`, `godmode-lateral-movement`, `godmode-data-exfiltration` (prove the path with canary data only). Telemetry and clean-up review: `godmode-windows-defense-evasion`, `godmode-edr-evasion`, `godmode-anti-forensics` (use their Detection sections for the purple-team readout). Every step here needs the operation's own approval; none of it belongs in bug bounty work.

### Cloud
`godmode-cloud-privesc` (methodology) → `godmode-aws` / `godmode-azure-entra` / `godmode-gcp`; pivot from web via SSRF (`godmode-ssrf`) to metadata; containers via `godmode-container-escape` / `godmode-kubernetes`; pipelines via `godmode-cicd-pipeline` / `godmode-cicd-secrets`; dependencies via `godmode-supply-chain` / `godmode-dependency-confusion`.

### Wireless
1. Survey: `godmode-wifi` (router) → `godmode-wifi-recon`
2. Wi-Fi by security type: `godmode-wpa2-psk`, `godmode-wpa3-sae`, `godmode-wpa-enterprise`, `godmode-wps`; client-side and protocol: `godmode-evil-twin`, `godmode-deauth-disassoc` (availability-affecting, needs explicit approval), `godmode-krack-fragattacks`
3. Short range and IoT radio: `godmode-bluetooth-classic`, `godmode-bluetooth-ble`, `godmode-zigbee-thread-matter`, `godmode-z-wave`, `godmode-lorawan-sub-ghz`

### Mobile / device
- Mobile: `godmode-android` / `godmode-ios`.
- Devices: `godmode-firmware-analysis`, `godmode-hardware-interfaces`, `godmode-iot-protocols`, `godmode-ics-ot` (safety-critical).

### AI applications
`godmode-llm-security` (prompt injection, output handling), `godmode-mcp-security` (MCP servers, tool poisoning), `godmode-ml-security` (model and pipeline attacks). For using AI in your own hunting: `godmode-ai-assisted-hunting`.

### Specialist research
Binary: `godmode-fuzzing` → `godmode-crash-triage` → `godmode-exploit-development` → `godmode-mitigation-bypass`; also `godmode-vuln-research`, `godmode-vuln-classes`, `godmode-toctou`. Crypto: `godmode-crypto-attacks`, `godmode-tls-attacks`. Social (sanctioned): `godmode-phishing`, `godmode-social-engineering`.

## Decision Prompts (what to ask at each step)

- **Scope written down?** Is there a scope.md (bug bounty) or signed RoE (pentest) that names this host? If not → `godmode-bb-program-intake` / `godmode-rules-of-engagement`.
- **Recon done?** Can I name every in-scope asset and its tech stack? If not → `godmode-asset-discovery`.
- **Stuck for access?** What trust do I already hold (a cred? a foothold? network position?) and which skill converts it to more?
- **Have a shell?** Local escalation → credential access → is there a domain/cloud path up?
- **Reached the objective?** Prove it with a safe PoC and stop; don't over-exploit. → `godmode-bb-submission-gate` (bounty) → `godmode-reporting`.

## Current Techniques & Recent Standards

| Area | Current reference |
|---|---|
| Methodology | PTES, OWASP WSTG, NIST SP 800-115, OSSTMM |
| Tactic mapping | MITRE ATT&CK Enterprise (keep version current) |
| Scoring | CVSS 4.0 (+ 3.1) via `godmode-reporting`; Bugcrowd VRT 1.19.1 via `godmode-vrt-severity` |
| AI-assisted hunting | HackerOne Code of Conduct (Dec 10, 2026): no fully autonomous hackbots, human validates every finding |

## Detection / Defender View

Not applicable (planning skill). Each referenced technique skill carries its own Detection section; use this router to ensure the engagement exercises the detections the client cares about, and to plan a purple-team sequence where defenders watch in real time.

## Remediation

Not applicable (planning skill). Remediation lives in each technique skill and is consolidated in `godmode-reporting`.

## Key References

- PTES — http://www.pentest-standard.org/
- MITRE ATT&CK Enterprise tactics — https://attack.mitre.org/tactics/enterprise/
- OWASP WSTG — https://owasp.org/www-project-web-security-testing-guide/
- NIST SP 800-115 — https://csrc.nist.gov/pubs/sp/800/115/final
- HackerOne Code of Conduct — https://www.hackerone.com/node/457
