---
name: godmode-engagement-workflow
description: "The orchestration map for the whole GodMode library: given a target type (external web/app, internal network/AD, cloud, wireless, mobile, device) and a phase (recon, access, escalation, lateral movement, objectives, reporting), it routes to the right godmode-* skills in the right order. Load at the start of an authorized engagement to plan the kill chain, or mid-engagement to decide what to do next and which skill to pull in. A planning/index skill, not an exploitation skill."
version: "1.0.0"
last_verified: "2026-12-25"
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
    kind: standard
---

# Engagement Workflow — The Kill-Chain Router

This skill ties the library together. It doesn't exploit anything itself — it tells you, for the target and phase in front of you, which `godmode-*` skill to load next. Start here (after confirming scope) and return to it whenever you're deciding the next move.

> **Authorization first.** Always run `godmode-rules-of-engagement` before any active step: scope, written authorization, lockout/rate limits, and destructive-action gating. Nothing below starts until that's confirmed.

## Universal Phase Flow

```
Scope/ROE → Recon → Enumerate → Gain Access → Escalate (local) →
Credential Access → Lateral Movement → Escalate (domain/cloud) →
Objectives (prove impact) → Persist (if authorized) → Collect evidence → Report → Retest
```

Map each phase to ATT&CK tactics (TA0043→TA0040) so findings and the report speak the same language the blue team uses.

## Pick Your Path by Target Type

### External web app / API (bug bounty, external pentest)
1. Recon: `godmode-asset-discovery` → `godmode-osint`
2. Triage fast: `godmode-fast-checking`
3. By class: `godmode-sqli`, `godmode-xss`, `godmode-ssrf`, `godmode-ssti`, `godmode-xxe`, `godmode-rce`, `godmode-idor`, `godmode-access-control`, `godmode-business-logic`, `godmode-file-upload`, `godmode-deserialization`, `godmode-request-smuggling`, `godmode-race-condition`, `godmode-prototype-pollution`, `godmode-graphql`, `godmode-csrf`, `godmode-cors`, `godmode-open-redirect`, `godmode-web-cache-poisoning`, `godmode-clickjacking`, `godmode-parameter-pollution`
4. Auth layer: `godmode-jwt`, `godmode-oauth`, `godmode-saml`, `godmode-auth-bypass`, `godmode-session-attacks`, `godmode-mfa-bypass`
5. API-specific: `godmode-api-security`, `godmode-api-abuse`, `godmode-websocket-security`
6. Defenses in the way: `godmode-waf-bypass`
7. Write up: `godmode-reporting`

### Internal network / Active Directory
1. Map: `godmode-ad-recon` (+ `godmode-netexec` sweep), BloodHound
2. No creds yet: `godmode-relay-poisoning`, `godmode-network-attacks`, `godmode-ipv6-attacks`
3. Get creds: `godmode-kerberoasting`, `godmode-asreproasting`, spray via `godmode-netexec`
4. Escalate: `godmode-ad-acl-abuse`, `godmode-adcs-abuse`, `godmode-delegation-abuse`, `godmode-windows-privesc` / `godmode-linux-privesc`
5. Creds + move: `godmode-credential-access`, `godmode-lateral-movement`
6. Domain takeover: `godmode-dcsync-dcshadow` → (authorized) `godmode-ad-persistence`
7. Evade/validate telemetry: `godmode-windows-defense-evasion`, `godmode-edr-evasion`

### Cloud
`godmode-cloud-privesc` (methodology) → `godmode-aws` / `godmode-azure-entra` / `godmode-gcp`; pivot from web via SSRF (`godmode-ssrf`) to metadata; containers via `godmode-container-escape` / `godmode-kubernetes`; pipelines via `godmode-cicd-pipeline` / `godmode-cicd-secrets`; dependencies via `godmode-supply-chain` / `godmode-dependency-confusion`.

### Wireless / mobile / device
- Wireless: `godmode-wifi` (router) → recon/attack skills per protocol.
- Mobile: `godmode-android` / `godmode-ios`.
- Devices: `godmode-firmware-analysis`, `godmode-hardware-interfaces`, `godmode-iot-protocols`, `godmode-ics-ot` (safety-critical).

### Specialist research
Binary: `godmode-fuzzing` → `godmode-crash-triage` → `godmode-exploit-development` → `godmode-mitigation-bypass`; also `godmode-vuln-research`, `godmode-vuln-classes`, `godmode-toctou`. Crypto: `godmode-crypto-attacks`, `godmode-tls-attacks`. AI: `godmode-llm-security`, `godmode-ml-security`. Social (sanctioned): `godmode-phishing`, `godmode-social-engineering`.

## Decision Prompts (what to ask at each step)

- **Recon done?** Can I name every in-scope asset and its tech stack? If not → `godmode-asset-discovery`.
- **Stuck for access?** What trust do I already hold (a cred? a foothold? network position?) and which skill converts it to more?
- **Have a shell?** Local escalation → credential access → is there a domain/cloud path up?
- **Reached the objective?** Prove it with a safe PoC and stop — don't over-exploit. → `godmode-reporting`.

## Current Techniques & Recent Standards

| Area | Current reference |
|---|---|
| Methodology | PTES, OWASP WSTG, NIST SP 800-115, OSSTMM |
| Tactic mapping | MITRE ATT&CK Enterprise (keep version current) |
| Scoring | CVSS 4.0 (+ 3.1) via `godmode-reporting` |

## Detection / Defender View

Not applicable (planning skill). Each referenced technique skill carries its own Detection section; use this router to ensure the engagement exercises the detections the client cares about, and to plan a purple-team sequence where defenders watch in real time.

## Remediation

Not applicable (planning skill). Remediation lives in each technique skill and is consolidated in `godmode-reporting`.

## Key References

- PTES — http://www.pentest-standard.org/
- MITRE ATT&CK Enterprise tactics — https://attack.mitre.org/tactics/enterprise/
- OWASP WSTG — https://owasp.org/www-project-web-security-testing-guide/
- NIST SP 800-115 — https://csrc.nist.gov/pubs/sp/800/115/final
