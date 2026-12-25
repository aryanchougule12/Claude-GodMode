---
name: godmode-redteam-ops
description: "End-to-end red-team engagement methodology and operations: engagement planning and scoping, objective/threat-emulation design, attack infrastructure (C2 servers, redirectors, domain categorization, redirector-to-team-server separation), OPSEC discipline, the full kill chain (recon → initial access → execution → persistence → privesc → defense evasion → cred access → discovery → lateral movement → collection → C2 → exfil → impact), deconfliction with the blue team, and reporting. The connective tissue that sequences the other godmode skills. Load when planning or running a full engagement, standing up C2/redirector infrastructure, making OPSEC decisions, deconflicting, or structuring the final report."
version: "1.0.0"
last_verified: "2026-12-25"
category: infrastructure
surface: "Full red-team engagement / threat emulation"
severity: critical
difficulty: expert
triggers:
  - "red team engagement"
  - "red team operations"
  - "c2 infrastructure"
  - "redirector setup"
  - "domain categorization"
  - "opsec red team"
  - "kill chain"
  - "threat emulation"
  - "deconfliction"
  - "engagement planning"
  - "red team report"
tags:
  - red-team
  - operations
  - c2
  - opsec
  - methodology
  - purple-team
mitre:
  - TA0042
  - TA0011
  - TA0010
  - T1583
  - T1583.001
  - T1583.004
  - T1583.006
  - T1584
  - T1585
  - T1587
  - T1588
  - T1608
  - T1071
  - T1071.001
  - T1071.004
  - T1090
  - T1090.004
  - T1095
  - T1102
capec:
  - CAPEC-151
tools:
  - cobalt-strike
  - mythic
  - sliver
  - havoc
  - nginx
  - socat
  - redelk
prerequisites:
  - godmode-rules-of-engagement
related:
  - godmode-initial-access
  - godmode-edr-evasion
  - godmode-payload-development
  - godmode-windows-defense-evasion
authorization: required
sources:
  - title: "Red Team Development and Operations (Vest & Tubberville) — redteam.guide"
    url: "https://redteam.guide/"
    kind: standard
  - title: "MITRE ATT&CK — Resource Development (TA0042)"
    url: "https://attack.mitre.org/tactics/TA0042/"
    kind: standard
  - title: "MITRE ATT&CK — Command and Control (TA0011)"
    url: "https://attack.mitre.org/tactics/TA0011/"
    kind: standard
  - title: "The DFIR Report — Cobalt Strike, a Defender's Guide (Part 2)"
    url: "https://thedfirreport.com/2022/01/24/cobalt-strike-a-defenders-guide-part-2/"
    date: "2022-01"
    kind: research
  - title: "Hunt.io — Detecting the RedGuard C2 Redirector"
    url: "https://hunt.io/blog/detecting-redguard-c2-redirector"
    kind: research
  - title: "Vectra — Is there still value in JA3 fingerprinting?"
    url: "https://www.vectra.ai/blogpost/is-there-still-value-in-ja3-fingerprinting"
    kind: blog
  - title: "MITRE ATT&CK — Dynamic Resolution: Domain Fronting (T1090.004)"
    url: "https://attack.mitre.org/techniques/T1090/004/"
    kind: standard
  - title: "Sliver C2 — Wiki/Documentation"
    url: "https://github.com/BishopFox/sliver/wiki"
    kind: tool
---

# Red Team Operations — Engagement Methodology & Infrastructure

A red-team engagement is a disciplined, goal-oriented emulation of a real adversary against an authorized target, measured by what the defenders detect and how they respond — not by how many boxes you pop. This skill is the spine that sequences every other godmode skill into one operation: plan it, build the infrastructure, run the kill chain with OPSEC discipline, deconflict with the client, and report it so it improves their defenses.

> **Authorization:** Everything here is strictly for engagements governed by a signed Rules of Engagement with defined scope, objectives, timeframe, emergency contacts, and legal authority (penetration-test agreement / engagement letter). No action — including infrastructure that merely *targets* the client — proceeds without it. See `godmode-rules-of-engagement`.

## Quick Workflow

1. **Plan & scope** — objectives, threat model to emulate, scope boundaries, ROE, deconfliction channel, success criteria, abort conditions.
2. **Stand up infrastructure** — C2 team server(s), layered redirectors, categorized domains, phishing infra, logging (RedELK) — all isolated from your identity.
3. **Recon** — passive then active external mapping (`godmode-osint`, `godmode-asset-discovery`).
4. **Initial access** — choose a vector (`godmode-initial-access`), land a foothold.
5. **Operate the kill chain** — execution → persistence → privesc → defense evasion → cred access → discovery → lateral movement → collection, each tied to its skill.
6. **C2 & exfil** — maintain quiet, resilient comms; prove exfil impact safely.
7. **Achieve objectives**, capture evidence, then **deconflict / clean up**.
8. **Report** — narrative + timeline + detections observed + remediation, built for a purple-team outcome.

---

## 1. Engagement Planning

### Define the operation
- **Objective-based, not vuln-based.** Agree concrete goals ("obtain domain admin," "access the crown-jewel database," "demonstrate ransomware pre-conditions without detonation"). The objective shapes every later choice.
- **Threat emulation profile.** Decide which adversary behavior set you emulate (e.g. an ATT&CK-mapped intrusion-set playbook). This keeps the engagement realistic and gives the blue team a concrete detection target.
- **Engagement style.** Full black-box, assumed-breach (start with a foothold/creds to maximize coverage per dollar), or purple-team collaborative (run techniques with the blue team watching). Assumed-breach is often the highest-value for defensive improvement.

### Rules of engagement essentials
Scope (in/out IP ranges, domains, people, physical sites), permitted techniques (is phishing allowed? physical? DoS — almost always **no**?), timeframe and allowed hours, **data-handling** rules (no real PII exfil; use canaries), emergency/deconfliction contacts on both sides, and explicit **abort/stop conditions**. Record the legal authority. Detail in `godmode-rules-of-engagement`.

---

## 2. Attack Infrastructure (TA0042)

The goal: **resilient, attributable-to-no-one, and separable** so that a burned redirector never exposes the team server or the operators.

### Layered architecture (the standard pattern)

```text
[ target ] --> [ categorized domain ] --> [ redirector(s) ] --> [ C2 team server ]
                   (DNS / HTTPS)            (nginx/socat/CDN)      (Cobalt Strike /
                                            filter + forward        Mythic / Sliver /
                                            valid traffic only)      Havoc)
```

- **Team server (T1583.004):** never touches the target directly. Only redirectors talk to it; it only accepts connections from its redirectors (firewall/host allowlist).
- **Redirectors (T1090):** proxy only *valid* C2 traffic (correct URI/UA/host header per the C2 profile) to the team server and send everything else (scanners, researchers, sandboxes) to a decoy or the real site. RedGuard/nginx/socat/Apache mod_rewrite patterns. Separate **payload-staging**, **C2**, and **phishing** redirectors so burning one doesn't burn the others.
- **Categorized domains (T1583.001):** aged domains with legitimate web categorization (business, health, etc.) so proxies and SEGs allow traffic. Avoid freshly-registered or miscategorized domains.
- **Comms channels (T1071):** HTTPS (T1071.001) with a tuned malleable/HTTP profile is the default; DNS (T1071.004) for restrictive egress; legitimate web services (T1102) for low-and-slow blending. **Domain fronting (T1090.004)** is largely dead at major CDNs (providers disabled it; see MITRE and Black Hills notes) — don't plan around it as a default.
- **Logging:** run **RedELK** or equivalent so you have your own operational log of every beacon, redirector hit, and detection — essential for the report and for noticing when you've been caught.

### C2 framework selection
Cobalt Strike (mature, well-signatured — blue teams know it cold), **Sliver**, **Mythic**, and **Havoc** are common. Pick based on target's detection maturity, needed platform coverage, and how heavily the framework's defaults are signatured. Whatever you pick, **change the defaults** — see OPSEC below.

---

## 3. OPSEC Discipline

OPSEC is the discipline of not being fingerprinted, attributed, or trivially detected. The DFIR Report's Cobalt Strike defender's guide and Hunt.io's RedGuard analysis are, in effect, the checklist of mistakes to avoid.

- **Kill network fingerprints.** Default C2 TLS certs and server behavior produce stable **JARM/JA3S** fingerprints that defenders and internet scanners (Shodan/Censys) use to find team servers. Use valid certs, tune the TLS stack, and randomize fingerprints (RedGuard randomizes JARM at startup). But note **JA3 is easily spoofed and increasingly deprioritized** by defenders (Vectra) — don't rely on it as your only concern; behavior matters more.
- **Tune the C2 profile.** Default malleable profiles, URIs, user-agents, sleep/jitter, and named pipes are heavily signatured. Customize traffic to mimic a real application, set **sleep + jitter** so beacon timing isn't periodic, and avoid default named-pipe and spawn-to settings.
- **Infra hygiene.** Don't reuse IPs/domains across clients; don't let the team server be directly internet-reachable; don't register domains traceable to you; segregate operator identity from ops infra.
- **Host-side footprint.** Match beacon process/injection choices to the EDR present (see `godmode-edr-evasion`); avoid noisy parent-child chains and default spawn targets; prefer living-off-the-land where it blends.
- **Tempo.** Go slow. Loud enumeration, mass scanning from C2 egress, and rapid lateral movement are the easiest things to catch.

---

## 4. The Kill Chain — Skill Map

Run the operation as a chain; each stage maps to an ATT&CK tactic and (where built) a godmode skill. Stop at the quietest action that achieves the objective.

| Stage | Tactic | Godmode skill / action |
|---|---|---|
| Recon | TA0043 | `godmode-osint`, `godmode-asset-discovery` |
| Resource dev | TA0042 | *this skill* — infra, domains, payload staging |
| Initial access | TA0001 | `godmode-initial-access` |
| Execution | TA0002 | loader/user-exec → `godmode-payload-development` |
| Persistence | TA0003 | (per-platform skill) — prefer reversible, documented |
| Privilege escalation | TA0004 | `godmode-privesc` (per OS) |
| Defense evasion | TA0005 | `godmode-edr-evasion`, `godmode-windows-defense-evasion` |
| Credential access | TA0006 | credential-dumping skill (gate carefully) |
| Discovery | TA0007 | low-noise host/domain/AD enumeration |
| Lateral movement | TA0008 | per-protocol skill; respect scope boundaries |
| Collection | TA0009 | target the objective data only; canaries |
| Command & control | TA0011 | *this skill* — profiles, channels, resilience |
| Exfiltration | TA0010 | prove with a benign canary, not real data |
| Impact | TA0040 | **demonstrate pre-conditions; never detonate** |

**Impact discipline:** for ransomware/destructive emulation, prove you *reached* the position (e.g. write access to backups, ability to push to all endpoints) — never actually encrypt, wipe, or disrupt. That boundary is non-negotiable and part of ROE.

---

## 5. Deconfliction

- Keep a **real-time activity log** (timestamp, source IP, target, technique, ATT&CK ID). When the blue team sees something and asks "was that you?", you must answer in minutes.
- Maintain a two-way **deconfliction channel** with a named client contact for the duration.
- Agree a **stop condition** and honor it instantly (e.g. real incident in progress, production impact, out-of-scope system touched).
- If you accidentally touch out-of-scope or cause unintended impact, **report immediately** — concealment destroys the engagement's value and trust.

---

## 6. Current Techniques & Recent CVEs

| Date | Trend | Applies to | Notes / Source |
|---|---|---|---|
| ongoing | **JARM/JA3S discovery** of default C2 team servers via internet scanning | Un-tuned Cobalt Strike/other C2 | Hunt.io RedGuard; DFIR Report defender's guide |
| ongoing | **JA3 spoofing / deprioritization** — randomization both evades and is itself a signal | TLS fingerprint-based detection | Vectra |
| ~2018→ | **Domain fronting disabled** at major CDNs | AWS/Azure/Google/Cloudflare | MITRE T1090.004 — don't rely on it |
| ongoing | **Non-CS frameworks** (Sliver/Mythic/Havoc) to dodge CS-specific signatures | Mature blue teams | BishopFox Sliver wiki |

CVEs enter an engagement through `godmode-initial-access` (T1190) and privesc skills — verify every one against its vendor advisory; never cite from memory.

---

## 7. Reporting (purple-team outcome)

A red-team report that only lists "we got domain admin" is a failure. Deliver:
- **Executive summary** — objectives, whether achieved, business-risk narrative.
- **Attack narrative + timeline** — the story, mapped to **ATT&CK** stage by stage, with timestamps.
- **Detection analysis** — for each key technique: *did the blue team detect it? alert? respond? how fast?* This is the single most valuable section.
- **Evidence** — screenshots, hashes, safe-PoC artifacts (no real PII).
- **Findings + remediation** — prioritized, concrete, tied to the detections that were missing.
- **Reproduction detail** so the blue team can build/validate detections.

---

## Detection / Defender View

How defenders catch an operation like this — build your OPSEC to survive each, and report which ones the client has.

### Infrastructure detection
- **ATT&CK data source: Network Traffic / Internet Scan.** JARM/JA3S fingerprinting of exposed C2 (Shodan/Censys sweeps), default/self-signed certs, suspicious TLS stacks, newly-registered or miscategorized domains, redirector topologies.
- **C2 traffic analytics:** periodic beacon timing (low jitter), default malleable URIs/user-agents, DNS tunneling volume/entropy anomalies, long-lived connections to rare destinations, data-size asymmetry on egress.
- **Threat intel feeds** listing known C2 IPs/domains and framework signatures (the DFIR Report guide catalogs Cobalt Strike indicators defenders hunt).

### Host detection (rolls up the other skills)
- **Process/parent-child** anomalies from delivery and execution (`godmode-initial-access` detection section), injection events (`godmode-payload-development`), AMSI/ETW tampering (`godmode-windows-defense-evasion`), driver loads (`godmode-edr-evasion`).
- **Named pipes** matching C2 defaults; **spawn-to** processes with no command line; beacon memory patterns (signatured sleeping beacons).

### Behavioral / identity
- Discovery bursts (AD enumeration), credential-access events (LSASS access), lateral-movement auth patterns (new source→many dests), off-hours activity, and impossible sequences across hosts.

### Hunting
- Correlate a single operation across stages: initial exec → injection → LSASS touch → new remote auth → external beacon. The **chain** is far more detectable than any single step, which is the whole point of a well-sequenced defense.

---

## Remediation

Defensive improvements the engagement should drive (report these):
- **Detect the chain, not just steps:** build analytics that correlate initial-access → execution → credential-access → lateral → C2 across the ATT&CK stages observed.
- **Network:** egress filtering and TLS inspection where feasible; block/alert on newly-seen domains and rare destinations; monitor DNS volume/entropy; threat-intel on C2 fingerprints (JARM/JA3S) while knowing their limits.
- **Endpoint:** deploy and tune EDR (kernel telemetry, not just userland hooks), enable **ASR** and **WDAC/App Control** (see `godmode-windows-defense-evasion`), alert on injection / LSASS access / driver loads.
- **Identity:** phishing-resistant MFA, least privilege, tiered admin, monitor for discovery and anomalous auth.
- **Process:** run regular purple-team exercises; feed every missed detection from this report into a detection-engineering backlog; rehearse incident response against the documented timeline.

---

## Engagement Cheatsheet

```text
# PLAN:   objective + threat profile + ROE + deconfliction contact + abort condition
# BUILD:  team server (isolated) <- redirectors (filter valid C2 only) <- categorized domain
#         separate payload / C2 / phishing redirectors;  RedELK logging on
# TUNE:   custom C2 profile, valid TLS cert, randomized JARM, sleep+jitter, non-default pipes
# RUN:    recon -> initial access -> exec -> persist -> privesc -> evade -> creds
#         -> discover -> lateral -> collect -> C2/exfil(canary) -> prove impact (never detonate)
# SAFE:   log every action w/ ATT&CK ID + timestamp;  deconflict in minutes;  honor stop
# REPORT: narrative + ATT&CK timeline + WHAT BLUE DETECTED + remediation + repro detail
```

## Pitfalls & OPSEC

- **Default C2 settings are the #1 giveaway** — un-tuned certs, profiles, pipes, and JARM get team servers found by internet scanners before you even phish.
- **Domain fronting is not a free pass anymore** — major CDNs killed it; don't architect around it.
- **Going fast loses engagements** — mass scanning from C2 egress and rapid lateral movement are trivially detected; tempo is OPSEC.
- **Burning shared infra** — reusing a domain/IP across stages or clients means one detection collapses the whole operation; segregate.
- **No activity log = no deconfliction** — you *will* be asked "was that you?"; if you can't answer instantly you've failed the client.
- **Scope drift and unintended impact** — trust is the product; touch out-of-scope or cause impact and you disclose immediately, never conceal.
- **A report without the detection story** wastes the engagement — the deliverable's value is what it teaches the defenders.

## Key References

- ATT&CK: TA0042, TA0011, TA0010; T1583 (+.001/.004/.006), T1584, T1585, T1587, T1588, T1608, T1071 (+.001/.004), T1090 (+.004), T1095, T1102. CAPEC-151.
- Red Team Development and Operations (Vest & Tubberville) — https://redteam.guide/
- MITRE ATT&CK — Resource Development / Command and Control — https://attack.mitre.org/tactics/TA0042/
- The DFIR Report — Cobalt Strike, a Defender's Guide (Part 2) — https://thedfirreport.com/2022/01/24/cobalt-strike-a-defenders-guide-part-2/
- Hunt.io — Detecting the RedGuard C2 Redirector — https://hunt.io/blog/detecting-redguard-c2-redirector
- Vectra — Value of JA3 fingerprinting — https://www.vectra.ai/blogpost/is-there-still-value-in-ja3-fingerprinting
- MITRE ATT&CK — Domain Fronting (T1090.004) — https://attack.mitre.org/techniques/T1090/004/
- BishopFox Sliver C2 — https://github.com/BishopFox/sliver/wiki
