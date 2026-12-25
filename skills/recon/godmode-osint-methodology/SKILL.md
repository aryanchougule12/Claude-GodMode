---
name: godmode-osint-methodology
description: "Structured intelligence-collection methodology for authorized recon: run OSINT as a disciplined process rather than ad-hoc googling. Covers the intelligence cycle (planning/direction, collection, processing, analysis, dissemination), writing collection requirements and PIRs, the passive->active escalation ladder, pivoting and link analysis, sock-puppet creation and account OPSEC, attribution/infra separation, de-confliction with the client/other teams, evidence provenance and chain-of-custody, and the legal/ethical limits of 'public' data (PII, breach data, GDPR/CFAA). Load before or during any OSINT effort to structure collection, stay OPSEC-clean, and keep findings defensible; pair with godmode-osint for the tooling."
version: "1.1.0"
last_verified: "2026-12-25"
category: recon
surface: "Intelligence collection process / tradecraft"
severity: info
difficulty: intermediate
triggers:
  - "osint methodology"
  - "intelligence cycle"
  - "collection plan"
  - "collection requirements"
  - "sock puppet"
  - "osint opsec"
  - "pivoting"
  - "link analysis"
  - "de-confliction"
  - "attribution"
  - "evidence handling"
tags:
  - osint
  - methodology
  - opsec
  - tradecraft
  - planning
mitre:
  - TA0043
  - T1591
  - T1593
  - T1596
  - T1597
owasp:
  - "WSTG-INFO-01"
capec:
  - CAPEC-118
  - CAPEC-169
tools:
  - maltego
  - obsidian
  - spiderfoot
  - recon-ng
prerequisites:
  - godmode-rules-of-engagement
related:
  - godmode-osint
  - godmode-asset-discovery
authorization: required
sources:
  - title: "SANS — What Are Sock Puppets in OSINT?"
    url: "https://www.sans.org/blog/what-are-sock-puppets-in-osint"
    kind: blog
  - title: "SANS — What is OPSEC (Operational Security)?"
    url: "https://www.sans.org/blog/what-is-opsec"
    kind: blog
  - title: "Secjuice — The OSINT Intelligence Cycle Part I: Planning and Direction"
    url: "https://www.secjuice.com/osint-intelligence-cycle-part-i-planning-and-direction"
    kind: blog
  - title: "MITRE ATT&CK — Reconnaissance (TA0043)"
    url: "https://attack.mitre.org/tactics/TA0043/"
    kind: standard
  - title: "OSINT Framework — categorised directory of OSINT sources"
    url: "https://osintframework.com/"
    kind: docs
  - title: "OWASP WSTG — Information Gathering"
    url: "https://owasp.org/www-project-web-security-testing-guide/"
    kind: standard
  - title: "PTES — Pre-engagement Interactions & Intelligence Gathering"
    url: "http://www.pentest-standard.org/index.php/Intelligence_Gathering"
    kind: standard
  - title: "Bellingcat — Online Investigation Toolkit (vetted OSINT source/tool directory)"
    url: "https://www.bellingcat.com/resources/2022/10/24/our-most-popular-online-investigation-tools/"
    kind: docs
  - title: "SANS — MGT/SEC OSINT: collection planning & reliability grading guidance"
    url: "https://www.sans.org/blog/what-is-opsec"
    kind: blog
---

# OSINT Methodology — Collection as a Discipline

Tools find data; methodology makes it *intelligence*. The difference between a junior throwing tool output into a report and a professional is a plan: clear questions, a defined collection ladder, disciplined pivoting, clean attribution, and provenance on every fact. This skill is the process layer over `godmode-osint`'s tooling — it keeps collection focused, OPSEC-safe, legally bounded, and defensible.

> **Authorization:** OSINT feels consequence-free; it is not. Profiling people, handling breach/PII data, and creating sock-puppet accounts all carry legal and platform-policy weight. Confirm the engagement permits people/PII collection, sock-puppet use, and the sources you intend to query. Stay inside scope even when a pivot tempts you outside it. See `godmode-rules-of-engagement`.

## Quick Workflow

1. **Plan/Direct** — turn the objective into explicit collection requirements (PIRs): what you must know, why, and what "good enough" looks like.
2. **Prep OPSEC** — stand up attribution infra and sock puppets *before* touching any source.
3. **Collect** — work the passive→active ladder; log every item's source, method and timestamp as you go.
4. **Process** — normalise, dedupe, translate; separate raw data from inference.
5. **Analyse** — pivot and corroborate (≥2 sources); build the link graph; mark confidence.
6. **Disseminate** — structure findings to the requirements; hand off (emails→SE, hosts→asset-discovery).
7. **Iterate & de-conflict** — new leads reopen the cycle; keep the client informed, avoid colliding with other teams.

---

## The Intelligence Cycle

OSINT is not linear googling — it is the classic cycle, and each stage feeds the next (and often loops back).

| Stage | What you actually do | Output |
|---|---|---|
| **Planning / Direction** | Convert the objective into answerable questions (PIRs); decide sources, scope, and stop conditions | Collection plan |
| **Collection** | Gather raw data across the ladder, per the plan; stay in lane | Raw data + provenance log |
| **Processing** | Normalise, dedupe, translate, structure; strip noise | Clean dataset |
| **Analysis** | Pivot, correlate, assess reliability, build the picture | Assessed findings + link graph |
| **Dissemination** | Report to the requirements, in the consumer's terms | Deliverable / hand-off |

Skipping **planning** is the classic failure mode — you burn hours in rabbit holes and set up sock puppets mid-investigation (a tell, and an OPSEC risk). Write the plan first.

### Writing collection requirements (PIRs)

Break the objective into **Priority Intelligence Requirements** — specific questions with a purpose:

```text
Objective: Prepare an authorized phishing + external-attack-surface assessment of Example Corp.

PIR-1  What email format does Example Corp use?            -> enables address generation for phishing
PIR-2  Which staff are in IT/helpdesk/finance?             -> target selection + pretext design
PIR-3  What external hosts/apps does Example Corp expose?  -> hand to asset-discovery
PIR-4  Have Example Corp creds appeared in breaches?       -> authorized spray candidates
PIR-5  What tech stack / vendors are in use?               -> pretext + vuln mapping

For each PIR, record: known / learnable / unknowable, chosen sources, and "good enough" bar.
```

Separating **what is known, what is learnable, and what is unknowable** (ASIS/secjuice planning model) stops you chasing data that doesn't exist and tells you when a PIR is satisfied.

---

## OPSEC: Attribution Infrastructure & Sock Puppets

Set this up **before** collection — the first query from your real browser/IP is a mistake you can't undo.

### Attribution separation

```text
- Dedicated collection machine/VM (clean snapshot, no personal logins, no org SSO).
- Separate browser profiles per persona; containerise (Firefox containers / separate profiles).
- Network path that doesn't deanonymise AND doesn't trip platform flags (see VPN note below).
- No personal accounts, cookies, password managers, or autofill on the collection box.
- Time-zone / language / locale of the machine consistent with the persona.
```

### Sock puppets (authorized use only)

A sock puppet is a fictitious online identity used to conceal the investigator and to reach data that requires an account (SANS). Rules that keep them alive and legal:

- **Get permission first** — confirm the engagement explicitly allows sock-puppet accounts; some orgs/platforms forbid them.
- **Don't impersonate a real person** — use plausible fictional identities; impersonation is often illegal and against platform ToS.
- **Avoid VPN/Tor at account creation** — social platforms flag datacentre/VPN IPs and lock new accounts; create from a residential-looking path, then operate carefully (SANS).
- **Age the account** — build a believable history (profile photo via an AI-generated/consented face not a stolen one, posts, connections) *before* using it operationally; brand-new empty accounts are obvious and get banned.
- **Compartmentalise** — one persona per investigation thread; never cross-contaminate personas or link them to each other or to you.
- **Minimise footprint** — connecting/viewing profiles can notify the target (LinkedIn "who viewed you"). Prefer logged-out or cached views where possible; know which actions are visible.

### What NOT to do

Using personal accounts/devices for collection, logging in with found credentials, friending/engaging targets without authorization, or storing collected PII on personal systems are the common investigator mistakes (SANS OPSEC) — all are avoidable with the setup above.

---

## The Passive → Active Collection Ladder

Climb only as high as the objective and scope require; each rung is louder.

```text
Rung 0  Fully passive, third-party cache  — CT logs, passive DNS, Shodan/Censys cache,
                                            breach DBs, archived pages. Target sees nothing.
Rung 1  Passive, logged-out web           — search dorks, public profiles, cached docs.
Rung 2  Account-based (sock puppet)        — LinkedIn, gated forums, paid data brokers.
Rung 3  Light active touch                 — single DNS resolve, one HTTP GET, favicon hash.
Rung 4  Direct active enum                 — subdomain brute, port scan, content discovery.
                                            (hand to godmode-asset-discovery; needs active scope)
```

Keep Rungs 0–2 for building the picture; only cross into 3–4 once the picture justifies it and active testing is in scope. The jump from Rung 2 to Rung 3 is the moment "recon" becomes "touching the target" — treat it as a decision point, not a reflex.

---

## Pivoting & Link Analysis

Intelligence value is in the *connections*. A pivot takes one datum and finds everything linked to it.

```text
Common pivots:
  email ------> breach corpora, username, gravatar, social profiles, git commits
  username ---> cross-platform accounts (Sherlock/Maigret), forum posts, leaks
  domain -----> registrant (reverse-whois), NS/MX reuse, CT SANs, analytics/adsense IDs
  IP/ASN -----> co-hosted domains, cert reuse, Shodan org, netblock neighbours
  person -----> employer, projects, tech stack, conference talks, geotagged photos
  doc --------> author/username metadata, software version, internal paths
```

Model it as a graph (Maltego, or a notes graph like Obsidian). Two rules keep it honest:

1. **Corroborate before you connect** — one shared Google Analytics ID or reused NS is suggestive, not proof. Require ≥2 independent signals before attributing an asset/person to the target.
2. **Watch for false links** — shared hosting, CDNs, parked domains and common infra create spurious edges that drag unrelated orgs into scope. Prune them.

---

## Processing, Analysis & Confidence

- **Separate raw from inference.** A LinkedIn title is raw; "this person administers the VPN" is inference — label it.
- **Rate reliability.** Use a simple scheme (e.g. NATO-style source reliability A–F × info credibility 1–6, or just high/med/low) so the reader knows what to trust.
- **Assess, don't dump.** Answer the PIRs. Tool output is evidence, not a finding; the finding is your assessed conclusion against the question.

---

## Evidence, Provenance & Chain of Custody

Every item that enters the report needs provenance — it's what makes findings defensible and re-verifiable.

```text
Per item, record:
  value | source(s) | collection method | UTC timestamp | persona used | in-scope (y/n) | confidence
Capture:
  - full-page screenshots WITH visible URL + system clock/timestamp
  - raw tool output saved to the case folder (don't rely on memory/paraphrase)
  - archive volatile pages (web.archive.org save, or local WARC) — pages change/vanish
Store: encrypted case folder; PII minimised; retention + destruction per the RoE.
```

Hash evidence files if the engagement may be disputed; keep a simple log of who accessed the case data.

---

## De-confliction

Recon that looks like an attack can trigger incident response or collide with another team.

- **Agree a de-confliction channel** with the client contact up front: a way to confirm "that spike/alert was us."
- **Announce active phases** (Rung 3+) if the RoE requires notice; keep an activity log with timestamps and source IPs so the blue team can correlate.
- **Avoid team collisions** — if red team + another vendor are both scoping, coordinate so you don't duplicate noise or burn each other's access.
- **Stop conditions:** define when to pause (a real incident, out-of-scope discovery, evidence of a *prior* compromise — report that immediately, don't dig).

---

## Current Techniques & Recent Tooling / Data Sources

| Date | Methodology / tooling shift | Why it matters | Source |
|---|---|---|---|
| 2023–present | **PIR-driven collection plans** adopted from intel tradecraft into commercial OSINT | Keeps collection scoped and auditable; defines "done" per question | Secjuice intelligence cycle |
| 2023–present | **AI-generated sock-puppet faces + content** raise realism *and* detection risk | Platforms now detect GAN faces; age real-looking personas, avoid obvious generators | SANS sock puppets |
| ongoing | **Graph-first analysis** (Maltego / notes graphs) over flat spreadsheets | Surfaces non-obvious links; makes false-link pruning explicit | OSINT Framework |
| ongoing | **Archive-on-collect** (WARC / web.archive save) as standard practice | Public pages change/vanish; provenance requires a frozen copy | PTES / tradecraft |
| ongoing | **Reliability grading** of sources in reports | Separates fact from inference for the consumer; reduces over-trust | Secjuice / intel doctrine |
| 2024–present | **Operators run the same scanners defenders do** (TruffleHog/SpiderFoot in adversary workflows) raising the bar on OPSEC and de-confliction | Your collection can look identical to an attacker's — announce active phases and log them | Qualys / tradecraft |
| ongoing | **Vetted source directories** (Bellingcat toolkit, OSINT Framework) curate live, legal sources as platforms deprecate APIs | Keeps the collection plan pointed at sources that still exist and are in-policy | Bellingcat / OSINT Framework |

## Collection Playbook & Templates

The process above is the method; the **ready-to-use templates** — a fill-in PIR/collection-plan sheet, the full pivot-and-link-analysis recipe table (email↔username↔domain↔IP↔person↔doc), the sock-puppet stand-up checklist, the passive→active ladder decision gate, the evidence/provenance log schema, the NATO-style reliability grid, and a de-confliction one-pager — are in [`arsenal.md`](arsenal.md) in this skill folder. Load it when scoping a collection effort or writing up findings.

Inline quick-reference (the single biggest quality levers):

```text
PIR template:   <question> | purpose/why | known / learnable / unknowable | sources | "good enough" bar
Provenance:     value | source(s) | method | UTC | persona | in-scope(y/n) | confidence(A1..F6)
Ladder gate:    Rung 0-2 passive (no target touch) ── decision point ──> Rung 3-4 active (needs scope)
Corroborate:    >=2 independent signals before you attribute an asset/person; prune false links
```

## Detection / Defender View

Methodology is invisible, but the collection it drives can be caught — and good tradecraft is about staying under these:

- **Platform-side:** LinkedIn/social "profile view" notifications, new-account anti-fraud flags on sock puppets, and connection requests from thin personas tip off alert staff.
- **Canary tokens / honey-profiles:** seeded fake employees, honey-emails, and canary documents fire when a persona engages them — detecting the *collection*, not just later use.
- **CT / brand monitoring:** catches the recon's downstream (new certs, typosquats) rather than your queries.
- **De-confliction logs** are the legitimate "detection": the client correlates your announced activity against alerts so real threats stand out from the test.
- **Active rungs are logged** on the target (DNS, HTTP, scans) — the ladder exists precisely to keep the loud stuff deliberate.

## Remediation

For the client, methodology-level defence means reducing what disciplined collection can learn and detecting persona activity:

- **Reduce collectable signal:** staff OSINT-awareness training (LinkedIn oversharing, geotags, project names), metadata scrubbing, and minimal public org charts.
- **Detect personas:** honey-profiles and canary tokens on key staff/assets; monitoring for thin/new accounts engaging employees; report-phishing culture.
- **CT / brand / breach monitoring** so the org sees its own exposure before an attacker weaponises it.
- **Incident readiness:** a clear process so suspected recon is triaged and de-conflicted rather than ignored.

## Engagement Cheatsheet

```text
# 1. PLAN  -> write PIRs: known / learnable / unknowable + sources + "good enough"
# 2. OPSEC -> clean VM, per-persona browser profiles, aged sock puppet, no personal accounts
# 3. LADDER-> Rung 0-2 passive (CT, passive DNS, dorks, LinkedIn via puppet)
#             cross to Rung 3-4 only with active scope (hand to godmode-asset-discovery)
# 4. PIVOT -> email<->username<->domain<->IP<->person; graph it (Maltego/Obsidian)
# 5. CORROBORATE -> >=2 independent sources before attributing; prune false links
# 6. LOG   -> value|source|method|UTC|persona|in-scope|confidence; archive volatile pages
# 7. REPORT-> answer the PIRs with graded reliability; de-conflict; hand off
```

## Pitfalls & OPSEC

- **No plan = rabbit holes.** Write PIRs first; it's the single biggest quality lever.
- **Setting up personas mid-op** is a tell and an OPSEC leak — do it before collection.
- **Scope drift via pivots** — a juicy lead outside scope is still outside scope. Note it, don't chase it.
- **Treating "public" as "free"** — breach/PII data and sock puppets carry legal/ToS risk; confirm permission and minimise/encrypt/destroy data.
- **Persona hygiene failures** — reusing a puppet across cases, VPN at signup, or a stolen profile photo gets accounts banned and can expose you.
- **Confusing evidence with conclusion** — label raw vs. inference; grade reliability; corroborate before you assert.
- **Forgetting de-confliction** — unannounced active recon can trigger a real IR response and waste the client's time.

## Key References

- MITRE ATT&CK Reconnaissance — TA0043; T1591 (org info), T1593 (open websites/domains), T1596 (open technical DBs), T1597 (closed sources) — https://attack.mitre.org/tactics/TA0043/
- CAPEC-118 (collect & analyze information), CAPEC-169 (footprinting)
- Secjuice — The OSINT Intelligence Cycle Part I: Planning & Direction — https://www.secjuice.com/osint-intelligence-cycle-part-i-planning-and-direction
- SANS — Sock Puppets in OSINT — https://www.sans.org/blog/what-are-sock-puppets-in-osint ; What is OPSEC — https://www.sans.org/blog/what-is-opsec
- PTES — Intelligence Gathering — http://www.pentest-standard.org/index.php/Intelligence_Gathering
- OSINT Framework — https://osintframework.com/ ; OWASP WSTG Information Gathering — https://owasp.org/www-project-web-security-testing-guide/
