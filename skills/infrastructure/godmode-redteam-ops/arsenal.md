# Red Team Ops — C2 & Infrastructure Landscape with Detection (`godmode-redteam-ops`)

**Concept + detection reference for planning and reporting, not a build guide.** Each entry names a C2 framework, infrastructure pattern, or OPSEC concept, states what a red team uses it for and its detection posture, and gives the defender observable + detection + the OPSEC mitigation that *reduces* (never removes) the signal. It deliberately contains no redirector configurations, malleable-C2 profiles, domain-fronting recipes, or C2 install steps — only the landscape and the purple-team detection story. Authorized engagements only, under a signed ROE with a deconfliction contact.

Legend: JARM = active TLS-server fingerprint; JA3S/JA4S = TLS server-response fingerprints; JA4+ = the JA4/JA4S/JA4X suite; NOD = newly-observed-domain.

---

## 1. C2 framework landscape (selection + detection posture)

| Framework | Notes (why chosen) | Detection posture | Known indicators defenders use |
|---|---|---|---|
| Cobalt Strike | mature, feature-rich | **heavily signatured** — blue teams know it cold | default malleable URIs/UAs, named pipes, JARM, sleeping-beacon memory patterns (DFIR Report guide) |
| Sliver (BishopFox) | Go implants, HTTPS/DNS/mTLS | moderate; rising vendor coverage | JA4/JARM listener hashes (C2-JARM); Palo Alto Encrypted-Sliver detection (2025); Microsoft Sliver-hunting header artifacts |
| Mythic | modular agents/transports | detection leans on timing + process behavior | per-profile JARM (C2-JARM); beacon periodicity |
| Havoc | modern open-source | beaconing + fingerprint + EDR analytics | behavioral analytics; no single reliable indicator |
| PoshC2 / Metasploit | legacy/common | well-known listeners | JARM hashes (C2-JARM); default artifacts |

**Rule:** whatever the framework, **change the defaults** — un-tuned certs, profiles, pipes, and JARM get team servers found by internet scanners before you phish.

## 2. Infrastructure patterns

| Pattern | ATT&CK | Purpose (red) | Defender observable | Detection |
|---|---|---|---|---|
| Isolated team server | T1583.004 | never touches target directly; redirector-only ingress | exposed listener if misconfigured | internet-scan JARM/JA4S; cert anomalies |
| Layered redirectors | T1090 | filter valid C2, forward only; decoy the rest | redirector→server hop; filtering behaviour | RedGuard-style fingerprinting (Hunt.io); topology analysis |
| Redirector separation | T1090 | split payload / C2 / phishing so one burn ≠ all | correlated infra reuse | infra-overlap pivoting (passive DNS, cert reuse) |
| Categorized + aged domains | T1583.001 | pass SEG/proxy category allowlists | NOD or category mismatch contacted | NOD + category-mismatch scoring |
| Operational logging (RedELK) | — | red-side log of beacons/redirector hits/detections | (red-internal; aids deconfliction) | n/a — this is the red team's own telemetry |

## 3. Comms channels

| Channel | ATT&CK | Blend goal | Defender observable | Detection |
|---|---|---|---|---|
| HTTPS + malleable profile | T1071.001 | mimic a real web app | default URIs/UAs, low jitter, periodic beacon | periodicity + default-profile analytics |
| DNS | T1071.004 | survive restrictive egress | high-entropy subdomains, record-volume spikes | DNS volume/entropy analytics |
| Legit web service | T1102 | beacon via popular SaaS | timing + data asymmetry on an allowed host | egress data-size asymmetry; timing clustering |
| Domain fronting | T1090.004 | hide true host behind a CDN | SNI ≠ Host | SNI/Host mismatch — **and CDNs disabled fronting**; do not rely on it |

## 4. Network-fingerprint OPSEC

| Fingerprint | What it is | Red mitigation | Blue reality |
|---|---|---|---|
| JARM | active TLS-server probe → 62-char hash | randomize JARM (RedGuard), valid cert, tune stack | not high-fidelity alone; strong combined with other indicators (C2-JARM) |
| JA3 (client) | TLS client-hello hash | — | easily spoofed and increasingly deprioritized (Vectra) |
| JA4+ (JA4/JA4S/JA4X) | modular successor suite | tune TLS stack; expect yearly drift | higher-fidelity client + malware-family ID (FoxIO/APNIC) |
| Beacon periodicity | timing of check-ins | sleep + jitter | long-window analysis still clusters jittered beacons |

---

## How to use this in an engagement
1. Choose the framework and channels by the target's **detection maturity** and egress posture; note each row's detection posture.
2. Before going live, state the **expected detection** for your infra (the "Detection" cell) — JARM/JA4S discovery, NOD scoring, periodicity, SNI/Host.
3. Log every beacon/redirector hit (RedELK) so you can deconflict in minutes and populate the report's detection analysis.
4. After the engagement, report **which network detections the client had and which they lacked** — the deliverable is the coverage story, not the infrastructure.

## Key references
- Red Team Development and Operations (Vest & Tubberville) — redteam.guide.
- MITRE ATT&CK — Resource Development (TA0042), Command and Control (TA0011), Domain Fronting (T1090.004).
- The DFIR Report — Cobalt Strike, a Defender's Guide; Hunt.io — detecting the RedGuard C2 redirector.
- FoxIO / APNIC — JA4+ fingerprinting; cedowens — C2-JARM; Vectra — value of JA3.
- Microsoft — hunting emerging C2 frameworks (Sliver); Palo Alto Networks — Encrypted Sliver C2 detection (2025).
