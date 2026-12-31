---
name: godmode-c2-frameworks
description: "The command-and-control layer of an authorized red-team operation, written as much for defenders as operators: selecting and hardening C2 frameworks (Cobalt Strike, Sliver, Mythic, Havoc, Brute Ratel, AdaptixC2), listeners and transports (HTTPS/DNS/SMB/TCP peer-to-peer), C2 profile design, sleep/jitter, tiered redirectors, domain categorization and the current (largely disabled) state of domain fronting, and infrastructure hygiene, each paired with the detection view (JA3/JA4/JARM fingerprints, beacon-interval analysis, host and network IOCs). Concept-level only: no implant builds or payload weaponization. Filed under forensics for its detection content; the end-to-end operating model, ROE and kill-chain map live in godmode-redteam-ops. Load when planning or reviewing C2 infrastructure, or when hunting and detecting C2 for a purple-team report."
version: "1.2.0"
last_verified: "2026-12-25"
category: forensics
surface: "Command-and-control infrastructure and traffic"
severity: high
difficulty: advanced
triggers:
  - "c2 framework"
  - "command and control"
  - "cobalt strike beacon"
  - "sliver c2"
  - "mythic c2"
  - "havoc c2"
  - "malleable profile"
  - "domain fronting"
  - "redirector"
  - "beacon detection"
  - "ja3 ja4 fingerprint"
tags:
  - c2
  - command-and-control
  - redirectors
  - beacon-detection
  - purple-team
  - opsec
mitre:
  - T1071
  - T1071.001
  - T1071.004
  - T1090
  - T1090.004
  - T1095
  - T1573
  - T1008
  - T1102
  - TA0011
tools:
  - cobalt-strike
  - sliver
  - mythic
  - havoc
  - adaptixc2
  - ja4
prerequisites:
  - godmode-rules-of-engagement
related:
  - godmode-redteam-ops
  - godmode-anti-forensics
  - godmode-engagement-workflow
  - godmode-network-attacks
authorization: required
sources:
  - title: "MITRE ATT&CK — Application Layer Protocol (T1071)"
    url: "https://attack.mitre.org/techniques/T1071/"
    kind: standard
  - title: "MITRE ATT&CK — Proxy: Domain Fronting (T1090.004)"
    url: "https://attack.mitre.org/techniques/T1090/004/"
    kind: standard
  - title: "Sliver C2 — official documentation"
    url: "https://sliver.sh/docs"
    kind: docs
  - title: "Mythic C2 — official documentation"
    url: "https://docs.mythic-c2.net/"
    kind: docs
  - title: "Havoc Framework — documentation"
    url: "https://havocframework.com/docs/welcome"
    kind: docs
  - title: "Cobalt Strike — product documentation"
    url: "https://www.cobaltstrike.com/product/features"
    kind: docs
  - title: "Microsoft Security — Looking for the 'Sliver' lining: hunting emerging C2 frameworks"
    url: "https://www.microsoft.com/en-us/security/blog/2022/08/24/looking-for-the-sliver-lining-hunting-for-emerging-command-and-control-frameworks/"
    date: "2022-08"
    kind: research
  - title: "Vectra AI — Detecting Sliver C2: advanced beaconing hiding in plain sight"
    url: "https://www.vectra.ai/blog/detecting-sliver-c2-when-advanced-beaconing-tries-to-hide-in-plain-sight"
    kind: research
  - title: "FoxIO — JA4+ network fingerprinting (APNIC overview)"
    url: "https://blog.apnic.net/2023/11/22/ja4-network-fingerprinting/"
    date: "2023-11"
    kind: research
  - title: "Securelist (Kaspersky) — AdaptixC2 network and host detection"
    url: "https://securelist.com/adaptixc2-network-and-host-detection/119424/"
    date: "2025"
    kind: research
  - title: "Netskope — Advancing C2 beacon detection for malleable frameworks"
    url: "https://www.netskope.com/blog/advancing-c2-beacon-detection-for-malleable-frameworks"
    kind: research
  - title: "Splunk Research — detect known C2 named-pipe defaults (Sysmon 17/18)"
    url: "https://research.splunk.com/endpoint/90599d85-dc2a-4d4c-8c59-9485c3665828/"
    kind: research
---

# C2 Frameworks — Red-Team Tradecraft & Detection

Command-and-control is the backbone of a red-team operation: the channel over which an operator tasks an implant and receives output after initial access. This skill covers **how to choose and operate** the mainstream C2 frameworks with sound OPSEC, and — equally — **how defenders detect them**, so the engagement produces both access and a detection-coverage report. It stays at the level of concepts, configuration, and infrastructure design. It does **not** include implant/payload build or weaponization steps; those live outside this library by policy.

> **Authorization:** Operate C2 only against infrastructure and hosts inside a written, authorized scope, from agreed source infrastructure, with destructive actions gated. C2 that reaches out of scope (e.g., an implant that beacons from an unintended host) is an incident — stop and deconflict. See `godmode-rules-of-engagement`.

## Quick Workflow

1. **Pick the framework** to match the objective, target telemetry maturity, and team skill (table below).
2. **Design the transport**: primary (HTTPS) + fallback (DNS/SMB peer-to-peer), realistic profile, sane sleep/jitter.
3. **Stand up tiered infrastructure**: disposable redirectors in front of long-lived team servers; categorize/age domains; separate staging from post-ex.
4. **Validate OPSEC** before go-live: TLS fingerprint, profile realism, egress path, and that nothing ties tiers together.
5. **Operate quietly**: long sleeps during the day, peer-to-peer for lateral, minimal on-host footprint.
6. **Capture the detection story** alongside access, and hand the blue team the IOCs for the purple-team report (`godmode-reporting`).

---

## Framework Selection

| Framework | License / source | Strengths | Notable transports | Operator notes |
|---|---|---|---|---|
| **Cobalt Strike** | Commercial (Fortra) | Mature, Malleable C2 profiles, large tradecraft corpus, BOF ecosystem | HTTP/S, DNS, SMB, TCP (P2P) | Heavily signatured; default profiles are instantly caught — profile work is mandatory |
| **Sliver** (BishopFox) | Open-source, Go | Cross-platform, mTLS/WireGuard, stagers, easy to self-host | mTLS, HTTP/S, DNS, WireGuard | Default Go TLS stack has recognizable JA3/JA4/JARM — customize |
| **Mythic** (SpecterOps) | Open-source | Modular: swap agents (Apollo, Poseidon, etc.) and C2 profiles independently; collaborative web UI | Pluggable per-agent (HTTP, DNS, websockets, SMB) | Detection rests on behavior, not one IOC — profile + agent choice matters |
| **Havoc** | Open-source, C/ASM | Modern sleep obfuscation, indirect syscalls, demon agent | HTTP/S, SMB | Popular, so increasingly signatured; sleep-mask + custom profile needed |
| **Brute Ratel C4** | Commercial (leaked builds abused) | Low-detection historically; Badger agent; now in vendor signatures post-leak | HTTP/S, DNS, SMB, TCP | Published JARM/host signatures after the leak — no longer "quiet by default" |
| **AdaptixC2** | Open-source (2025 rise) | Beacon agent, `BEACON_SMB` named-pipe pivot; extensible | HTTP/S, SMB, TCP | Rapidly adopted in real intrusions; Securelist/Unit 42 published NET+HOST detection in 2025 |

Match to the engagement: a mature-EDR target rewards Mythic/Havoc's flexibility and modern evasion; a time-boxed internal with weaker telemetry may be fine on Sliver. Never run a framework on its defaults in a real op — defaults are the most detected artifacts in the industry. The **full per-framework + per-transport detection matrix** (default tells to flatten, and the NET/HOST detection of each) is in [`arsenal.md`](arsenal.md) — read your chosen framework's row before go-live and report what the client should have caught.

---

## Transport & Profile Design (concepts)

### Channel strategy

- **Primary:** HTTPS egress (T1071.001) that blends with normal web traffic — realistic URIs, headers, and host.
- **Fallback:** DNS (T1071.004) for restrictive egress, or **peer-to-peer SMB/TCP** (T1090.001/T1095) so internal hosts chain through one egress point instead of each beaconing out (quieter, fewer egress IOCs).
- **Fallback channels (T1008):** configure secondary listeners so a blocked primary doesn't lose the host.

### Malleable / C2 profiles

A profile shapes how traffic looks on the wire — URIs, headers, User-Agent, data transforms, and the TLS/HTTP "personality." The point is to **look like something boring and expected** on the target's network (a SaaS callback, telemetry, an update check), not like a tool default.

```text
# Profile design principles (framework-agnostic, concept-level):
- Match a real application's request/response shape (URIs, Content-Type, headers)
- Use a current, common User-Agent consistent with the pretext host
- Set data transforms (base64/netbios/mask) so beacon metadata isn't plaintext
- Keep response sizes/paths within normal variance for the mimicked app
- Never ship a public example profile unedited — those hashes are in every ruleset
```

### Sleep, jitter, and working hours

```text
# Beacon cadence is the #1 network tell. Design against interval analysis:
sleep    = long (e.g., minutes-to-hours) during business hours
jitter   = high (e.g., 30-50%) so intervals aren't constant
schedule = beacon within the target's working hours; go quiet overnight
# Modern frameworks add sleep-mask / encrypted-sleep so memory is obfuscated between check-ins
```

High jitter and long sleep defeat naive interval clustering; sleep-masking (Havoc, modern CS) reduces in-memory beacon signatures while dormant.

---

## Infrastructure: Redirectors, Fronting, Categorization

### Tiered redirectors (T1090)

Never point implants directly at the team server. Put **disposable redirectors** in front:

```text
[ victim ] -> [ redirector(s) ]  -> [ team server (long-lived, firewalled) ]
              (HTTP/S or DNS,       (only accepts from redirector IPs;
               cheap, rotatable)     never exposed to the internet directly)
```

- Redirectors filter on URI/UA/profile so only valid beacon traffic reaches the team server; everything else gets a benign 302/404.
- Rotate redirectors; keep the team server off the target's view entirely.

### Domain fronting & categorization (T1090.004)

- **Domain fronting** hides the true C2 host behind a trusted CDN/front domain (SNI shows the front; Host header routes to C2). The large CDNs have blocked SNI/Host mismatches for years, so treat it as unavailable by default and verify a specific provider's current behaviour before relying on it.
- **Domain categorization & aging:** register/acquire domains with a benign category and some age/history so proxies don't block "newly registered domain." Front C2 behind categories the target allows (e.g., business tooling).
- **High-reputation redirectors:** route through reputable cloud/CDN edges so the egress IP/ASN looks normal.

### Infrastructure hygiene

Separate **staging** (initial payload retrieval) from **post-ex** C2 so burning one doesn't burn the other. Don't reuse TLS certs, domains, or server fingerprints across tiers or engagements — reuse is how threat-intel links your infrastructure together.

---

## Current Techniques & Recent CVEs

C2 detection and evasion co-evolve; track what still blends in and what is now reliably caught.

| Date | Technique / trend | Applies to | Detection notes / Source |
|---|---|---|---|
| 2024-10 | **JA4+ family** (JA4/JA4S/JA4X/JA4SSH) extends JA3 with SNI/ALPN/sig-algs, cert and SSH fingerprints | TLS/SSH C2 | Stable parts survive client randomization and IP/domain rotation; drifts ~yearly as TLS libs update — FoxIO JA4+ |
| 2025 | **AdaptixC2** open-source framework rises in real intrusions; `BEACON_SMB` named-pipe pivot | HTTP/SMB C2 | Securelist/Unit 42 published NET+HOST detection; Sysmon 17/18 for SMB-beacon pivots |
| 2025 | **Malleable-framework beacon analytics** cluster periodic low-volume flows despite jitter/profile variance | HTTP C2 | Combine periodicity + TLS fingerprint + reputation — Netskope |
| 2026 | **Path/encoding variation** (Sliver) produces many traffic clusters, undercutting single-pattern beacon rules | HTTP C2 | Hunt on multiple weak signals combined — Vectra |
| ongoing | **Trusted-service / web-service C2** (Slack/Discord/Telegram/GitHub/cloud APIs) blends with allowed SaaS | Network | Baseline per-host SaaS usage; API-to-unusual-workspace anomaly — SANS (T1102) |
| ongoing | **Sleep-masking / encrypted sleep** (Havoc Ekko/Foliage, modern CS) hides dormant beacon in memory | Host memory | Shrinks in-memory YARA window; detect on wake/unmask RW→RX and injection |
| ongoing | **Domain fronting curtailed** by major CDNs | Network | Verify per-provider; many now block mismatched SNI/Host |
| ongoing | **Default profiles/certs/pipe names instantly signatured** | All frameworks | JARM/JA3/JA4, default URIs, self-signed certs, default named pipes (Sysmon 17/18) — never ship defaults |

Verify framework-version-specific detections and any CVE against primary sources before citing; do not invent fingerprint values or CVE numbers.

---

## Detection / Defender View

The purple-team deliverable — how a blue team catches each of the above:

- **TLS fingerprinting:** **JA3/JA4/JA4+** on the client hello and **JARM** on the server; default framework TLS stacks (notably Go-based Sliver) produce recognizable, publishable fingerprints. Combine with other signals — passive fingerprinting false-positives.
- **Beacon / jitter analysis:** periodicity detection across netflow (regular check-ins even with jitter cluster over time), constant request sizes, and long-lived low-volume connections to a single destination. Tools: RITA/Zeek, SIEM beaconing analytics, Vectra/Darktrace-style models.
- **Reputation & infrastructure:** newly registered domains, low-reputation ASNs, mismatched SNI/Host (fronting), self-signed or default certs, JARM matches to known C2.
- **DNS C2:** high query volume to one zone, long/encoded labels, TXT/NULL record abuse, entropy spikes.
- **Host IOCs:** process injection and unbacked executable memory, named-pipe patterns (default CS pipe names), `rundll32`/`regsvr32` network egress, suspicious parent-child lineage, and Sysmon network+image-load correlation. Microsoft's hunting guidance cites unique HTTP header combinations and JARM for Sliver.
- **Peer-to-peer C2:** unusual internal SMB named-pipe or TCP sessions between workstations (east-west) that shouldn't talk directly.
- **Correlation:** a single weak signal is noisy; defenders chain fingerprint + beacon periodicity + reputation + host behavior into a high-confidence detection. Report which layers the client has and which are missing.

## Remediation

- **TLS/JA inspection:** deploy JA3/JA4/JARM logging at egress and alert on known-C2 fingerprints; prefer TLS inspection where policy allows.
- **Egress control:** default-deny outbound, force traffic through an authenticated proxy, block newly-registered/low-reputation domains and direct-to-IP egress, and restrict DNS to approved resolvers (kills most DNS C2).
- **Beacon analytics:** deploy netflow/Zeek + beaconing detection (RITA-style) and alert on long-lived low-volume periodic connections.
- **Host hardening & EDR:** detect process injection, unbacked memory, suspicious named pipes, and LOLBin network egress; keep tamper-protection on.
- **East-west visibility:** monitor internal SMB/named-pipe and workstation-to-workstation traffic to catch P2P C2.
- **Threat intel:** ingest C2 JARM/JA fingerprint and domain feeds; sinkhole/alert on matches.

## Engagement Cheatsheet

```text
# Pre-launch OPSEC checklist (concept-level, no build steps):
[ ] Framework chosen to match target telemetry + team skill
[ ] Non-default C2 profile; URIs/headers/UA mimic an in-scope-plausible app
[ ] TLS fingerprint (JA3/JA4/JARM) checked != known-default
[ ] Sleep long + jitter high + working-hours schedule set
[ ] Tiered redirectors up; team server not internet-exposed
[ ] Domains categorized/aged; staging separated from post-ex
[ ] Fallback channel (DNS/SMB) configured
[ ] Activity log records listener/domain/IP for deconfliction
# Deliverable: hand blue team the JARM/JA, domains, IPs, and beacon cadence used.
```

## Pitfalls & OPSEC

- **Defaults are fatal.** Default profiles, certs, named pipes, and TLS stacks are the most-detected artifacts in the industry — customize everything or expect instant catch.
- **Cadence betrays you.** Short, constant sleeps cluster under beacon analysis even with modest jitter. Go long and jittered.
- **Don't link your tiers.** Reused certs/domains/fingerprints let threat intel map your whole infrastructure across engagements.
- **Front availability varies.** Domain fronting is curtailed on major CDNs — verify before depending on it; have a fallback.
- **P2P reduces egress noise but adds east-west noise** — know which the target is better at seeing.
- **Deconflict beacon-looking traffic** with the blue team so your test C2 isn't chased as a real intrusion (or, in blind ops, is reconciled at readout).

## Key References

- MITRE ATT&CK — Application Layer Protocol **T1071** (.001 Web, .004 DNS), Proxy/Domain Fronting **T1090.004**, Encrypted Channel **T1573**, Fallback Channels **T1008**, Web Service **T1102**, tactic **TA0011** — https://attack.mitre.org/techniques/T1071/
- Sliver docs — https://sliver.sh/docs · Mythic docs — https://docs.mythic-c2.net/ · Havoc docs — https://havocframework.com/docs/welcome · Cobalt Strike — https://www.cobaltstrike.com/product/features
- Microsoft Security — hunting emerging C2 frameworks (Sliver) — https://www.microsoft.com/en-us/security/blog/2022/08/24/looking-for-the-sliver-lining-hunting-for-emerging-command-and-control-frameworks/
- Vectra AI — Detecting Sliver C2 — https://www.vectra.ai/blog/detecting-sliver-c2-when-advanced-beaconing-tries-to-hide-in-plain-sight
- FoxIO JA4+ fingerprinting (APNIC) — https://blog.apnic.net/2023/11/22/ja4-network-fingerprinting/
