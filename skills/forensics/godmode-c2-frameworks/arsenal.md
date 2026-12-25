# C2 Frameworks — Detection Reference (`godmode-c2-frameworks`)

**Detection and defender-view reference, not a C2 setup/config/profile cookbook.** This is the exhaustive companion to `SKILL.md`. It catalogs the mainstream command-and-control frameworks and — the point of this file — the **network and host detection** of each: the fingerprints, defaults, and behavioral tells a blue team keys on, plus the hunt that catches them. It contains **no listener/profile/redirector recipes, no malleable-profile source, and no build steps** by design. The red-team value here is knowing *which tells you must flatten and which you cannot*; the blue-team value is the detection catalog itself.

Authorized engagements only. For every framework/transport you plan to use, read its detection row, state what the client *should* catch, and report the gap.

Legend: **NET** = network-side detection, **HOST** = endpoint/host detection.

---

## 1. Framework capability & detection matrix

| Framework | Source / language | Default tells (flatten these) | NET detection | HOST detection |
|---|---|---|---|---|
| **Cobalt Strike** | Commercial (Fortra), C/Java | Default Malleable profiles, default self-signed cert, default named pipes (`\msagent_*`, `\postex_*`, `\status_*`), default `jQuery`/`Amazon` profile URIs, default stager URIs (`/ca`, `/dpixel`), fixed `watermark` | Known JARM/JA3S for default TLS; malleable-profile URI/header signatures; default sleep=60s/jitter=0 beaconing; HTTP header combos | Default pipe names (Sysmon 17/18); `spawnto` default (`rundll32`/`dllhost`); process-injection + unbacked RWX; stageless beacon in memory |
| **Sliver** (Bishop Fox) | Open-source, Go | Go TLS stack JA3/JA4/JARM; default mTLS on 8888; predictable implant build artifacts; large static Go binary | **Go-default JA3/JA4/JARM** (publishable fingerprint); mTLS on odd ports; DNS-C2 long/encoded labels; HTTP path/encoding clusters | Large Go binary, Go runtime strings; named-pipe/SMB pivot; unbacked memory; Microsoft hunting: unique HTTP header combos + JARM |
| **Mythic** (SpecterOps) | Open-source, Docker | Per-agent (Apollo/Poseidon/etc.) and per-C2-profile — fewer *shared* defaults; profile-specific URIs | Depends on chosen C2 profile (HTTP/DNS/websocket/SMB); behavior-based not single-IOC; TLS fingerprint of the profile's transport | Agent-specific (Apollo = .NET telemetry); profile + agent choice drives host footprint |
| **Havoc** | Open-source, C/ASM | Demon agent defaults; default profile URIs/headers; known sleep-obfuscation (Ekko/Foliage) RW→RX flips | Default profile signatures; beaconing even with sleep-mask (wake windows); TLS fingerprint | Sleep-mask RW↔RX memory flips on wake; indirect syscalls; unbacked RX; Demon in-memory signature |
| **Brute Ratel C4** | Commercial (leaked builds abused) | Badger agent; historically low-detection, now signatured; default profiles | Badger C2 TLS/JARM (published post-leak); profile URIs | Badger in-memory patterns; syscall/unhooking telemetry; now in most vendor signatures |
| **AdaptixC2** | Open-source (2025 rise), C++/Go | Beacon agent; `BEACON_SMB` named-pipe pivot; default profiles | Securelist/Unit 42 published NET detection (2025): TLS/beacon patterns; SMB-beacon east-west | Named-pipe pivot (Sysmon 17/18); in-memory beacon; increasingly signatured as adoption grows |
| **Metasploit/Meterpreter** | Open-source | Very heavily signatured defaults; stageless/staged patterns | Default stager patterns, TLS JARM; well-known payload signatures | Meterpreter in-memory signatures ubiquitous in EDR; migrate/inject telemetry |
| **Empire / Covenant / PoshC2** | Open-source (.NET/PowerShell) | Default profiles/URIs; .NET/PowerShell telemetry | Default URI/UA signatures; beaconing | AMSI/ScriptBlock logging (PowerShell), .NET ETW (CLR), heavily signatured |

> **Recurring lesson:** every framework's *defaults* — TLS stack, cert, named pipes, profile URIs, sleep/jitter — are the most-detected artifacts in the industry. The detection that matters is rarely framework-exclusive; it is the **combination** of a TLS fingerprint + beacon periodicity + domain reputation + host behavior.

---

## 2. Network-side detection catalog

| Signal class | What it catches | Tooling / method |
|---|---|---|
| **TLS client fingerprint (JA3 / JA4)** | Framework's TLS library "personality" in the ClientHello (cipher/extension/ALPN/sig-alg ordering); survives IP/domain rotation | JA4+ (FoxIO) at egress; alert on known-C2 JA4; note JA4 drifts ~yearly as TLS libs update — refresh baselines |
| **TLS server fingerprint (JA3S / JARM)** | Actively-probed server TLS config; maps a listener to a known framework default | JARM scanning of suspected infra; JA3S on responses; Shodan/Censys JARM pivots |
| **Certificate fingerprint (JA4X)** | Framework default / reused certs; links infrastructure across IPs | JA4X on observed certs; cert-transparency monitoring |
| **SSH fingerprint (JA4SSH)** | SSH-based tunneling/pivot tells | JA4SSH on SSH sessions |
| **Beacon periodicity / jitter analysis** | Regular check-ins cluster over time even with jitter; long-lived low-volume single-destination connections | RITA/Zeek, Netskope malleable-beacon analytics, SIEM beaconing models; the #1 behavioral net tell |
| **Domain fronting / SNI-Host mismatch** | True C2 host behind a CDN front | Inspect SNI vs Host header; most CDNs now block mismatch — flag it |
| **DNS C2** | High query volume to one zone, long/encoded/high-entropy labels, TXT/NULL abuse | DNS volume + entropy analytics; restrict to approved resolvers (kills most DNS C2) |
| **Reputation / infrastructure** | Newly-registered domains, low-rep ASNs, direct-to-IP, self-signed/default certs | NRD feeds, ASN scoring, threat-intel JARM/JA feeds (Hunt.io-style C2 feeds) |
| **Trusted-service / web-service C2 (T1102)** | C2 over Slack/Discord/Telegram/GitHub/Pastebin/cloud APIs | Baseline which SaaS a host legitimately uses; SANS "network artifacts of trusted service abuse" |

## 3. Host-side detection catalog

| Signal class | What it catches | Tooling / method |
|---|---|---|
| **Named-pipe defaults** | Default C2 pipe names (CS `\msagent_*`/`\postex_*`, others); SMB-beacon pivot pipes | Sysmon **EID 17 (PipeCreate) / 18 (PipeConnect)**; Splunk analytic on known default pipe names |
| **Process injection** | Beacon injected into a host process (RWX/later-RX private memory) | Sysmon **EID 8 (CreateRemoteThread)**, **10 (ProcessAccess)** w/ sensitive masks; ETW-Ti; unbacked-executable memory scans |
| **Sleep-mask / encrypted-at-rest beacon** | Beacon memory encrypted between callbacks; periodic RW→RX flips on wake | Memory-scan timing on wake; RWX-transition telemetry; shrinks YARA window but wake is detectable |
| **LOLBin network egress** | `rundll32`/`regsvr32`/`mshta` making outbound connections | Sysmon network + image-load correlation; LOLBAS arg patterns; ASR rules |
| **Suspicious parent-child / spawnto** | Beacon default `spawnto`; implausible lineage | Sysmon EID 1 lineage baselining |
| **East-west P2P C2** | Workstation-to-workstation SMB named-pipe / TCP that shouldn't talk directly | Internal SMB/named-pipe monitoring; east-west netflow |
| **Script-host telemetry** | PowerShell/.NET agents (Empire/Covenant) | AMSI, PowerShell ScriptBlock/module logging, .NET CLR ETW |

## 4. Transport → detection quick map

| Transport | ATT&CK | Primary detection |
|---|---|---|
| HTTPS web C2 | T1071.001 | JA3/JA4 + beacon periodicity + profile URI/header signatures + domain reputation |
| DNS C2 | T1071.004 | Query volume/entropy, long labels, TXT/NULL abuse, non-approved resolver |
| SMB/named-pipe P2P | T1071 / T1090.001 | Sysmon 17/18 pipe telemetry; east-west SMB anomaly |
| Raw TCP P2P | T1095 | Unusual internal/long-lived TCP; netflow anomaly |
| Domain fronting | T1090.004 | SNI/Host mismatch; CDN edge egress scrutiny |
| Web-service / trusted SaaS | T1102 | SaaS-usage baselining; API-to-unusual-workspace anomaly |
| Encrypted channel (mTLS/WireGuard) | T1573 | JA3S/JARM of the endpoint; periodicity under encryption |

---

## 5. Purple-team reporting checklist

For each framework/transport used in the engagement, hand the blue team:
1. The **JARM / JA3 / JA4 / JA4X** observed for your infrastructure.
2. The **domains, IPs, ASNs** and whether they were NRD/categorized/aged.
3. The **beacon cadence** (sleep + jitter) and whether periodicity analysis would cluster it.
4. The **host IOCs** generated (pipe names, `spawnto`, injection target, LOLBin egress).
5. For each: **did a control fire, and how fast?** Detected / missed / slow, per NET and HOST layer.

The report's worth is the *coverage map*: which detection layers the client has (TLS fingerprinting at egress? beacon analytics? Sysmon 17/18? east-west visibility?) and which are missing.

## Key references

- MITRE ATT&CK — Application Layer Protocol **T1071** (.001/.004), Proxy / Domain Fronting **T1090** (.001/.004), Non-Application Layer Protocol **T1095**, Encrypted Channel **T1573**, Fallback Channels **T1008**, Web Service **T1102**, tactic **TA0011**.
- FoxIO JA4+ (JA4/JA4S/JA4X/JA4SSH) network fingerprinting — https://blog.apnic.net/2023/11/22/ja4-network-fingerprinting/
- Microsoft Security — hunting emerging C2 frameworks (Sliver: JARM + HTTP header combos).
- Vectra AI — detecting Sliver C2; Netskope — advancing C2 beacon detection for malleable frameworks.
- Securelist / Unit 42 — AdaptixC2 network-and-host detection (2025).
- Splunk Research — known-default C2 named-pipe analytic (Sysmon EID 17/18).
- SANS — network artifacts of trusted-service abuse (T1102); RITA/Zeek beaconing analytics.
