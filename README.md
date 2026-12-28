<div align="center">

# claude-godmode

**Red-team & offensive-security skills for Claude — schema-validated, source-cited, continuously-refreshed `SKILL.md` files that turn Claude into a current, context-aware offensive operator.**

![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)
![Version](https://img.shields.io/badge/version-0.2.0-brightgreen.svg)
![Skills](https://img.shields.io/badge/skills-107%20%2F%2024%20categories-informational.svg)
![Depth](https://img.shields.io/badge/arsenals-166%20companion%20files-orange.svg)
![CVEs](https://img.shields.io/badge/CVEs-223%20verified%20vs%20MITRE-success.svg)

[Overview](#overview) • [Quickstart](#quickstart) • [What makes it different](#what-makes-it-different) • [Skill Index](#skill-index) • [Authoring](#authoring) • [Contributing](#contributing)

</div>

---

## Overview

`claude-godmode` is a curated library of offensive-security skills for the [Claude Skills system](https://code.claude.com/docs). Each skill is a structured `SKILL.md` that primes Claude with expert, **current** methodology for one attack surface — recon to RCE, Active Directory to cloud identity, wireless to exploit dev.

Skills load on demand from conversational triggers, so you only pay context for what you're using. Unlike a static checklist dump, every skill here carries **structured metadata** (MITRE ATT&CK / CWE / OWASP IDs, tools, severity, prerequisites), **dated sources**, a **`last_verified` date**, and mandatory **Detection** and **Remediation** sections — so it's useful to red *and* purple teams, and its currency is auditable.

**Use cases:** authorized red-team engagements, bug-bounty hunting, CTF prep, security research, and your own pentests.

> **Authorized use only.** These skills describe techniques for systems you own or are explicitly, in-writing authorized to test. See [`SECURITY.md`](SECURITY.md) and the [`godmode-rules-of-engagement`](skills/methodology/godmode-rules-of-engagement/SKILL.md) skill. Misuse may violate computer-misuse law (CFAA, Computer Misuse Act, and equivalents).

---

## Quickstart

### Claude Skills system (recommended)

```bash
git clone https://github.com/aryanchougule12/claude-godmode ~/.claude/skills/godmode
```

Claude auto-loads a matching skill from conversational triggers (e.g. mentioning SQL injection loads `godmode-sqli`).

Install a single category:

```bash
./install.sh --category web
```

### Claude Code (single skill)

```bash
cat skills/web/godmode-sqli/SKILL.md | claude --system-file -
```

### Claude.ai (manual)

Paste a `SKILL.md` into a Project's system prompt.

---

## What makes it different

| | Typical skill dump | **claude-godmode** |
|---|---|---|
| Metadata | `name` + `description` only | Schema-validated: MITRE/CWE/OWASP/CAPEC, tools, severity, prerequisites, related |
| Currency | Undated | `last_verified` date + dated `sources:` + a `Current Techniques & Recent CVEs` section |
| Defender value | Optional | **Mandatory** Detection and Remediation sections (purple-team ready) |
| Consistency | 100–15,000 line swings | Hard size cap; one surface per skill; course material lives in `playbooks/` |
| Index/README | Hand-maintained, drifts | **Generated** from frontmatter; CI fails on drift |
| Validation | None | JSON-schema + section + size + cross-ref checks in CI, no external token |
| Sourcing | Inconsistent | Every technique traces to a real, cited source |
| Depth | Summary bullets | **Exhaustive arsenals** — `Payload/Command Arsenal` + `Bypass Playbook` per skill, 166 companion files (`arsenal.md` / `bypasses.md` / `channels.md`) |
| CVE accuracy | Cited from memory | **All 223 cited CVEs verified vs MITRE** `cvelistV5`; CI fails on any fabricated CVE ([manifest](docs/CVE-VERIFICATION.md)) |

---

## Skill Index

<!-- BEGIN SKILL INDEX -->
| Category | Skills | Focus |
|---|---:|---|
| [Methodology & ROE](#methodology) | 2 | Engagement orchestration |
| [Reconnaissance](#recon) | 3 | External attack surface / web & network assets |
| [Web Application](#web) | 22 | Web application / API |
| [API Security](#api) | 3 | REST / JSON API business logic |
| [Auth & Identity](#auth) | 6 | Web / API authentication flows |
| [Active Directory](#active-directory) | 9 | On-prem Active Directory (DACLs) |
| [Network Attacks](#network) | 3 | Dual-stack IPv6 Windows/AD network |
| [Wireless](#wireless) | 14 | Bluetooth Low Energy (BLE) peripherals and central apps |
| [Cloud](#cloud) | 4 | Amazon Web Services (AWS) account / IAM |
| [Mobile](#mobile) | 2 | Android application |
| [IoT & Embedded](#iot) | 4 | Embedded / IoT firmware |
| [Infrastructure & Red Team](#infrastructure) | 6 | Windows endpoint — EDR/AV sensor |
| [Privilege Escalation](#privesc) | 2 | Linux / Unix host (local privilege escalation) |
| [Post-Exploitation](#post-exploitation) | 4 | Host & cloud credential stores |
| [Container & Kubernetes](#container) | 2 | Linux container runtime (Docker / containerd / CRI-O) |
| [CI/CD & Pipeline](#cicd) | 2 | CI/CD pipelines (GitHub Actions, GitLab CI, Jenkins, Azure DevOps) |
| [Supply Chain](#supply-chain) | 2 | Package registries (npm, PyPI, NuGet, Maven, RubyGems) |
| [Cryptography](#crypto) | 2 | Application cryptography (tokens, cookies, APIs, custom protocols) |
| [Exploit Development](#exploit-dev) | 4 | Crash dumps, sanitizer reports, fuzzing corpora |
| [Fuzzing & Vuln Research](#fuzzing) | 3 | Native/library/parser code under test |
| [Forensics & C2](#forensics) | 2 | Host logging, EDR, and DFIR recoverability |
| [Social Engineering](#social-engineering) | 2 | Email / credential phishing simulation |
| [AI Security](#ai) | 2 | LLM / agentic application |
| [Utility](#utility) | 2 | Cross-surface rapid triage |

### Methodology & ROE

`skills/methodology/`

| Skill | Sev | Verified | Description |
|---|---|---|---|
| [`godmode-engagement-workflow`](skills/methodology/godmode-engagement-workflow/SKILL.md) | info | 2026-12-25 | The orchestration map for the whole GodMode library: given a target type (external web/app, internal network/AD, cloud, wireless, mobile, de… |
| [`godmode-rules-of-engagement`](skills/methodology/godmode-rules-of-engagement/SKILL.md) | info | 2026-12-25 | Pre-engagement gate and operating discipline for every offensive task: confirm authorization, scope, and rules of engagement before any acti… |

### Reconnaissance

`skills/recon/`

| Skill | Sev | Verified | Description |
|---|---|---|---|
| [`godmode-asset-discovery`](skills/recon/godmode-asset-discovery/SKILL.md) | medium | 2026-12-25 | Attack-surface mapping for authorized bug bounty and pentest: expand a scope into the full set of reachable assets |
| [`godmode-osint`](skills/recon/godmode-osint/SKILL.md) | medium | 2026-12-25 | Open-source intelligence tooling for authorized recon: enumerate an organization's people, emails, domains, hosts, credentials and exposed d… |
| [`godmode-osint-methodology`](skills/recon/godmode-osint-methodology/SKILL.md) | info | 2026-12-25 | Structured intelligence-collection methodology for authorized recon: run OSINT as a disciplined process rather than ad-hoc googling |

### Web Application

`skills/web/`

| Skill | Sev | Verified | Description |
|---|---|---|---|
| [`godmode-access-control`](skills/web/godmode-access-control/SKILL.md) | high | 2026-12-25 | Broken access control for authorized web and API testing (OWASP A01, the #1 risk): vertical and horizontal privilege escalation, forced brow… |
| [`godmode-business-logic`](skills/web/godmode-business-logic/SKILL.md) | high | 2026-12-25 | Business logic and workflow abuse for authorized web/API testing: state-machine and multi-step workflow bypass (skip/replay/reorder steps), … |
| [`godmode-clickjacking`](skills/web/godmode-clickjacking/SKILL.md) | medium | 2026-12-25 | Clickjacking / UI-redress testing for authorized web engagements: iframe framing attacks and overlays, X-Frame-Options and CSP frame-ancesto… |
| [`godmode-cors`](skills/web/godmode-cors/SKILL.md) | high | 2026-12-25 | CORS misconfiguration testing for authorized web/API engagements: detect and exploit reflected/arbitrary origin reflection, null-origin trus… |
| [`godmode-csrf`](skills/web/godmode-csrf/SKILL.md) | high | 2026-12-25 | Cross-site request forgery for authorized web/API testing: classic form-based CSRF, JSON and multipart/text-plain content-type tricks, SameS… |
| [`godmode-deserialization`](skills/web/godmode-deserialization/SKILL.md) | critical | 2026-12-25 | Insecure deserialization / object injection for authorized web and API testing across Java (ysoserial gadget chains, JNDI sinks, Java 17+ re… |
| [`godmode-file-upload`](skills/web/godmode-file-upload/SKILL.md) | critical | 2026-12-25 | File upload attacks for authorized web and API testing: bypassing extension allow/deny lists, Content-Type and magic-byte validation, and si… |
| [`godmode-graphql`](skills/web/godmode-graphql/SKILL.md) | high | 2026-12-25 | GraphQL offensive testing for authorized web/API engagements: introspection enumeration and bypass (field-suggestion leakage / Clairvoyance … |
| [`godmode-idor`](skills/web/godmode-idor/SKILL.md) | high | 2026-12-25 | IDOR / Broken Object Level Authorization (BOLA) for authorized web and API testing: finding and exploiting object references that the server… |
| [`godmode-open-redirect`](skills/web/godmode-open-redirect/SKILL.md) | medium | 2026-12-25 | Open redirect testing for authorized web/API engagements: detect redirect sinks (redirect/return/next/url/callback params, Location headers,… |
| [`godmode-parameter-pollution`](skills/web/godmode-parameter-pollution/SKILL.md) | high | 2026-12-25 | HTTP Parameter Pollution (HPP) and parameter/parser-discrepancy abuse for authorized web testing: exploit server-specific handling of duplic… |
| [`godmode-prototype-pollution`](skills/web/godmode-prototype-pollution/SKILL.md) | critical | 2026-12-25 | JavaScript prototype pollution for authorized web and API testing: client-side (DOM) and server-side (Node.js) pollution via __proto__, cons… |
| [`godmode-race-condition`](skills/web/godmode-race-condition/SKILL.md) | high | 2026-12-25 | Web race condition / TOCTOU testing for authorized engagements: detect and exploit limit-overrun races (coupon reuse, gift-card/withdrawal d… |
| [`godmode-rce`](skills/web/godmode-rce/SKILL.md) | critical | 2026-12-25 | Remote code / command execution for authorized web and API testing: detect and exploit OS command injection (in-band, blind, time-based), ar… |
| [`godmode-request-smuggling`](skills/web/godmode-request-smuggling/SKILL.md) | critical | 2026-12-25 | HTTP request smuggling / desync for authorized web testing: detect and exploit CL.TE, TE.CL, TE.TE, and the modern CL.0 / 0.CL / H2.CL / H2.… |
| [`godmode-sqli`](skills/web/godmode-sqli/SKILL.md) | critical | 2026-12-25 | SQL injection for authorized web and API testing: detect and exploit error-based, UNION, boolean/time-based blind, out-of-band (OAST), secon… |
| [`godmode-ssrf`](skills/web/godmode-ssrf/SKILL.md) | critical | 2026-12-25 | Server-side request forgery for authorized web and API testing: detect and exploit full-read, blind, and semi-blind SSRF to reach internal s… |
| [`godmode-ssti`](skills/web/godmode-ssti/SKILL.md) | critical | 2026-12-25 | Server-side template injection for authorized web testing: detect, fingerprint, and exploit SSTI to RCE across Jinja2, Twig, Freemarker, Vel… |
| [`godmode-waf-bypass`](skills/web/godmode-waf-bypass/SKILL.md) | high | 2026-12-25 | Web Application Firewall evasion for authorized testing: fingerprint the WAF (wafw00f), then bypass it via encoding/normalization gaps (URL/… |
| [`godmode-web-cache-poisoning`](skills/web/godmode-web-cache-poisoning/SKILL.md) | high | 2026-12-25 | Web cache poisoning and web cache deception for authorized testing: identify unkeyed inputs (headers, cookies, query params) with Param Mine… |
| [`godmode-xss`](skills/web/godmode-xss/SKILL.md) | high | 2026-12-25 | Cross-site scripting for authorized web testing: detect and exploit reflected, stored, DOM-based, and mutation (mXSS) XSS across classic and… |
| [`godmode-xxe`](skills/web/godmode-xxe/SKILL.md) | high | 2026-12-25 | XML external entity injection for authorized web and API testing: detect and exploit classic in-band, error-based, blind, and out-of-band (O… |

### API Security

`skills/api/`

| Skill | Sev | Verified | Description |
|---|---|---|---|
| [`godmode-api-abuse`](skills/api/godmode-api-abuse/SKILL.md) | high | 2026-12-25 | API business-logic and automation abuse for authorized engagements: endpoint chaining and state-machine skipping, mass assignment / paramete… |
| [`godmode-api-security`](skills/api/godmode-api-security/SKILL.md) | critical | 2026-12-25 | OWASP API Security Top 10 (2023) testing for authorized engagements: BOLA/object-level authz (API1), broken authentication (API2), BOPLA / m… |
| [`godmode-websocket-security`](skills/api/godmode-websocket-security/SKILL.md) | high | 2026-12-25 | WebSocket (ws/wss) security testing for authorized engagements: handshake and authentication flaws, cross-site WebSocket hijacking (CSWSH) f… |

### Auth & Identity

`skills/auth/`

| Skill | Sev | Verified | Description |
|---|---|---|---|
| [`godmode-auth-bypass`](skills/auth/godmode-auth-bypass/SKILL.md) | critical | 2026-12-25 | Broad authentication bypass for authorized web/API testing: logic flaws (skipping steps, forced browsing to post-auth pages, response/status… |
| [`godmode-jwt`](skills/auth/godmode-jwt/SKILL.md) | critical | 2026-12-25 | JSON Web Token attacks for authorized web/API/mobile testing: forge and tamper with JWTs via alg:none, RS256->HS256 algorithm confusion (pub… |
| [`godmode-mfa-bypass`](skills/auth/godmode-mfa-bypass/SKILL.md) | high | 2026-12-25 | Multi-factor / 2FA bypass for authorized web/API testing: OTP brute-force and rate-limit/lockout bypass, response and status manipulation to… |
| [`godmode-oauth`](skills/auth/godmode-oauth/SKILL.md) | critical | 2026-12-25 | OAuth 2.0 / OpenID Connect attacks for authorized testing: redirect_uri validation bypass (path confusion, parameter pollution, suffix/subdo… |
| [`godmode-saml`](skills/auth/godmode-saml/SKILL.md) | critical | 2026-12-25 | SAML SSO attacks for authorized testing: XML Signature Wrapping (XSW1-8), signature exclusion/stripping, XML comment and canonicalization in… |
| [`godmode-session-attacks`](skills/auth/godmode-session-attacks/SKILL.md) | high | 2026-12-25 | Session management attacks for authorized web/API testing: session fixation, weak/predictable session-ID entropy and analysis (Burp Sequence… |

### Active Directory

`skills/active-directory/`

| Skill | Sev | Verified | Description |
|---|---|---|---|
| [`godmode-ad-acl-abuse`](skills/active-directory/godmode-ad-acl-abuse/SKILL.md) | high | 2026-12-25 | Active Directory DACL/ACE abuse for authorized engagements: turn dangerous object permissions into account takeover |
| [`godmode-ad-persistence`](skills/active-directory/godmode-ad-persistence/SKILL.md) | critical | 2026-12-25 | Active Directory domain persistence for authorized red-team operations: forged Kerberos tickets (Golden, Silver, Diamond, Sapphire), krbtgt … |
| [`godmode-ad-recon`](skills/active-directory/godmode-ad-recon/SKILL.md) | high | 2026-12-25 | Active Directory domain enumeration and attack-path analysis for authorized internal engagements: collect the graph with BloodHound CE / Sha… |
| [`godmode-adcs-abuse`](skills/active-directory/godmode-adcs-abuse/SKILL.md) | critical | 2026-12-25 | Active Directory Certificate Services (AD CS) abuse for authorized engagements: enumerate vulnerable CAs and templates with Certipy and Cert… |
| [`godmode-asreproasting`](skills/active-directory/godmode-asreproasting/SKILL.md) | high | 2026-12-25 | AS-REP roasting for authorized AD engagements: find accounts with Kerberos pre-authentication disabled (DONT_REQ_PREAUTH / userAccountContro… |
| [`godmode-dcsync-dcshadow`](skills/active-directory/godmode-dcsync-dcshadow/SKILL.md) | critical | 2026-12-25 | DCSync and DCShadow for authorized AD engagements: abuse directory replication (MS-DRSR DRSGetNCChanges) to extract krbtgt, Administrator, a… |
| [`godmode-delegation-abuse`](skills/active-directory/godmode-delegation-abuse/SKILL.md) | critical | 2026-12-25 | Kerberos delegation abuse for authorized AD engagements: exploit unconstrained delegation (TGT capture + coercion), constrained delegation (… |
| [`godmode-kerberoasting`](skills/active-directory/godmode-kerberoasting/SKILL.md) | high | 2026-12-25 | Kerberoasting for authorized AD engagements: enumerate accounts with SPNs, request TGS-REP tickets and extract the encrypted service-ticket … |
| [`godmode-netexec`](skills/active-directory/godmode-netexec/SKILL.md) | high | 2026-12-25 | NetExec (nxc, the maintained successor to CrackMapExec) for authorized internal network and Active Directory assessment: sweep and authentic… |

### Network Attacks

`skills/network/`

| Skill | Sev | Verified | Description |
|---|---|---|---|
| [`godmode-ipv6-attacks`](skills/network/godmode-ipv6-attacks/SKILL.md) | critical | 2026-12-25 | IPv6 attacks against dual-stack Windows/Active Directory networks for authorized red-team engagements: mitm6 rogue DHCPv6 + rogue DNS to bec… |
| [`godmode-network-attacks`](skills/network/godmode-network-attacks/SKILL.md) | high | 2026-12-25 | Layer 2 / Layer 3 attacks for authorized internal network and red-team engagements: ARP cache poisoning and man-in-the-middle, MAC/CAM table… |
| [`godmode-relay-poisoning`](skills/network/godmode-relay-poisoning/SKILL.md) | critical | 2026-12-25 | Name-resolution poisoning and NTLM relay for authorized Active Directory and internal red-team engagements: LLMNR/NBT-NS/mDNS poisoning and … |

### Wireless

`skills/wireless/`

| Skill | Sev | Verified | Description |
|---|---|---|---|
| [`godmode-bluetooth-ble`](skills/wireless/godmode-bluetooth-ble/SKILL.md) | high | 2026-12-25 | Bluetooth Low Energy (BLE/4.x–5.x) offensive testing: GATT service/characteristic enumeration, pairing/bonding security-mode analysis and Ju… |
| [`godmode-bluetooth-classic`](skills/wireless/godmode-bluetooth-classic/SKILL.md) | high | 2026-12-25 | Bluetooth Classic (BR/EDR) offensive testing: device discovery and SDP service enumeration, pairing/authentication attacks — KNOB entropy do… |
| [`godmode-deauth-disassoc`](skills/wireless/godmode-deauth-disassoc/SKILL.md) | medium | 2026-12-25 | 802.11 deauthentication and disassociation attacks for authorized Wi-Fi testing: targeted and broadcast deauth/disassoc frame injection to f… |
| [`godmode-evil-twin`](skills/wireless/godmode-evil-twin/SKILL.md) | critical | 2026-12-25 | Rogue-AP and evil-twin attacks for authorized wireless assessments: stand up a look-alike AP (hostapd/hostapd-mana/eaphammer/wifiphisher), r… |
| [`godmode-krack-fragattacks`](skills/wireless/godmode-krack-fragattacks/SKILL.md) | high | 2026-12-25 | Wi-Fi protocol attacks against WPA/WPA2/WPA3 clients and APs: KRACK key-reinstallation (4-way, group, FT, TDLS, PeerKey, WNM-sleep handshake… |
| [`godmode-lorawan-sub-ghz`](skills/wireless/godmode-lorawan-sub-ghz/SKILL.md) | high | 2026-12-25 | LoRaWAN and generic sub-GHz (433/868/915 MHz ISM) RF offensive testing: LoRaWAN key/join attacks (ABP frame-counter replay, OTAA DevNonce/jo… |
| [`godmode-wifi`](skills/wireless/godmode-wifi/SKILL.md) | high | 2026-12-25 | 802.11 Wi-Fi attack-surface overview and entrypoint for authorized wireless assessments: standards (802.11a/b/g/n/ac/ax/be), 2.4/5/6 GHz ban… |
| [`godmode-wifi-recon`](skills/wireless/godmode-wifi-recon/SKILL.md) | medium | 2026-12-25 | Wireless reconnaissance for authorized 802.11 assessments: choose the right USB adapter/chipset for monitor mode and packet injection, enabl… |
| [`godmode-wpa-enterprise`](skills/wireless/godmode-wpa-enterprise/SKILL.md) | critical | 2026-12-25 | Attack WPA2/WPA3-Enterprise (802.1X/EAP) in authorized assessments: stand up an evil-twin RADIUS with hostapd-wpe or eaphammer to harvest EA… |
| [`godmode-wpa2-psk`](skills/wireless/godmode-wpa2-psk/SKILL.md) | high | 2026-12-25 | Attack WPA/WPA2-PSK (Personal) networks in authorized assessments: capture the EAPOL 4-way handshake (airodump-ng + targeted/broadcast deaut… |
| [`godmode-wpa3-sae`](skills/wireless/godmode-wpa3-sae/SKILL.md) | high | 2026-12-25 | Attack WPA3-Personal (SAE / Dragonfly) in authorized assessments: understand the SAE commit/confirm handshake and why it resists offline dic… |
| [`godmode-wps`](skills/wireless/godmode-wps/SKILL.md) | high | 2026-12-25 | Attack Wi-Fi Protected Setup (WPS) in authorized assessments to recover the WPA/WPA2 PSK via the 8-digit PIN: the Pixie Dust offline attack … |
| [`godmode-z-wave`](skills/wireless/godmode-z-wave/SKILL.md) | high | 2026-12-25 | Z-Wave (sub-GHz 868/908/916 MHz home-automation mesh) offensive testing: capturing and decoding frames, the S0 security weakness (network ke… |
| [`godmode-zigbee-thread-matter`](skills/wireless/godmode-zigbee-thread-matter/SKILL.md) | high | 2026-12-25 | 802.15.4 mesh IoT offensive testing across Zigbee, Thread, and Matter: capture/analysis with KillerBee (zbdump/zbreplay/zbstumbler/zbdsniff)… |

### Cloud

`skills/cloud/`

| Skill | Sev | Verified | Description |
|---|---|---|---|
| [`godmode-aws`](skills/cloud/godmode-aws/SKILL.md) | critical | 2026-12-25 | AWS offensive testing for authorized cloud red-team and pentest engagements: IAM enumeration and privilege-escalation path finding (Pacu, en… |
| [`godmode-azure-entra`](skills/cloud/godmode-azure-entra/SKILL.md) | critical | 2026-12-25 | Azure and Entra ID (Azure AD) offensive testing for authorized cloud red-team engagements: tenant and directory recon (AADInternals, ROADtoo… |
| [`godmode-cloud-privesc`](skills/cloud/godmode-cloud-privesc/SKILL.md) | critical | 2026-12-25 | Cross-provider cloud privilege-escalation and pivoting methodology for authorized red-team and pentest engagements: the universal chain SSRF… |
| [`godmode-gcp`](skills/cloud/godmode-gcp/SKILL.md) | critical | 2026-12-25 | Google Cloud Platform offensive testing for authorized cloud red-team and pentest engagements: service-account enumeration and impersonation… |

### Mobile

`skills/mobile/`

| Skill | Sev | Verified | Description |
|---|---|---|---|
| [`godmode-android`](skills/mobile/godmode-android/SKILL.md) | high | 2026-12-25 | Android app penetration testing for authorized engagements: APK acquisition and recon (jadx, apktool, aapt), static analysis of manifest/exp… |
| [`godmode-ios`](skills/mobile/godmode-ios/SKILL.md) | high | 2026-12-25 | iOS app penetration testing for authorized engagements: IPA acquisition and decryption (frida-ios-dump), static analysis with class-dump/oto… |

### IoT & Embedded

`skills/iot/`

| Skill | Sev | Verified | Description |
|---|---|---|---|
| [`godmode-firmware-analysis`](skills/iot/godmode-firmware-analysis/SKILL.md) | high | 2026-12-25 | Embedded/IoT firmware security analysis for authorized engagements: firmware acquisition (vendor downloads, OTA capture, flash dump), identi… |
| [`godmode-hardware-interfaces`](skills/iot/godmode-hardware-interfaces/SKILL.md) | high | 2026-12-25 | Embedded hardware debug/bus interface attacks for authorized engagements: identifying and interacting with UART, JTAG, SWD, SPI, and I2C on … |
| [`godmode-ics-ot`](skills/iot/godmode-ics-ot/SKILL.md) | critical | 2026-12-25 | Industrial control system / OT security assessment for authorized, safety-gated engagements: SAFE discovery and enumeration of ICS/SCADA pro… |
| [`godmode-iot-protocols`](skills/iot/godmode-iot-protocols/SKILL.md) | high | 2026-12-25 | IoT application/messaging protocol testing for authorized engagements: MQTT (unauthenticated brokers, topic enumeration and subscription, me… |

### Infrastructure & Red Team

`skills/infrastructure/`

| Skill | Sev | Verified | Description |
|---|---|---|---|
| [`godmode-edr-evasion`](skills/infrastructure/godmode-edr-evasion/SKILL.md) | high | 2026-12-25 | How modern EDR/AV works and the red-team evasion concepts tested against it, at a methodology + detection level for authorized engagements |
| [`godmode-initial-access`](skills/infrastructure/godmode-initial-access/SKILL.md) | critical | 2026-12-25 | Initial-access tradecraft for authorized red-team engagements (ATT&CK TA0001): payload-delivery vectors and their tradeoffs — spearphishing … |
| [`godmode-payload-development`](skills/infrastructure/godmode-payload-development/SKILL.md) | high | 2026-12-25 | Payload, loader, and stager concepts for authorized red-team work, with the process-injection TECHNIQUE TAXONOMY at its core: classic DLL in… |
| [`godmode-redteam-ops`](skills/infrastructure/godmode-redteam-ops/SKILL.md) | critical | 2026-12-25 | End-to-end red-team engagement methodology and operations: engagement planning and scoping, objective/threat-emulation design, attack infras… |
| [`godmode-shellcode`](skills/infrastructure/godmode-shellcode/SKILL.md) | high | 2026-12-25 | Shellcode concepts for exploit development and authorized exploitation: position-independent code (PIC) principles, null-byte and bad-charac… |
| [`godmode-windows-defense-evasion`](skills/infrastructure/godmode-windows-defense-evasion/SKILL.md) | high | 2026-12-25 | How Windows security controls work and how authorized red teams test them — and, emphasized, how defenders detect each: AMSI (scan model and… |

### Privilege Escalation

`skills/privesc/`

| Skill | Sev | Verified | Description |
|---|---|---|---|
| [`godmode-linux-privesc`](skills/privesc/godmode-linux-privesc/SKILL.md) | critical | 2026-12-25 | Linux/Unix local privilege escalation for authorized engagements: enumerate and exploit SUID/SGID binaries, file capabilities, sudo misconfi… |
| [`godmode-windows-privesc`](skills/privesc/godmode-windows-privesc/SKILL.md) | critical | 2026-12-25 | Windows local privilege escalation for authorized engagements: exploit service misconfigurations (unquoted service paths, weak service/regis… |

### Post-Exploitation

`skills/post-exploitation/`

| Skill | Sev | Verified | Description |
|---|---|---|---|
| [`godmode-credential-access`](skills/post-exploitation/godmode-credential-access/SKILL.md) | critical | 2026-12-25 | Credential access for authorized red-team and pentest engagements: dump and parse Windows LSASS (comsvcs MiniDump, nanodump, procdump, direc… |
| [`godmode-data-exfiltration`](skills/post-exploitation/godmode-data-exfiltration/SKILL.md) | high | 2026-12-25 | Exfiltration-channel taxonomy for authorized red-team testing of DLP and egress controls, with a detection-first emphasis: how data can leav… |
| [`godmode-lateral-movement`](skills/post-exploitation/godmode-lateral-movement/SKILL.md) | high | 2026-12-25 | Lateral movement for authorized red-team and pentest engagements: Pass-the-Hash, Pass-the-Ticket and Overpass-the-Hash; remote execution via… |
| [`godmode-persistence`](skills/post-exploitation/godmode-persistence/SKILL.md) | high | 2026-12-25 | Persistence for authorized red-team engagements: establish and document durable access on Windows (registry Run/RunOnce keys, scheduled task… |

### Container & Kubernetes

`skills/container/`

| Skill | Sev | Verified | Description |
|---|---|---|---|
| [`godmode-container-escape`](skills/container/godmode-container-escape/SKILL.md) | critical | 2026-12-25 | Container-to-host escape for authorized container, Kubernetes node, and CI-runner assessments: enumerate the container (amicontained, deepce… |
| [`godmode-kubernetes`](skills/container/godmode-kubernetes/SKILL.md) | critical | 2026-12-25 | Kubernetes attack path methodology for authorized cluster assessments: recon (kubectl auth can-i, kube-hunter), RBAC abuse and privilege esc… |

### CI/CD & Pipeline

`skills/cicd/`

| Skill | Sev | Verified | Description |
|---|---|---|---|
| [`godmode-cicd-pipeline`](skills/cicd/godmode-cicd-pipeline/SKILL.md) | critical | 2026-12-25 | CI/CD pipeline exploitation for authorized assessments of GitHub Actions, GitLab CI, Jenkins, and Azure DevOps: poisoned pipeline execution … |
| [`godmode-cicd-secrets`](skills/cicd/godmode-cicd-secrets/SKILL.md) | critical | 2026-12-25 | CI/CD secret and cloud-identity abuse for authorized assessments: extract secrets from pipeline environments, logs, and build artifacts (Git… |

### Supply Chain

`skills/supply-chain/`

| Skill | Sev | Verified | Description |
|---|---|---|---|
| [`godmode-dependency-confusion`](skills/supply-chain/godmode-dependency-confusion/SKILL.md) | high | 2026-12-25 | Dependency-confusion / namespace-substitution testing for authorized assessments across npm, PyPI, NuGet, Maven, and RubyGems: detect intern… |
| [`godmode-supply-chain`](skills/supply-chain/godmode-supply-chain/SKILL.md) | critical | 2026-12-25 | Software supply-chain attack classes for AUTHORIZED red-team assessment and threat modeling: typosquatting and starjacking, malicious-mainta… |

### Cryptography

`skills/crypto/`

| Skill | Sev | Verified | Description |
|---|---|---|---|
| [`godmode-crypto-attacks`](skills/crypto/godmode-crypto-attacks/SKILL.md) | critical | 2026-12-25 | Applied cryptographic attacks for authorized pentest, CTF, and crypto research: CBC padding oracle (decrypt + encrypt/forge), ECB cut-and-pa… |
| [`godmode-tls-attacks`](skills/crypto/godmode-tls-attacks/SKILL.md) | high | 2026-12-25 | TLS/SSL transport-security testing for authorized pentest and config review: protocol and cipher downgrade (SSLv2/3, TLS 1.0/1.1, EXPORT/ano… |

### Exploit Development

`skills/exploit-dev/`

| Skill | Sev | Verified | Description |
|---|---|---|---|
| [`godmode-crash-triage`](skills/exploit-dev/godmode-crash-triage/SKILL.md) | high | 2026-12-25 | Crash analysis and exploitability triage for fuzzing, exploit research, and authorized vuln work on your own/lab binaries: reading the crash… |
| [`godmode-exploit-development`](skills/exploit-dev/godmode-exploit-development/SKILL.md) | critical | 2026-12-25 | Binary memory-corruption exploitation for CTF, exploit research, and authorized testing against your own/lab binaries: stack buffer overflow… |
| [`godmode-mitigation-bypass`](skills/exploit-dev/godmode-mitigation-bypass/SKILL.md) | critical | 2026-12-25 | Defeating modern exploit mitigations for CTF and authorized exploit research on your own/lab binaries: ASLR/PIE defeat via info leaks (GOT/f… |
| [`godmode-toctou`](skills/exploit-dev/godmode-toctou/SKILL.md) | high | 2026-12-25 | Time-of-check to time-of-use (TOCTOU) race-condition exploitation at the OS/binary layer for CTF, exploit research, and authorized local pri… |

### Fuzzing & Vuln Research

`skills/fuzzing/`

| Skill | Sev | Verified | Description |
|---|---|---|---|
| [`godmode-fuzzing`](skills/fuzzing/godmode-fuzzing/SKILL.md) | high | 2026-12-25 | Coverage-guided fuzzing for authorized vulnerability research: build and tune harnesses for libFuzzer, AFL++ (fork/persistent mode, CMPLOG/R… |
| [`godmode-vuln-classes`](skills/fuzzing/godmode-vuln-classes/SKILL.md) | high | 2026-12-25 | Reference taxonomy of memory-safety and logic vulnerability classes for authorized vuln research and exploit triage: stack/heap buffer overf… |
| [`godmode-vuln-research`](skills/fuzzing/godmode-vuln-research/SKILL.md) | high | 2026-12-25 | Manual vulnerability research and bug hunting for authorized security work: target selection, source-and-sink / taint analysis, attack-surfa… |

### Forensics & C2

`skills/forensics/`

| Skill | Sev | Verified | Description |
|---|---|---|---|
| [`godmode-anti-forensics`](skills/forensics/godmode-anti-forensics/SKILL.md) | high | 2026-12-25 | Detection-validation skill for authorized red teams: exercise a client's logging, EDR, and DFIR capability by safely simulating indicator re… |
| [`godmode-c2-frameworks`](skills/forensics/godmode-c2-frameworks/SKILL.md) | high | 2026-12-25 | Command-and-control tradecraft for authorized red teams: capabilities, selection, and OPSEC for Cobalt Strike, Sliver, Mythic, and Havoc — l… |

### Social Engineering

`skills/social-engineering/`

| Skill | Sev | Verified | Description |
|---|---|---|---|
| [`godmode-phishing`](skills/social-engineering/godmode-phishing/SKILL.md) | high | 2026-12-25 | Sanctioned phishing-simulation methodology for authorized security-awareness and red-team engagements: campaign design and infrastructure wi… |
| [`godmode-social-engineering`](skills/social-engineering/godmode-social-engineering/SKILL.md) | high | 2026-12-25 | Human-layer attack methodology for AUTHORIZED red-team engagements: OSINT-driven pretexting, vishing (phone), smishing (SMS), help-desk / MF… |

### AI Security

`skills/ai/`

| Skill | Sev | Verified | Description |
|---|---|---|---|
| [`godmode-llm-security`](skills/ai/godmode-llm-security/SKILL.md) | high | 2026-12-25 | Authorized red-teaming of LLM and agentic applications: direct and indirect prompt injection, jailbreaking (roleplay, token/encoding smuggli… |
| [`godmode-ml-security`](skills/ai/godmode-ml-security/SKILL.md) | high | 2026-12-25 | Authorized adversarial machine-learning testing of classic ML/DL models and their pipelines: model extraction/stealing via query APIs, membe… |

### Utility

`skills/utility/`

| Skill | Sev | Verified | Description |
|---|---|---|---|
| [`godmode-fast-checking`](skills/utility/godmode-fast-checking/SKILL.md) | info | 2026-12-25 | Rapid triage and quick-win checklist for time-boxed authorized assessments: the fastest high-signal checks across web, API, network, Active … |
| [`godmode-reporting`](skills/utility/godmode-reporting/SKILL.md) | info | 2026-12-25 | Professional pentest, red-team, and bug-bounty reporting: scoring findings with CVSS 4.0 (and 3.1 where required), writing clear reproductio… |

<!-- END SKILL INDEX -->

---

## Authoring

Skills follow [`templates/SKILL.template.md`](templates/SKILL.template.md) and must pass:

```bash
pip install pyyaml jsonschema
python3 tools/validate.py        # schema + sections + size + cross-refs
python3 tools/build_index.py     # regenerate manifest, README index, MINDMAP
```

The frontmatter contract is [`schema/skill.schema.json`](schema/skill.schema.json). The quality bar is [`docs/QUALITY-BAR.md`](docs/QUALITY-BAR.md).

---

## Contributing

See [`CONTRIBUTING.md`](CONTRIBUTING.md). One skill, one surface; cite real sources; keep Detection and Remediation; let the index be generated.

## License

[MIT](LICENSE).
