<div align="center">

# Claude-GodMode

**Offensive-security skills for Claude: schema-validated `SKILL.md` files with dated sources, Detection and Remediation sections, and CI checks, for authorized pentesting, bug bounty and red-team work.**

<!-- BEGIN BADGES -->
![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)
![Version](https://img.shields.io/badge/version-0.3.0-brightgreen.svg)
![Skills](https://img.shields.io/badge/skills-126%20%2F%2024%20categories-informational.svg)
![Companion files](https://img.shields.io/badge/companion%20files-185-orange.svg)
![Cited CVE IDs](https://img.shields.io/badge/cited%20CVE%20IDs-399%2C%20existence%20checked%20in%20cvelistV5-success.svg)

<!-- END BADGES -->

[Overview](#overview) • [Quickstart](#quickstart) • [What's new in 0.3.0](#whats-new-in-030) • [What each skill carries](#what-each-skill-carries) • [Skill Index](#skill-index) • [Authoring](#authoring) • [Contributing](#contributing)

</div>

---

## Overview

Claude-GodMode is a library of offensive-security skills for [Claude Code skills](https://code.claude.com/docs/en/skills) and claude.ai. Each skill is a `SKILL.md` covering one attack surface (for example SQL injection, Kerberoasting, WPA3-SAE or container escape) with its methodology, payloads and commands, detection notes and remediation.

Skills load on demand: Claude reads each skill's `description` and loads the full file only when a request matches it, so you only pay context for the skills you use. Every skill also carries structured metadata (MITRE ATT&CK, CWE, OWASP and CAPEC ids, tools, severity, prerequisites), dated `sources:`, a `last_verified` review date and mandatory Detection and Remediation sections, so it is useful to red and purple teams and its age is visible.

**Use cases:** authorized red-team engagements, bug-bounty hunting, CTF preparation, security research and your own pentests.

> **Authorized use only.** These skills describe techniques for systems you own or are explicitly, in-writing authorized to test. See [`SECURITY.md`](SECURITY.md) and the [`godmode-rules-of-engagement`](skills/methodology/godmode-rules-of-engagement/SKILL.md) skill. Misuse may violate computer-misuse law (CFAA, Computer Misuse Act, and equivalents).

---

## Quickstart

### 1. Claude Code plugin (recommended)

The repo is a Claude Code [plugin marketplace](https://code.claude.com/docs/en/plugins/marketplace-reference.md). Inside Claude Code:

```text
/plugin marketplace add aryanchougule12/Claude-GodMode
/plugin install godmode@godmode-skills
```

All skills load from the plugin's category folders (listed in [`.claude-plugin/plugin.json`](.claude-plugin/plugin.json)). Plugin skills are namespaced under the plugin name, so a skill can also be called directly as `/godmode:godmode-sqli`. To try the plugin for one session without installing it, clone the repo and run `claude --plugin-dir ./Claude-GodMode`.

### 2. Copy the skills into a skills directory

```bash
git clone https://github.com/aryanchougule12/Claude-GodMode
cd Claude-GodMode
./install.sh                              # all skills -> ~/.claude/skills/<skill-name>/SKILL.md
./install.sh --category web               # one category only
./install.sh --target ./.claude/skills    # project-level install
./install.sh --list                       # categories and skill counts
```

The installer copies each skill folder flat into the target, which is the layout Claude Code discovers (`~/.claude/skills/<skill-name>/SKILL.md` or `.claude/skills/<skill-name>/SKILL.md`). Run `/skills` in Claude Code to confirm they are listed.

### 3. One skill for one session

```bash
claude --append-system-prompt-file skills/web/godmode-sqli/SKILL.md
```

`--append-system-prompt-file` adds the file to the default system prompt for that session, in interactive and `-p` mode ([CLI reference](https://code.claude.com/docs/en/cli-reference)). Companion files (`arsenal.md`, `bypasses.md`) are not loaded this way; point Claude at them if you need them.

### 4. claude.ai and the Skills API

claude.ai uploads and the Skills API accept only the frontmatter keys `name`, `description`, `license`, `compatibility`, `metadata` and `allowed-tools`, so the GodMode fields have to move under `metadata` first. The packager does that on a copy and leaves the source files untouched:

```bash
pip install -r requirements-dev.txt
python3 tools/package_skills.py           # writes dist/claude-ai/<skill-name>.zip
```

Each ZIP holds one folder named after the skill with `SKILL.md` and its companion files. Upload it in claude.ai under **Plugins > Add > Upload plugin** (or **Customize > Skills > +** on older layouts; code execution must be enabled), as described in [Use skills in Claude](https://support.claude.com/en/articles/12512180-use-skills-in-claude), or send it to the Skills API.

---

## What's new in 0.3.0

Plugin and marketplace packaging, a flat installer, upload ZIPs for claude.ai, stricter validation (500-line cap, non-empty Detection and Remediation sections, `related` links must resolve, real dates) and a weekly freshness and CVE re-check. See [`CHANGELOG.md`](CHANGELOG.md) for the full list, including the skill corrections and new skills in this release.

---

## What each skill carries

| | |
|---|---|
| Metadata | Schema-validated frontmatter: MITRE ATT&CK, CWE, OWASP, CAPEC, tools, severity, prerequisites, related skills |
| Currency | A `last_verified` review date ([what it means](docs/FRESHNESS.md)), dated `sources:` and a `Current Techniques & Recent CVEs` section |
| Defender value | Mandatory Detection / Defender View and Remediation sections; CI fails if either has fewer than 40 words |
| Size | `SKILL.md` capped at 500 lines; long payload lists and bypass ladders live in companion `arsenal.md` / `bypasses.md` files in the same folder |
| Index | README tables, `godmode-skills.json`, `MINDMAP.md` and the plugin's skills list are generated from frontmatter; CI fails on drift |
| Validation | JSON schema (with date formats), section, size, cross-reference and plugin-packaging checks in CI, no external token |
| Sourcing | The goal is that every technique traces to a cited source; reviewers check this, CI checks only the shape of `sources:` |
| CVE ids | CI checks that every cited CVE id exists in MITRE's [`cvelistV5`](https://github.com/CVEProject/cvelistV5) and warns when the record's product does not match the citing text ([manifest](docs/CVE-VERIFICATION.md)); it does not prove the surrounding claim |

---

## Skill Index

<!-- BEGIN SKILL INDEX -->
| Category | Skills | Focus |
|---|---:|---|
| [Methodology & ROE](#methodology--roe) | 5 | Rules of engagement and which skill to use at each engagement stage |
| [Reconnaissance](#reconnaissance) | 4 | Asset and subdomain discovery, OSINT tooling and collection method |
| [Web Application](#web-application) | 34 | Server-side and client-side web vulnerability classes, plus WAF bypass |
| [API Security](#api-security) | 3 | REST/JSON API testing, API business-logic abuse and WebSockets |
| [Auth & Identity](#auth--identity) | 7 | Login and auth bypass, sessions, MFA, JWT, OAuth and SAML |
| [Active Directory](#active-directory) | 9 | AD enumeration, Kerberos roasting, ACLs, ADCS, delegation, DCSync and persistence |
| [Network Attacks](#network-attacks) | 3 | Internal network attacks, LLMNR/NBT-NS poisoning and relay, IPv6 |
| [Wireless](#wireless) | 14 | Wi-Fi (WPA2, WPA3, Enterprise, WPS, rogue AP), Bluetooth, Zigbee/Thread, Z-Wave, LoRaWAN and sub-GHz |
| [Cloud](#cloud) | 4 | AWS, Azure / Entra ID and GCP identity, misconfiguration and privilege escalation |
| [Mobile](#mobile) | 2 | Android and iOS application testing |
| [IoT & Embedded](#iot--embedded) | 4 | Firmware analysis, hardware debug interfaces, IoT protocols and ICS/OT |
| [Infrastructure & Red Team](#infrastructure--red-team) | 6 | Red-team operations and initial access; endpoint-defense skills kept to accuracy and detection |
| [Privilege Escalation](#privilege-escalation) | 2 | Linux and Windows local privilege escalation |
| [Post-Exploitation](#post-exploitation) | 4 | Credential access, lateral movement, persistence and data exfiltration |
| [Container & Kubernetes](#container--kubernetes) | 2 | Container escape and Kubernetes |
| [CI/CD & Pipeline](#cicd--pipeline) | 2 | CI/CD pipeline abuse and pipeline secrets |
| [Supply Chain](#supply-chain) | 2 | Software supply chain and dependency confusion |
| [Cryptography](#cryptography) | 2 | Application cryptography and TLS weaknesses |
| [Exploit Development](#exploit-development) | 4 | Memory-corruption exploitation, mitigation bypass, crash triage and TOCTOU |
| [Fuzzing & Vuln Research](#fuzzing--vuln-research) | 3 | Fuzzing, source-level bug hunting and vulnerability-class reference |
| [Forensics & C2](#forensics--c2) | 2 | Anti-forensics (detection-first) and C2 frameworks |
| [Social Engineering](#social-engineering) | 2 | Phishing simulation and social-engineering assessments |
| [AI Security](#ai-security) | 3 | LLM application security and ML model attacks |
| [Utility](#utility) | 3 | Rapid triage and report writing |

### Methodology & ROE

`skills/methodology/`

| Skill | Sev | Verified | Description |
|---|---|---|---|
| [`godmode-ai-assisted-hunting`](skills/methodology/godmode-ai-assisted-hunting/SKILL.md) | info | 2026-12-31 | Using AI agents in authorized web testing and bug bounty without breaking scope or platform rules: Burp AT (/goal, custom skills, per-action… |
| [`godmode-bb-program-intake`](skills/methodology/godmode-bb-program-intake/SKILL.md) | info | 2026-12-31 | Bug bounty program intake for Bugcrowd, HackerOne and Intigriti: reading a brief (in-scope and out-of-scope targets, target groups, wildcard… |
| [`godmode-bb-submission-gate`](skills/methodology/godmode-bb-submission-gate/SKILL.md) | info | 2026-12-31 | Pre-submission gate for bug bounty findings on Bugcrowd, HackerOne and Intigriti: checks the finding against the program scope and target li… |
| [`godmode-engagement-workflow`](skills/methodology/godmode-engagement-workflow/SKILL.md) | info | 2026-12-31 | The orchestration map for the whole GodMode library: given a target type (external web/app and API, bug bounty program, internal network/AD,… |
| [`godmode-rules-of-engagement`](skills/methodology/godmode-rules-of-engagement/SKILL.md) | info | 2026-12-31 | Pre-engagement gate and operating discipline for every offensive task: confirm authorization, scope, and rules of engagement before any acti… |

### Reconnaissance

`skills/recon/`

| Skill | Sev | Verified | Description |
|---|---|---|---|
| [`godmode-asset-discovery`](skills/recon/godmode-asset-discovery/SKILL.md) | medium | 2026-12-25 | Attack-surface mapping for authorized bug bounty and pentest: expand a scope into the full set of reachable assets |
| [`godmode-osint`](skills/recon/godmode-osint/SKILL.md) | medium | 2026-12-25 | Open-source intelligence tooling for authorized recon: enumerate an organization's people, emails, domains, hosts, credentials and exposed d… |
| [`godmode-osint-methodology`](skills/recon/godmode-osint-methodology/SKILL.md) | info | 2026-12-25 | Structured intelligence-collection methodology for authorized recon: run OSINT as a disciplined process rather than ad-hoc googling |
| [`godmode-subdomain-takeover`](skills/recon/godmode-subdomain-takeover/SKILL.md) | high | 2026-12-31 | Subdomain takeover for authorized bug bounty and pentest: find DNS records that still point at deprovisioned third-party resources and prove… |

### Web Application

`skills/web/`

| Skill | Sev | Verified | Description |
|---|---|---|---|
| [`godmode-access-control`](skills/web/godmode-access-control/SKILL.md) | high | 2026-12-31 | Broken access control for authorized web and API testing (OWASP A01): vertical and horizontal privilege escalation, forced browsing, missing… |
| [`godmode-business-logic`](skills/web/godmode-business-logic/SKILL.md) | high | 2026-12-25 | Business logic and workflow abuse for authorized web/API testing: state-machine and multi-step workflow bypass (skip/replay/reorder steps), … |
| [`godmode-clickjacking`](skills/web/godmode-clickjacking/SKILL.md) | medium | 2026-12-31 | Clickjacking / UI-redress testing for authorized web engagements: iframe overlays, X-Frame-Options and CSP frame-ancestors detection and byp… |
| [`godmode-cors`](skills/web/godmode-cors/SKILL.md) | high | 2026-12-31 | CORS misconfiguration testing for authorized web/API engagements: detect and exploit reflected/arbitrary origin reflection, null-origin trus… |
| [`godmode-crlf-injection`](skills/web/godmode-crlf-injection/SKILL.md) | medium | 2026-12-31 | CRLF and header injection for authorized web testing: response header injection and HTTP response splitting through redirect targets, cookie… |
| [`godmode-cspt`](skills/web/godmode-cspt/SKILL.md) | high | 2026-12-31 | Client-side path traversal (CSPT) for authorized web testing: attacker input that the front end concatenates into a fetch(), XMLHttpRequest … |
| [`godmode-csrf`](skills/web/godmode-csrf/SKILL.md) | high | 2026-12-31 | Cross-site request forgery for authorized web/API testing: classic form-based CSRF, JSON and multipart/text-plain content-type tricks, SameS… |
| [`godmode-deserialization`](skills/web/godmode-deserialization/SKILL.md) | critical | 2026-12-31 | Insecure deserialization / object injection for authorized web and API testing across Java (ysoserial gadget chains, JNDI sinks, Java 17+ re… |
| [`godmode-dom-vulns`](skills/web/godmode-dom-vulns/SKILL.md) | high | 2026-12-31 | DOM-based vulnerabilities for authorized web testing: tracing attacker-controlled sources (location, referrer, window.name, postMessage, sto… |
| [`godmode-edge-misconfiguration`](skills/web/godmode-edge-misconfiguration/SKILL.md) | high | 2026-12-31 | Testing documented CDN, edge, proxy and storage features that trust or reveal too much, per PortSwigger's Pwned as intended (Dec 2026): Akam… |
| [`godmode-file-upload`](skills/web/godmode-file-upload/SKILL.md) | critical | 2026-12-25 | File upload attacks for authorized web and API testing: bypassing extension allow/deny lists, Content-Type and magic-byte validation, and si… |
| [`godmode-graphql`](skills/web/godmode-graphql/SKILL.md) | high | 2026-12-25 | GraphQL offensive testing for authorized web/API engagements: introspection enumeration and bypass (field-suggestion leakage / Clairvoyance … |
| [`godmode-host-header`](skills/web/godmode-host-header/SKILL.md) | high | 2026-12-31 | HTTP Host header attacks for authorized web and bug bounty testing: password reset poisoning (CVE-2025-61132), dangling markup in emails, ro… |
| [`godmode-idor`](skills/web/godmode-idor/SKILL.md) | high | 2026-12-31 | IDOR / Broken Object Level Authorization (BOLA) for authorized web and API testing: finding and exploiting object references that the server… |
| [`godmode-info-disclosure`](skills/web/godmode-info-disclosure/SKILL.md) | high | 2026-12-31 | Information disclosure for authorized web and bug bounty testing: exposed .git directories and backup files (git-dumper), JavaScript source … |
| [`godmode-nextjs-rsc`](skills/web/godmode-nextjs-rsc/SKILL.md) | critical | 2026-12-31 | Next.js and React Server Components (RSC) testing for authorized web work: fingerprint Next.js, App vs Pages Router and patch level (x-power… |
| [`godmode-niche-injection`](skills/web/godmode-niche-injection/SKILL.md) | medium | 2026-12-31 | Lower-volume injection classes for authorized web testing, each with detection probes, payloads and a safe proof: LDAP filter injection (aut… |
| [`godmode-nosql-injection`](skills/web/godmode-nosql-injection/SKILL.md) | high | 2026-12-31 | NoSQL injection for authorized web and API testing, MongoDB first: operator injection in JSON bodies, form and query-string arrays ($ne, $gt… |
| [`godmode-open-redirect`](skills/web/godmode-open-redirect/SKILL.md) | medium | 2026-12-31 | Open redirect testing for authorized web/API engagements: detect redirect sinks (redirect/return/next/url/callback params, Location headers,… |
| [`godmode-orm-leak`](skills/web/godmode-orm-leak/SKILL.md) | high | 2026-12-31 | ORM Leak (ORM filter injection) for authorized web and API testing: user-controlled filter field names, relations and operators that let an … |
| [`godmode-parameter-pollution`](skills/web/godmode-parameter-pollution/SKILL.md) | high | 2026-12-25 | HTTP Parameter Pollution (HPP) and parameter/parser-discrepancy abuse for authorized web testing: exploit server-specific handling of duplic… |
| [`godmode-path-traversal`](skills/web/godmode-path-traversal/SKILL.md) | high | 2026-12-31 | Path traversal and local file inclusion (LFI) for authorized web and bug bounty testing: ../ traversal in download, template, language and i… |
| [`godmode-prototype-pollution`](skills/web/godmode-prototype-pollution/SKILL.md) | critical | 2026-12-31 | JavaScript prototype pollution for authorized web and API testing: client-side (DOM) and server-side (Node.js) pollution via __proto__, cons… |
| [`godmode-race-condition`](skills/web/godmode-race-condition/SKILL.md) | high | 2026-12-25 | Web race condition / TOCTOU testing for authorized engagements: detect and exploit limit-overrun races (coupon reuse, gift-card/withdrawal d… |
| [`godmode-rce`](skills/web/godmode-rce/SKILL.md) | critical | 2026-12-31 | Remote code / command execution for authorized web and API testing: detect and exploit OS command injection (in-band, blind, time-based), ar… |
| [`godmode-request-smuggling`](skills/web/godmode-request-smuggling/SKILL.md) | critical | 2026-12-31 | HTTP request smuggling / desync for authorized web testing: detect and exploit CL.TE, TE.CL, TE.TE, and the modern CL.0 / 0.CL / H2.CL / H2.… |
| [`godmode-sqli`](skills/web/godmode-sqli/SKILL.md) | critical | 2026-12-31 | SQL injection for authorized web and API testing: detect and exploit error-based, UNION, boolean/time-based blind, out-of-band (OAST), secon… |
| [`godmode-ssrf`](skills/web/godmode-ssrf/SKILL.md) | critical | 2026-12-31 | Server-side request forgery for authorized web and API testing: detect and exploit full-read, blind, and semi-blind SSRF to reach internal s… |
| [`godmode-ssti`](skills/web/godmode-ssti/SKILL.md) | critical | 2026-12-31 | Server-side template injection for authorized web testing: detect, fingerprint, and exploit SSTI to RCE across Jinja2, Twig, Freemarker, Vel… |
| [`godmode-waf-bypass`](skills/web/godmode-waf-bypass/SKILL.md) | high | 2026-12-31 | Web Application Firewall and input-filter bypass for authorized testing: fingerprint the WAF, isolate the trigger, then bypass via documente… |
| [`godmode-web-cache-poisoning`](skills/web/godmode-web-cache-poisoning/SKILL.md) | high | 2026-12-31 | Web cache poisoning and web cache deception for authorized testing: identify unkeyed inputs (headers, cookies, query params) with Param Mine… |
| [`godmode-xs-leaks`](skills/web/godmode-xs-leaks/SKILL.md) | medium | 2026-12-31 | Cross-site leaks (XS-Leaks) for authorized web testing: infer a victim's cross-origin state from an attacker page via browser side channels |
| [`godmode-xss`](skills/web/godmode-xss/SKILL.md) | high | 2026-12-31 | Cross-site scripting for authorized web testing: detect and exploit reflected, stored, DOM-based, and mutation (mXSS) XSS across classic and… |
| [`godmode-xxe`](skills/web/godmode-xxe/SKILL.md) | high | 2026-12-31 | XML external entity injection for authorized web and API testing: detect and exploit classic in-band, error-based, blind, and out-of-band (O… |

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
| [`godmode-account-takeover`](skills/auth/godmode-account-takeover/SKILL.md) | critical | 2026-12-31 | Chain-first account takeover (ATO) for authorized web and bug bounty testing: reset token flaws (weak PRNG, unbound, reusable, leaked), rese… |
| [`godmode-auth-bypass`](skills/auth/godmode-auth-bypass/SKILL.md) | critical | 2026-12-31 | Broad authentication bypass for authorized web/API testing: logic flaws (skipping steps, forced browsing to post-auth pages, response/status… |
| [`godmode-jwt`](skills/auth/godmode-jwt/SKILL.md) | critical | 2026-12-31 | JSON Web Token attacks for authorized web/API/mobile testing: forge and tamper with JWTs via alg:none, RS256->HS256 algorithm confusion (pub… |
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
| [`godmode-c2-frameworks`](skills/forensics/godmode-c2-frameworks/SKILL.md) | high | 2026-12-25 | The command-and-control layer of an authorized red-team operation, written as much for defenders as operators: selecting and hardening C2 fr… |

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
| [`godmode-llm-security`](skills/ai/godmode-llm-security/SKILL.md) | high | 2026-12-31 | Testing LLM features inside web apps you are authorised to test: chat widgets, AI support and email agents, summarise/search assistants, RAG… |
| [`godmode-mcp-security`](skills/ai/godmode-mcp-security/SKILL.md) | high | 2026-12-31 | Testing Model Context Protocol (MCP) servers that a web app or organisation exposes, treating them as JSON-RPC APIs: discovery of /mcp and /… |
| [`godmode-ml-security`](skills/ai/godmode-ml-security/SKILL.md) | high | 2026-12-25 | Authorized adversarial machine-learning testing of classic ML/DL models and their pipelines: model extraction/stealing via query APIs, membe… |

### Utility

`skills/utility/`

| Skill | Sev | Verified | Description |
|---|---|---|---|
| [`godmode-fast-checking`](skills/utility/godmode-fast-checking/SKILL.md) | info | 2026-12-31 | Rapid triage and quick-win checklist for time-boxed authorized assessments: the fastest high-signal checks across web, API, network, Active … |
| [`godmode-reporting`](skills/utility/godmode-reporting/SKILL.md) | info | 2026-12-31 | Professional pentest, red-team, and bug-bounty reporting: scoring findings with complete CVSS 4.0 vectors (and 3.1 where required), writing … |
| [`godmode-vrt-severity`](skills/utility/godmode-vrt-severity/SKILL.md) | info | 2026-12-31 | Severity mapping for bug bounty findings: Bugcrowd Vulnerability Rating Taxonomy (VRT 1.19.1, released 2026-07-08) structure of categories, … |

<!-- END SKILL INDEX -->

---

## Authoring

Skills follow [`templates/SKILL.template.md`](templates/SKILL.template.md) and must pass:

```bash
pip install -r requirements-dev.txt
python3 tools/validate.py              # schema + sections + size + cross-refs
python3 tools/build_index.py           # regenerate manifest, README badges/index, MINDMAP, plugin skills list
python3 tools/check_plugin.py          # plugin.json / marketplace.json cover every skill
python3 tools/package_skills.py --check  # upload ZIPs would pass the claude.ai / API frontmatter limits
```

The frontmatter contract is [`schema/skill.schema.json`](schema/skill.schema.json). The quality bar is [`docs/QUALITY-BAR.md`](docs/QUALITY-BAR.md).

---

## Contributing

See [`CONTRIBUTING.md`](CONTRIBUTING.md). One skill, one surface; cite real sources; keep Detection and Remediation; let the index be generated. Planned work is in [`docs/ROADMAP.md`](docs/ROADMAP.md).

## License

[MIT](LICENSE).
