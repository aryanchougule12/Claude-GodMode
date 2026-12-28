# claude-godmode — Skill Roadmap / Inventory

> **Status: v0.2.0 complete — all 107 skills across 24 categories are built _and deepened_.** 103 technique skills now carry exhaustive `Payload/Command Arsenal` + `Bypass Playbook` sections across 166 companion files, and all 223 cited CVEs are verified against MITRE ([manifest](CVE-VERIFICATION.md)). The ⬜ markers below reflect the original plan; every listed skill now exists. Future work tracked in CHANGELOG.

Target: match **and surpass** Claude-Red's 23-category / 79-skill coverage, with one-surface-one-skill granularity, current techniques, and the full GodMode quality bar. Monolithic skills in prior art are split into focused skills here.

Legend: ✅ built · 🔧 in progress · ⬜ planned

## methodology
- ✅ godmode-rules-of-engagement
- ⬜ godmode-engagement-workflow (kill-chain orchestration / which skill when)

## recon
- ⬜ godmode-osint · godmode-osint-methodology · godmode-asset-discovery (subdomains/ASN/content discovery)

## web  *(flagship)*
- ✅ godmode-sqli
- ⬜ godmode-xss · godmode-ssrf · godmode-ssti · godmode-xxe · godmode-rce · godmode-deserialization · godmode-prototype-pollution
- ⬜ godmode-idor · godmode-access-control · godmode-business-logic · godmode-csrf · godmode-cors · godmode-open-redirect · godmode-file-upload
- ⬜ godmode-request-smuggling · godmode-race-condition · godmode-parameter-pollution · godmode-graphql · godmode-waf-bypass · godmode-web-cache-poisoning · godmode-clickjacking

## api
- ⬜ godmode-api-security · godmode-api-abuse · godmode-websocket-security

## auth
- ⬜ godmode-jwt · godmode-oauth · godmode-saml · godmode-auth-bypass · godmode-session-attacks · godmode-mfa-bypass

## active-directory
- ⬜ godmode-ad-recon · godmode-kerberoasting · godmode-asreproasting · godmode-ad-acl-abuse · godmode-adcs-abuse · godmode-delegation-abuse · godmode-dcsync-dcshadow · godmode-netexec · godmode-ad-persistence

## network
- ⬜ godmode-network-attacks · godmode-relay-poisoning (LLMNR/NBT-NS/mDNS + NTLM relay) · godmode-ipv6-attacks

## wireless
- ⬜ godmode-wifi · godmode-wifi-recon · godmode-wpa2-psk · godmode-wpa3-sae · godmode-wpa-enterprise · godmode-wps · godmode-evil-twin · godmode-krack-fragattacks · godmode-deauth-disassoc · godmode-bluetooth-ble · godmode-bluetooth-classic · godmode-zigbee-thread-matter · godmode-z-wave · godmode-lorawan-sub-ghz

## cloud
- ⬜ godmode-aws · godmode-azure-entra · godmode-gcp · godmode-cloud-privesc (cross-provider, IMDS/SSRF→cloud, OIDC trust)

## mobile
- ⬜ godmode-android · godmode-ios

## iot
- ⬜ godmode-firmware-analysis · godmode-hardware-interfaces (UART/JTAG/SWD/SPI) · godmode-ics-ot · godmode-iot-protocols (MQTT/CoAP/BLE-IoT)

## infrastructure  *(red team)*
- ⬜ godmode-initial-access · godmode-redteam-ops (C2/OPSEC/kill-chain) · godmode-edr-evasion · godmode-shellcode · godmode-payload-development (loaders/PIC) · godmode-windows-defense-evasion (AMSI/ETW/WDAC/ASR)

## privesc
- ⬜ godmode-linux-privesc · godmode-windows-privesc

## post-exploitation
- ⬜ godmode-credential-access (LSASS/DPAPI/SAM) · godmode-lateral-movement · godmode-persistence · godmode-data-exfiltration

## container
- ⬜ godmode-container-escape · godmode-kubernetes

## cicd
- ⬜ godmode-cicd-pipeline · godmode-cicd-secrets

## supply-chain
- ⬜ godmode-supply-chain · godmode-dependency-confusion

## crypto
- ⬜ godmode-crypto-attacks · godmode-tls-attacks

## exploit-dev
- ⬜ godmode-exploit-development (stack/heap/ROP) · godmode-mitigation-bypass (ASLR/DEP/CFG/CET/PAC) · godmode-crash-triage · godmode-toctou

## fuzzing
- ⬜ godmode-fuzzing (libFuzzer/AFL++) · godmode-vuln-research (static bug-hunting) · godmode-vuln-classes (taxonomy)

## forensics
- ⬜ godmode-anti-forensics *(purple-team / detection-first framing)* · godmode-c2-frameworks

## social-engineering
- ⬜ godmode-phishing · godmode-social-engineering

## ai
- ⬜ godmode-llm-security (prompt injection / jailbreak / RAG poisoning) · godmode-ml-security (model extraction / adversarial / data poisoning)

## utility
- ⬜ godmode-reporting · godmode-fast-checking

---

**Target total: ~107 skills across 24 categories** (vs. Claude-Red's 79 / 23). Long course material (e.g. full exploit-dev curricula) will live under a future `playbooks/` tree, never inlined into atomic skills.
