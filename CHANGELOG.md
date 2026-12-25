# Changelog

All notable changes to `claude-godmode`. Versions follow [SemVer](https://semver.org/); breaking = skill renames, removals, or category restructures.

## [0.1.0] — 2026-12-25

### Added — initial library: 107 skills across 24 categories

Full offensive-security skill library, matching and surpassing prior-art coverage
(107 skills / 24 categories vs. the reference 79 / 23), with one-surface-one-skill
granularity, current techniques + dated sources, and mandatory Detection + Remediation.

- **methodology (2):** rules-of-engagement, engagement-workflow
- **recon (3):** osint, osint-methodology, asset-discovery
- **web (22):** sqli, xss, ssrf, ssti, xxe, rce, deserialization, prototype-pollution,
  idor, access-control, business-logic, csrf, cors, open-redirect, file-upload,
  request-smuggling, race-condition, parameter-pollution, graphql, waf-bypass,
  web-cache-poisoning, clickjacking
- **api (3):** api-security, api-abuse, websocket-security
- **auth (6):** jwt, oauth, saml, auth-bypass, session-attacks, mfa-bypass
- **active-directory (9):** ad-recon, kerberoasting, asreproasting, ad-acl-abuse,
  adcs-abuse, delegation-abuse, dcsync-dcshadow, netexec, ad-persistence
- **network (3):** network-attacks, relay-poisoning, ipv6-attacks
- **wireless (14):** wifi, wifi-recon, wpa2-psk, wpa3-sae, wpa-enterprise, wps,
  evil-twin, krack-fragattacks, deauth-disassoc, bluetooth-ble, bluetooth-classic,
  zigbee-thread-matter, z-wave, lorawan-sub-ghz
- **cloud (4):** aws, azure-entra, gcp, cloud-privesc
- **mobile (2):** android, ios
- **iot (4):** firmware-analysis, hardware-interfaces, ics-ot, iot-protocols
- **infrastructure (6):** initial-access, redteam-ops, edr-evasion, shellcode,
  payload-development, windows-defense-evasion
- **privesc (2):** linux-privesc, windows-privesc
- **post-exploitation (4):** credential-access, lateral-movement, persistence, data-exfiltration
- **container (2):** container-escape, kubernetes
- **cicd (2):** cicd-pipeline, cicd-secrets
- **supply-chain (2):** supply-chain, dependency-confusion
- **crypto (2):** crypto-attacks, tls-attacks
- **exploit-dev (4):** exploit-development, mitigation-bypass, crash-triage, toctou
- **fuzzing (3):** fuzzing, vuln-research, vuln-classes
- **forensics (2):** anti-forensics, c2-frameworks
- **social-engineering (2):** phishing, social-engineering
- **ai (2):** llm-security, ml-security
- **utility (2):** reporting, fast-checking

### Added — foundation

- Project foundation: frontmatter JSON-schema (`schema/skill.schema.json`), canonical skill template, quality bar.
- Tooling: `tools/validate.py` (schema + mandatory sections + size cap + cross-refs) and `tools/build_index.py` (generates `godmode-skills.json`, README skill index, and `MINDMAP.md` from frontmatter; `--check` fails CI on drift).
- CI (`.github/workflows/ci.yml`): runs validation + index drift check, no external tokens or third-party actions.
- `install.sh` category-aware installer.
- Methodology entrypoint skill: `godmode-rules-of-engagement`.
- Flagship **web** domain skills (phase 1).

### Design goals vs. prior art

- Structured, schema-validated metadata (MITRE/CWE/OWASP/CAPEC, tools, severity, prerequisites).
- Dated sources + `last_verified` + a per-skill `Current Techniques & Recent CVEs` section for auditable currency.
- Mandatory Detection and Remediation sections (purple-team ready).
- Hard size cap with course material separated into `playbooks/`.
- Generated, drift-checked index/README/mindmap.
