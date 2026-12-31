# Changelog

All notable changes to `claude-godmode`. Versions follow [SemVer](https://semver.org/); breaking = skill renames, removals, or category restructures.

## [0.3.0] — 2026-12-31

### Added
- Claude Code plugin packaging (`.claude-plugin/plugin.json`, `marketplace.json`) and
  `tools/package_skills.py` for claude.ai / Skills API ZIP uploads.
- 19 new skills (126 total): bug bounty workflow (`godmode-bb-program-intake`,
  `godmode-bb-submission-gate`, `godmode-vrt-severity`, `godmode-ai-assisted-hunting`),
  web (`godmode-nextjs-rsc`, `godmode-edge-misconfiguration`, `godmode-xs-leaks`,
  `godmode-cspt`, `godmode-dom-vulns`, `godmode-info-disclosure`, `godmode-path-traversal`,
  `godmode-host-header`, `godmode-nosql-injection`, `godmode-orm-leak`,
  `godmode-crlf-injection`, `godmode-niche-injection`), auth (`godmode-account-takeover`),
  recon (`godmode-subdomain-takeover`) and AI (`godmode-mcp-security`).
- 2025-2026 research in existing web skills: HTTP Terminator and CRLF-powered desync,
  Successful Errors blind SSTI, redirect-loop SSRF, WAF body-inspection limits, Unicode
  normalization, SOAPwn, WorstFit, CSS injection, DOM Invader v3, Cookie Chaos and more.
- CI: plugin coverage check, ZIP check, body-reference check, CVE product-match warnings,
  weekly scheduled freshness and CVE run.

### Fixed
- Install: skills now install flat into `~/.claude/skills/<skill>/`; README no longer uses
  the non-existent `--system-file` flag.
- About 300 accuracy issues from a file-by-file review, including the SSTI fingerprint,
  smuggling byte counts, cloud metadata endpoints, wrong-product CVEs, the ruby-saml table,
  MT19937 untemper, release_agent proof, certificate eviction and 15 revoked ATT&CK ids.
- Docs now say what CI checks: every cited CVE ID exists in cvelistV5 (399 IDs, 2 rejected
  records cited as behaviour). `last_verified` is set to 2026-12-31 only on skills re-read
  against their sources in this release.

## [0.2.0] — 2026-12-28

### Added — depth tier + CVE provenance

Best-in-class **depth pass**: every technique skill now ships an exhaustive, current
arsenal rather than a summary. No skills added or renamed (still 107 / 24), so this is
a minor bump.

- **103 of 107 skills deepened to `v1.1.0`** — each gained a `## Payload Arsenal` /
  `## Command Arsenal` and a `## Bypass Playbook` section, with the exhaustive sets moved
  to companion files to keep `SKILL.md` readable (≤900 lines). The remaining 4
  methodology/utility docs stay at `v1.0.0` (process docs, not technique arsenals).
- **166 companion files** (`arsenal.md` / `bypasses.md` / `channels.md` / `references.md`)
  carrying detection probes, per-target extraction, WAF/EDR/network bypass matrices, and
  dated real-world sources — no size cap, explicitly linked from each `SKILL.md`.
- **`tools/freshness.py`** — classifies every skill by `last_verified` staleness
  (fresh/aging/stale/expired), writes `docs/FRESHNESS.md`, and gates CI (`--ci`).
- **`tools/cve_verify.py` + `docs/CVE-VERIFICATION.md`** — verifies **every** cited CVE
  against the authoritative MITRE `cvelistV5` records. All **223** distinct CVEs confirmed
  real (222 active + 1 CNA-rejected, re-worded to cite the behavior not the number);
  **zero fabricated**. Wired into CI (`--ci` fails on any missing/fabricated CVE).
- **`docs/QUALITY-BAR.md`** — documented the v0.2 depth tier and the companion-file convention.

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
