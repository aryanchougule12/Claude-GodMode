# Changelog

All notable changes to `claude-godmode`. Versions follow [SemVer](https://semver.org/); breaking = skill renames, removals, or category restructures.

## [Unreleased]

### Added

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
