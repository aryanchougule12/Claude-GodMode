<div align="center">

# claude-godmode

**Red-team & offensive-security skills for Claude — schema-validated, source-cited, continuously-refreshed `SKILL.md` files that turn Claude into a current, context-aware offensive operator.**

![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)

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

---

## Skill Index

<!-- BEGIN SKILL INDEX -->
| Category | Skills | Focus |
|---|---:|---|
| [Methodology & ROE](#methodology) | 1 | Engagement governance |
| [Web Application](#web) | 1 | Web application / API |

### Methodology & ROE

`skills/methodology/`

| Skill | Sev | Verified | Description |
|---|---|---|---|
| [`godmode-rules-of-engagement`](skills/methodology/godmode-rules-of-engagement/SKILL.md) | info | 2026-12-25 | Pre-engagement gate and operating discipline for every offensive task: confirm authorization, scope, and rules of engagement before any acti… |

### Web Application

`skills/web/`

| Skill | Sev | Verified | Description |
|---|---|---|---|
| [`godmode-sqli`](skills/web/godmode-sqli/SKILL.md) | critical | 2026-12-25 | SQL injection for authorized web and API testing: detect and exploit error-based, UNION, boolean/time-based blind, out-of-band (OAST), secon… |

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
