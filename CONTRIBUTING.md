# Contributing to claude-godmode

Thanks for contributing. This guide covers the skill format, validation, and review process.

## Quick rules

1. **One skill, one surface.** Prefer `godmode-kerberoasting` over a monolithic `godmode-active-directory`.
2. **Frontmatter is a contract.** It must validate against [`schema/skill.schema.json`](schema/skill.schema.json). Skills without valid `name`/`description` won't load in the Claude Skills system; the rest powers our index and CI.
3. **Cite real sources.** Every technique traces to a `sources:` entry with a URL (and date where possible). No invented CVEs or references.
4. **Detection and Remediation are mandatory**, not optional.
5. **Don't hand-edit the index.** `godmode-skills.json`, the README skill tables, and `MINDMAP.md` are generated. Run the generator.
6. **No unauthorized targeting.** No hardcoded victim domains, real customer data, or live credentials.

## Layout

```
skills/<category>/godmode-<name>/SKILL.md
```

The folder name **must** equal the `name:` field. Categories are the enum in the schema.

## Workflow

```bash
pip install pyyaml jsonschema

# 1. copy the template
cp templates/SKILL.template.md skills/web/godmode-example/SKILL.md

# 2. write it (see docs/QUALITY-BAR.md)

# 3. validate
python3 tools/validate.py

# 4. regenerate the index/README/mindmap
python3 tools/build_index.py

# 5. commit everything, including the regenerated files
```

## Size discipline

Atomic skills are capped at 900 lines. Long, course-style walkthroughs belong under `playbooks/` (a multi-skill narrative that references atomic skills) — never inlined into one SKILL.md. This keeps on-demand loading cheap.

## Review process

PRs are reviewed for: technical accuracy and currency, one-surface scope, cited sources, honest Detection/Remediation, safe PoC, and in-scope framing. CI must be green (`validate.py` + `build_index.py --check`).

## What we won't accept

- Hardcoded real victim infrastructure, customer data, or live secrets.
- Turnkey destructive tooling (ransomware/wipers) or telemetry-evasion material with no legitimate red-team framing.
- Content whose primary purpose is indiscriminate or unauthorized attack.
- Invented sources/CVEs, or AI-drafted skills shipped without operator review.
- Non-MIT-compatible content.

## Currency / refresh

Each skill carries `last_verified`. When you refresh a skill against current advisories, update that date, add/adjust the `Current Techniques & Recent CVEs` table, and bump `version`.
