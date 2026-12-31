# Contributing to Claude-GodMode

Thanks for contributing. This guide covers the skill format, validation, and review process.

## Quick rules

1. **One skill, one surface.** Prefer `godmode-kerberoasting` over a monolithic `godmode-active-directory`.
2. **Frontmatter is a contract.** It must validate against [`schema/skill.schema.json`](schema/skill.schema.json). Claude reads `name` and `description` to decide when to load a skill; the other fields power the index and CI. End the description with a "Do not use for ..." sentence naming the neighbouring skills, so Claude routes to the right one.
3. **Cite real sources.** Aim for every technique to trace to a `sources:` entry with a URL and a date. No invented CVEs or references. CI checks that cited CVE ids exist in cvelistV5 and warns on product mismatches; whether a source backs the claim is checked in review.
4. **Detection and Remediation are mandatory** (at least 40 words each; methodology and utility skills are exempt).
5. **Don't hand-edit generated files.** `godmode-skills.json`, the README badges and skill tables, `MINDMAP.md`, the `skills` list in `.claude-plugin/plugin.json`, `docs/FRESHNESS.md` and `docs/CVE-VERIFICATION.md` are generated. Run the generators.
6. **No unauthorized targeting.** No hardcoded victim domains, real customer data, or live credentials.

## Layout

```
skills/<category>/godmode-<name>/SKILL.md
skills/<category>/godmode-<name>/arsenal.md     # optional: long payload / command lists
skills/<category>/godmode-<name>/bypasses.md    # optional: WAF / filter / defense bypass ladders
```

The folder name **must** equal the `name:` field. Categories are the enum in the schema. A new category also needs an entry in `CATEGORY_ORDER`, `CATEGORY_TITLES` and `CATEGORY_FOCUS` in `tools/build_index.py`; the plugin's `skills` list picks it up when you run the generator.

## Workflow

```bash
pip install -r requirements-dev.txt

# 1. copy the template
cp templates/SKILL.template.md skills/web/godmode-example/SKILL.md

# 2. write it (see docs/QUALITY-BAR.md)

# 3. validate
python3 tools/validate.py

# 4. regenerate the index, README badges/tables, mindmap and plugin skills list
python3 tools/build_index.py

# 5. check packaging (Claude Code plugin, claude.ai / API upload limits)
python3 tools/check_plugin.py
python3 tools/package_skills.py --check

# 6. commit everything, including the regenerated files
```

## Size discipline

`SKILL.md` is capped at 500 lines, in line with the Agent Skills guidance to keep the main file short and move detail into referenced files ([specification](https://agentskills.io/specification)). Put long payload lists in `arsenal.md` and bypass ladders in `bypasses.md` in the same folder, and link them from `SKILL.md` with a relative link so Claude reads them on demand. Split a skill that covers two unrelated workflows into two skills.

## Review process

PRs are reviewed for: technical accuracy and currency, one-surface scope, cited sources, honest Detection/Remediation, safe PoC, and in-scope framing. CI must be green (`validate.py`, `build_index.py --check`, `check_plugin.py`, `package_skills.py --check`, `cve_verify.py --ci`).

## What we won't accept

- Hardcoded real victim infrastructure, customer data, or live secrets.
- Turnkey destructive tooling (ransomware/wipers) or telemetry-evasion material with no legitimate red-team framing.
- Content whose primary purpose is indiscriminate or unauthorized attack.
- Invented sources/CVEs, or AI-drafted skills shipped without operator review.
- Non-MIT-compatible content.

## Currency / refresh

Each skill carries `last_verified`: the date the skill was last reviewed against its sources (see [`docs/FRESHNESS.md`](docs/FRESHNESS.md)). Move it only after reading the whole skill and checking its key claims; for a substantive change without a full review, bump `version` and leave the date. When you refresh a skill, also update the `Current Techniques & Recent CVEs` table.
