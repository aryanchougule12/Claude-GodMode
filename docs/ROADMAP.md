# Claude-GodMode roadmap

This file says what exists and what is planned. The authoritative list of skills is the generated
[Skill Index in the README](../README.md#skill-index) and [`godmode-skills.json`](../godmode-skills.json);
release-by-release changes are in [`CHANGELOG.md`](../CHANGELOG.md).

Legend: ✅ done · 🔧 in progress · ⬜ planned

## Library

- ✅ 107 skills across 24 categories (v0.1.0), one attack surface per skill.
- ✅ Depth pass (v0.2.0): most technique skills have a payload or command arsenal and a bypass section, with
  long lists in companion `arsenal.md` / `bypasses.md` files.
- 🔧 0.3.0 accuracy pass: corrections from a file-by-file review (wrong CVEs, reversed fingerprints, PoC byte
  counts, revoked ATT&CK ids) and new web and bug-bounty skills. See the CHANGELOG for what landed.
- ⬜ More red-team process skills: engagement planning, deconfliction with the client's SOC, OPSEC review of a
  plan, and purple-team exercise design. These are process skills, not new evasion or payload content.
- ⬜ A full review of every skill against its sources, moving `last_verified` only for skills that were read end
  to end (see [FRESHNESS.md](FRESHNESS.md) for what the date means).

## Packaging and install

- ✅ Flat installer: `install.sh` copies each skill to `~/.claude/skills/<skill-name>/SKILL.md`.
- ✅ Claude Code plugin and marketplace manifests in `.claude-plugin/`, checked by `tools/check_plugin.py`.
- ✅ Upload ZIPs for claude.ai and the Skills API: `tools/package_skills.py` moves the GodMode fields under
  `metadata` and checks the name, description and allowed-key limits.

## Quality tooling

- ✅ `tools/validate.py`: JSON schema with date formats, mandatory sections with a minimum word count,
  500-line cap, resolvable `prerequisites` / `related` / body references.
- ✅ `tools/build_index.py --check`: generated README badges and tables, manifest, mindmap and plugin skills list.
- ✅ `tools/cve_verify.py`: every cited CVE id exists in MITRE `cvelistV5`, with a product-match warning.
- ✅ `tools/freshness.py`: review-age report; runs weekly with the CVE check in `.github/workflows/scheduled.yml`.
- ⬜ Evals: per-skill routing prompts (should load / should not load) and a small set of task checks, so a
  description change that breaks routing is caught in CI.
- ⬜ Source checks: confirm that every URL cited in a body is listed in `sources:` and still resolves.
- ⬜ Pin GitHub Actions to full commit SHAs.
