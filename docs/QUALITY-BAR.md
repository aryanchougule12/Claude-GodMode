# GodMode Skill Quality Bar

Every skill must clear this bar before it ships. CI enforces the mechanical parts; reviewers enforce the rest.

## Mechanical (CI-enforced)

- Valid YAML frontmatter matching `schema/skill.schema.json`.
- `name` == folder name, `godmode-` prefixed, under the correct `category/` dir.
- `version`, `last_verified` (ISO date), `severity`, `authorization`, `triggers` (≥3), `tags` (≥1), `sources` (≥1) all present.
- `last_verified` is a real calendar date (JSON-schema `format: date` is enforced).
- Mandatory sections present: **Detection / Defender View**, **Remediation**, **Key References**. Detection and Remediation need at least 40 words each (methodology and utility skills are exempt from both).
- `SKILL.md` ≤ 500 lines. Long payload lists and bypass ladders go in companion `arsenal.md` / `bypasses.md` files.
- `prerequisites`/`related` and every `godmode-*` name or relative link in a skill's `.md` files resolve.
- The generated files (`godmode-skills.json`, README badges and tables, MINDMAP, the plugin `skills` list) are not stale.
- The Claude Code plugin manifest covers every skill, and the upload packager's output passes the claude.ai / Skills API frontmatter limits (name ≤ 64 chars, description ≤ 1024 chars, allowed keys only).
- Every cited CVE id exists in MITRE `cvelistV5`; a citing line that shares no product word with the record is reported as a warning.

## Editorial (reviewer-enforced)

1. **One surface, one skill.** No monolithic overviews. If it needs two unrelated workflows, it's two skills.
2. **Current.** Techniques reflect what works against modern, patched targets. Date recent techniques and recent CVEs in the `Current Techniques & Recent CVEs` table. Prefer 2023–present sources; keep canonical older ones where still definitive.
3. **Real sources only.** The goal is that every non-obvious technique traces to a cited `sources:` entry (PortSwigger, OWASP, MITRE, vendor advisory, CVE record, conference talk, tool docs, credible write-up). No invented references, no invented CVE numbers. Reviewers check that the source backs the claim; CI cannot.
4. **Operator-ready.** Copy-pasteable commands and payloads with the *why*, not just the *what*. Annotate what each response tells you.
5. **Decision trees over dumps.** Help Claude choose the next step from observed behaviour, not just list everything.
6. **Purple-team honest.** Detection and Remediation are first-class, accurate, and actionable — not a token paragraph.
7. **Safe PoC.** Impact is proven with the minimum non-destructive demonstration. No destructive defaults; call out anything irreversible.
8. **In-scope framing.** Authorized-use note near the top; `authorization: required` unless it is genuinely `lab-only`.
9. **No targeting data.** No hardcoded real victim domains, customer data, or live credentials in examples.

## Depth tier (v0.2+)

Beyond the baseline above, a deepened skill adds:

1. **Payload Arsenal.** A curated, current, copy-paste set covering the real variants of the surface, per stack / DBMS / engine / framework. Inline a high-signal selection in `SKILL.md`; put the full set in a companion `arsenal.md` in the same skill folder and reference it from the Payload Arsenal section. Every payload annotated with when/why it works.
2. **Bypass Playbook.** WAF / filter / CSP / encoding / normalization / protocol bypasses, each tied to the defense it defeats and the observable it leaves. Big sets go in a companion `bypasses.md`.
3. **Verified, dated currency.** The `Current Techniques & Recent CVEs` table cites real, verified advisories/research (prefer 2024–present). No unverified CVE numbers: describe the issue and cite the advisory instead. Bump `version` (e.g. 1.1.0) on every substantive change, and move `last_verified` only after a full review against the sources.
4. **Richer decision trees.** Tell Claude what to do next from observed behaviour, including modern stacks (HTTP/2–3, serverless, cloud-native, current frameworks) and edge cases.

### Companion files

A skill folder may contain, alongside `SKILL.md`:
- `arsenal.md` — the full payload set.
- `bypasses.md` — the full bypass set.

`SKILL.md` stays ≤500 lines and is the loaded entry point; it must explicitly reference any companion file so Claude reads it on demand. Companion files are not size-capped but must stay accurate and sourced. The index and validator operate on `SKILL.md`; companion files ride along in the skill folder.

## What we deliberately exclude

Content whose primary purpose is wrongdoing rather than authorized testing: indiscriminate/mass targeting, destructive payloads (ransomware, wipers) as drop-in tools, and telemetry/evasion material with no legitimate red-team framing. Defensive understanding of these (how they work, how to detect them) is fine; turnkey malicious tooling is not.
