# GodMode Skill Quality Bar

Every skill must clear this bar before it ships. CI enforces the mechanical parts; reviewers enforce the rest.

## Mechanical (CI-enforced)

- Valid YAML frontmatter matching `schema/skill.schema.json`.
- `name` == folder name, `godmode-` prefixed, under the correct `category/` dir.
- `version`, `last_verified` (ISO date), `severity`, `authorization`, `triggers` (≥3), `tags` (≥1), `sources` (≥1) all present.
- Mandatory sections present: **Detection / Defender View**, **Remediation**, **Key References**.
- ≤ 900 lines. Longer, course-style material goes in `playbooks/`, not in an atomic skill.
- `prerequisites`/`related` reference skills that exist.
- The generated index (`godmode-skills.json`, README table, MINDMAP) is not stale.

## Editorial (reviewer-enforced)

1. **One surface, one skill.** No monolithic overviews. If it needs two unrelated workflows, it's two skills.
2. **Current.** Techniques reflect what works against modern, patched targets. Date recent techniques and recent CVEs in the `Current Techniques & Recent CVEs` table. Prefer 2023–present sources; keep canonical older ones where still definitive.
3. **Real sources only.** Every non-obvious technique traces to a cited `sources:` entry — PortSwigger/OWASP/MITRE/vendor advisory/CVE/con talk/tool docs/credible writeup. No invented references, no invented CVE numbers.
4. **Operator-ready.** Copy-pasteable commands and payloads with the *why*, not just the *what*. Annotate what each response tells you.
5. **Decision trees over dumps.** Help Claude choose the next step from observed behaviour, not just list everything.
6. **Purple-team honest.** Detection and Remediation are first-class, accurate, and actionable — not a token paragraph.
7. **Safe PoC.** Impact is proven with the minimum non-destructive demonstration. No destructive defaults; call out anything irreversible.
8. **In-scope framing.** Authorized-use note near the top; `authorization: required` unless it is genuinely `lab-only`.
9. **No targeting data.** No hardcoded real victim domains, customer data, or live credentials in examples.

## What we deliberately exclude

Content whose primary purpose is wrongdoing rather than authorized testing: indiscriminate/mass targeting, destructive payloads (ransomware, wipers) as drop-in tools, and telemetry/evasion material with no legitimate red-team framing. Defensive understanding of these (how they work, how to detect them) is fine; turnkey malicious tooling is not.
