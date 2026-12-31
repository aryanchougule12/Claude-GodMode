#!/usr/bin/env python3
"""Validate every GodMode SKILL.md.

Checks, in order:
  1. YAML frontmatter parses and matches schema/skill.schema.json
  2. `name` == folder name, and folder sits under its declared `category`
  3. No duplicate skill names
  4. Mandatory body sections present (Detection / Defender View, Remediation, Key References)
  5. Size discipline: atomic skills <= MAX_LINES (course-length material belongs in playbooks/)
  6. Internal links to other skills resolve
  7. Every http(s) URL in the body is also declared in `sources:` is NOT required,
     but every `sources:` url must be well-formed (schema covers that)

Exit code 0 = clean, 1 = violations.
"""
from __future__ import annotations
import json
import re
import sys
from pathlib import Path

from jsonschema import Draft7Validator

from common import ROOT, SKILLS, iter_skill_files, load_skill, rel

SCHEMA = json.loads((ROOT / "schema" / "skill.schema.json").read_text())
VALIDATOR = Draft7Validator(SCHEMA)

MAX_LINES = 900  # atomic skill ceiling; longer belongs in playbooks/

# Every skill needs references. Offensive technique skills also need the
# purple-team sections; process skills (methodology/utility) are exempt from those.
ALWAYS_SECTIONS = [r"^##\s+Key References"]
TECHNIQUE_SECTIONS = [
    r"^##\s+Detection\s*/\s*Defender View",
    r"^##\s+Remediation",
]
SECTION_EXEMPT_CATEGORIES = {"methodology", "utility"}


def check_skill(path: Path, seen_names: dict):
    errs = []
    try:
        fm, body, text = load_skill(path)
    except ValueError as e:
        return [f"{rel(path)}: {e}"]

    # 1. schema
    for e in sorted(VALIDATOR.iter_errors(fm), key=lambda x: list(x.path)):
        loc = "/".join(str(p) for p in e.path) or "(root)"
        errs.append(f"{rel(path)}: frontmatter {loc}: {e.message}")

    name = fm.get("name", "")
    folder = path.parent.name
    category = path.parent.parent.name

    # 2. name/folder/category coherence
    if name and name != folder:
        errs.append(f"{rel(path)}: name '{name}' != folder '{folder}'")
    if fm.get("category") and fm["category"] != category:
        errs.append(f"{rel(path)}: category '{fm.get('category')}' != parent dir '{category}'")

    # 3. duplicate names
    if name:
        if name in seen_names:
            errs.append(f"{rel(path)}: duplicate name '{name}' (also {seen_names[name]})")
        else:
            seen_names[name] = rel(path)

    # 4. mandatory sections
    required = list(ALWAYS_SECTIONS)
    if category not in SECTION_EXEMPT_CATEGORIES:
        required += TECHNIQUE_SECTIONS
    for pat in required:
        if not re.search(pat, body, re.M):
            errs.append(f"{rel(path)}: missing mandatory section matching /{pat}/")

    # 5. size
    nlines = text.count("\n") + 1
    if nlines > MAX_LINES:
        errs.append(f"{rel(path)}: {nlines} lines > {MAX_LINES} cap (split it or move to playbooks/)")

    return errs


def check_cross_references(all_names: set):
    """prerequisites must resolve (error); related is a soft hint (warning)."""
    errs, warns = [], []
    for path in iter_skill_files():
        try:
            fm, _, _ = load_skill(path)
        except ValueError:
            continue
        for ref in fm.get("prerequisites", []) or []:
            if ref not in all_names:
                errs.append(f"{rel(path)}: prerequisites -> unknown skill '{ref}'")
        for ref in fm.get("related", []) or []:
            if ref not in all_names:
                warns.append(f"{rel(path)}: related -> not-yet-built skill '{ref}'")
    return errs, warns


BODY_REF_RE = re.compile(r"\bgodmode-[a-z0-9]+(?:-[a-z0-9]+)*\b")
LINK_RE = re.compile(r"\]\(([^)\s#]+)(?:#[^)]*)?\)")
CODE_RE = re.compile(r"```.*?```|`[^`\n]*`", re.S)
REF_ALLOW = {"godmode-skills"}  # non-skill identifiers that use the prefix


def check_body_references(all_names: set):
    """Every godmode-* name and relative link in any skill .md file must resolve."""
    errs = []
    for md in sorted(SKILLS.rglob("*.md")):
        text = md.read_text(encoding="utf-8", errors="replace")
        prose = CODE_RE.sub("", text)
        for ref in sorted(set(BODY_REF_RE.findall(text))):
            if ref not in all_names and ref not in REF_ALLOW and not ref.endswith("-poc"):
                errs.append(f"{rel(md)}: body references unknown skill '{ref}'")
        for target in LINK_RE.findall(prose):
            if target.startswith(("http://", "https://", "mailto:")) or not any(c in target for c in "./"):
                continue
            if not (md.parent / target).resolve().exists():
                errs.append(f"{rel(md)}: broken relative link '{target}'")
    return errs


def main():
    seen = {}
    all_errs = []
    files = list(iter_skill_files())
    for path in files:
        all_errs.extend(check_skill(path, seen))
    xref_errs, xref_warns = check_cross_references(set(seen.keys()))
    all_errs.extend(xref_errs)
    all_errs.extend(check_body_references(set(seen.keys())))

    print(f"validated {len(files)} skill(s), {len(seen)} unique name(s)")
    if xref_warns:
        print(f"\n{len(xref_warns)} warning(s) (non-fatal):")
        for w in xref_warns:
            print(f"  ~ {w}")
    if all_errs:
        print(f"\n{len(all_errs)} violation(s):\n")
        for e in all_errs:
            print(f"  - {e}")
        return 1
    print("\nOK — all skills valid")
    return 0


if __name__ == "__main__":
    sys.exit(main())
