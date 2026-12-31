#!/usr/bin/env python3
"""Validate every GodMode SKILL.md.

Checks, in order:
  1. YAML frontmatter parses and matches schema/skill.schema.json, with
     `format` keywords enforced (e.g. last_verified must be a real date)
  2. `name` == folder name, and folder sits under its declared `category`
  3. No duplicate skill names
  4. Mandatory body sections present (Detection / Defender View, Remediation,
     Key References); Detection and Remediation need at least
     MIN_SECTION_WORDS words so an empty heading fails
  5. Size discipline: SKILL.md <= MAX_LINES lines (long payload lists and
     bypass ladders go in companion files such as arsenal.md / bypasses.md)
  6. `prerequisites` and `related` name skills that exist
  7. Every godmode-* name and relative link in any skill .md file resolves

`sources:` URLs are checked for shape by the schema; the body is not
cross-checked against `sources:`.

Exit code 0 = clean, 1 = violations.
"""
from __future__ import annotations
import json
import re
import sys
from pathlib import Path

from jsonschema import Draft7Validator, FormatChecker

from common import ROOT, SKILLS, iter_skill_files, load_skill, rel

SCHEMA = json.loads((ROOT / "schema" / "skill.schema.json").read_text())
VALIDATOR = Draft7Validator(SCHEMA, format_checker=FormatChecker())

MAX_LINES = 500  # Agent Skills guidance: keep SKILL.md under 500 lines; move detail to companion files
MIN_SECTION_WORDS = 40  # Detection / Remediation must carry real content, not just a heading

# Every skill needs references. Offensive technique skills also need the
# purple-team sections; process skills (methodology/utility) are exempt from those.
ALWAYS_SECTIONS = [r"^##\s+Key References"]
TECHNIQUE_SECTIONS = [
    r"^##\s+Detection\s*/\s*Defender View",
    r"^##\s+Remediation",
]
SECTION_EXEMPT_CATEGORIES = {"methodology", "utility"}


WORD_RE = re.compile(r"[A-Za-z0-9][\w'./-]*")
NEXT_H2_RE = re.compile(r"^##\s", re.M)


def section_words(body: str, start: int) -> int:
    """Count words from the end of a `## ` heading line to the next `## ` heading.

    Sub-headings (###) and code blocks inside the section count: a Sigma rule
    or a config example is real detection/remediation content.
    """
    line_end = body.find("\n", start)
    rest = body[line_end + 1:] if line_end != -1 else ""
    nxt = NEXT_H2_RE.search(rest)
    section = rest[: nxt.start()] if nxt else rest
    return len(WORD_RE.findall(section))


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
        m = re.search(pat, body, re.M)
        if not m:
            errs.append(f"{rel(path)}: missing mandatory section matching /{pat}/")
        elif pat in TECHNIQUE_SECTIONS:
            words = section_words(body, m.end())
            if words < MIN_SECTION_WORDS:
                errs.append(f"{rel(path)}: section '{m.group(0).lstrip('# ').strip()}' has {words} words "
                            f"(< {MIN_SECTION_WORDS}); write real detection/remediation content")

    # 5. size
    nlines = len(text.splitlines())
    if nlines > MAX_LINES:
        errs.append(f"{rel(path)}: {nlines} lines > {MAX_LINES} cap (move payload lists/bypass ladders to arsenal.md/bypasses.md)")

    return errs


def check_cross_references(all_names: set):
    """prerequisites and related must both name skills that exist (errors)."""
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
                errs.append(f"{rel(path)}: related -> unknown skill '{ref}'")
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
