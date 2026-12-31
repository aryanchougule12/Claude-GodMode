#!/usr/bin/env python3
"""Package each skill as a ZIP for claude.ai upload or the Skills API.

claude.ai uploads, the Skills API and Anthropic's package_skill.py accept only
these frontmatter keys: name, description, license, compatibility, metadata,
allowed-tools. GodMode skills carry more (version, category, mitre, sources...),
so this script rewrites the frontmatter of a copy, leaving the source untouched:

  name, description      unchanged (description whitespace collapsed to single spaces)
  license                MIT
  metadata               every other GodMode field, flattened to strings
                         (lists joined with ", ", sources as "title <url>"
                         joined with " | ")

Output: dist/claude-ai/<skill-name>.zip, each holding one folder named after the
skill with SKILL.md and its companion files (arsenal.md, bypasses.md, ...).

Limits checked on every generated SKILL.md (Agent Skills specification,
https://agentskills.io/specification, and "How to create custom skills",
https://support.claude.com/en/articles/12512198-how-to-create-custom-skills):
  * name: 1-64 chars, lowercase a-z, 0-9 and single hyphens, equals the folder
  * description: 1-1024 chars
  * metadata: map of string keys to string values
  * no keys other than the allowed set

Usage:
  python3 tools/package_skills.py            # write dist/claude-ai/*.zip
  python3 tools/package_skills.py --check    # build in memory and run the checks only (CI)
"""
from __future__ import annotations
import io
import re
import sys
import zipfile
from pathlib import Path

import yaml

from common import ROOT, iter_skill_files, load_skill, rel

DIST = ROOT / "dist" / "claude-ai"
ALLOWED_KEYS = {"name", "description", "license", "compatibility", "metadata", "allowed-tools"}
NAME_RE = re.compile(r"^[a-z0-9]+(-[a-z0-9]+)*$")
MAX_NAME = 64
MAX_DESCRIPTION = 1024
ZIP_DATE = (2026, 1, 1, 0, 0, 0)  # fixed timestamp so rebuilt ZIPs are byte-identical
SKIP_PARTS = {"__pycache__", ".DS_Store"}


def flatten(value) -> str:
    if isinstance(value, list):
        if value and all(isinstance(v, dict) and "url" in v for v in value):
            return " | ".join(f"{v.get('title', '').strip()} <{v['url']}>".strip() for v in value)
        return ", ".join(flatten(v) for v in value)
    if isinstance(value, dict):
        return ", ".join(f"{k}: {flatten(v)}" for k, v in value.items())
    return "" if value is None else str(value)


def upload_frontmatter(fm: dict) -> dict:
    out = {"name": fm["name"], "description": " ".join(str(fm["description"]).split()), "license": "MIT"}
    metadata = {}
    for key, value in fm.items():
        if key in ("name", "description", "license"):
            continue
        text = flatten(value)
        if text:
            metadata[str(key)] = text
    if metadata:
        out["metadata"] = metadata
    return out


def render_skill_md(fm: dict, body: str) -> str:
    head = yaml.safe_dump(fm, sort_keys=False, allow_unicode=True, width=10_000, default_flow_style=False)
    return f"---\n{head}---\n{body}"


def check_generated(text: str, folder: str) -> list[str]:
    """Validate a generated SKILL.md against the upload limits. Returns problems."""
    m = re.match(r"^---\n(.*?)\n---\n", text, re.S)
    if not m:
        return ["generated SKILL.md has no frontmatter"]
    fm = yaml.safe_load(m.group(1))
    errs = []
    extra = set(fm) - ALLOWED_KEYS
    if extra:
        errs.append(f"keys not allowed for upload: {sorted(extra)}")
    name = fm.get("name")
    if not isinstance(name, str) or not (1 <= len(name) <= MAX_NAME) or not NAME_RE.match(name):
        errs.append(f"name {name!r} breaks the 1-{MAX_NAME} char lowercase/hyphen rule")
    elif name != folder:
        errs.append(f"name {name!r} != folder {folder!r}")
    desc = fm.get("description")
    if not isinstance(desc, str) or not (1 <= len(desc) <= MAX_DESCRIPTION):
        errs.append(f"description length {len(desc or '')} not in 1..{MAX_DESCRIPTION}")
    meta = fm.get("metadata", {})
    if not isinstance(meta, dict) or not all(isinstance(k, str) and isinstance(v, str) for k, v in meta.items()):
        errs.append("metadata must map strings to strings")
    return errs


def build_zip(skill_md: Path) -> tuple[str, bytes, list[str]]:
    fm, body, _ = load_skill(skill_md)
    name = fm["name"]
    skill_dir = skill_md.parent
    generated = render_skill_md(upload_frontmatter(fm), body)
    errs = check_generated(generated, skill_dir.name)

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        def add(arcname: str, data: bytes):
            info = zipfile.ZipInfo(arcname, date_time=ZIP_DATE)
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = 0o644 << 16
            zf.writestr(info, data)

        add(f"{name}/SKILL.md", generated.encode("utf-8"))
        for f in sorted(skill_dir.rglob("*")):
            if f.is_dir() or f.name == "SKILL.md" and f.parent == skill_dir:
                continue
            if SKIP_PARTS & set(f.parts) or f.name.startswith("."):
                continue
            add(f"{name}/{f.relative_to(skill_dir).as_posix()}", f.read_bytes())
    data = buf.getvalue()

    # re-read what was written, so the check covers the archive itself
    with zipfile.ZipFile(io.BytesIO(data)) as zf:
        roots = {n.split("/", 1)[0] for n in zf.namelist()}
        if roots != {name}:
            errs.append(f"zip root folders {sorted(roots)} != ['{name}']")
        errs += [e for e in check_generated(zf.read(f"{name}/SKILL.md").decode("utf-8"), name) if e not in errs]
    return name, data, errs


def main():
    check = "--check" in sys.argv
    problems, count = [], 0
    if not check:
        DIST.mkdir(parents=True, exist_ok=True)
        for old in DIST.glob("*.zip"):
            old.unlink()
    for skill_md in iter_skill_files():
        try:
            name, data, errs = build_zip(skill_md)
        except (ValueError, KeyError) as e:
            problems.append(f"{rel(skill_md)}: cannot package ({e})")
            continue
        problems += [f"{rel(skill_md)}: {e}" for e in errs]
        if not check:
            (DIST / f"{name}.zip").write_bytes(data)
        count += 1
    if problems:
        print(f"{len(problems)} packaging problem(s):\n")
        for p in problems:
            print(f"  - {p}")
        return 1
    where = "checked in memory" if check else f"written to {DIST.relative_to(ROOT)}/"
    print(f"{count} skill ZIP(s) {where}; frontmatter limited to {sorted(ALLOWED_KEYS)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
