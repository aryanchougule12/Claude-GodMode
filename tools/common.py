"""Shared helpers for GodMode skill tooling."""
from __future__ import annotations
import re
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
SKILLS = ROOT / "skills"

FM_RE = re.compile(r"^---\n(.*?)\n---\n?(.*)$", re.S)


def iter_skill_files():
    """Yield every SKILL.md path, sorted and stable."""
    yield from sorted(SKILLS.rglob("SKILL.md"))


def split_frontmatter(text: str):
    """Return (frontmatter_dict, body_str). Raises ValueError if no frontmatter."""
    m = FM_RE.match(text.replace("\r\n", "\n"))
    if not m:
        raise ValueError("missing YAML frontmatter (file must start with '---')")
    data = yaml.safe_load(m.group(1)) or {}
    if not isinstance(data, dict):
        raise ValueError("frontmatter is not a mapping")
    return data, m.group(2)


def load_skill(path: Path):
    text = path.read_text(encoding="utf-8", errors="replace")
    fm, body = split_frontmatter(text)
    return fm, body, text


def rel(path: Path) -> str:
    return str(path.relative_to(ROOT))
