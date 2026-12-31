#!/usr/bin/env python3
"""Check the Claude Code plugin packaging against the skills on disk.

Checks:
  1. .claude-plugin/plugin.json and .claude-plugin/marketplace.json parse as JSON
     objects and carry their required keys (plugin: name; marketplace: name,
     owner.name, plugins[].name, plugins[].source).
  2. The plugin name is kebab-case and does not use a prefix Claude Code reserves
     for Anthropic (claude-, anthropic-, anthropics-, cc-plugin-), and the
     marketplace entry names the same plugin with a "./" source.
  3. Every `skills` path starts with "./", stays inside the repo and is an
     existing directory.
  4. Every SKILL.md sits at skills/<category>/<skill>/SKILL.md, and its
     category directory is listed in `skills` (the list is derived from the
     filesystem, so a new category that is not listed fails here).
  5. No listed path is a skill folder itself or a category without skills.
  6. No two skills share a folder name or a frontmatter `name`, because Claude
     Code would load both under the same name.

References:
  https://code.claude.com/docs/en/plugins/manifest-reference.md
  https://code.claude.com/docs/en/plugins/marketplace-reference.md

Exit code 0 = clean, 1 = problems found.
"""
from __future__ import annotations
import json
import re
import sys
from pathlib import Path

from common import ROOT, SKILLS, iter_skill_files, load_skill, rel

PLUGIN = ROOT / ".claude-plugin" / "plugin.json"
MARKETPLACE = ROOT / ".claude-plugin" / "marketplace.json"
KEBAB = re.compile(r"^[a-z0-9]+(-[a-z0-9]+)*$")
RESERVED_PREFIXES = ("claude-", "anthropic-", "anthropics-", "cc-plugin-")
RESERVED_NAMES = {"claude", "anthropic", "anthropics", "claude-code", "claude-mods"}


def load_json(path: Path, errs: list):
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        errs.append(f"{rel(path)}: missing")
        return None
    except json.JSONDecodeError as e:
        errs.append(f"{rel(path)}: invalid JSON ({e})")
        return None
    if not isinstance(data, dict):
        errs.append(f"{rel(path)}: top level must be a JSON object")
        return None
    return data


def check_plugin(plugin: dict, errs: list) -> list[Path]:
    name = plugin.get("name")
    if not isinstance(name, str) or not name:
        errs.append("plugin.json: `name` is required")
    else:
        if not KEBAB.match(name):
            errs.append(f"plugin.json: name '{name}' is not kebab-case")
        if name.lower().startswith(RESERVED_PREFIXES) or name.lower() in RESERVED_NAMES:
            errs.append(f"plugin.json: name '{name}' is reserved by Claude Code for Anthropic plugins")
    author = plugin.get("author")
    if author is not None and not (isinstance(author, dict) and author.get("name")):
        errs.append("plugin.json: `author` must be an object with a `name`")

    raw = plugin.get("skills", [])
    paths = [raw] if isinstance(raw, str) else raw
    if not isinstance(paths, list) or not all(isinstance(p, str) for p in paths):
        errs.append("plugin.json: `skills` must be a path or an array of paths")
        return []
    resolved = []
    for p in paths:
        if not (p.startswith("./") or p == "."):
            errs.append(f"plugin.json: skills path '{p}' must start with './'")
            continue
        if ".." in Path(p).parts:
            errs.append(f"plugin.json: skills path '{p}' contains '..'")
            continue
        d = (ROOT / p).resolve()
        if ROOT.resolve() not in (d, *d.parents):
            errs.append(f"plugin.json: skills path '{p}' escapes the plugin root")
        elif not d.is_dir():
            errs.append(f"plugin.json: skills path '{p}' is not an existing directory")
        else:
            resolved.append(d)
    if len(set(resolved)) != len(resolved):
        errs.append("plugin.json: `skills` lists the same directory twice")
    return resolved


def check_marketplace(market: dict, plugin_name, errs: list):
    if not isinstance(market.get("name"), str) or not market["name"]:
        errs.append("marketplace.json: `name` is required")
    elif not re.match(r"^[A-Za-z0-9][A-Za-z0-9._-]*$", market["name"]) or ".." in market["name"]:
        errs.append(f"marketplace.json: name '{market['name']}' has characters Claude Code rejects")
    elif market["name"].startswith("claudeai-"):
        errs.append("marketplace.json: names starting with 'claudeai-' are reserved")
    owner = market.get("owner")
    if not (isinstance(owner, dict) and owner.get("name")):
        errs.append("marketplace.json: `owner.name` is required")
    plugins = market.get("plugins")
    if not isinstance(plugins, list) or not plugins:
        errs.append("marketplace.json: `plugins` must be a non-empty array")
        return
    names = []
    for i, entry in enumerate(plugins):
        if not isinstance(entry, dict) or not entry.get("name") or "source" not in entry:
            errs.append(f"marketplace.json: plugins[{i}] needs `name` and `source`")
            continue
        names.append(entry["name"])
        src = entry["source"]
        if isinstance(src, str) and not (src.startswith("./") or src == "."):
            errs.append(f"marketplace.json: plugins[{i}].source '{src}' must start with './'")
        if isinstance(src, str) and ".." in src:
            errs.append(f"marketplace.json: plugins[{i}].source '{src}' contains '..'")
        if entry.get("skills") is not None:
            errs.append(f"marketplace.json: plugins[{i}] sets `skills`; keep the list in plugin.json only")
    if len(set(names)) != len(names):
        errs.append("marketplace.json: duplicate plugin names")
    if plugin_name and plugin_name not in names:
        errs.append(f"marketplace.json: no entry for plugin '{plugin_name}'")


def check_skills(listed: list[Path], errs: list):
    listed_set = set(listed)
    categories_with_skills = set()
    folder_names: dict[str, str] = {}
    fm_names: dict[str, str] = {}
    for md in iter_skill_files():
        skill_dir = md.parent
        cat_dir = skill_dir.parent
        if cat_dir.parent != SKILLS:
            errs.append(f"{rel(md)}: must sit at skills/<category>/<skill>/SKILL.md")
            continue
        categories_with_skills.add(cat_dir.resolve())
        if cat_dir.resolve() not in listed_set:
            errs.append(f"{rel(md)}: category '{cat_dir.name}' is not listed in plugin.json `skills`")
        if skill_dir.name in folder_names:
            errs.append(f"{rel(md)}: skill folder name '{skill_dir.name}' also used by {folder_names[skill_dir.name]}")
        else:
            folder_names[skill_dir.name] = rel(md)
        try:
            fm, _, _ = load_skill(md)
        except ValueError as e:
            errs.append(f"{rel(md)}: {e}")
            continue
        name = fm.get("name")
        if name in fm_names:
            errs.append(f"{rel(md)}: skill name '{name}' also used by {fm_names[name]}")
        elif name:
            fm_names[name] = rel(md)
    for d in listed:
        if (d / "SKILL.md").exists():
            errs.append(f"plugin.json: skills path '{d.relative_to(ROOT.resolve())}' is a skill folder; list its category")
        elif d not in categories_with_skills:
            errs.append(f"plugin.json: skills path '{d.relative_to(ROOT.resolve())}' holds no skills")
    stray = sorted(p for p in SKILLS.glob("*/SKILL.md"))
    for p in stray:
        errs.append(f"{rel(p)}: SKILL.md directly in a category folder would load twice (default skills/ scan)")
    return len(fm_names), len(categories_with_skills)


def main():
    errs: list[str] = []
    plugin = load_json(PLUGIN, errs)
    market = load_json(MARKETPLACE, errs)
    listed = check_plugin(plugin, errs) if plugin is not None else []
    if market is not None:
        check_marketplace(market, (plugin or {}).get("name"), errs)
    nskills, ncats = check_skills(listed, errs)
    if errs:
        print(f"{len(errs)} plugin packaging problem(s):\n")
        for e in errs:
            print(f"  - {e}")
        print("\nRun `python3 tools/build_index.py` to regenerate the plugin.json skills list.")
        return 1
    print(f"plugin packaging OK: {nskills} skills in {ncats} categories, all covered by plugin.json")
    return 0


if __name__ == "__main__":
    sys.exit(main())
