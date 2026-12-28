#!/usr/bin/env python3
"""Single source of truth = SKILL.md frontmatter.

Generates, from the skills on disk:
  * godmode-skills.json      — machine-readable manifest (for CLI/MCP + search)
  * README.md                — the skill-index + category tables (between markers)
  * MINDMAP.md               — the coverage mindmap (between markers)

Usage:
  python3 tools/build_index.py            # write the generated files
  python3 tools/build_index.py --check    # fail (exit 1) if anything is stale

CI runs --check so the counts and tables can never drift from reality.
"""
from __future__ import annotations
import json
import sys
from collections import defaultdict
from pathlib import Path

from common import ROOT, iter_skill_files, load_skill

MANIFEST = ROOT / "godmode-skills.json"
README = ROOT / "README.md"
MINDMAP = ROOT / "MINDMAP.md"

# human-ordered categories (drives table/section order)
CATEGORY_ORDER = [
    "methodology", "recon", "web", "api", "auth", "active-directory",
    "network", "wireless", "cloud", "mobile", "iot", "infrastructure",
    "privesc", "post-exploitation", "lateral", "container", "cicd",
    "supply-chain", "crypto", "exploit-dev", "fuzzing", "forensics",
    "social-engineering", "ai", "utility",
]
CATEGORY_TITLES = {
    "methodology": "Methodology & ROE", "recon": "Reconnaissance", "web": "Web Application",
    "api": "API Security", "auth": "Auth & Identity", "active-directory": "Active Directory",
    "network": "Network Attacks", "wireless": "Wireless", "cloud": "Cloud",
    "mobile": "Mobile", "iot": "IoT & Embedded", "infrastructure": "Infrastructure & Red Team",
    "privesc": "Privilege Escalation", "post-exploitation": "Post-Exploitation",
    "container": "Container & Kubernetes", "cicd": "CI/CD & Pipeline",
    "supply-chain": "Supply Chain", "crypto": "Cryptography", "exploit-dev": "Exploit Development",
    "fuzzing": "Fuzzing & Vuln Research", "forensics": "Forensics & C2",
    "social-engineering": "Social Engineering", "ai": "AI Security", "utility": "Utility",
}


def collect():
    skills = []
    for path in iter_skill_files():
        fm, _, _ = load_skill(path)
        skills.append({
            "name": fm.get("name", path.parent.name),
            "category": fm.get("category", path.parent.parent.name),
            "surface": fm.get("surface", ""),
            "severity": fm.get("severity", ""),
            "difficulty": fm.get("difficulty", ""),
            "version": fm.get("version", ""),
            "last_verified": fm.get("last_verified", ""),
            "path": str(path.relative_to(ROOT)),
            "description": (fm.get("description") or "").strip(),
            "triggers": fm.get("triggers", []) or [],
            "tags": fm.get("tags", []) or [],
            "mitre": fm.get("mitre", []) or [],
            "cwe": fm.get("cwe", []) or [],
            "owasp": fm.get("owasp", []) or [],
            "tools": fm.get("tools", []) or [],
        })
    skills.sort(key=lambda s: (CATEGORY_ORDER.index(s["category"]) if s["category"] in CATEGORY_ORDER else 999, s["name"]))
    return skills


def build_manifest(skills):
    by_cat = defaultdict(list)
    for s in skills:
        by_cat[s["category"]].append(s["name"])
    cats = {c: sorted(by_cat[c]) for c in CATEGORY_ORDER if c in by_cat}
    for c in sorted(by_cat):
        cats.setdefault(c, sorted(by_cat[c]))
    return json.dumps({
        "name": "claude-godmode",
        "version": "0.2.0",
        "license": "MIT",
        "homepage": "https://github.com/aryanchougule12/claude-godmode",
        "skill_count": len(skills),
        "category_count": len(cats),
        "categories": cats,
        "skills": skills,
    }, indent=2, ensure_ascii=False) + "\n"


def one_liner(desc: str) -> str:
    """Short table cell: first sentence of the description, trimmed."""
    d = " ".join(desc.split())
    for end in (". ", "; "):
        if end in d:
            d = d.split(end)[0]
            break
    return (d[:140] + "…") if len(d) > 141 else d


def build_readme_index(skills):
    by_cat = defaultdict(list)
    for s in skills:
        by_cat[s["category"]].append(s)
    out = []
    # summary table
    out.append("| Category | Skills | Focus |")
    out.append("|---|---:|---|")
    for c in [c for c in CATEGORY_ORDER if c in by_cat] + [c for c in sorted(by_cat) if c not in CATEGORY_ORDER]:
        title = CATEGORY_TITLES.get(c, c.title())
        out.append(f"| [{title}](#{c}) | {len(by_cat[c])} | {one_liner(by_cat[c][0]['surface'] or title)} |")
    out.append("")
    # per-category skill tables
    for c in [c for c in CATEGORY_ORDER if c in by_cat] + [c for c in sorted(by_cat) if c not in CATEGORY_ORDER]:
        title = CATEGORY_TITLES.get(c, c.title())
        out.append(f"### {title}")
        out.append("")
        out.append(f"`skills/{c}/`")
        out.append("")
        out.append("| Skill | Sev | Verified | Description |")
        out.append("|---|---|---|---|")
        for s in sorted(by_cat[c], key=lambda x: x["name"]):
            out.append(f"| [`{s['name']}`]({s['path']}) | {s['severity'] or '-'} | {s['last_verified'] or '-'} | {one_liner(s['description'])} |")
        out.append("")
    return "\n".join(out).rstrip() + "\n"


def build_mindmap(skills):
    by_cat = defaultdict(list)
    for s in skills:
        by_cat[s["category"]].append(s["name"])
    lines = ["```mermaid", "mindmap", "  root((claude-godmode))"]
    for c in [c for c in CATEGORY_ORDER if c in by_cat] + [c for c in sorted(by_cat) if c not in CATEGORY_ORDER]:
        lines.append(f"    {CATEGORY_TITLES.get(c, c)}")
        for n in sorted(by_cat[c]):
            lines.append(f"      {n.replace('godmode-', '')}")
    lines.append("```")
    return "\n".join(lines) + "\n"


def splice(path: Path, begin: str, end: str, payload: str) -> str:
    """Return file content with the region between markers replaced by payload."""
    text = path.read_text(encoding="utf-8") if path.exists() else f"{begin}\n{end}\n"
    if begin not in text or end not in text:
        # append a fresh block
        text = text.rstrip() + f"\n\n{begin}\n{end}\n"
    pre = text.split(begin)[0]
    post = text.split(end, 1)[1]
    return f"{pre}{begin}\n{payload}\n{end}{post}"


def main():
    check = "--check" in sys.argv
    skills = collect()
    targets = {
        MANIFEST: build_manifest(skills),
        README: splice(README, "<!-- BEGIN SKILL INDEX -->", "<!-- END SKILL INDEX -->", build_readme_index(skills)),
        MINDMAP: splice(MINDMAP, "<!-- BEGIN MINDMAP -->", "<!-- END MINDMAP -->", build_mindmap(skills)),
    }
    stale = []
    for path, content in targets.items():
        current = path.read_text(encoding="utf-8") if path.exists() else ""
        if current != content:
            stale.append(path)
            if not check:
                path.write_text(content, encoding="utf-8")
    if check:
        if stale:
            print("STALE generated files (run tools/build_index.py):")
            for p in stale:
                print(f"  - {p.relative_to(ROOT)}")
            return 1
        print(f"index up to date ({len(skills)} skills)")
        return 0
    print(f"wrote manifest + README index + MINDMAP for {len(skills)} skills across "
          f"{len({s['category'] for s in skills})} categories")
    return 0


if __name__ == "__main__":
    sys.exit(main())
