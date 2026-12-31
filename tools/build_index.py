#!/usr/bin/env python3
"""Single source of truth = SKILL.md frontmatter.

Generates, from the skills on disk:
  * godmode-skills.json        - machine-readable manifest (for CLI/MCP + search)
  * README.md                  - badges and the skill-index + category tables (between markers)
  * MINDMAP.md                 - the coverage mindmap (between markers)
  * .claude-plugin/plugin.json - the `skills` list (one ./skills/<category>/ path per category)

The version and homepage come from .claude-plugin/plugin.json, so there is one
place to bump them.

Usage:
  python3 tools/build_index.py            # write the generated files
  python3 tools/build_index.py --check    # fail (exit 1) if anything is stale

CI runs --check so the counts and tables can never drift from reality.
"""
from __future__ import annotations
import json
import re
import sys
from collections import defaultdict
from pathlib import Path
from urllib.parse import quote

from common import ROOT, SKILLS, iter_skill_files, load_skill

MANIFEST = ROOT / "godmode-skills.json"
README = ROOT / "README.md"
MINDMAP = ROOT / "MINDMAP.md"
PLUGIN = ROOT / ".claude-plugin" / "plugin.json"
CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}")

# human-ordered categories (drives table/section order)
CATEGORY_ORDER = [
    "methodology", "recon", "web", "api", "auth", "active-directory",
    "network", "wireless", "cloud", "mobile", "iot", "infrastructure",
    "privesc", "post-exploitation", "container", "cicd",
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
# One honest line per category for the README summary table.
CATEGORY_FOCUS = {
    "methodology": "Rules of engagement and which skill to use at each engagement stage",
    "recon": "Asset and subdomain discovery, OSINT tooling and collection method",
    "web": "Server-side and client-side web vulnerability classes, plus WAF bypass",
    "api": "REST/JSON API testing, API business-logic abuse and WebSockets",
    "auth": "Login and auth bypass, sessions, MFA, JWT, OAuth and SAML",
    "active-directory": "AD enumeration, Kerberos roasting, ACLs, ADCS, delegation, DCSync and persistence",
    "network": "Internal network attacks, LLMNR/NBT-NS poisoning and relay, IPv6",
    "wireless": "Wi-Fi (WPA2, WPA3, Enterprise, WPS, rogue AP), Bluetooth, Zigbee/Thread, Z-Wave, LoRaWAN and sub-GHz",
    "cloud": "AWS, Azure / Entra ID and GCP identity, misconfiguration and privilege escalation",
    "mobile": "Android and iOS application testing",
    "iot": "Firmware analysis, hardware debug interfaces, IoT protocols and ICS/OT",
    "infrastructure": "Red-team operations and initial access; endpoint-defense skills kept to accuracy and detection",
    "privesc": "Linux and Windows local privilege escalation",
    "post-exploitation": "Credential access, lateral movement, persistence and data exfiltration",
    "container": "Container escape and Kubernetes",
    "cicd": "CI/CD pipeline abuse and pipeline secrets",
    "supply-chain": "Software supply chain and dependency confusion",
    "crypto": "Application cryptography and TLS weaknesses",
    "exploit-dev": "Memory-corruption exploitation, mitigation bypass, crash triage and TOCTOU",
    "fuzzing": "Fuzzing, source-level bug hunting and vulnerability-class reference",
    "forensics": "Anti-forensics (detection-first) and C2 frameworks",
    "social-engineering": "Phishing simulation and social-engineering assessments",
    "ai": "LLM application security and ML model attacks",
    "utility": "Rapid triage and report writing",
}


def gh_anchor(heading: str) -> str:
    """GitHub's heading anchor: lowercase, drop punctuation except '-' and '_', spaces to '-'."""
    return re.sub(r"[^\w\- ]", "", heading.strip().lower()).replace(" ", "-")


def plugin_manifest() -> dict:
    return json.loads(PLUGIN.read_text(encoding="utf-8"))


def ordered(cats):
    cats = set(cats)
    return [c for c in CATEGORY_ORDER if c in cats] + sorted(c for c in cats if c not in CATEGORY_ORDER)


def skill_categories():
    """Category folders under skills/ that hold at least one skill folder."""
    return ordered(p.parent.parent.name for p in iter_skill_files())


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


def build_manifest(skills, plugin):
    by_cat = defaultdict(list)
    for s in skills:
        by_cat[s["category"]].append(s["name"])
    cats = {c: sorted(by_cat[c]) for c in ordered(by_cat)}
    return json.dumps({
        "name": plugin["name"],
        "version": plugin["version"],
        "license": plugin.get("license", "MIT"),
        "homepage": plugin["homepage"],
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
    for c in ordered(by_cat):
        title = CATEGORY_TITLES.get(c, c.title())
        out.append(f"| [{title}](#{gh_anchor(title)}) | {len(by_cat[c])} | {CATEGORY_FOCUS.get(c, title)} |")
    out.append("")
    # per-category skill tables
    for c in ordered(by_cat):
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
    lines = ["```mermaid", "mindmap", "  root((Claude-GodMode))"]
    for c in ordered(by_cat):
        lines.append(f"    {CATEGORY_TITLES.get(c, c)}")
        for n in sorted(by_cat[c]):
            lines.append(f"      {n.replace('godmode-', '')}")
    lines.append("```")
    return "\n".join(lines) + "\n"


def _badge(label: str, message: str, color: str) -> str:
    def esc(t):
        return quote(t.replace("-", "--").replace("_", "__"), safe="")
    return f"https://img.shields.io/badge/{esc(label)}-{esc(message)}-{color}.svg"


def build_badges(skills, plugin):
    companions = [p for p in SKILLS.rglob("*.md") if p.name != "SKILL.md"]
    cves = set()
    for p in SKILLS.rglob("*.md"):
        cves.update(CVE_RE.findall(p.read_text(encoding="utf-8", errors="ignore")))
    ncat = len({s["category"] for s in skills})
    rows = [
        ("License: MIT", _badge("license", plugin.get("license", "MIT"), "blue")),
        ("Version", _badge("version", plugin["version"], "brightgreen")),
        ("Skills", _badge("skills", f"{len(skills)} / {ncat} categories", "informational")),
        ("Companion files", _badge("companion files", str(len(companions)), "orange")),
        ("Cited CVE IDs", _badge("cited CVE IDs", f"{len(cves)}, existence checked in cvelistV5", "success")),
    ]
    return "\n".join(f"![{alt}]({url})" for alt, url in rows) + "\n"


def build_plugin(plugin):
    plugin = dict(plugin)
    plugin["skills"] = [f"./skills/{c}/" for c in skill_categories()]
    return json.dumps(plugin, indent=2, ensure_ascii=False) + "\n"


def splice_text(text: str, begin: str, end: str, payload: str) -> str:
    if begin not in text or end not in text:
        text = text.rstrip() + f"\n\n{begin}\n{end}\n"
    pre = text.split(begin)[0]
    post = text.split(end, 1)[1]
    return f"{pre}{begin}\n{payload}\n{end}{post}"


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
    plugin = plugin_manifest()
    readme = splice(README, "<!-- BEGIN SKILL INDEX -->", "<!-- END SKILL INDEX -->", build_readme_index(skills))
    readme = splice_text(readme, "<!-- BEGIN BADGES -->", "<!-- END BADGES -->", build_badges(skills, plugin))
    targets = {
        MANIFEST: build_manifest(skills, plugin),
        README: readme,
        MINDMAP: splice(MINDMAP, "<!-- BEGIN MINDMAP -->", "<!-- END MINDMAP -->", build_mindmap(skills)),
        PLUGIN: build_plugin(plugin),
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
    print(f"wrote manifest + README badges/index + MINDMAP + plugin skills list for {len(skills)} skills across "
          f"{len({s['category'] for s in skills})} categories")
    return 0


if __name__ == "__main__":
    sys.exit(main())
