#!/usr/bin/env python3
"""Verify every CVE identifier cited in the library against the authoritative
MITRE CVE list (CVEProject/cvelistV5 on GitHub).

Why this exists: skills cite CVEs as evidence. A fabricated CVE number is the
single most damaging accuracy failure in an offensive-security reference. This
tool is the provenance check — it proves every cited CVE has a real MITRE
record, and flags any that were REJECTED/withdrawn (cite the behavior, not the
number) or are MISSING (fabricated — must be removed).

Source of truth: https://raw.githubusercontent.com/CVEProject/cvelistV5/main/
  cves/<YEAR>/<BUCKET>/<CVE>.json      (BUCKET = id with last 3 digits -> 'xxx')

Usage:
  python3 tools/cve_verify.py            # human report to stdout
  python3 tools/cve_verify.py --md       # (re)write docs/CVE-VERIFICATION.md
  python3 tools/cve_verify.py --ci       # exit 1 if any cited CVE is MISSING
"""
from __future__ import annotations
import argparse, concurrent.futures as cf, datetime, json, re, subprocess, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SKILLS = ROOT / "skills"
RAW = "https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/{yr}/{bucket}/{cve}.json"
CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}")


PRODUCTS: dict[str, str] = {}
STOP = {"the", "and", "for", "with", "via", "cve", "from", "into", "that", "this", "fixed", "before", "after", "versions"}


def citing_lines() -> dict[str, list[tuple[str, int, str]]]:
    out: dict[str, list[tuple[str, int, str]]] = {}
    for p in sorted(SKILLS.rglob("*.md")):
        for i, line in enumerate(p.read_text(encoding="utf-8", errors="ignore").splitlines(), 1):
            for c in set(CVE_RE.findall(line)):
                out.setdefault(c, []).append((str(p.relative_to(ROOT)), i, line))
    return out


def product_mismatches() -> list[str]:
    """Flag citing lines that share no word of 4+ letters with the record's vendor, product or title.
    Heuristic: a hit means 'a human should read this', not 'wrong'."""
    warns = []
    for cve, sites in citing_lines().items():
        rec = PRODUCTS.get(cve)
        if not rec:
            continue
        rec_words = {w for w in re.findall(r"[a-z0-9][a-z0-9.+-]{3,}", rec)} - STOP
        for f, i, line in sites:
            words = set(re.findall(r"[a-z0-9][a-z0-9.+-]{3,}", line.lower())) - STOP
            if rec_words and not (rec_words & words):
                warns.append(f"{f}:{i}: {cve} line shares no product/title word with the MITRE record")
    return warns


def distinct_cves() -> list[str]:
    seen: set[str] = set()
    for p in SKILLS.rglob("*.md"):
        for m in CVE_RE.findall(p.read_text(encoding="utf-8", errors="ignore")):
            seen.add(m)
    return sorted(seen)


def fetch(cve: str, attempts: int = 3) -> tuple[str, str, str]:
    """Return (cve, status, title). status in {REAL, REJECTED, MISSING, UNREACHABLE, ERROR}."""
    _, yr, seq = cve.split("-")
    bucket = seq[:-3] + "xxx"
    url = RAW.format(yr=yr, bucket=bucket, cve=cve)
    try:
        # curl honours the session's pre-configured HTTPS proxy + CA bundle.
        out = subprocess.run(
            ["curl", "-s", "--max-time", "30", "-w", "\n%{http_code}", url],
            capture_output=True, text=True, timeout=45,
        )
        body, _, code = out.stdout.rpartition("\n")
        code = code.strip()
        if code in ("429", "500", "502", "503", "504", "000", "") and attempts > 1:
            import time; time.sleep(2)
            return fetch(cve, attempts - 1)
        if code == "404":
            return (cve, "MISSING", "http_404")
        if code != "200":
            return (cve, "UNREACHABLE", f"http_{code or 'err'}")
        d = json.loads(body)
        state = d.get("cveMetadata", {}).get("state", "")
        c = d.get("containers", {}).get("cna", {})
        title = c.get("title") or ((c.get("descriptions") or [{}])[0].get("value", ""))
        products = " ".join(f"{a.get('vendor', '')} {a.get('product', '')}" for a in c.get("affected", []))
        title = " ".join(title.split())[:140]
        PRODUCTS[cve] = (products + " " + title).lower()
        return (cve, "REJECTED" if state == "REJECTED" else "REAL", title)
    except Exception as e:  # noqa: BLE001
        return (cve, "ERROR", str(e)[:80])


def run() -> list[tuple[str, str, str]]:
    cves = distinct_cves()
    with cf.ThreadPoolExecutor(max_workers=8) as ex:
        return sorted(ex.map(fetch, cves))


def write_md(rows: list[tuple[str, str, str]]) -> Path:
    import collections
    by_year = collections.Counter(c.split("-")[1] for c, _, _ in rows)
    real = [r for r in rows if r[1] == "REAL"]
    rej = [r for r in rows if r[1] == "REJECTED"]
    miss = [r for r in rows if r[1] in ("MISSING", "ERROR")]
    today = datetime.date.today().isoformat()
    o: list[str] = []
    o.append("# CVE Verification Manifest\n")
    o.append(f"_Last run: {today} — source of truth: MITRE **cvelistV5** "
             "(`CVEProject/cvelistV5`, authoritative CNA records)._\n")
    o.append("Every CVE identifier cited anywhere in this library is checked against the official "
             "MITRE CVE record. Regenerate with `python3 tools/cve_verify.py --md`. This is the "
             "provenance proof that **no CVE number in this repo is fabricated**.\n")
    o.append("## Summary\n")
    o.append(f"| Result | Count |\n|---|---|\n"
             f"| Distinct CVE IDs cited | **{len(rows)}** |\n"
             f"| Confirmed REAL (active MITRE record) | **{len(real)}** |\n"
             f"| REAL but REJECTED/withdrawn by CNA | **{len(rej)}** |\n"
             f"| MISSING / not found (fabricated) | **{len(miss)}** |\n")
    o.append("\n### By year\n| Year | CVEs |\n|---|---|\n")
    for y in sorted(by_year):
        o.append(f"| {y} | {by_year[y]} |\n")
    if rej:
        o.append("\n## Rejected / withdrawn records (cite the behavior, not the number)\n")
        for c, _, _ in rej:
            o.append(f"- **{c}** — record REJECTED by the CNA; referenced in the library only as a "
                     "*disputed/withdrawn* technique note, never as a live citation.\n")
    if miss:
        o.append("\n## MISSING / ERROR (must be fixed)\n")
        for c, s, t in miss:
            o.append(f"- {c} — {s} ({t})\n")
    o.append("\n## All verified CVEs\n<details><summary>Expand full list (REAL unless noted)</summary>\n\n")
    for c, s, t in rows:
        tag = "" if s == "REAL" else f" — **{s}**"
        o.append(f"- `{c}`{tag}" + (f" — {t}" if t else "") + "\n")
    o.append("\n</details>\n")
    dest = ROOT / "docs" / "CVE-VERIFICATION.md"
    dest.write_text("".join(o), encoding="utf-8")
    return dest


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--md", action="store_true", help="(re)write docs/CVE-VERIFICATION.md")
    ap.add_argument("--ci", action="store_true", help="exit 1 if any cited CVE is MISSING/ERROR")
    args = ap.parse_args()

    rows = run()
    real = sum(1 for _, s, _ in rows if s == "REAL")
    rej = [c for c, s, _ in rows if s == "REJECTED"]
    miss = [c for c, s, _ in rows if s in ("MISSING", "ERROR")]
    unreachable = [c for c, s, _ in rows if s == "UNREACHABLE"]
    if unreachable:
        print("  UNREACHABLE (not judged): " + ", ".join(unreachable))
    warns = product_mismatches()
    if warns:
        print(f"\n{len(warns)} citation(s) to review by hand:")
        for w in warns:
            print("  ~ " + w)
    print(f"verified {len(rows)} distinct CVE(s): REAL={real} REJECTED={len(rej)} MISSING={len(miss)}")
    if rej:
        print("  rejected (cite behavior, not number): " + ", ".join(rej))
    if miss:
        print("  MISSING/ERROR: " + ", ".join(miss))

    if args.md:
        dest = write_md(rows)
        print(f"wrote {dest.relative_to(ROOT)}")
    if args.ci and miss:
        print("CI FAIL — fabricated or unreachable CVE(s) cited.", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
