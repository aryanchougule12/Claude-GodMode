---
name: godmode-asset-discovery
description: "Attack-surface mapping for authorized bug bounty and pentest: expand a scope into the full set of reachable assets. Covers ASN/CIDR enumeration (amass intel, asnmap, mapcidr), passive+active subdomain enumeration (subfinder, amass, assetfinder, dnsx, massdns, puredns, shuffledns), DNS permutation/alterations, subdomain-takeover detection (dnsx CNAME, subzy, nuclei takeovers, can-i-take-over-xyz), live-host probing and tech fingerprinting (httpx, wappalyzer), port/service scanning (naabu, nmap), content/endpoint discovery (ffuf, feroxbuster, katana, hakrawler, gau, waymore, gospider), and JavaScript endpoint/secret mining. Load when turning a root domain, ASN, or org into a deduplicated, prioritised list of live hosts, endpoints and services to test."
version: "1.1.0"
last_verified: "2026-12-25"
category: recon
surface: "External attack surface / web & network assets"
severity: medium
difficulty: intermediate
triggers:
  - "attack surface mapping"
  - "subdomain enumeration"
  - "subdomain takeover"
  - "asset discovery"
  - "content discovery"
  - "port scanning"
  - "subfinder"
  - "amass"
  - "httpx"
  - "naabu"
  - "ffuf"
  - "katana"
  - "js endpoint"
  - "asn enumeration"
tags:
  - recon
  - attack-surface
  - subdomain-enumeration
  - content-discovery
  - port-scanning
mitre:
  - TA0043
  - T1595
  - T1595.001
  - T1595.002
  - T1595.003
  - T1590
  - T1590.002
  - T1590.005
  - T1596
  - T1596.001
  - T1596.003
cwe:
  - CWE-200
owasp:
  - "WSTG-INFO-04"
  - "WSTG-INFO-09"
  - "WSTG-CONF-10"
capec:
  - CAPEC-169
  - CAPEC-292
  - CAPEC-300
tools:
  - subfinder
  - amass
  - dnsx
  - naabu
  - httpx
  - nuclei
  - ffuf
  - katana
  - gau
  - nmap
prerequisites:
  - godmode-rules-of-engagement
related:
  - godmode-osint
  - godmode-osint-methodology
authorization: required
sources:
  - title: "ProjectDiscovery — Open Source tooling (subfinder, dnsx, naabu, httpx, katana, nuclei)"
    url: "https://docs.projectdiscovery.io/opensource"
    kind: docs
  - title: "ProjectDiscovery — Building One-Shot Recon"
    url: "https://projectdiscovery.io/blog/building-one-shot-recon"
    kind: blog
  - title: "OWASP Amass — attack surface mapping & asset discovery"
    url: "https://github.com/owasp-amass/amass"
    kind: tool
  - title: "OWASP WSTG — Test for Subdomain Takeover (WSTG-CONF-10)"
    url: "https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/02-Configuration_and_Deployment_Management_Testing/10-Test_for_Subdomain_Takeover"
    kind: standard
  - title: "EdOverflow — can-i-take-over-xyz (subdomain takeover fingerprints)"
    url: "https://github.com/EdOverflow/can-i-take-over-xyz"
    kind: research
  - title: "HackerOne — A Guide To Subdomain Takeovers 2.0"
    url: "https://www.hackerone.com/blog/guide-subdomain-takeovers-20"
    kind: blog
  - title: "Intigriti — Recon for bug bounty: 8 essential tools"
    url: "https://www.intigriti.com/researchers/blog/hacking-tools/recon-for-bug-bounty-8-essential-tools-for-performing-effective-reconnaissance"
    kind: blog
  - title: "YesWeHack — Recon series recap: reconnaissance & footprinting"
    url: "https://www.yeswehack.com/learn-bug-bounty/recon-series-recap-reconnaissance-footprinting"
    kind: blog
  - title: "ffuf — fast web fuzzer (content discovery)"
    url: "https://github.com/ffuf/ffuf"
    kind: tool
  - title: "MITRE ATT&CK — Active Scanning (T1595)"
    url: "https://attack.mitre.org/techniques/T1595/"
    kind: standard
  - title: "ProjectDiscovery — Nuclei v3.3.x release notes (global matchers/extractors, MongoDB export)"
    url: "https://github.com/projectdiscovery/nuclei/releases"
    date: "2024-10"
    kind: tool
  - title: "Help Net Security — SubSnipe: open-source tool for finding subdomains vulnerable to takeover"
    url: "https://www.helpnetsecurity.com/2024/07/17/subsnipe-open-source-tool-find-subdomains-vulnerable-takeover/"
    date: "2024-07"
    kind: tool
  - title: "Stratus Security — Subdominator (subdomain-takeover detection)"
    url: "https://github.com/Stratus-Security/Subdominator"
    kind: tool
  - title: "SANS ISC — Automating the favicon.ico method of host recon (mmh3 hash pivot)"
    url: "https://isc.sans.edu/diary/33110"
    date: "2026"
    kind: blog
---

# Attack-Surface Mapping — From Scope to Target List

The goal is a single, deduplicated, prioritised list of **live hosts, services, and endpoints** you're authorized to test — and the context (tech, status, takeover risk) to decide what to hit first. On bug bounty, recon *is* the edge: the vuln is often on the forgotten dev box, the acquired brand's subdomain, or the endpoint buried in a JS bundle. This skill is the active/technical layer; feed it from `godmode-osint` (passive footprint) and structure it with `godmode-osint-methodology`.

> **Authorization:** Subdomain *enumeration* can be passive, but port scanning, DNS brute-forcing, content discovery and crawling are **active** — they hit the target and generate load/logs. Confirm the roots, wildcards, acquisitions and ASNs are in scope (bug-bounty programs are often strict about this), respect rate limits, and never scan assets you can't prove belong to the target. See `godmode-rules-of-engagement`.

## Quick Workflow

1. **Seeds** — roots, brands/acquisitions, ASNs (from `godmode-osint`).
2. **Horizontal** — ASN→CIDR, reverse-whois, favicon/cert pivots to find *more root domains*.
3. **Vertical** — passive + active subdomain enum → resolve → dedupe.
4. **Permute** — generate & resolve alterations to catch unlisted hosts.
5. **Probe** — httpx for live hosts, tech, status, titles, CDN/WAF.
6. **Takeover** — flag dangling CNAMEs; verify fingerprints.
7. **Ports/services** — naabu sweep → nmap -sCV on open ports.
8. **Content/endpoints** — ffuf/feroxbuster dirs, katana/gau/waymore URLs, JS mining.
9. **Prioritise** — rank by novelty, tech, auth surface; hand to the right bug-class skill.

---

## Horizontal Enumeration (find more roots)

Before going deep, go wide — acquisitions and alternate roots are where unmonitored assets live.

```bash
# ASN -> CIDR ranges
asnmap -d example.com                       # domain/org -> ASNs
asnmap -a AS12345 | mapcidr                 # ASN -> CIDR, normalized
amass intel -org "Example Corp"             # org name -> ASNs (verify each in scope)
amass intel -asn 12345 -o roots.txt         # ASN -> root domains seen
amass intel -d example.com -whois           # reverse-whois: same-registrant domains
# Favicon pivot: same favicon hash => same org's other sites
#   compute mmh3 favicon hash -> search Shodan: http.favicon.hash:<hash>
# Cert pivot: org name / CN in CT -> other roots
curl -s "https://crt.sh/?q=Example+Corp&output=json" | jq -r '.[].common_name' | sort -u
```

Only promote a discovered root into scope after you confirm ownership (whois/ASN/cert) **and** it is in the authorized scope — acquisitions are frequently out of scope by default.

---

## Vertical Enumeration (subdomains)

### Passive (fast, zero-touch)

```bash
# subfinder — many passive sources (configure provider API keys for depth)
subfinder -d example.com -all -silent -o subs_passive.txt
# amass passive + assetfinder for breadth; merge everything
amass enum -passive -d example.com -silent >> subs_passive.txt
assetfinder --subs-only example.com >> subs_passive.txt
# CT direct (catches dev/internal names in SANs)
curl -s "https://crt.sh/?q=%25.example.com&output=json" | jq -r '.[].name_value' \
  | sed 's/\*\.//' | sort -u >> subs_passive.txt
sort -u subs_passive.txt -o subs_passive.txt
```

### Active resolution & DNS brute-force

```bash
# Resolve candidates with a vetted resolver list (stale resolvers = false results)
dnsx -l subs_passive.txt -r resolvers.txt -a -resp -silent -o resolved.txt
# Brute-force with a good wordlist via puredns (wraps massdns, does wildcard filtering)
puredns bruteforce best-dns-wordlist.txt example.com -r resolvers.txt -w brute.txt
# or shuffledns (ProjectDiscovery) wrapping massdns:
shuffledns -d example.com -w wordlist.txt -r resolvers.txt -mode bruteforce -o brute.txt
```

**Wildcard DNS** is the classic trap — `*.example.com` resolves everything, giving thousands of fake hosts. puredns/shuffledns/dnsx detect and strip wildcards; always confirm wildcard handling is on, or your list is garbage.

### Permutation / alterations

Catch hosts no source listed by mutating known names (`dev`, `staging`, `-uat`, numbering):

```bash
# generate permutations from resolved names, then resolve them
dnsx -l resolved.txt -silent | gotator -sub - -perm permutations.txt -depth 1 -numbers 5 \
  | dnsx -r resolvers.txt -silent -o permuted.txt
# or amass' alteration mode / altdns-style tools; resolve the output, don't trust it raw
cat subs_passive.txt resolved.txt brute.txt permuted.txt | sort -u > subs_all.txt
```

---

## Live-Host Probing & Tech Fingerprinting

`httpx` is the funnel — it turns a host list into live web services with context.

```bash
httpx -l subs_all.txt -silent \
  -sc -title -td -server -ip -cname -cdn \
  -web-server -location -favicon -jarm \
  -o httpx.txt -json -o httpx.json
#  -sc status  -title page title  -td tech-detect (wappalyzer-style)
#  -cdn flags CDN/WAF (don't port-scan these as if origin)  -favicon mmh3 hash (pivot)
#  -jarm TLS fingerprint (cluster similar stacks)
```

Read the output as a decision tree: `401/403` → auth surface worth probing; `200` on an admin/`.git`/actuator path → high priority; CDN-flagged → origin is elsewhere (find real IP before scanning); unusual `Server`/tech → map to known CVEs via `godmode-osint`/nuclei.

---

## Subdomain Takeover Detection

A dangling CNAME pointing to an unclaimed third-party service = you register it and own the subdomain. Three phases (OWASP WSTG-CONF-10): enumerate → fingerprint-detect → **manually verify**.

```bash
# 1. keep CNAME chains during resolution
dnsx -l subs_all.txt -cname -resp -silent -o cnames.txt
# 2. fingerprint-based detection (run both; neither covers every service)
subzy run --targets subs_all.txt
nuclei -l subs_all.txt -t http/takeovers/ -o takeover_hits.txt
# 3. VERIFY by hand against can-i-take-over-xyz before claiming it
```

The authority on which services are vulnerable and their fingerprints is **can-i-take-over-xyz** — check it before reporting; the list and each service's claimability change over time. Proving a takeover means registering the dangling resource and serving a **benign** marker (a unique harmless file), screenshotting it, then tearing it down — never host real content.

---

## Port & Service Scanning

```bash
# Fast port sweep with naabu (SYN where possible), then hand open ports to nmap
naabu -l live_ips.txt -top-ports 1000 -rate 1000 -silent -o ports.txt
naabu -l live_ips.txt -p - -rate 1000 -silent -o ports_full.txt   # all 65535 (slower/louder)
# Deep service/version + default scripts on just the open ports
nmap -sVC -Pn -iL live_ips.txt -p $(cut -d: -f2 ports.txt | paste -sd,) \
     --open -oA nmap_services
```

Scan **origin IPs**, not CDN edges — hitting Cloudflare/Akamai IPs scans the provider, wastes time, and can violate their terms. Resolve CDN with the `-cdn` flag first and find the real origin (historical DNS, SPF/MX, misconfigured direct-connect hosts) before scanning. Keep `-rate` proportionate to the RoE.

---

## Content & Endpoint Discovery

### URL harvesting (passive first)

```bash
# Archive + CommonCrawl URL sources — endpoints the app forgot it exposed
gau --subs example.com > urls_passive.txt
waymore -i example.com -mode U >> urls_passive.txt      # deeper archive coverage
cat urls_passive.txt | sort -u | uro > urls_clean.txt   # uro dedupes noisy params
```

### Active crawling

```bash
# katana — modern crawler, renders JS, parses JS for endpoints
katana -list live_hosts.txt -jc -kf all -d 3 -silent -o crawl.txt
#  -jc crawl JS  -kf all known-files (robots, sitemap)  -d depth
hakrawler -u https://app.example.com -d 2               # alternative crawler
gospider -S live_hosts.txt -d 2 -c 10                   # another crawler for coverage diff
```

### Directory/file brute-force

```bash
# ffuf — status/size/word filtering is what makes it usable
ffuf -u https://app.example.com/FUZZ -w raft-medium-directories.txt \
     -mc 200,204,301,302,307,401,403 -fc 404 -ac -o ffuf.json
# recurse into found dirs; feroxbuster does this natively:
feroxbuster -u https://app.example.com -w raft-medium.txt -r -d 3 --filter-status 404
# look specifically for high-value leftovers:
#   /.git/  /.env  /actuator  /swagger.json  /.well-known  /backup/  admin panels
```

### JavaScript mining (often the best endpoints)

Modern SPAs hide API routes, parameters and sometimes secrets in JS bundles.

```bash
# collect JS, then extract endpoints + secrets
katana -list live_hosts.txt -jc -silent | grep '\.js' | sort -u > js.txt
cat js.txt | while read u; do curl -s "$u"; done > js_blob.txt
grep -Eo '"(/[a-zA-Z0-9_/\.\-]+)"' js_blob.txt | sort -u          # relative API paths
grep -Eo '(api[_-]?key|token|secret|aws_access)[^,}]+' js_blob.txt  # possible secrets (verify!)
# linkfinder / xnLinkFinder automate endpoint extraction from JS
```

Any secret found in JS is reportable exposure — report with minimal proof, don't use it.

---

## Current Techniques & Recent Tooling / Data Sources

| Date | Tooling / source change | Why it matters | Source |
|---|---|---|---|
| 2024-10 | **Nuclei v3.3.x** — global matchers/extractors for HTTP templates, stop-at-first-match for network templates, MongoDB result export, `-no-clobber` | Cleaner single-pass scans and reporting; fewer redundant requests across templates | ProjectDiscovery release notes |
| 2024–25 | **Dedicated takeover tools: SubSnipe (2024), Subdominator** alongside subzy/nuclei | Purpose-built fingerprint matching cuts false positives; cloud (esp. Azure) fingerprints drift, so run ≥2 and verify by hand | Help Net Security / Stratus Security |
| 2023–present | **ProjectDiscovery one-shot chains** (`subfinder\|dnsx\|naabu\|httpx\|katana\|nuclei`) | Unix-pipe recon: each tool consumes the last; reproducible end-to-end surface map | ProjectDiscovery one-shot recon |
| 2023–present | **puredns / shuffledns + massdns** with vetted resolver lists & wildcard filtering | Fast mass DNS brute without false positives; resolver hygiene is the quality lever | YesWeHack / community |
| 2023–present | **katana JS-crawl (`-jc -kf all`)** renders + parses bundles for API endpoints | SPA attack surface lives in JS; static crawlers miss it. Pipe through `anew` to diff runs | ProjectDiscovery docs |
| ongoing | **nuclei `http/takeovers/` + subzy/SubSnipe** all run, verified vs can-i-take-over-xyz (repo last refreshed 2025) | No single tool covers all ~76+ services; fingerprints drift | HackerOne / can-i-take-over-xyz |
| ongoing | **waymore + gau + uro** for archive URL coverage then dedupe | Archives expose dead/forgotten endpoints; uro cuts param noise to a usable set | Intigriti recon tools |
| ongoing | **httpx `-favicon` (mmh3) / `-jarm` pivots** to cluster stacks & find related/origin hosts | Favicon mmh3 + JARM link assets across IPs/CDNs; base64-newline matters when computing the hash by hand | ProjectDiscovery docs / SANS ISC |

Always check each tool's current `-h`/README — flags and default sources change frequently across releases.

## Command Arsenal

The commands above cover the common path. The **full command arsenal** — the complete passive+active pipeline (ASN/CIDR, every subdomain source, resolver hygiene, permutation, httpx probing, naabu/nmap, katana/gau/waymore, ffuf/feroxbuster, JS mining), the one-shot ProjectDiscovery chain, and a **subdomain-takeover fingerprint reference table** (service → CNAME pattern → tell-tale response) — is in [`arsenal.md`](arsenal.md) in this skill folder.

High-signal inline picks:

```bash
# one-shot surface map (each tool consumes the last)
subfinder -d example.com -all -silent | dnsx -silent | naabu -silent -top-ports 1000 \
  | httpx -silent -sc -title -td -cname -cdn -favicon -jarm -o live.txt
# takeover sweep (run ≥2 tools, verify vs can-i-take-over-xyz)
dnsx -l subs.txt -cname -resp -silent -o cnames.txt
subzy run --targets subs.txt ; nuclei -l subs.txt -t http/takeovers/ -o takeover.txt
# favicon pivot: same mmh3 hash = same org's other sites
curl -s https://app.example.com/favicon.ico | base64 | <mmh3> ; # Shodan http.favicon.hash:<hash>
```

## WAF / Filter / Defense Bypass

- **CDN in front:** `-cdn` flags it; find the **origin** (historical DNS via SecurityTrails, SPF/MX records, dev hosts bound to real IP, `crt.sh` for certs on origin) before scanning or you only hit the edge.
- **Rate-limit / blocking:** lower `-rate`/threads, randomise `User-Agent`, and spread sources; many "no results" are silent blocks, not empty surfaces — baseline against a known-good request.
- **Scope-aware probing:** honour program rate limits and identify your traffic (a recognisable UA/header) when the program requests it, so the blue team can de-conflict.

## Detection / Defender View

Active asset discovery is noisy and very detectable:

- **DNS:** bursts of NXDOMAIN from brute-forcing, floods to the org's authoritative NS, and queries from a single resolver set — classic subdomain-brute signature.
- **HTTP:** high-rate requests to many hostnames/paths with `404`/`403` sprays (content discovery), odd User-Agents (default tool UAs: `ffuf`, `Nuclei`, `httpx`), and favicon/`/.git`/`/.env` probing.
- **Network:** port-scan patterns (naabu/nmap) show as many SYNs across ports/hosts; IDS/NetFlow flags fan-out.
- **CT / brand monitoring:** catches new look-alike infra the recon implies, and a defender can watch their own CT stream for your pivots.
- **Hunt:** spikes in 404 rate, scans from cloud/VPS ASNs, and enumeration of non-production hostnames are the tells.

## Remediation

- **Shrink the surface:** decommission stale dev/staging/legacy subdomains; remove dangling DNS records (the fix for subdomain takeover — delete the CNAME when the service is deprovisioned).
- **Takeover prevention:** provision DNS *after* the backing resource exists, and deprovision DNS *before* releasing the resource; audit CNAMEs regularly (OWASP cheat sheet).
- **Hide what shouldn't be public:** block `.git`/`.env`/backup/actuator/swagger on prod; require auth on admin panels; keep non-prod off the public internet or behind VPN/allowlist.
- **Rate-limit & monitor:** DNS query anomaly detection, WAF rate limits, and alerting on enumeration patterns; asset-inventory/EASM tooling so the org finds forgotten assets before attackers do.
- **Origin hiding:** keep origin IPs off public records and firewall them to the CDN only, so CDN bypass fails.

## Engagement Cheatsheet

```bash
# 1. horizontal: roots
asnmap -d example.com | mapcidr; amass intel -org "Example Corp"
# 2. vertical: subdomains
subfinder -d example.com -all -silent | tee subs.txt
curl -s "https://crt.sh/?q=%25.example.com&output=json" | jq -r '.[].name_value' | sed 's/\*\.//' >> subs.txt
puredns bruteforce wordlist.txt example.com -r resolvers.txt >> subs.txt; sort -u subs.txt -o subs.txt
# 3. resolve + probe
dnsx -l subs.txt -r resolvers.txt -silent | httpx -silent -sc -title -td -cname -cdn -o live.txt
# 4. takeover
dnsx -l subs.txt -cname -resp -silent | subzy run --targets - ; nuclei -l subs.txt -t http/takeovers/
# 5. ports
naabu -l live_ips.txt -top-ports 1000 -silent | nmap -sVC -Pn -iL - --open -oA scan
# 6. content/endpoints
gau --subs example.com | uro > urls.txt; katana -list live.txt -jc -silent >> urls.txt
ffuf -u https://app.example.com/FUZZ -w raft-medium.txt -mc all -fc 404 -ac
# 7. prioritise -> hand to the bug-class skill
```

## Pitfalls & OPSEC

- **Wildcard DNS** produces thousands of fake hosts — always confirm wildcard filtering is on (puredns/shuffledns/dnsx).
- **Stale resolvers** give wrong answers and poison your whole dataset — use a freshly-vetted resolver list.
- **Scanning CDN edges** wastes effort and may breach provider ToS — resolve `-cdn`, find origin first.
- **Out-of-scope acquisitions:** a discovered root is not in scope until the program says so; horizontal enum finds many you may not touch.
- **Default tool UAs** (`ffuf`, `Nuclei`, `httpx`) are trivially fingerprinted — expect blocking, and identify yourself if the program wants de-confliction.
- **False-positive dirs:** soft-404s return `200` for everything — use `-ac`/size/word filters and a random-path baseline.
- **Noise & load:** brute-force + full-port + recursive content discovery is loud and can degrade small targets — tune rate to the RoE, and prefer passive sources first.
- **Takeover proof:** serve only a benign marker and tear it down; never park real content on a claimed subdomain.

## Key References

- MITRE ATT&CK — TA0043; T1595 (active scanning: .001 IP blocks, .002 vuln scanning, .003 wordlist), T1590 (victim network info), T1596/.001/.003 (open technical DBs / DNS / certs) — https://attack.mitre.org/techniques/T1595/
- CWE-200 (information exposure); CAPEC-169 (footprinting), CAPEC-292 (host discovery), CAPEC-300 (port scanning)
- OWASP WSTG — Subdomain Takeover (WSTG-CONF-10) — https://owasp.org/www-project-web-security-testing-guide/ ; Subdomain Takeover Prevention Cheat Sheet — https://cheatsheetseries.owasp.org/cheatsheets/Subdomain_Takeover_Prevention_Cheat_Sheet.html
- ProjectDiscovery — Open Source tooling & One-Shot Recon — https://docs.projectdiscovery.io/opensource · https://projectdiscovery.io/blog/building-one-shot-recon
- OWASP Amass — https://github.com/owasp-amass/amass ; ffuf — https://github.com/ffuf/ffuf
- can-i-take-over-xyz — https://github.com/EdOverflow/can-i-take-over-xyz ; HackerOne Subdomain Takeovers 2.0 — https://www.hackerone.com/blog/guide-subdomain-takeovers-20
- Intigriti recon tools — https://www.intigriti.com/researchers/blog/hacking-tools/recon-for-bug-bounty-8-essential-tools-for-performing-effective-reconnaissance ; YesWeHack recon series — https://www.yeswehack.com/learn-bug-bounty/recon-series-recap-reconnaissance-footprinting
