---
name: godmode-osint
description: "Open-source intelligence tooling for authorized recon: enumerate an organization's people, emails, domains, hosts, credentials and exposed data from public sources. Covers theHarvester, recon-ng, SpiderFoot, Amass intel, Maltego, GitHub/code-leak and dork search, certificate-transparency mining, breach/credential-leak data (HIBP, DeHashed), employee and email-format enumeration (LinkedIn, hunter.io), metadata extraction (exiftool, FOCA-style), Shodan/Censys/FOFA device search, and multi-source evidence corroboration. Load when building a target's external footprint, gathering emails/usernames for an authorized phishing or password-spray list, hunting leaked secrets, or profiling an org before active testing."
version: "1.2.0"
last_verified: "2026-12-25"
category: recon
surface: "Organization external footprint / people & data"
severity: medium
difficulty: intermediate
triggers:
  - "osint"
  - "open source intelligence"
  - "theharvester"
  - "recon-ng"
  - "spiderfoot"
  - "maltego"
  - "email enumeration"
  - "employee enumeration"
  - "leaked credentials"
  - "breach data"
  - "github dork"
  - "shodan"
  - "metadata extraction"
tags:
  - osint
  - recon
  - footprinting
  - passive
  - credentials
mitre:
  - TA0043
  - T1589
  - T1589.001
  - T1589.002
  - T1589.003
  - T1591
  - T1593
  - T1593.003
  - T1596
  - T1596.001
  - T1596.003
cwe:
  - CWE-200
owasp:
  - "WSTG-INFO-01"
  - "WSTG-INFO-05"
capec:
  - CAPEC-169
tools:
  - theHarvester
  - recon-ng
  - spiderfoot
  - amass
  - maltego
  - shodan
  - censys
  - exiftool
  - trufflehog
  - gitleaks
prerequisites:
  - godmode-rules-of-engagement
related:
  - godmode-osint-methodology
  - godmode-asset-discovery
authorization: required
sources:
  - title: "theHarvester — email, subdomain and people OSINT (laramies)"
    url: "https://github.com/laramies/theHarvester"
    kind: tool
  - title: "recon-ng — modular OSINT reconnaissance framework (lanmaster53)"
    url: "https://github.com/lanmaster53/recon-ng"
    kind: tool
  - title: "SpiderFoot — automated OSINT with 200+ modules (smicallef)"
    url: "https://github.com/smicallef/spiderfoot"
    kind: tool
  - title: "OWASP Amass — attack surface mapping & asset discovery"
    url: "https://github.com/owasp-amass/amass"
    kind: tool
  - title: "OSINT Framework — categorised directory of OSINT sources"
    url: "https://osintframework.com/"
    kind: docs
  - title: "MITRE ATT&CK — Reconnaissance (TA0043)"
    url: "https://attack.mitre.org/tactics/TA0043/"
    kind: standard
  - title: "OWASP WSTG — Conduct Search Engine Discovery Reconnaissance (WSTG-INFO-01)"
    url: "https://owasp.org/www-project-web-security-testing-guide/"
    kind: standard
  - title: "Trufflehog — find and verify leaked secrets (trufflesecurity)"
    url: "https://github.com/trufflesecurity/trufflehog"
    kind: tool
  - title: "Have I Been Pwned — breach exposure data"
    url: "https://haveibeenpwned.com/"
    kind: docs
  - title: "Netlas — theHarvester, a classic OSINT tool (overview)"
    url: "https://netlas.io/blog/theharvester/"
    date: "2024"
    kind: blog
  - title: "Truffle Security — TruffleHog (800+ detectors, live secret verification)"
    url: "https://trufflesecurity.com/trufflehog"
    kind: tool
  - title: "GitGuardian — State of Secrets Sprawl 2025/2026 (public-GitHub leaked-secret volume)"
    url: "https://www.gitguardian.com/state-of-secrets-sprawl-report-2025"
    date: "2025"
    kind: research
  - title: "Qualys — How security-tool misuse is reshaping cloud compromise (TruffleHog in adversary workflows)"
    url: "https://blog.qualys.com/qualys-insights/2026/02/19/how-security-tool-misuse-is-reshaping-cloud-compromise"
    date: "2026-02"
    kind: blog
  - title: "SANS ISC — Automating the favicon.ico method of host recon"
    url: "https://isc.sans.edu/diary/33110"
    date: "2026"
    kind: blog
---

# OSINT Tooling — Authorized External Footprinting

OSINT turns scattered public data — DNS, certificates, code repos, breach dumps, social profiles, device banners — into a structured picture of a target org: who works there, what email format they use, what they expose on the internet, and what secrets have already leaked. Done well, it front-loads an engagement: a good footprint makes phishing lists, password-spray candidates, and the active attack surface fall out almost for free. This skill is the **tooling** reference; for how to plan, pivot and stay OPSEC-clean, pair it with `godmode-osint-methodology`.

> **Authorization:** Collect only on entities inside your written scope. "Public" data is still regulated — breach/credential data, personal data (PII) and employee profiling carry legal weight (GDPR/CCPA, CFAA, local law). Never log in to someone else's account with leaked creds, never social-engineer out of scope, and store collected PII per the engagement's data-handling rules. See `godmode-rules-of-engagement`.

## Quick Workflow

1. **Seed** — start from the authorized root domains, org name(s), ASN(s), and brand/acquisition list.
2. **Domains & infra** — certificate transparency, passive DNS, Amass/SpiderFoot to expand domains and hosts (hand off deep subdomain work to `godmode-asset-discovery`).
3. **People & emails** — theHarvester (`-b emails,people`) + manual LinkedIn/press review + email-format inference → a validated list of names/emails/usernames.
4. **Exposed data** — GitHub/code leaks, public buckets, pastebins, breach data, document metadata.
5. **Devices & services** — Shodan/Censys/FOFA for internet-facing systems tied to the org.
6. **Corroborate** — every finding verified by ≥2 independent sources before it enters the report; record provenance and timestamp.
7. **Hand off** — feed emails to an authorized social-engineering workflow, hosts to `godmode-asset-discovery`, creds to authorized spray tests.

---

## Scoping the Collection

```bash
# Confirm what you're allowed to touch BEFORE tooling up:
#   - root domains + wildcards in scope
#   - acquisitions / brands / ASNs explicitly in scope
#   - whether PII, breach data, and employee enum are permitted
#   - data-handling + retention rules for anything you collect
# Resolve the org's ASN(s) to bound infra collection:
amass intel -org "Example Corp"                 # org name -> ASNs (verify each is in scope)
whois -h whois.radb.net -- '-i origin AS12345' | grep route   # ASN -> CIDR ranges
```

Treat ASN/CIDR results as *leads*, not scope — cloud/CDN IPs often belong to a provider, not your target. Confirm ownership before any active touch.

---

## Domain & Infrastructure OSINT (passive-first)

Certificate Transparency is the single highest-signal passive source — every TLS cert the org ever requested is logged publicly.

```bash
# Certificate Transparency (no packets to target)
curl -s "https://crt.sh/?q=%25.example.com&output=json" | jq -r '.[].name_value' | sort -u
# Amass passive (CT + passive DNS + many sources; no direct resolution)
amass enum -passive -d example.com -o amass_passive.txt
amass intel -d example.com -whois            # reverse-whois: other domains same registrant
# recon-ng modules (set keys first)
recon-ng
#   marketplace install recon/domains-hosts/hackertarget
#   modules load recon/domains-hosts/certificate_transparency
```

SpiderFoot automates the breadth — one scan fans a seed out across 200+ modules (DNS, CT, breach, social, dark-web mentions). Use it for coverage, then verify its hits by hand; it is noisy and will surface third-party assets.

```bash
spiderfoot -s example.com -t DOMAIN_NAME,EMAILADDR,IP_ADDRESS -o json > sf.json
# or run the web UI: spiderfoot -l 127.0.0.1:5001  (correlate findings across modules)
```

Maltego ties it together visually — transforms pivot from a domain to emails, to people, to infrastructure, to related entities, which is where non-obvious links surface (shared registrant, reused NS, personal domains of staff). Use the free transforms plus any licensed hubs (e.g. Shodan, HIBP) you're entitled to.

---

## People, Emails & Usernames

```bash
# theHarvester — emails, names, hosts from many passive sources at once
theHarvester -d example.com -b all                       # every P0 passive source
theHarvester -d example.com -b emails,people -l 500      # capability selectors: all P0 sources for that type
theHarvester -d example.com -b crtsh,duckduckgo,otx,certspotter -l 500
theHarvester -d example.com -b all -f harvest            # writes harvest.jsonl + harvest.json + harvest.xml
# current releases have no linkedin or bing source and no HTML report (see the README source table)
```

**Infer the email format, then validate.** Most orgs use one scheme (`first.last@`, `flast@`, `first@`). Derive it from any 2–3 known addresses, generate candidates from a staff-name list (LinkedIn and press pages reviewed manually; theHarvester no longer has a LinkedIn source), then validate *without spamming*:

```bash
# Validation ladder, least-noisy first:
#  1) Have I Been Pwned / breach data  -> address provably existed
#  2) hunter.io / API email-verify     -> format + deliverability (third-party, no mail sent to target)
#  3) SMTP VCRFY/RCPT probing is NOISY and often disabled -> avoid unless in scope
# Username pivot across platforms:
sherlock <username>            # 400+ sites by username
maigret <username> --json simple   # deeper, with extracted PII graph
```

LinkedIn/press/GitHub org pages give names and roles; combine role + email format to prioritise targets (helpdesk and new hires for phishing, admins for spray). Keep this feeding the authorized social-engineering workflow, not acted on here.

---

## Leaked Secrets & Code Exposure

Public code and paste sites leak credentials, API keys, internal hostnames and infra config constantly.

```bash
# GitHub dorks (org + personal repos of employees)
#   "example.com" password / api_key / BEGIN RSA PRIVATE KEY / internal hostname
#   org:example-corp  +  filename:.env  +  "AWS_SECRET_ACCESS_KEY"
# Secret scanners against cloned/accessible repos:
trufflehog github --org=example-corp --only-verified     # verified = key still live
gitleaks detect --source ./repo -v                        # history-aware regex/entropy
# Google/Bing dorks for exposed files & panels:
#   site:example.com ext:sql | ext:log | ext:bak | ext:env
#   site:example.com intitle:"index of" "backup"
#   site:trello.com | site:pastebin.com "example.com"
```

Treat `--only-verified`/live keys as high severity and **do not use them** — report the exposure, with the minimum proof (key fingerprint, repo URL, commit hash), and recommend rotation. Using a leaked credential to access systems is a separate, explicitly-authorized action.

---

## Breach & Credential-Leak Data

```bash
# HIBP — which addresses appear in which breaches (account-level, no plaintext)
curl -s -H "hibp-api-key: $HIBP_KEY" \
  "https://haveibeenpwned.com/api/v3/breachedaccount/alice@example.com?truncateResponse=false"
# DeHashed / breach-aggregators (licensed) -> historical plaintext/hash for spray candidates
```

Breach data is for building *authorized* spray lists and proving exposure — never to log in to third parties. Prefer confirming an address was breached (and in which corpus/year) over handling plaintext passwords; if plaintext is in scope, store it encrypted and destroy it per the RoE.

---

## Document & Media Metadata

Public documents (PDF/DOCX/XLSX/images) carry internal usernames, software versions, paths, and sometimes GPS.

```bash
# Harvest + extract in one pass (classic FOCA-style workflow):
#   dork for docs: site:example.com ext:pdf OR ext:docx OR ext:xlsx
exiftool -Author -Creator -Producer -Software -ModifyDate *.pdf *.docx
exiftool -gps:all -n photo.jpg                 # GPS from images (if present)
# metagoofil automates the download+extract loop:
metagoofil -d example.com -t pdf,docx,xlsx -l 100 -o loot -w
```

Internal usernames in `Author`/`Creator` fields corroborate your email-format inference; software versions feed `godmode-asset-discovery`/vuln mapping.

---

## Internet-Facing Devices & Services

```bash
# Shodan — banners, products, CVEs tied to the org's IPs/ASN
shodan search "org:\"Example Corp\""
shodan search "ssl.cert.subject.cn:example.com"
shodan host <ip>                                # ports, products, vulns, history
# Censys / FOFA — alternative corpora (different coverage; cross-check)
censys search 'services.tls.certificates.leaf_data.subject.common_name: example.com'
```

Device search is passive against your target (you query the scanner's cache, not the host). Use it to pre-map the active surface and known CVEs before `godmode-asset-discovery` does any direct probing.

---

## Evidence Corroboration

A single source is a lead; a finding needs **≥2 independent sources**.

- Cross-check infra across CT + passive DNS + Shodan/Censys (one DB can be stale or wrong).
- Confirm ownership (whois, ASN, reverse-DNS, cert SANs) before attributing an asset — avoid dragging a shared-host neighbour into scope.
- Record for every item: **value · source(s) · method · UTC timestamp · in-scope? (y/n)**. This provenance is what makes the report defensible and lets you re-verify stale data.

---

## Current Techniques & Recent Tooling / Data Sources

Recon is a tooling arms race; keep this dated and sourced. Refresh on each `last_verified` bump.

| Date | Tooling / source change | Why it matters | Source |
|---|---|---|---|
| 2025 | **Secrets sprawl keeps climbing** — GitGuardian counted ~28.65M new hardcoded secrets in public GitHub commits in 2025 (~34% up on 2024); a Truffle scan of 224M repos found ~1.1M exposed credentials, median 784 days before a leaked credential stopped being public | GitHub/GitLab leak hunting | GitGuardian / Truffle Security (verify figures at source) |
| 2025 | **Attackers run the same tools** — the Shai-Hulud npm worm (Sept 2025) downloaded TruffleHog to scavenge secrets on infected hosts; Qualys documents TruffleHog in adversary discover→validate→enumerate→access chains | secret-scanning as recon and as a detection signal | Qualys / Socket |
| 2023–present | **TruffleHog live-verification** (`--only-verified`, 800+ detectors) across GitHub/GitLab/S3/GCS/Docker/CI/filesystem | Cuts false positives — reports only keys that still authenticate; prioritise these | Truffle Security |
| 2023–present | **OWASP Amass v4+** split into `enum`/`intel`/`db` with graph backend; `-passive` strict mode | Cleaner passive-only runs for scope-sensitive recon; reverse-whois org pivots | owasp-amass/amass |
| ongoing | **SpiderFoot 200+ modules / dark-web + breach correlation** | One-seed breadth; good for coverage, must be hand-verified (third-party noise) | smicallef/spiderfoot |
| ongoing | **CT-log first** (crt.sh, CertSpotter, Censys certs) as primary passive domain source | Highest-signal, zero-touch domain expansion; catches internal/dev names in SANs | crt.sh / Amass |
| ongoing | **Favicon mmh3 pivot** (Shodan `http.favicon.hash`, FOFA `icon_hash`, Censys MD5/SHA256) links org infra across IPs/CDNs | Cheap passive clustering of related/origin hosts; mind base64-newline when hashing by hand | SANS ISC |
| ongoing | **Username-pivot graphs** (Sherlock/Maigret) linking staff across platforms | Builds people graph for phishing/pretexting without touching the target | OSINT Framework |

Verify any tool flag against current `-h`/README before relying on it — OSINT tools and their source lists change fast and APIs deprecate.

---

## Command Arsenal

The commands above cover the common path. The **full command arsenal** — the complete passive-first toolkit (CT/passive-DNS, theHarvester/recon-ng/SpiderFoot, email-format inference + validation ladder, the full GitHub-dork and secret-scanner set, cloud-asset/bucket enumeration, breach/HIBP/DeHashed queries, metadata extraction, and Shodan/Censys/FOFA dork library) — is in [`arsenal.md`](arsenal.md) in this skill folder.

High-signal inline picks:

```bash
# domains (zero-touch)
curl -s "https://crt.sh/?q=%25.example.com&output=json" | jq -r '.[].name_value' | sed 's/\*\.//' | sort -u
amass enum -passive -d example.com -silent
# people/emails
theHarvester -d example.com -b all -f harvest            # JSONL/JSON/XML
# live, verified secret hunt (verified = key still authenticates → high severity, do NOT use)
trufflehog github --org=example-corp --only-verified --results=verified,unknown
# breach exposure (account-level)
curl -s -H "hibp-api-key: $HIBP_KEY" "https://haveibeenpwned.com/api/v3/breachedaccount/user@example.com"
# internet-facing devices (passive against target — you query the scanner's cache)
shodan search 'org:"Example Corp"' ; shodan search 'ssl.cert.subject.cn:example.com'
```

## Detection / Defender View

OSINT is mostly invisible to the target (you query third parties), but not entirely:

- **CT-log / brand monitoring** flags newly-issued certs and look-alike/dev subdomains — the org can watch its own CT stream.
- **Canary tokens / honey-docs:** planted fake credentials, honey-emails, and canary-token documents fire when an attacker *uses* leaked data or opens a seeded file — the main way passive recon becomes detectable.
- **GitHub secret scanning / push protection** and third-party leak monitoring alert the org when its secrets surface publicly.
- **Login anomalies:** a breach-credential login attempt shows as impossible-travel / new-ASN auth in the IdP — detectable even though the collection wasn't.
- **Direct probes are visible:** SMTP RCPT enumeration, excessive hunter.io-style verification, and any active DNS/HTTP touch leave logs on the target or its mail provider.

## Remediation

- **Shrink the public footprint:** retire stale dev/staging subdomains, scrub internal hostnames and usernames from document metadata before publishing, and avoid predictable email formats where feasible.
- **Secrets hygiene:** enable GitHub secret scanning + push protection, rotate any exposed key immediately, use short-lived/scoped tokens, and scan repos in CI (gitleaks/trufflehog) before merge.
- **Credential defence:** enforce phishing-resistant MFA, monitor for breached-credential reuse (HIBP/credential-monitoring feeds), and run proactive password resets on exposed accounts.
- **Monitoring:** subscribe to CT-log monitoring, brand/typosquat watch, and dark-web/breach alerting; deploy canary tokens so leak *usage* is detectable.
- **People:** train staff on oversharing (role/project detail on LinkedIn, geotagged photos) that fuels pretexting.

## Engagement Cheatsheet

```bash
# 1. scope & seeds
amass intel -org "Example Corp"              # ASNs (verify in scope)
# 2. domains (passive)
curl -s "https://crt.sh/?q=%25.example.com&output=json" | jq -r '.[].name_value' | sort -u
amass enum -passive -d example.com -o domains.txt
# 3. people & emails
theHarvester -d example.com -b all -f harvest            # JSONL/JSON/XML
# 4. leaks
trufflehog github --org=example-corp --only-verified
#    GitHub/Google dorks: filename:.env, ext:sql, "AWS_SECRET_ACCESS_KEY"
# 5. breach exposure
curl -s -H "hibp-api-key: $HIBP_KEY" "https://haveibeenpwned.com/api/v3/breachedaccount/user@example.com"
# 6. devices
shodan search "org:\"Example Corp\""
# 7. corroborate (>=2 sources) + log value/source/method/timestamp/in-scope
```

## Pitfalls & OPSEC

- **Scope creep via ASN/CDN:** cloud/CDN IPs and shared hosts are *not* your target — confirm ownership before touching.
- **Stale data:** passive DBs (DNS, Shodan) cache; a hit may be months old. Mark confidence and re-verify before active work.
- **Noisy "passive" steps:** SMTP RCPT enum, aggressive email-verify APIs, and metagoofil's download loop touch the target or its providers — know which steps leak and gate them.
- **PII/legal:** breach and personal data are regulated. Minimise collection, store encrypted, destroy per RoE, and never authenticate with found credentials unless separately authorized.
- **Attribution OPSEC:** account-based sources (LinkedIn, Shodan web, HIBP) tie queries to you — use sock-puppet accounts per `godmode-osint-methodology`, not personal ones.
- **False links:** reused infra can falsely connect unrelated orgs. Require ≥2 independent sources before attributing.

## Key References

- MITRE ATT&CK Reconnaissance — TA0043; T1589 (identity info), T1591 (org info), T1593/.003 (open websites / code repos), T1596/.001/.003 (open technical DBs / DNS / certs) — https://attack.mitre.org/tactics/TA0043/
- CWE-200 (exposure of sensitive information); CAPEC-169 (Footprinting; CAPEC-118 is a category, not an attack pattern)
- OWASP WSTG — Information Gathering (WSTG-INFO-01, -05) — https://owasp.org/www-project-web-security-testing-guide/
- theHarvester — https://github.com/laramies/theHarvester · recon-ng — https://github.com/lanmaster53/recon-ng · SpiderFoot — https://github.com/smicallef/spiderfoot
- OWASP Amass — https://github.com/owasp-amass/amass · OSINT Framework — https://osintframework.com/
- Trufflehog — https://github.com/trufflesecurity/trufflehog · Have I Been Pwned — https://haveibeenpwned.com/
