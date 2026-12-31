---
name: godmode-subdomain-takeover
description: "Subdomain takeover for authorized bug bounty and pentest: find DNS records that still point at deprovisioned third-party resources and prove control without harming users. Covers dangling CNAMEs to cloud and SaaS hosts (S3, Azure, GitHub Pages, Heroku, Netlify, Vercel, Shopify and others), per-service status and fingerprints from can-i-take-over-xyz, NXDOMAIN-style CNAME targets, NS delegation takeover (lame delegations, Sitting Ducks), dangling MX risk, wildcard records, safe proof with a benign file at an unguessable path and prompt release, and tooling (subfinder, dnsx, subzy, Nuclei takeover templates). Load when enumerated subdomains show CNAME, NS or MX records to external providers, or a scanner flags a takeover. Do not use for broad attack-surface mapping (godmode-asset-discovery) or domain registration abuse outside scope."
version: "1.0.0"
last_verified: "2026-12-31"
category: recon
surface: "External DNS / third-party hosted subdomains"
severity: high
difficulty: beginner
triggers:
  - "subdomain takeover"
  - "dangling cname"
  - "dangling dns"
  - "ns takeover"
  - "can-i-take-over-xyz"
  - "subzy"
  - "nuclei takeover"
  - "s3 bucket takeover"
tags:
  - recon
  - dns
  - subdomain-takeover
  - cloud
  - bug-bounty
mitre:
  - T1584.001
owasp:
  - "A05:2021"
  - "A02:2025"
  - "WSTG-CONF-10"
tools:
  - subfinder
  - dnsx
  - subzy
  - nuclei
  - dig
prerequisites:
  - godmode-rules-of-engagement
  - godmode-asset-discovery
related:
  - godmode-asset-discovery
  - godmode-osint
  - godmode-aws
  - godmode-azure-entra
  - godmode-gcp
  - godmode-cors
  - godmode-session-attacks
authorization: required
sources:
  - title: "EdOverflow — can-i-take-over-xyz (service status and fingerprints)"
    url: "https://github.com/EdOverflow/can-i-take-over-xyz"
    date: "2026-12"
    kind: research
  - title: "OWASP WSTG — Test for Subdomain Takeover (WSTG-CONF-10 in v4.2)"
    url: "https://owasp.org/www-project-web-security-testing-guide/stable/4-Web_Application_Security_Testing/02-Configuration_and_Deployment_Management_Testing/10-Test_for_Subdomain_Takeover"
    kind: standard
  - title: "OWASP Cheat Sheet — Subdomain Takeover Prevention"
    url: "https://cheatsheetseries.owasp.org/cheatsheets/Subdomain_Takeover_Prevention_Cheat_Sheet.html"
    kind: standard
  - title: "Unit 42 (Daiping Liu, Ruian Duan) — Dangling Domains: Security Threats, Detection and Prevalence"
    url: "https://unit42.paloaltonetworks.com/dangling-domains/"
    date: "2021-09-16"
    kind: research
  - title: "Eclypsium / Infoblox — Ducks Now Sitting (DNS) — Sitting Ducks attack"
    url: "https://eclypsium.com/blog/ducks-now-sitting-dns-internet-infrastructure-insecurity/"
    date: "2024-07-31"
    kind: research
  - title: "HackerOne — A Guide To Subdomain Takeovers 2.0"
    url: "https://www.hackerone.com/blog/guide-subdomain-takeovers-20"
    kind: blog
  - title: "PentestPad — subzy"
    url: "https://github.com/PentestPad/subzy"
    kind: tool
  - title: "ProjectDiscovery — dnsx"
    url: "https://github.com/projectdiscovery/dnsx"
    kind: tool
  - title: "ProjectDiscovery — nuclei-templates (http/takeovers and dns takeover templates)"
    url: "https://github.com/projectdiscovery/nuclei-templates/tree/main/http/takeovers"
    kind: tool
  - title: "Bugcrowd Vulnerability Rating Taxonomy (release 2026-07-08)"
    url: "https://github.com/bugcrowd/vulnerability-rating-taxonomy"
    date: "2026-07-08"
    kind: standard
  - title: "MITRE ATT&CK — T1584.001 Compromise Infrastructure: Domains"
    url: "https://attack.mitre.org/techniques/T1584/001/"
    kind: standard
---

# Subdomain Takeover — Dangling DNS to Proof

A subdomain takeover happens when `shop.example.com` still points (by CNAME, NS or MX) to a third-party resource the organization has released, and that provider lets anyone claim the name. The claimant then serves content on a trusted origin: phishing on the real domain, cookie theft for cookies scoped to `.example.com`, CORS or CSP allow-list abuse, OAuth redirect URI abuse, and mail interception for MX. Bugcrowd's VRT (2026-07-08) rates Subdomain Takeover P3 by default; impact arguments raise or lower it.

> **Authorization:** Claiming a resource on a provider is an action on infrastructure the program owns the name for. Check the program policy first: some accept dangling-record evidence without a claim, some require a claim, some forbid it. If you claim, serve only a harmless file on an unguessable path, never the index page, keep it up only as long as triage needs, then release it and tell the program. See `godmode-rules-of-engagement`.

## Quick Workflow

1. **Enumerate** subdomains (`godmode-asset-discovery`), including historical and CT-log names.
2. **Resolve with record chains**: CNAME, NS, MX, and response codes (NXDOMAIN, SERVFAIL, REFUSED).
3. **Match providers** against can-i-take-over-xyz and check the per-service **status** (Vulnerable, Edge case, Not vulnerable).
4. **Fingerprint** the HTTP response or DNS state for that service.
5. **Verify claimability by hand** with the provider's own rules (region, naming, account limits, domain verification).
6. **Prove** with a benign marker (if policy allows), screenshot, release.
7. **Report** with the concrete impact on this target (cookie scope, CORS/CSP/OAuth trust, mail).

---

## Reconnaissance & Surface Mapping

```bash
# subdomains (passive), then keep CNAME chains and response codes
subfinder -d example.com -all -silent -o subs.txt
dnsx -l subs.txt -cname -resp -silent -o cnames.txt           # host [CNAME] [target]
dnsx -l subs.txt -rcode nxdomain -silent -o nxdomain.txt   # names that resolve to NXDOMAIN; cross-check with cnames.txt
dnsx -l subs.txt -ns -resp -silent -o ns.txt                  # delegated subzones
dnsx -l subs.txt -rcode servfail,refused -silent -o lame.txt  # candidate lame delegations
dnsx -l subs.txt -mx -resp -silent -o mx.txt
```

`dnsx -rc/-rcode` filters by DNS status code (`noerror,servfail,refused`, ...). Include old names from certificate transparency and archives: a record is often left behind for a host nobody uses any more.

---

## Detection & Triage

### Fingerprint scanners (run more than one)

```bash
subzy run --targets subs.txt --hide_fails --https --concurrency 20
nuclei -l subs.txt -tags takeover -o takeover_hits.txt      # http/takeovers/* plus dns takeover templates
```

subzy matches response fingerprints from can-i-take-over-xyz. Nuclei's `takeover` tag covers HTTP fingerprint templates (for example `github-takeover`, `aws-bucket-takeover`) and DNS templates (`azure-takeover-detection`, `elasticbeanstalk-takeover`, `detect-dangling-cname`, `servfail-refused-hosts`). Treat every hit as a lead, not a finding.

### Manual verification

```bash
dig +short CNAME shop.example.com           # where does it point?
dig shop-target.provider.example            # does the target exist? NXDOMAIN?
curl -sk -H 'Host: shop.example.com' https://shop.example.com/ | head -40   # provider error page?
dig NS dev.example.com ; dig @<delegated-ns> dev.example.com SOA           # lame delegation: SERVFAIL/REFUSED
```

Decision tree:

- CNAME → provider hostname that returns **NXDOMAIN** (Azure `*.azurewebsites.net`, `*.cloudapp.net`, Elastic Beanstalk) → the name itself may be registrable on that provider: high-probability takeover, check naming/region rules.
- CNAME → provider with a **"no such site" page** (S3 `The specified bucket does not exist`, GitHub Pages, Heroku `No such app`) → check the service status and whether the provider now requires domain verification.
- Status **Not vulnerable** (Fastly, Zendesk, Google Cloud Storage, Squarespace, Firebase, Kinsta, Fly.io, Unbounce at the time of writing) → stop unless you have new evidence; reporting these wastes triage time.
- NS delegated to a DNS host that answers SERVFAIL/REFUSED for the zone → possible NS takeover (see below).
- MX → deprovisioned mail service → report risk; do not try to receive mail.

---

## Exploitation

### Service status snapshot (can-i-take-over-xyz, checked 2026-12)

| Service | Status | Fingerprint |
|---|---|---|
| AWS S3 | Vulnerable | `The specified bucket does not exist` |
| Microsoft Azure (cloudapp.net, azurewebsites.net, blob.core.windows.net, ...) | Vulnerable | `NXDOMAIN` on the CNAME target |
| AWS Elastic Beanstalk | Vulnerable | `NXDOMAIN` |
| Bitbucket | Vulnerable | `Repository not found` |
| Ghost | Vulnerable | `Site unavailable\.&#124;Failed to resolve DNS path for this host` |
| Pantheon | Vulnerable | `404 error unknown site!` |
| Surge.sh | Vulnerable | `project not found` |
| Readme.io | Vulnerable | `The creators of this project are still working on making everything perfect!` |
| Help Scout | Vulnerable | `No settings were found for this company:` |
| WordPress.com | Vulnerable | `Do you want to register .*.wordpress.com?` |
| Digital Ocean | Vulnerable | `Domain uses DO name servers with no records in DO.` |
| ngrok | Vulnerable | `Tunnel .*.ngrok.io not found` |
| Strikingly | Vulnerable | `PAGE NOT FOUND.` |
| GitHub Pages | Edge case | `There isn't a GitHub Pages site here.` |
| Heroku | Edge case | `No such app` |
| Netlify | Edge case | `Not Found - Request ID:` |
| Vercel | Edge case | `DEPLOYMENT_NOT_FOUND.` |
| Shopify | Edge case | `Sorry, this shop is currently unavailable.` |
| Webflow, Tumblr, Wix | Edge case | provider "not connected / doesn't exist" pages |
| Fastly, Zendesk, Google Cloud Storage, Firebase, Squarespace, Kinsta, Fly.io, Unbounce | Not vulnerable | — |

Statuses change as providers add domain verification; re-check the live table (and its open issues) before every report. More services and notes: [arsenal](arsenal.md).

### CNAME takeover, generic flow

1. Note the exact target name (`assets-prod.s3.amazonaws.com`, `oldapp.azurewebsites.net`, `org.github.io`).
2. Confirm the provider allows you to create that name (bucket names are global; Azure app names are global per service; GitHub Pages needs the custom domain set on a repo you own and no domain verification by the victim org).
3. Create the resource in your own account with the matching name/region and attach the custom domain if the provider requires it.
4. Publish the proof file (below), fetch it via the victim subdomain, screenshot with headers and timestamp.
5. Delete the resource or remove the custom domain; tell the program it is released.

### NS takeover and lame delegations

If `dev.example.com` has `NS` records pointing to a DNS provider where the zone no longer exists, and that provider lets any account create a zone for any name, the claimant answers all DNS for `dev.example.com` and everything below it (Unit 42 counted 1,974 dangling NS records in its 2021 study). The Sitting Ducks research (Eclypsium and Infoblox, 2024-07-31) describes the same condition for whole domains: delegation to a provider other than the registrar, a lame delegation, and no ownership verification at the provider; it reported more than 30,000 hijacked domains since 2019. Many large providers now assign random name-server sets per zone, which defeats simple claims. NS takeover gives full control of a zone (including certificate issuance via DNS validation): agree the proof with the program before creating any zone.

### MX and mail

A dangling MX to a released mail service lets the claimant receive mail for that name (password resets, verification codes). Unit 42 found none in 2021 but describes the risk. Report with DNS evidence and the provider's claim rules; do not receive or read mail for the target.

### Wildcard records

`*.example.com CNAME something.provider.example` that dangles makes every unused name takeoverable. Unit 42 recommends removing dangling wildcards or defensively claiming the target. Test one random label to confirm the wildcard, then treat it as a single finding.

---

## Current Techniques & Recent CVEs

| Date | Technique / change | Applies to | Notes / Source |
|---|---|---|---|
| 2026-12 | Service statuses (Vulnerable / Edge case / Not vulnerable) and fingerprints | dozens of providers | can-i-take-over-xyz (re-check per report) |
| 2026-07 | VRT: Misconfigured DNS > Subdomain Takeover = P3 | Bugcrowd programs | VRT release 2026-07-08 |
| 2024-07 | Sitting Ducks: lame delegation + no ownership verification at DNS host | Whole domains and subzones | Eclypsium / Infoblox 2024-07-31 |
| ongoing | Nuclei `takeover` tag spans HTTP fingerprints and DNS (NXDOMAIN/SERVFAIL) templates | Any host list | nuclei-templates |
| 2021-09 | Dangling CNAME (99.4% of cases), NS and MX classes measured | Internet-wide | Unit 42 2021-09-16 |

---

## WAF / Filter / Defense Bypass

Not a filter-bypass class. The defensive controls you meet are provider-side: domain ownership verification (TXT records), random name-server assignment, global-namespace reservation after deletion, and region-locked names. When a provider adds verification, the service moves to "Not vulnerable"; do not try to get around a provider's verification, and report only what the provider's normal sign-up flow allows.

---

## Proving Impact (Safe PoC)

- **Default:** a static text file at an unguessable path, for example `/.well-known/takeover-poc-7f3a9c2e1b.txt`, containing your platform handle, the report or program name and a timestamp. can-i-take-over-xyz recommends a hidden path and an HTML comment rather than the index page.
- Do **not** serve scripts, forms, redirects, login pages or anything that sets cookies, and do not put content on `/`.
- Show `curl -si https://sub.example.com/.well-known/takeover-poc-....txt` output and the DNS chain (`dig CNAME`).
- Impact notes for the report (no live exploitation needed): cookies scoped to `.example.com` the subdomain would receive, CORS origins or CSP sources that trust `*.example.com`, OAuth redirect URIs on the subdomain, SPF includes.
- **Release** the resource as soon as triage confirms, and keep the claim private (do not advertise it).
- If policy forbids claims, report the dangling record with the provider fingerprint and the provider's claim rules as evidence.

---

## Detection / Defender View

- **DNS inventory diffing:** periodically resolve every record in your zones (`dnsx -cname -resp`, `-rcode nxdomain,servfail,refused`) and alert on CNAME targets that return NXDOMAIN or provider "not found" pages, NS delegations that answer SERVFAIL/REFUSED, and MX targets that no longer accept mail for the domain.
- **Cloud logs:** AWS CloudTrail `DeleteBucket`, Azure Activity Log deletes of App Service/Cloud Service resources, Heroku/GitHub Pages app removals, cross-checked against DNS records that still reference them.
- **Certificate Transparency:** new certificates for your subdomains issued to a CA/account you do not use (any CT monitoring service, or periodic crt.sh queries) are a strong signal a third party controls the name.
- **Web monitoring:** content hash changes or unknown `Server` headers on long-quiet subdomains; external scanning services and EASM tools that flag provider error pages.
- **Hunt:** recently created resources at providers matching your historical names (some providers expose this to account owners only; ask them).

## Remediation

- **Remove the DNS record first** when deprovisioning a resource; create DNS only after the resource exists and is attached (OWASP Subdomain Takeover Prevention Cheat Sheet).
- **Use provider domain verification** (TXT records, Azure `asuid` records, GitHub verified domains) so an unverified account cannot attach your names.
- **Inventory and monitor** all zones, including delegated subzones and wildcard records; run the dangling checks above on a schedule.
- **Fix delegations**: remove NS records for subzones that no longer exist, and prefer DNS hosting where the provider assigns unique name servers and verifies ownership (Sitting Ducks guidance).
- **Limit blast radius**: avoid parent-domain cookie scope, avoid `*.example.com` in CORS/CSP/OAuth allow-lists, and keep SPF includes current.
- **After an incident**: reclaim or delete the resource, revoke certificates issued for the name, rotate any cookies or tokens that could have been exposed.

## Engagement Cheatsheet

```bash
subfinder -d example.com -all -silent -o subs.txt
dnsx -l subs.txt -cname -resp -silent -o cnames.txt
dnsx -l subs.txt -rcode nxdomain -silent -o nxdomain.txt   # then grep these names in cnames.txt
dnsx -l subs.txt -ns -resp -silent -o ns.txt ; dnsx -l subs.txt -rcode servfail,refused -silent -o lame.txt
subzy run --targets subs.txt --hide_fails --https
nuclei -l subs.txt -tags takeover -o takeover_hits.txt
# verify each lead: dig CNAME / provider page / can-i-take-over-xyz status
# policy allows a claim? -> benign file at unguessable path -> screenshot -> release
```

## Pitfalls & OPSEC

- **Edge-case and not-vulnerable services** produce the most false positives; the fingerprint alone does not prove claimability.
- **Azure and cloud fingerprints drift**; an NXDOMAIN target may still be reserved by the provider after deletion, so confirm the name is actually available.
- **Wildcard DNS at the parent** can make a dead name look alive; confirm with a random label.
- **Claimed resources cost money and leave artifacts** in your account; delete them and keep evidence offline.
- **Never** park content on the root path, collect visitor data, or keep a claimed resource after triage; it turns a finding into an incident.
- **Out-of-scope domains** stay out of scope even when takeoverable; report to the owner through a proper channel only if the program allows.

## Key References

- ATT&CK T1584.001; OWASP A05:2021 / A02:2025; WSTG-CONF-10 (v4.2 stable; numbered WSTG-CONF-08 in the current development checklist); Bugcrowd VRT Misconfigured DNS > Subdomain Takeover (P3).
- can-i-take-over-xyz — https://github.com/EdOverflow/can-i-take-over-xyz
- OWASP WSTG — Test for Subdomain Takeover — https://owasp.org/www-project-web-security-testing-guide/stable/4-Web_Application_Security_Testing/02-Configuration_and_Deployment_Management_Testing/10-Test_for_Subdomain_Takeover ; Prevention Cheat Sheet — https://cheatsheetseries.owasp.org/cheatsheets/Subdomain_Takeover_Prevention_Cheat_Sheet.html
- Unit 42 — Dangling Domains (2021-09-16) — https://unit42.paloaltonetworks.com/dangling-domains/
- Eclypsium / Infoblox — Sitting Ducks (2024-07-31) — https://eclypsium.com/blog/ducks-now-sitting-dns-internet-infrastructure-insecurity/
- HackerOne — A Guide To Subdomain Takeovers 2.0 — https://www.hackerone.com/blog/guide-subdomain-takeovers-20
- Tools — subzy https://github.com/PentestPad/subzy ; dnsx https://github.com/projectdiscovery/dnsx ; nuclei-templates https://github.com/projectdiscovery/nuclei-templates/tree/main/http/takeovers
- Bugcrowd VRT — https://github.com/bugcrowd/vulnerability-rating-taxonomy ; MITRE ATT&CK T1584.001 — https://attack.mitre.org/techniques/T1584/001/
