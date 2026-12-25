---
name: godmode-fast-checking
description: "Rapid triage and quick-win checklist for time-boxed authorized assessments: the fastest high-signal checks across web, API, network, Active Directory, and cloud to find low-hanging fruit early, decide where to go deep, and avoid burning the clock. Each check names the deep godmode skill to load when it hits. Load at the start of an engagement, during a short bug-bounty session, or any time you need a prioritized what-to-check-first pass rather than a full methodology."
version: "1.0.0"
last_verified: "2026-12-25"
category: utility
surface: "Cross-surface rapid triage"
severity: info
difficulty: intermediate
triggers:
  - "quick check"
  - "fast triage"
  - "where do I start"
  - "quick wins"
  - "low hanging fruit"
  - "time boxed assessment"
  - "first pass recon"
  - "what to check first"
tags:
  - triage
  - checklist
  - quick-wins
  - methodology
  - recon
owasp:
  - "WSTG-INFO"
tools:
  - nmap
  - nuclei
  - ffuf
  - burp-suite
  - netexec
prerequisites:
  - godmode-rules-of-engagement
related:
  - godmode-engagement-workflow
  - godmode-reporting
  - godmode-osint
authorization: required
sources:
  - title: "OWASP Web Security Testing Guide"
    url: "https://owasp.org/www-project-web-security-testing-guide/"
    kind: standard
  - title: "ProjectDiscovery — Nuclei documentation"
    url: "https://docs.projectdiscovery.io/tools/nuclei/overview"
    kind: tool
  - title: "PTES — Technical Guidelines"
    url: "http://www.pentest-standard.org/index.php/PTES_Technical_Guidelines"
    kind: standard
  - title: "NetExec (nxc) — documentation"
    url: "https://www.netexec.wiki/"
    kind: tool
  - title: "PayloadsAllTheThings — methodology & checklists"
    url: "https://github.com/swisskyrepo/PayloadsAllTheThings"
    kind: research
---

# Fast Checking — Rapid Triage & Quick-Win Router

Time is the scarce resource in any engagement. This skill is the first high-signal pass: the fastest checks that most often turn into findings, ordered so you bank easy wins and learn where to invest. It is deliberately shallow — every check points to the deep godmode skill to load when it hits. Think of it as the triage nurse, not the surgeon.

> **Authorization:** Even "quick" checks are active testing. Confirm scope, rate limits, and permitted techniques first — a fast scan can still cause load or trip out-of-scope assets. See `godmode-rules-of-engagement`.

## Quick Workflow

1. **Scope + enumerate** the attack surface (hosts, apps, APIs, identities) — you can't triage what you haven't found.
2. **Run the high-signal checks** for each surface present (below), low-noise first.
3. **Bank quick wins** (default creds, exposed secrets, known CVEs, misconfigs) and log them for the report.
4. **Decide depth:** where a check hits, load the deep skill and go deep; where it's clean, move on.
5. **Time-box** each surface so one rabbit hole doesn't eat the engagement.

---

## Surface Triage: fastest high-signal checks

### Recon / attack-surface (always first)

```bash
# subdomains, live hosts, ports, tech — breadth before depth
subfinder -d target.tld -all -silent | httpx -silent -title -tech-detect -sc
naabu -host target.tld -top-ports 1000 -silent         # fast port sweep
nuclei -l live.txt -tags exposure,misconfiguration,default-login,cve -severity critical,high
```

- Exposed `.git`/`.env`/backup files, dir listings, debug endpoints → instant findings.
- → deep: `godmode-osint`, `godmode-osint-methodology`, `godmode-asset-discovery`.

### Web application

```text
# 2-minute per-app pass (proxy through Burp):
[ ] auth: default/weak creds, user enumeration, password reset flow
[ ] access control: swap an ID in a request (IDOR) -> godmode-business-logic
[ ] injection probes: ' and sleep in one param each -> godmode-sqli
[ ] reflected input w/o encoding in response -> godmode-xss
[ ] SSRF-able URL/webhook/import field -> godmode-ssrf
[ ] template-ish input ({{7*7}}) -> (godmode-ssti)
[ ] file upload / XML parser / import -> (godmode-xxe) / godmode-deserialization
[ ] state-changing action without anti-CSRF token -> godmode-csrf
[ ] security headers, cookie flags, CORS * with credentials
```

- Highest-yield quick wins: **IDOR / broken access control** (swap IDs, change roles), **exposed secrets**, **default creds**. These pay out fastest in bug bounty.
- → deep: the web skills named inline above.

### API

```text
[ ] unauthenticated endpoints that should be auth'd (BOLA/BFLA) -> godmode-api-security
[ ] JWT: alg=none, weak secret, no sig check -> godmode-jwt
[ ] OAuth: redirect_uri laxity, state missing, implicit flow -> godmode-oauth
[ ] mass assignment (send extra fields: isAdmin, role)
[ ] rate-limit absence on sensitive actions -> godmode-race-condition
[ ] verbose errors / stack traces / swagger exposed
```

### Network / infrastructure

```bash
nmap -sV -sC --top-ports 1000 <range>        # services + default scripts
# quick wins: SMB signing off, anonymous FTP/NFS, exposed DBs, old TLS,
# UPnP/SNMP public, printers/IPMI, outdated service versions w/ known CVEs
nuclei -l hosts.txt -tags network,default-login,cve -severity critical,high
```

- → deep: `godmode-network-attacks`.

### Active Directory (internal, credentialed or not)

```bash
# with a foothold/creds (authorized internal):
nxc smb <subnet> --gen-relay-list targets.txt   # SMB signing not required = relay candidates
nxc smb <subnet> -u user -p pass --shares        # readable shares, GPP creds
# unauth classics:
# - LLMNR/NBT-NS poisoning candidates, AS-REP roastable users, Kerberoastable SPNs,
#   null/anon LDAP, MS14-068/zerologon-era patch state, printnightmare exposure
```

- Fastest AD wins: **LLMNR/NBT-NS + SMB-relay**, **AS-REP roasting**, **Kerberoasting**, **GPP cpassword in SYSVOL**, **default/weak domain creds**.
- → deep: `godmode-network-attacks` (and dedicated AD skills as they land).

### Cloud

```text
[ ] public object storage (S3/Blob/GCS) buckets + listable/writable
[ ] exposed metadata service reachable via SSRF (169.254.169.254) -> godmode-ssrf
[ ] over-permissive IAM / wildcard policies / leaked keys in repos/CI
[ ] public snapshots/AMIs, unauthenticated serverless endpoints
[ ] default security groups 0.0.0.0/0 on sensitive ports
```

---

## Quick-Win Hit List (highest payout, check these everywhere)

| Check | Why it pays | Deep skill |
|---|---|---|
| **Default / weak credentials** | Instant access; ubiquitous on admin panels, DBs, devices | — |
| **Exposed secrets** (.env, .git, keys in JS/CI) | Direct creds/keys, no exploitation needed | `godmode-osint` |
| **IDOR / broken object-level auth** | Swap an ID → other users' data; top bug-bounty earner | `godmode-business-logic`, `godmode-api-security` |
| **Known-CVE on exposed service** | Patch lag = reliable RCE/entry | `godmode-network-attacks` |
| **SSRF to cloud metadata** | SSRF → IAM creds → cloud takeover | `godmode-ssrf` |
| **SMB relay / LLMNR poisoning** | Fast internal foothold → creds | `godmode-network-attacks` |
| **JWT alg=none / weak secret** | Forge tokens → auth bypass | `godmode-jwt` |
| **Subdomain takeover** | Dangling DNS → claim the host | `godmode-osint`, `godmode-asset-discovery` |

---

## Current Standards & Tooling Updates

Triage tooling and the "check-first" list shift with the threat landscape; refresh on each verify.

| Date | Change / tooling | Impact on triage | Source |
|---|---|---|---|
| ongoing | **Nuclei templates** updated continuously with new CVE/exposure checks | Keep templates current; run `-severity critical,high` first | ProjectDiscovery |
| ongoing | **NetExec (nxc)** is the maintained CrackMapExec successor | Use `nxc` for fast AD/SMB triage | NetExec |
| ongoing | **SSRF→cloud-metadata** remains a top chain | Always test URL/webhook fields against 169.254.169.254 | OWASP/PTES |
| ongoing | **Secrets-in-CI/repos** a rising quick win | Check public repos, JS bundles, CI logs early | PayloadsAllTheThings |

Confirm any CVE and its applicable versions against the vendor advisory before relying on a template hit — scanners produce false positives.

---

## Engagement Cheatsheet

```bash
# 10-minute first pass, then route to depth:
subfinder -d target.tld -all -silent | httpx -silent -sc -title -tech-detect | tee live.txt
naabu -list live.txt -top-ports 1000 -silent | tee ports.txt
nuclei -l live.txt -tags exposure,default-login,cve -severity critical,high
# web: Burp proxy on, hit each app with the per-app checklist above
# internal: nxc smb <subnet> --gen-relay-list + roasting checks
# -> every hit: log it, then load the named deep skill and go deep
```

## Pitfalls & OPSEC

- **Breadth is a decision aid, not a finding.** A scanner hit is a lead; confirm manually before reporting (false positives abound).
- **Rate and noise:** fast scans are loud — respect scope rate limits; `nuclei`/`naabu` can hammer fragile targets.
- **Don't rabbit-hole early.** Time-box each surface; bank quick wins first, then invest depth where signal is strongest.
- **Credentialed ≠ authorized for everything** — AD relay/roasting still needs to be in scope.
- **Log everything with timestamps** so quick-win findings flow straight into `godmode-reporting`.

## Key References

- OWASP Web Security Testing Guide — https://owasp.org/www-project-web-security-testing-guide/
- ProjectDiscovery Nuclei — https://docs.projectdiscovery.io/tools/nuclei/overview
- PTES Technical Guidelines — http://www.pentest-standard.org/index.php/PTES_Technical_Guidelines
- NetExec (nxc) — https://www.netexec.wiki/
- PayloadsAllTheThings — https://github.com/swisskyrepo/PayloadsAllTheThings
