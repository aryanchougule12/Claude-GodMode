---
name: godmode-fast-checking
description: "Rapid triage and quick-win checklist for time-boxed authorized assessments: the fastest high-signal checks across web, API, network, Active Directory, and cloud to find low-hanging fruit early, decide where to go deep, and avoid burning the clock. Each check names the deep godmode skill to load when it hits, including 2025-2026 first-pass checks (Next.js CVE-2025-29927 and React2Shell CVE-2025-55182 version checks, Nginx $uri CRLF desync probe, DOM Invader v3 parameter scan, exposed .git and source maps, Host header reset poisoning). Load at the start of an engagement, during a short bug-bounty session, or any time you need a what-to-check-first pass. Do not use for deep exploitation of a confirmed bug (load the named skill) or for scope decisions (use godmode-bb-program-intake)."
version: "1.1.0"
last_verified: "2026-12-31"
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
  - godmode-asset-discovery
  - godmode-nextjs-rsc
  - godmode-request-smuggling
  - godmode-dom-vulns
  - godmode-info-disclosure
  - godmode-host-header
  - godmode-bb-program-intake
authorization: required
sources:
  - title: "OWASP Web Security Testing Guide"
    url: "https://owasp.org/www-project-web-security-testing-guide/"
    kind: standard
  - title: "ProjectDiscovery — Nuclei documentation"
    url: "https://docs.projectdiscovery.io/tools/nuclei/overview"
    kind: tool
  - title: "ProjectDiscovery httpx README (flags)"
    url: "https://github.com/projectdiscovery/httpx"
    kind: tool
  - title: "ProjectDiscovery naabu README (flags)"
    url: "https://github.com/projectdiscovery/naabu"
    kind: tool
  - title: "ProjectDiscovery nuclei README (flags)"
    url: "https://github.com/projectdiscovery/nuclei"
    kind: tool
  - title: "React: Critical Security Vulnerability in React Server Components (CVE-2025-55182)"
    url: "https://react.dev/blog/2025/12/03/critical-security-vulnerability-in-react-server-components"
    date: "2025-12-03"
    kind: advisory
  - title: "CVE-2025-55182 record (React Server Components pre-auth RCE)"
    url: "https://www.cve.org/CVERecord?id=CVE-2025-55182"
    date: "2025-12-03"
    kind: cve
  - title: "CVE-2025-29927 record (Next.js middleware authorization bypass)"
    url: "https://www.cve.org/CVERecord?id=CVE-2025-29927"
    date: "2025-03-21"
    kind: cve
  - title: "Next.js and the corrupt middleware (Rachid Allam and Yasser Allam)"
    url: "https://zhero-web-sec.github.io/research-and-things/nextjs-and-the-corrupt-middleware"
    date: "2025-03-18"
    kind: research
  - title: "PortSwigger Research: CRLF-powered desync attacks (Tom Stacey, Tobia Righi)"
    url: "https://portswigger.net/research/crlf-powered-desync-attacks"
    date: "2026-08-05"
    kind: research
  - title: "PortSwigger Research: DOM Invader v3 (Gareth Heyes)"
    url: "https://portswigger.net/research/dom-invader-v3"
    date: "2026-12-11"
    kind: research
  - title: "PortSwigger Web Security Academy: Password reset poisoning"
    url: "https://portswigger.net/web-security/host-header/exploiting/password-reset-poisoning"
    kind: docs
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

Time is the scarce resource in any engagement. This skill is the first high-signal pass: the fastest checks that most often turn into findings, ordered so you bank easy wins and learn where to invest. It is deliberately shallow: every check points to the deep godmode skill to load when it hits. Think of it as the triage nurse, not the surgeon.

> **Authorization:** Even "quick" checks are active testing. Confirm scope, rate limits, and permitted techniques first; a fast scan can still cause load or trip out-of-scope assets. See `godmode-rules-of-engagement` and, for bug bounty, `godmode-bb-program-intake`.

## Quick Workflow

1. **Scope + enumerate** the attack surface (hosts, apps, APIs, identities); you can't triage what you haven't found.
2. **Run the high-signal checks** for each surface present (below), low-noise first, at the program's rate limit.
3. **Bank quick wins** (default creds, exposed secrets, known CVEs, misconfigs) and log them for the report.
4. **Decide depth:** where a check hits, load the deep skill and go deep; where it's clean, move on.
5. **Time-box** each surface so one rabbit hole doesn't eat the engagement.

---

## Surface Triage: fastest high-signal checks

### Recon / attack-surface (always first)

```bash
# breadth before depth; keep machine-readable and human-readable output separate
subfinder -d target.tld -all -silent -o subs.txt
httpx -l subs.txt -silent -rl 50 -o live.txt                        # plain URLs only: safe input for nuclei
httpx -l subs.txt -silent -rl 50 -sc -title -td -o live-notes.txt   # status/title/tech for reading, never piped on
naabu -l subs.txt -top-ports 1000 -silent -o ports.txt              # naabu takes hosts, not URLs
nuclei -l live.txt -tags exposure,misconfig,default-login,cve -s critical,high -rl 50 -o nuclei.txt
```

- `httpx -sc -title -td` appends `[200] [title] [tech]` to each line; feeding that file to naabu or nuclei breaks target parsing, so only `live.txt` (no decorations) goes downstream. Flags per the httpx, naabu and nuclei READMEs (`-l`, `-silent`, `-sc`, `-title`, `-td`, `-rl`, `-top-ports`, `-tags`, `-s`, `-o`). The nuclei-templates tag is `misconfig`, not `misconfiguration`.
- Exposed `.git`/`.env`/backup files, directory listings, debug endpoints → `godmode-info-disclosure`.
- Dangling CNAMEs → `godmode-subdomain-takeover`.
- → deep: `godmode-asset-discovery`, `godmode-osint`, `godmode-osint-methodology`.

### Web application

```text
# 2-minute per-app pass (proxy through Burp):
[ ] auth: default/weak creds, user enumeration, password reset flow -> godmode-auth-bypass, godmode-account-takeover
[ ] access control: swap an object ID between two own accounts (IDOR) -> godmode-idor
[ ] function-level / role checks (call admin routes as a user) -> godmode-access-control
[ ] injection probes: ' and a time delay in one param each -> godmode-sqli
[ ] reflected input w/o encoding in response -> godmode-xss
[ ] SSRF-able URL/webhook/import field -> godmode-ssrf
[ ] template-ish input ({{7*7}}, ${7*7}) -> godmode-ssti
[ ] XML parser / import -> godmode-xxe ; serialized blobs -> godmode-deserialization ; upload -> godmode-file-upload
[ ] state-changing action without anti-CSRF token -> godmode-csrf
[ ] CORS with credentials, framing of sensitive actions -> godmode-cors, godmode-clickjacking
[ ] security headers, cookie flags (note only; usually non-qualifying in bug bounty)
```

- Highest-yield quick wins: **IDOR / broken access control** (two accounts, swap IDs and roles), **exposed secrets**, **default creds**. These pay out fastest in bug bounty.

### 2025-2026 first-pass checks (web)

```text
[ ] Next.js middleware bypass, CVE-2025-29927 (Next.js >= 11.1.4 and < 12.3.5 / 13.5.9 / 14.2.25 / 15.2.3)
    baseline: request a middleware-protected path, note the redirect (often 307 to /login)
    probe:    same request + "x-middleware-subrequest: middleware:middleware:middleware:middleware:middleware"
              (src/ layout: "src/middleware" x5; Next.js <= 12.1: "pages/_middleware")
    hit:      protected content returns instead of the redirect                     -> godmode-nextjs-rsc
[ ] React2Shell, CVE-2025-55182 (pre-auth RCE in React Server Components)
    fingerprint: App Router / RSC (request with "RSC: 1" returns Content-Type text/x-component)
    version:     react-server-dom-webpack/-parcel/-turbopack 19.0.0, 19.1.0, 19.1.1, 19.2.0 are affected
                 (fixed 19.0.1, 19.1.2, 19.2.1); Next.js fixed lines per the react.dev advisory
    note:        nuclei's CVE-2025-55182 template runs a command (echo of a product) = exploitation;
                 use only with explicit program permission. Safe check lives in godmode-nextjs-rsc.
[ ] Nginx $uri CRLF -> desync (PortSwigger, Aug 2026): config passing $uri into proxy_pass decodes %0d%0a
    probe: GET /%20HTTP/1.1%0d%0aContent-Length:%20X%0d%0aX:%20x HTTP/1.1
    hit:   400 Bad Request from the upstream (compare with a clean path); 417 / 501 variants confirm
                                                                                       -> godmode-request-smuggling
[ ] DOM Invader v3 (Burp 2026.12.2): Attacks > "Scan URL parameters" sets each query, hash and
    URLSearchParams parameter to a canary in hidden frames (default 5 req/s)          -> godmode-dom-vulns
[ ] Exposed source: /.git/HEAD and /.git/config, *.js.map next to bundles, .env, backups
                                                                                       -> godmode-info-disclosure
[ ] Host header reset poisoning: request a reset for your own account with Host (and override
    headers) set to your domain; check the link in your inbox                         -> godmode-host-header
```

### API

```text
[ ] unauthenticated endpoints that should be auth'd, BOLA/BFLA -> godmode-api-security, godmode-idor
[ ] JWT: alg=none, weak secret, no sig check -> godmode-jwt
[ ] OAuth: redirect_uri laxity, state missing, implicit flow -> godmode-oauth
[ ] mass assignment (send extra fields: isAdmin, role) -> godmode-api-security
[ ] rate-limit absence on sensitive actions (OTP, login, reset) -> godmode-api-abuse ; limit races -> godmode-race-condition
[ ] GraphQL introspection / batching -> godmode-graphql
[ ] verbose errors / stack traces / swagger exposed -> godmode-info-disclosure
```

### Network / infrastructure

```bash
nmap -sV -sC --top-ports 1000 -iL hosts.txt -oA nmap-top1k      # services + default scripts
# quick wins: SMB signing off, anonymous FTP/NFS, exposed DBs, old TLS (godmode-tls-attacks),
# UPnP/SNMP public, printers/IPMI, outdated service versions with known CVEs
nuclei -l hosts.txt -tags network,default-login,cve -s critical,high -rl 50
```

- → deep: `godmode-network-attacks`, `godmode-ipv6-attacks`.

### Active Directory (internal, credentialed or not)

```bash
# with a foothold/creds (authorized internal):
nxc smb <subnet> --gen-relay-list targets.txt   # SMB signing not required = relay candidates
nxc smb <subnet> -u user -p pass --shares        # readable shares, GPP creds
# unauth classics:
# - LLMNR/NBT-NS poisoning candidates, AS-REP roastable users, Kerberoastable SPNs,
#   null/anon LDAP, MS14-068/zerologon-era patch state, printnightmare exposure
```

- Fastest AD wins and their skills: **LLMNR/NBT-NS poisoning + SMB relay** → `godmode-relay-poisoning`; **AS-REP roasting** → `godmode-asreproasting`; **Kerberoasting** → `godmode-kerberoasting`; **GPP cpassword in SYSVOL** and domain mapping → `godmode-ad-recon`; **ADCS templates** → `godmode-adcs-abuse`; sweeps and spraying → `godmode-netexec`.

### Cloud

```text
[ ] public object storage (S3/Blob/GCS) buckets + listable/writable -> godmode-aws / godmode-azure-entra / godmode-gcp
[ ] metadata service reachable via SSRF (169.254.169.254) -> godmode-ssrf
[ ] over-permissive IAM / wildcard policies -> godmode-cloud-privesc ; leaked keys in repos/CI -> godmode-cicd-secrets
[ ] public snapshots/AMIs, unauthenticated serverless endpoints
[ ] default security groups 0.0.0.0/0 on sensitive ports
```

---

## Quick-Win Hit List (highest payout, check these everywhere)

| Check | Why it pays | Deep skill |
|---|---|---|
| **Default / weak credentials** | Instant access; ubiquitous on admin panels, DBs, devices | `godmode-auth-bypass` |
| **Exposed secrets** (.env, .git, source maps, keys in JS/CI) | Direct creds/keys, no exploitation needed | `godmode-info-disclosure`, `godmode-cicd-secrets` |
| **IDOR / broken object-level auth** | Swap an ID → other users' data; top bug-bounty earner | `godmode-idor`, `godmode-api-security` |
| **Framework CVE by version** (Next.js middleware, React2Shell) | One header or one request; critical by default | `godmode-nextjs-rsc` |
| **Known-CVE on exposed service** | Patch lag = reliable entry | `godmode-network-attacks` |
| **SSRF to cloud metadata** | SSRF → IAM creds → cloud takeover | `godmode-ssrf` |
| **SMB relay / LLMNR poisoning** | Fast internal foothold → creds | `godmode-relay-poisoning` |
| **JWT alg=none / weak secret** | Forge tokens → auth bypass | `godmode-jwt` |
| **Password reset poisoning** | Reset link to your host → account takeover | `godmode-host-header`, `godmode-account-takeover` |
| **Subdomain takeover** | Dangling DNS → claim the host | `godmode-subdomain-takeover` |

---

## Current Techniques & Recent CVEs

Triage tooling and the "check-first" list shift with the threat landscape; refresh on each verify.

| Date | Change / CVE | Impact on triage | Source |
|---|---|---|---|
| 2025-03-21 | **CVE-2025-29927** Next.js middleware bypass via `x-middleware-subrequest` (fixed 12.3.5, 13.5.9, 14.2.25, 15.2.3; CISA KEV 2026-12-16) | One-header check on every Next.js target | CVE record; zhero write-up |
| 2025-12-03 | **CVE-2025-55182** React2Shell, pre-auth RCE in RSC (react-server-dom-* 19.0.0-19.2.0; CVSS 3.1 10.0; CISA KEV 2025-12-05) | Version check on every App Router / RSC target | react.dev; CVE record |
| 2026-08-05 | **CRLF-powered desync** through Nginx `$uri` in `proxy_pass` (also OpenResty, Tengine) | One encoded-CRLF probe per Nginx edge | PortSwigger Research |
| 2026-12-11 | **DOM Invader v3** URL parameter scan (Burp 2026.12.2) | Automated DOM source-to-sink pass in Burp's browser | PortSwigger Research |
| ongoing | **Nuclei templates** updated continuously | Keep templates current; run `-s critical,high` first | ProjectDiscovery |
| ongoing | **NetExec (nxc)** is the maintained CrackMapExec successor | Use `nxc` for fast AD/SMB triage | NetExec |

Confirm any CVE and its applicable versions against the vendor advisory before relying on a template hit; scanners produce false positives.

---

## Engagement Cheatsheet

```bash
# 10-minute first pass, then route to depth:
subfinder -d target.tld -all -silent -o subs.txt
httpx -l subs.txt -silent -rl 50 -o live.txt
httpx -l subs.txt -silent -rl 50 -sc -title -td -o live-notes.txt
naabu -l subs.txt -top-ports 1000 -silent -o ports.txt
nuclei -l live.txt -tags exposure,misconfig,default-login,cve -s critical,high -rl 50
# Next.js targets: CVE-2025-29927 header check + RSC version check (see above)
# web: Burp proxy on, per-app checklist, DOM Invader "Scan URL parameters" on key pages
# internal: nxc smb <subnet> --gen-relay-list + roasting checks
# -> every hit: log it, then load the named deep skill and go deep
```

## Pitfalls & OPSEC

- **Breadth is a decision aid, not a finding.** A scanner hit is a lead; confirm manually before reporting (false positives abound). For bug bounty, pass `godmode-bb-submission-gate` before filing.
- **Rate and noise:** fast scans are loud; respect scope rate limits (`-rl`); `nuclei`/`naabu` can hammer fragile targets.
- **Exploit templates are not checks.** Some nuclei CVE templates execute commands; read a template before running it on a bounty target.
- **Don't rabbit-hole early.** Time-box each surface; bank quick wins first, then invest depth where signal is strongest.
- **Credentialed is not authorized for everything**: AD relay/roasting still needs to be in scope.
- **Log everything with timestamps** so quick-win findings flow straight into `godmode-reporting`.

## Key References

- OWASP Web Security Testing Guide — https://owasp.org/www-project-web-security-testing-guide/
- ProjectDiscovery Nuclei docs — https://docs.projectdiscovery.io/tools/nuclei/overview
- httpx — https://github.com/projectdiscovery/httpx · naabu — https://github.com/projectdiscovery/naabu · nuclei — https://github.com/projectdiscovery/nuclei
- React advisory, CVE-2025-55182 — https://react.dev/blog/2025/12/03/critical-security-vulnerability-in-react-server-components · https://www.cve.org/CVERecord?id=CVE-2025-55182
- CVE-2025-29927 — https://www.cve.org/CVERecord?id=CVE-2025-29927 · https://zhero-web-sec.github.io/research-and-things/nextjs-and-the-corrupt-middleware
- CRLF-powered desync attacks — https://portswigger.net/research/crlf-powered-desync-attacks
- DOM Invader v3 — https://portswigger.net/research/dom-invader-v3
- Password reset poisoning — https://portswigger.net/web-security/host-header/exploiting/password-reset-poisoning
- PTES Technical Guidelines — http://www.pentest-standard.org/index.php/PTES_Technical_Guidelines
- NetExec (nxc) — https://www.netexec.wiki/
- PayloadsAllTheThings — https://github.com/swisskyrepo/PayloadsAllTheThings
