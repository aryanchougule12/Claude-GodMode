# OSINT Methodology Playbook & Templates — `godmode-osint-methodology`

Ready-to-use templates and recipes for running OSINT as a discipline. Authorized, in-scope collection only; confirm people/PII collection and sock-puppet use are permitted. `SKILL.md` carries the method and rationale; this file is the copy-paste toolkit. Tooling commands live in `godmode-osint`.

---

## 1. Collection plan / PIR sheet (fill in before any query)

```text
Engagement:        <client / scope ref>              Operator/persona:  <sock-puppet id>
Objective:         <one sentence, what the collection must enable>
Scope roots/ASNs:  <in-scope domains, ASNs, brands, acquisitions>
Permissions:       people/PII [y/n]  breach data [y/n]  sock puppets [y/n]  active rungs [y/n]
Data handling:     storage <where/encrypted>  retention <duration>  destruction <when/how>

PIR table:
  ID   | Question                                   | Why / downstream use        | Known | Learnable | Unknowable | Sources                 | "Good enough"
  PIR-1| What email format does <org> use?          | address gen for phishing    |       |     x     |            | theHarvester, docs meta | 2-3 confirmed addrs
  PIR-2| Which staff are in IT/helpdesk/finance?    | target selection + pretext  |       |     x     |            | LinkedIn(puppet), press | ~role coverage
  PIR-3| What external hosts/apps are exposed?      | hand to asset-discovery     |       |     x     |            | CT, passive DNS, Shodan | deduped live list
  PIR-4| Have <org> creds appeared in breaches?     | authorized spray candidates |       |     x     |            | HIBP, DeHashed          | corpus + year
  PIR-5| What tech stack / vendors are in use?      | pretext + vuln mapping      |       |     x     |            | httpx td, job posts     | top stack mapped
```

Separating **known / learnable / unknowable** stops rabbit-holing and defines when a PIR is satisfied.

---

## 2. Sock-puppet stand-up checklist (authorized use only)

```text
[ ] Engagement explicitly permits sock-puppet accounts (written)
[ ] Fictional, plausible identity — NOT impersonating a real person
[ ] Profile photo: AI-generated/consented face, NOT a stolen one (platforms detect GAN faces — age it)
[ ] Account created from a residential-looking path (NOT VPN/Tor/datacentre at signup → instant lock)
[ ] Aged: believable history (posts, connections) built BEFORE operational use
[ ] One persona per investigation thread; never cross-link personas or tie to you
[ ] Dedicated collection VM/profile: no personal logins, cookies, password managers, org SSO
[ ] Machine locale/timezone/language consistent with the persona
[ ] Know which actions notify the target (LinkedIn "who viewed you") — prefer logged-out/cached views
```

Common fatal mistakes: personal accounts/devices for collection, logging in with found creds, friending targets without authorization, storing PII on personal systems.

---

## 3. Passive → active ladder (decision gate)

```text
Rung 0  Fully passive, 3rd-party cache   CT logs, passive DNS, Shodan/Censys cache, breach DBs, archive
Rung 1  Passive, logged-out web          search dorks, public profiles, cached docs
Rung 2  Account-based (sock puppet)      LinkedIn, gated forums, paid brokers
──────────────────  DECISION POINT: here "recon" becomes "touching the target"  ──────────────────
Rung 3  Light active touch               single DNS resolve, one HTTP GET, favicon fetch
Rung 4  Direct active enum               subdomain brute, port scan, content discovery  (→ godmode-asset-discovery; needs active scope)
```

Climb only as high as the objective + scope require. The Rung 2→3 jump is a deliberate decision, not a reflex.

---

## 4. Pivot & link-analysis recipe table

| From | Pivot to | How |
|---|---|---|
| email | breach corpora, username, gravatar, social, git author | HIBP/DeHashed, md5(gravatar), Sherlock/Maigret, `git log` |
| username | cross-platform accounts, forum posts, leaks | Sherlock, Maigret, paste/leak search |
| domain | registrant, NS/MX reuse, CT SANs, analytics/adsense IDs | reverse-whois, DNS, crt.sh, builtwith/source grep |
| IP / ASN | co-hosted domains, cert reuse, netblock neighbours | reverse-DNS, Shodan `org:`, Censys, passive DNS |
| person | employer, projects, tech stack, talks, geotagged photos | LinkedIn(puppet), conference pages, EXIF |
| doc | author/username, software version, internal paths | exiftool, metagoofil |
| favicon | other org sites sharing the icon | mmh3 hash → Shodan `http.favicon.hash:` / FOFA `icon_hash` |

Two honesty rules: **corroborate before you connect** (≥2 independent signals — one shared Analytics ID or reused NS is suggestive, not proof) and **prune false links** (shared hosting/CDN/parked domains create spurious edges).

---

## 5. Evidence / provenance log schema

```text
item_id | value | source(s) | collection_method | UTC_timestamp | persona | in_scope(y/n) | confidence
Capture per item:
  - full-page screenshot WITH visible URL + system clock
  - raw tool output saved to the case folder (no paraphrase-from-memory)
  - archive volatile pages: web.archive.org "Save Page Now" or a local WARC
Storage: encrypted case folder; PII minimised; retention + destruction per RoE; hash files if disputable.
```

---

## 6. Source reliability grid (NATO/Admiralty-style)

```text
Source reliability           Information credibility
  A  Completely reliable       1  Confirmed by other sources
  B  Usually reliable          2  Probably true
  C  Fairly reliable           3  Possibly true
  D  Not usually reliable      4  Doubtful
  E  Unreliable                5  Improbable
  F  Cannot be judged          6  Cannot be judged
Grade each finding e.g. "B2". Separate RAW (a LinkedIn title) from INFERENCE ("administers the VPN").
```

---

## 7. De-confliction one-pager

```text
Client contact + channel:   <name / secure channel>  — to confirm "that alert was us"
Active-phase notice:        announce Rung 3+ per RoE; keep a timestamped activity log (source IPs)
Stop conditions:            real incident | out-of-scope discovery | evidence of PRIOR compromise
                            -> on prior-compromise: report immediately, do NOT dig further
Team collisions:            coordinate with other vendors/red team to avoid duplicate noise
```

---

## 8. Dissemination

Answer the PIRs, in the consumer's terms, with graded reliability. Tool output is evidence, not a finding — the finding is your assessed conclusion against the question. Hand off: emails → authorized SE workflow, hosts → `godmode-asset-discovery`, breached creds → authorized spray tests.
