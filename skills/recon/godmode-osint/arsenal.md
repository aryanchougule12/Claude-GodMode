# OSINT Command Arsenal — `godmode-osint`

Exhaustive, copy-paste passive-first OSINT toolkit. Authorized, in-scope collection only — "public" data (breach/PII/people) is regulated; minimise, encrypt, destroy per RoE; never authenticate with found credentials unless separately authorized. `SKILL.md` carries the methodology and curated picks; this file is the long tail. Pair with `godmode-osint-methodology` for OPSEC and provenance.

---

## 1. Scope & infra seeds

```bash
amass intel -org "Example Corp"                              # org -> ASNs (verify in scope)
whois -h whois.radb.net -- '-i origin AS12345' | awk '/route:/{print $2}'   # ASN -> CIDR
curl -s "https://crt.sh/?q=Example+Corp&output=json" | jq -r '.[].common_name' | sort -u
```

ASN/CIDR results are **leads**, not scope — cloud/CDN IPs often belong to a provider.

---

## 2. Domain & infrastructure (passive)

```bash
# Certificate Transparency (highest-signal, zero-touch)
curl -s "https://crt.sh/?q=%25.example.com&output=json" | jq -r '.[].name_value' | sort -u
curl -s "https://api.certspotter.com/v1/issuances?domain=example.com&include_subdomains=true&expand=dns_names" \
  | jq -r '.[].dns_names[]' | sort -u
# Amass passive + reverse-whois
amass enum -passive -d example.com -o amass_passive.txt
amass intel -d example.com -whois
# recon-ng (set keys first)
recon-ng
#   marketplace install recon/domains-hosts/certificate_transparency
#   modules load recon/domains-hosts/hackertarget ; run
# SpiderFoot breadth (hand-verify; noisy, surfaces third-party assets)
spiderfoot -s example.com -t DOMAIN_NAME,EMAILADDR,IP_ADDRESS -o json > sf.json
# Maltego: domain -> emails -> people -> infra transforms (free + licensed hubs)
```

---

## 3. People, emails & usernames

```bash
theHarvester -d example.com -b all
theHarvester -d example.com -b emails,people -l 500                  # capability selectors (P0 sources)
theHarvester -d example.com -b crtsh,duckduckgo,otx,certspotter,github-code -l 500   # github-code needs an API key
theHarvester -d example.com -b all -f harvest                        # harvest.jsonl/.json/.xml (no HTML, no linkedin/bing source)
# email-format inference, then validate least-noisy first
#  1) HIBP / breach data        -> address provably existed
#  2) hunter.io / verify APIs   -> format + deliverability (3rd-party, no mail to target)
#  3) SMTP VRFY/RCPT probing    -> NOISY, often disabled — avoid unless in scope
# username pivot across platforms
sherlock <username>
maigret <username> --json simple
# people -> role mapping from LinkedIn/press/GitHub org (feed to authorized SE, don't act here)
```

Email-format patterns to generate candidates from a name list: `first.last@ · flast@ · first@ · f.last@ · firstl@ · last.first@`.

---

## 4. GitHub dorks & secret scanning

```text
# GitHub code-search dorks (org repos + personal repos of employees)
"example.com" password          org:example-corp filename:.env
"example.com" api_key           org:example-corp "AWS_SECRET_ACCESS_KEY"
"example.com" BEGIN RSA PRIVATE KEY     filename:.npmrc _auth
filename:credentials aws_access_key_id  filename:.git-credentials
"internal.example.com"          "example.com" extension:sql
language:yaml "example.com" password    path:.github/workflows "secrets."
```

```bash
# live-verifying scanners (verified = key still authenticates → high severity; do NOT use the key)
trufflehog github --org=example-corp --only-verified --results=verified,unknown
trufflehog git https://github.com/example-corp/repo --only-verified
trufflehog s3 --bucket=example-public-bucket --only-verified
trufflehog gcs --project-id=example --only-verified
gitleaks detect --source ./repo -v                         # history-aware regex/entropy
noseyparker scan ./repo && noseyparker report               # fast, dedupes by rule
# Google/Bing exposed-file dorks
#   site:example.com ext:sql | ext:log | ext:bak | ext:env | ext:json "api_key"
#   site:example.com intitle:"index of" "backup"
#   site:pastebin.com | site:gist.github.com | site:trello.com "example.com"
```

Report exposure with minimal proof (key fingerprint, repo URL, commit hash) + rotation advice — using a leaked credential is a separate, explicitly-authorized action.

---

## 5. Cloud assets & buckets

```bash
# S3 / GCS / Azure blob name guessing from org/brand tokens
for p in example example-corp example-prod example-backup example-dev example-assets; do
  curl -sk -o /dev/null -w "s3 $p: %{http_code}\n" "https://$p.s3.amazonaws.com/"
  curl -sk -o /dev/null -w "gcs $p: %{http_code}\n" "https://storage.googleapis.com/$p/"
  curl -sk -o /dev/null -w "az  $p: %{http_code}\n" "https://$p.blob.core.windows.net/?comp=list"
done
# tooling: cloud_enum, S3Scanner, gcpbucketbrute (list-only; do not download sensitive data)
cloud_enum -k example -k example-corp
# open-bucket / exposed-index dorks
#   site:s3.amazonaws.com example        site:storage.googleapis.com example
#   site:blob.core.windows.net example
```

---

## 6. Breach & credential-leak data

```bash
# HIBP — which breaches an address appears in (account-level, no plaintext)
curl -s -H "hibp-api-key: $HIBP_KEY" \
  "https://haveibeenpwned.com/api/v3/breachedaccount/alice@example.com?truncateResponse=false"
# HIBP domain-wide (if you control/verified the domain in HIBP)
curl -s -H "hibp-api-key: $HIBP_KEY" "https://haveibeenpwned.com/api/v3/breacheddomain/example.com"
# DeHashed / breach aggregators (licensed) -> historical hashes for authorized spray candidates
```

Prefer confirming an address was breached (corpus/year) over handling plaintext. Store any plaintext encrypted; destroy per RoE; never log in to third parties.

---

## 7. Document & media metadata

```bash
# dork for docs: site:example.com ext:pdf OR ext:docx OR ext:xlsx OR ext:pptx
metagoofil -d example.com -t pdf,docx,xlsx,pptx -l 100 -o loot -w
exiftool -Author -Creator -Producer -Software -ModifyDate -Company loot/*.pdf loot/*.docx
exiftool -gps:all -n photo.jpg                               # GPS from images (if present)
```

Internal usernames in `Author`/`Creator` corroborate the email-format inference; software versions feed vuln mapping.

---

## 8. Internet-facing devices (Shodan / Censys / FOFA)

```bash
# Shodan
shodan search 'org:"Example Corp"'
shodan search 'ssl.cert.subject.cn:example.com'
shodan search 'http.favicon.hash:<mmh3_hash>'
shodan host <ip>
# Censys
censys search 'services.tls.certificates.leaf_data.subject.common_name: example.com'
censys search 'autonomous_system.organization: "Example Corp"'
# FOFA (icon hash differs from Shodan's)
#   icon_hash="<mmh3>"   domain="example.com"   org="Example Corp"
```

Passive against the target (you query the scanner's cache). Pre-map the active surface + known CVEs before `godmode-asset-discovery` touches anything.

---

## 9. Corroboration & logging

Per item record: **value · source(s) · method · UTC timestamp · in-scope (y/n) · confidence**. Require ≥2 independent sources before attributing an asset/person. Cross-check infra across CT + passive DNS + Shodan/Censys; confirm ownership (whois/ASN/reverse-DNS/cert SANs) before dragging a shared-host neighbour into scope.
