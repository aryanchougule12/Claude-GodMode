# Subdomain Takeover — Arsenal

Companion to [SKILL.md](SKILL.md). Authorized testing only. Claim only when the program policy allows it; serve a benign file at an unguessable path; release promptly.

## 1. Enumeration and record collection

```bash
subfinder -d example.com -all -silent -o subs.txt
curl -s "https://crt.sh/?q=%25.example.com&output=json" | jq -r '.[].name_value' | sed 's/\*\.//' | sort -u >> subs.txt
sort -u subs.txt -o subs.txt
dnsx -l subs.txt -cname -resp -silent -o cnames.txt
dnsx -l subs.txt -cname -resp -j -o cnames.jsonl              # JSON lines for scripting
dnsx -l subs.txt -rcode nxdomain -silent -o nxdomain.txt
dnsx -l subs.txt -ns -resp -silent -o ns.txt
dnsx -l subs.txt -rcode servfail,refused -silent -o lame.txt
dnsx -l subs.txt -mx -resp -silent -o mx.txt
# CNAMEs whose owner name is NXDOMAIN (dangling-chain candidates)
grep -F -f nxdomain.txt cnames.txt
```

## 2. Scanners

```bash
subzy run --targets subs.txt --hide_fails --https --concurrency 20 --timeout 10
subzy run --target shop.example.com,blog.example.com
nuclei -l subs.txt -tags takeover -o takeover_hits.txt
nuclei -l subs.txt -t http/takeovers/ -o http_takeovers.txt
nuclei -l subs.txt -t dns/azure-takeover-detection.yaml -t dns/elasticbeanstalk-takeover.yaml -t dns/detect-dangling-cname.yaml
```

## 3. Manual checks

```bash
dig +short CNAME sub.example.com
dig +trace sub.example.com | tail -20
dig sub-target.provider.example A               # NXDOMAIN?
curl -si https://sub.example.com/ | head -30    # provider "not found" page?
# NS: ask the delegated servers directly
for ns in $(dig +short NS dev.example.com); do echo "== $ns"; dig @"$ns" dev.example.com SOA +norecurse | grep -E 'status|SOA'; done
```

## 4. More services (can-i-take-over-xyz, checked 2026-12)

| Service | Status | Fingerprint |
|---|---|---|
| Agile CRM | Vulnerable | `Sorry, this page is no longer available.` |
| Cargo Collective | Vulnerable | `404 Not Found` |
| Canny | Vulnerable | `Company Not Found` / `There is no such company. Did you enter the right URL?` |
| Gemfury | Vulnerable | `404: This page could not be found.` |
| HatenaBlog | Vulnerable | `404 Blog is not found` |
| Helprace | Vulnerable | `HTTP_STATUS=301` |
| JetBrains YouTrack | Vulnerable | `is not a registered InCloud YouTrack` |
| LaunchRock | Vulnerable | `HTTP_STATUS=500` |
| SmartJobBoard | Vulnerable | `This job board website is either expired or its domain name is invalid.` |
| Uptimerobot | Vulnerable | `page not found` |
| Webflow | Edge case | `The page you are looking for doesn't exist or has been moved.` |
| Tumblr | Edge case | `Whatever you were looking for doesn't currently exist at this address` |
| Wix | Edge case | `Looks Like This Domain Isn't Connected To A Website Yet!` |
| Fastly | Not vulnerable | `Fastly error: unknown domain:` |
| Zendesk | Not vulnerable | `Help Center Closed` |
| Google Cloud Storage | Not vulnerable | `NoSuchBucket` XML error |
| Kinsta | Not vulnerable | `No Site For Domain` |
| Fly.io | Not vulnerable | `404 Not Found` |
| Unbounce | Not vulnerable | `The requested URL was not found on this server.` |

Generic fingerprints like `404 Not Found` or `page not found` match many unrelated servers: confirm the CNAME target belongs to the provider before trusting them.

## 5. Proof file

```bash
TOKEN=$(openssl rand -hex 8)
cat > "takeover-poc-$TOKEN.txt" <<EOF
Subdomain takeover proof for <program> by <handle>
Host: sub.example.com
Time: $(date -u +%FT%TZ)
This resource will be released after triage.
EOF
# S3 example (bucket name must equal the dangling target; region must match)
aws s3 mb s3://<exact-bucket-name> --region <region>
aws s3 cp "takeover-poc-$TOKEN.txt" "s3://<exact-bucket-name>/.well-known/takeover-poc-$TOKEN.txt" --content-type text/plain
curl -si "http://sub.example.com/.well-known/takeover-poc-$TOKEN.txt"
# release
aws s3 rm "s3://<exact-bucket-name>" --recursive && aws s3 rb "s3://<exact-bucket-name>"
```

Do not make the bucket listable, do not upload an index document, and do not enable website hosting beyond what the original CNAME target needs.

## 6. Report checklist

- DNS chain (`dig CNAME`, `dig NS`) with timestamp.
- Provider fingerprint and can-i-take-over-xyz status for that service.
- Proof URL and response (if claimed) and the release time.
- Concrete impact: parent-domain cookies, CORS/CSP/OAuth trust in `*.example.com`, SPF includes, mail for MX.
- Remediation: remove the record or re-claim the resource; enable provider domain verification.
