# Asset-Discovery Command Arsenal — `godmode-asset-discovery`

Exhaustive, copy-paste recon pipeline. **Active steps hit the target** — confirm roots/wildcards/ASNs are in scope and honour program rate limits. `SKILL.md` carries the methodology and curated picks; this file is the long tail. Flags drift across releases — check `-h` against your installed version.

---

## 1. Horizontal — find more roots

```bash
asnmap -d example.com                           # domain/org -> ASNs
asnmap -a AS12345 | mapcidr                      # ASN -> CIDR, normalized
amass intel -org "Example Corp"                  # org name -> ASNs (verify each in scope)
amass intel -asn 12345 -o roots.txt              # ASN -> root domains seen
amass intel -d example.com -whois                # reverse-whois: same-registrant domains
whois -h whois.radb.net -- '-i origin AS12345' | awk '/route:/{print $2}'   # ASN -> routes
# cert pivot: org/CN in CT -> other roots
curl -s "https://crt.sh/?q=Example+Corp&output=json" | jq -r '.[].common_name' | sort -u
# favicon pivot (mmh3): Shodan http.favicon.hash:<hash> | FOFA icon_hash | Censys matches MD5/SHA256
```

Promote a root only after confirming ownership (whois/ASN/cert) **and** scope.

---

## 2. Vertical — passive subdomain sources

```bash
subfinder -d example.com -all -silent -o subs_passive.txt     # configure provider API keys for depth
amass enum -passive -d example.com -silent >> subs_passive.txt
assetfinder --subs-only example.com >> subs_passive.txt
github-subdomains -d example.com -t "$GH_TOKEN" >> subs_passive.txt
# certificate transparency direct (catches dev/internal names in SANs)
curl -s "https://crt.sh/?q=%25.example.com&output=json" | jq -r '.[].name_value' \
  | sed 's/\*\.//' | sort -u >> subs_passive.txt
curl -s "https://api.certspotter.com/v1/issuances?domain=example.com&include_subdomains=true&expand=dns_names" \
  | jq -r '.[].dns_names[]' >> subs_passive.txt
sort -u subs_passive.txt -o subs_passive.txt
```

---

## 3. Active resolution + DNS brute

```bash
# vetted resolvers first (stale resolvers poison everything)
dnsx -l subs_passive.txt -r resolvers.txt -a -resp -silent -o resolved.txt
# brute with wildcard filtering
puredns bruteforce best-dns-wordlist.txt example.com -r resolvers.txt -w brute.txt
shuffledns -d example.com -w wordlist.txt -r resolvers.txt -mode bruteforce -o brute.txt
# permutation / alterations, then resolve (never trust raw)
dnsx -l resolved.txt -silent | gotator -sub - -perm permutations.txt -depth 1 -numbers 5 \
  | dnsx -r resolvers.txt -silent -o permuted.txt
cat subs_passive.txt resolved.txt brute.txt permuted.txt | sort -u > subs_all.txt
```

**Wildcard DNS** resolves everything → thousands of fake hosts. Confirm wildcard filtering is on (puredns/shuffledns/dnsx).

---

## 4. Live-host probing & fingerprinting

```bash
httpx -l subs_all.txt -silent \
  -sc -title -td -server -ip -cname -cdn -location \
  -favicon -jarm -asn -j -o httpx.jsonl
#  one -o only; -j writes JSON lines. Text view: jq -r '[.url,.status_code,.title]|@tsv' httpx.jsonl
#  -server and -web-server are the same flag
#  -sc status  -td tech-detect  -cdn flags CDN/WAF (origin is elsewhere)
#  -favicon mmh3 hash (pivot)  -jarm TLS fingerprint (cluster stacks)
```

Read as a decision tree: `401/403` → auth surface; `200` on `/admin`/`/.git`/`/actuator` → high priority; CDN-flagged → find real origin before scanning; odd `Server`/tech → map to CVEs (`godmode-osint`/nuclei).

---

## 5. Takeover leads (handed to godmode-subdomain-takeover)

```bash
dnsx -l subs_all.txt -cname -resp -silent -o cnames.txt                     # keep CNAME chains
dnsx -l subs_all.txt -ns -resp -silent -o ns.txt                            # delegated subzones
dnsx -l subs_all.txt -mx -resp -silent -o mx.txt
dnsx -l subs_all.txt -rcode nxdomain,servfail,refused -silent -o dns_anomalies.txt
nuclei -l subs_all.txt -tags takeover -o takeover_leads.txt                 # HTTP + DNS takeover templates
```

Per-service status (Vulnerable / Edge case / Not vulnerable), fingerprints, NS/MX cases and the benign-file proof procedure are in `godmode-subdomain-takeover`.

---

## 6. Port & service scanning (origin IPs only)

```bash
naabu -l live_ips.txt -top-ports 1000 -rate 1000 -silent -o ports.txt
naabu -l live_ips.txt -p - -rate 1000 -silent -o ports_full.txt        # all 65535 (louder)
# naabu output is host:port; nmap -iL cannot parse that. Either let naabu drive nmap:
naabu -l live_ips.txt -top-ports 1000 -rate 1000 -silent -nmap-cli 'nmap -sV -sC -Pn --open -oA nmap_services'
# or scan each host with only its own open ports:
cut -d: -f1 ports.txt | sort -u | while read h; do
  nmap -sV -sC -Pn --open -p "$(grep "^$h:" ports.txt | cut -d: -f2 | sort -un | paste -sd,)" -oA "nmap_$h" "$h"
done
```

Resolve `-cdn` first and scan the **origin**, not the CDN edge.

---

## 7. Content & endpoint discovery

```bash
# passive URL harvest
gau --subs example.com > urls_passive.txt
waymore -i example.com -mode U >> urls_passive.txt
cat urls_passive.txt | sort -u | uro > urls_clean.txt
# active crawl
katana -list live_hosts.txt -jc -kf all -d 3 -silent -o crawl.txt
hakrawler -u https://app.example.com -d 2
gospider -S live_hosts.txt -d 2 -c 10
# directory/file brute
ffuf -u https://app.example.com/FUZZ -w raft-medium-directories.txt \
     -mc 200,204,301,302,307,401,403 -fc 404 -ac -o ffuf.json
feroxbuster -u https://app.example.com -w raft-medium.txt -r -d 3 --filter-status 404
# high-value leftovers
#   /.git/  /.env  /actuator  /swagger.json  /v3/api-docs  /.well-known  /backup/  admin panels
```

---

## 8. JavaScript mining (often the best endpoints)

```bash
katana -list live_hosts.txt -jc -silent | grep '\.js' | sort -u > js.txt
cat js.txt | while read -r u; do curl -s "$u"; done > js_blob.txt
grep -Eo '"(/[a-zA-Z0-9_/\.\-]+)"' js_blob.txt | sort -u                 # relative API paths
grep -Eo '(api[_-]?key|token|secret|aws_access)[^,}]+' js_blob.txt        # candidate secrets (verify!)
# linkfinder / xnLinkFinder / jsluice automate endpoint+secret extraction
```

Any secret found in JS is reportable exposure — report with minimal proof, don't use it.

---

## 9. One-shot chain (reproducible end-to-end)

```bash
subfinder -d example.com -all -silent \
  | dnsx -silent -r resolvers.txt \
  | naabu -silent -top-ports 1000 \
  | httpx -silent -sc -title -td -cname -cdn -favicon -jarm \
  | tee live.txt \
  | katana -jc -kf all -silent \
  | nuclei -silent -severity low,medium,high,critical -o findings.txt
# diff runs over time:  ... | anew live_history.txt
```
