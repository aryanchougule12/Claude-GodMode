# godmode-edge-misconfiguration — Arsenal

Companion to [SKILL.md](SKILL.md). Benign probes only. Sources are in the SKILL.md frontmatter (Akamai TechDocs, AWS GetObject, Envoy header docs, MDN, Pwned as intended).

## 1. Akamai Pragma values (from Akamai's Pragma headers table)

```text
akamai-x-cache-on                  -> X-Cache
akamai-x-cache-remote-on           -> X-Cache-Remote
akamai-x-check-cacheable           -> X-Check-Cacheable
akamai-x-get-cache-key             -> X-Cache-Key
akamai-x-get-true-cache-key        -> X-True-Cache-Key
akamai-x-serial-no                 -> X-Serial
akamai-x-get-request-id            -> X-Akamai-Request-ID
akamai-x-get-extracted-values      -> X-Akamai-Session-Info     (variables; look for PMUSER_*)
akamai-x-get-client-ip             -> X-Akamai-Pragma-Client-IP
akamai-x-get-ssl-client-session-id -> X-Akamai-SSL-Client-Sid
akamai-x-get-cache-tags            -> Edge-Cache-Tag
akamai-x-feo-trace                 -> X-Akamai-Transformed, X-Akamai-FEO-*
akamai-x-ro-trace                  -> X-Akamai-RO-*
akamai-x-ew-debug                  -> X-Akamai-EdgeWorker-*-Info (all EdgeWorkers events)
akamai-x-ew-debug-subs             -> X-Akamai-Edgeworker-Subrequests
```

```bash
# One host, all cache/var values; then one value per request if nothing comes back
H=https://target/
curl -sk -D- -o /dev/null "$H" -H 'Pragma: akamai-x-cache-on, akamai-x-cache-remote-on, akamai-x-check-cacheable, akamai-x-get-cache-key, akamai-x-get-true-cache-key, akamai-x-get-extracted-values, akamai-x-get-client-ip, akamai-x-get-request-id' \
  | grep -iE '^(x-cache|x-cache-remote|x-check-cacheable|x-cache-key|x-true-cache-key|x-akamai-session-info|x-akamai-pragma-client-ip|x-akamai-request-id|akamai-x-true-ttl):'

# Many hosts (in-scope list), exposure only
while read h; do
  r=$(curl -sk -m 10 -D- -o /dev/null "https://$h/" -H 'Pragma: akamai-x-get-cache-key' | grep -ic '^x-cache-key:')
  [ "$r" -gt 0 ] && echo "PRAGMA-EXPOSED $h"
done < scope_hosts.txt
```

Enhanced Debug check: a response header `Akamai-Debug-Status` (for example `failure:expired_token`) to a request with `Akamai-Debug: x cache` shows the token-based behaviour is active.

## 2. S3 response overrides through a proxy

```text
response-content-type
response-content-disposition
response-cache-control
response-content-encoding
response-content-language
response-expires
```

```bash
U='https://assets.target/static/app.js'
for p in 'response-content-type=text/plain' 'response-content-disposition=attachment%3B%20filename%3Dgm.txt' 'response-cache-control=no-store'; do
  echo "== $p"; curl -sk -D- -o /dev/null "$U?$p&cb=gm$RANDOM" | grep -iE '^(content-type|content-disposition|cache-control|x-amz-request-id):'
done
```

Decision tree:

- Header changed and `x-amz-*` present: the proxy forwards and signs the parameter. Next, check an HTML-capable object you control or a static file with a known gadget, and the cache key (section 3).
- `InvalidRequest`/`AccessDenied` XML: parameter reached S3 unsigned (expected, not a bug).
- No change: parameter stripped (good) or not forwarded.

## 3. Cache-key gap check

```bash
CB=gm$RANDOM
curl -sk -D- -o /dev/null "$U?response-content-type=text/plain&cb=$CB" | grep -iE '^(content-type|age|x-varnish|x-cache):'
sleep 1
curl -sk -D- -o /dev/null "$U?cb=$CB" | grep -iE '^(content-type|age|x-varnish|x-cache):'
# second response text/plain with Age>0 or a HIT => the override is unkeyed (only your buster is affected)
```

## 4. Envoy trust probes (benign only)

```bash
curl -sk -D- -o /dev/null https://target/ -H 'x-envoy-force-trace: true' | grep -iE '^(request-id|x-request-id|x-envoy-[a-z-]+):'
curl -sk -D- -o /dev/null https://target/ -H 'x-envoy-upstream-rq-timeout-ms: 1' -w '%{http_code}\n'   # 504 quickly => header honoured
```

Do not send `x-envoy-max-retries` or `x-envoy-retry-on` with low per-try timeouts against production; the research measured close to 1,000 upstream requests from one client request with that combination. Report the honoured benign header and cite the amplification risk.

## 5. Client-IP trust headers

```text
X-Forwarded-For: 127.0.0.1
X-Forwarded-For: 10.0.0.1, 127.0.0.1
X-Real-IP: 127.0.0.1
True-Client-IP: 127.0.0.1
CF-Connecting-IP: 127.0.0.1
Forwarded: for=127.0.0.1
X-Client-IP: 127.0.0.1
```

Send each against an IP-restricted or rate-limited endpoint and compare with the baseline. Also send two separate `X-Forwarded-For` headers; MDN notes they must be treated as one list and that using only one is a parsing error.

## 6. Header wordlists for Param Miner

- The 10,000-header list mined for Pwned as intended ships with the BART tool (d0ge/bart).
- Param Miner's built-in list plus words harvested from in-scope traffic.
- Add vendor prefixes seen in responses (`x-akamai-`, `x-envoy-`, `x-amz-`, `x-goog-`, `fastly-`, `cf-`) as targeted mini-lists.

## 7. Triage matrix

| Hit | First question | Report as |
|---|---|---|
| Pragma debug output | Does any variable hold a secret or internal host? | Info disclosure (severity by the secret) |
| Cache-key output | Which header/param is unkeyed? | Feeds cache poisoning |
| `response-*` honoured | Can HTML render on a sensitive origin? | XSS / content spoofing |
| `x-envoy-*` honoured | Is the client classified as internal? | Misconfigured trust, DoS risk |
| XFF honoured | Does it change access or limits? | Access control / rate-limit bypass |
| Origin reachable | Is the origin in scope? | WAF/edge bypass exposure |
