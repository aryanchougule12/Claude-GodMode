# Information Disclosure Arsenal — `godmode-info-disclosure`

Path lists, probes and safe key-validation calls. Authorized testing only. Rate-limit every sweep to the program's rules. `SKILL.md` carries the method; this file carries the lists.

---

## 1. Version control and IDE metadata

```text
/.git/HEAD            /.git/config          /.git/index          /.git/logs/HEAD
/.git/ORIG_HEAD       /.git/FETCH_HEAD      /.git/packed-refs    /.git/refs/heads/main
/.gitignore           /.gitlab-ci.yml       /.github/workflows/  /.git-credentials
/.svn/entries         /.svn/wc.db           /.hg/hgrc            /.hg/store/00manifest.i
/.bzr/branch-format   /CVS/Entries          /CVS/Root
/.DS_Store            /.idea/workspace.xml  /.vscode/settings.json  /.vscode/sftp.json
/.env  /.env.local  /.env.production  /.env.backup  /.env.example  /.env.dev
/.npmrc  /.yarnrc  /.dockercfg  /.docker/config.json  /.aws/credentials  /.ssh/id_rsa
/docker-compose.yml  /Dockerfile  /Procfile  /.travis.yml  /Jenkinsfile
```

- `.git/config` can carry `url = https://user:token@...` remote credentials.
- `.svn/wc.db` is SQLite: `sqlite3 wc.db 'select local_relpath, checksum from NODES'`, then fetch `/.svn/pristine/<2 chars>/<sha1>.svn-base`.
- `.DS_Store` lists filenames in the directory; Nuclei has `http/exposures/files/ds-store-file.yaml`.
- `.vscode/sftp.json` (SFTP editor extensions) can hold host credentials in plaintext.

## 2. Backup and editor artefacts

Suffix ladder for a known file (`index.php`, `config.php`, `web.config`, `settings.py`, `application.yml`):

```text
FILE.bak  FILE.old  FILE.orig  FILE.save  FILE.swp  .FILE.swp  FILE~  FILE.tmp  FILE.txt
FILE.1  FILE.copy  FILE_backup  FILE-bak  "Copy of FILE"  FILE.zip  FILE.tar.gz  FILE.7z
FILE.php.bak  FILE.php~  FILE.php.dist  FILE.inc  FILE.sample
```

Whole-site archives (try the hostname, the brand and the date):

```text
/backup.zip  /backup.tar.gz  /site.zip  /www.zip  /html.tar.gz  /db.sql  /dump.sql  /database.sql
/<host>.zip  /<host>.tar.gz  /<brand>-backup.zip  /backup-2026-12-31.zip  /wp-content/backup-db/
```

ffuf template: `ffuf -u https://t/FUZZ -w backups.txt -mc 200,206 -ac` and for a known file `ffuf -u https://t/config.phpFUZZ -w suffixes.txt -mc 200`.

## 3. Framework and server debug endpoints

```text
# Spring Boot Actuator (2.x+ under /actuator, 1.x at the root)
/actuator  /actuator/env  /actuator/heapdump  /actuator/threaddump  /actuator/mappings
/actuator/configprops  /actuator/beans  /actuator/loggers  /actuator/httpexchanges  /actuator/httptrace
/actuator/logfile  /actuator/prometheus  /actuator/gateway/routes
/env  /heapdump  /trace  /mappings  /dump  /jolokia  /jolokia/list
# alternative base paths seen in the wild
/manage/  /management/  /admin/actuator/  /api/actuator/  /internal/actuator/  /monitor/

# PHP / Laravel / Symfony
/_ignition/health-check  /telescope  /horizon  /_profiler  /_profiler/phpinfo  /app_dev.php
/phpinfo.php  /info.php  /php_info.php  /test.php  /storage/logs/laravel.log

# Python
/console  (Werkzeug)  /__debug__/ (django-debug-toolbar)  /admin/ (Django)  /debug  /_debug_toolbar/

# .NET / IIS
/trace.axd  /elmah.axd  /web.config  /appsettings.json  /appsettings.Development.json

# Node
/.next/  /_next/static/  /__nextjs_original-stack-frame  /graphql (introspection)  /api-docs

# Servers and ops
/server-status  /server-info  /nginx_status  /status  /metrics  /health  /debug/pprof/  /debug/vars
/swagger-ui.html  /swagger.json  /v2/api-docs  /v3/api-docs  /openapi.json  /openapi.yaml
```

## 4. Error-forcing inputs

```text
id=abc            id[]=1           id[$ne]=1          id=1e999         id=-1      id=99999999999999999999
{"id":{}}         {"id":[]}        {"id":null}        {"id":"\u0000"}  malformed JSON: {"id":
Accept: application/xml   Content-Type: text/xml   Content-Type: application/x-www-form-urlencoded (on a JSON API)
X-HTTP-Method-Override: PROPFIND    method TRACE / PATCH / FOO     path /%   /%00   /..%2f   very long path (>8 KB)
```

Record: framework and version, absolute paths, ORM/SQL fragments, internal hostnames, template names, cloud metadata.

## 5. JavaScript bundle extraction

```bash
# jsluice: modes urls | secrets | tree | query | format
jsluice urls -R https://t/ -u js/*.js | jq -r '.url'           # -R resolves relative paths, -u unique
jsluice urls -S js/main.js | jq -c '{url,method,queryParams,bodyParams}'   # -S includes the source line
jsluice secrets js/*.js | jq -c '{kind,data}'
jsluice secrets -p my-patterns.json js/*.js                     # custom patterns file
jsluice query -q '(string) @matches' js/main.js | grep -Ei 'internal|admin|secret'
# LinkFinder
python3 linkfinder.py -i 'js/*.js' -r '^/api/' -o cli
# Next.js build manifest lists every route chunk
curl -s https://t/_next/static/<buildId>/_buildManifest.js
```

Regexes worth a manual grep (common public formats):

```text
AKIA[0-9A-Z]{16}                     AWS access key ID (long-term)
ASIA[0-9A-Z]{16}                     AWS temporary key ID (needs session token)
ghp_[A-Za-z0-9]{36}  github_pat_[A-Za-z0-9_]{60,}   GitHub tokens
glpat-[A-Za-z0-9_-]{20}              GitLab PAT
xox[baprs]-[A-Za-z0-9-]+             Slack tokens
hooks.slack.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[A-Za-z0-9]+   Slack webhook
sk_live_[0-9a-zA-Z]{24,}             Stripe secret key (pk_live_ is publishable)
AIza[0-9A-Za-z_-]{35}                Google API key (check restrictions)
-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----
eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+   JWT (decode, check exp and scope)
```

## 6. Safe key validation (one read-only identity call, then stop)

Classify first:

| Looks like | Usually | Validate with |
|---|---|---|
| `pk_live_`, Maps browser key, Firebase web config, Sentry DSN, Algolia search key | public by design | do not validate; report only if over-privileged |
| `AKIA...` + secret | AWS long-term key | `aws sts get-caller-identity` |
| `ghp_`, `github_pat_` | GitHub token | `GET /user` |
| `glpat-` | GitLab PAT | `GET /api/v4/user` |
| `xoxb-`, `xoxp-` | Slack token | `auth.test` |
| `sk_live_` | Stripe secret | do not call; report by format and location (any call touches live payments data) |
| Slack webhook URL | write-only | do not post; report format and location |

```bash
# AWS: needs no IAM permission, returns account, ARN and user id, changes nothing
AWS_ACCESS_KEY_ID=AKIA... AWS_SECRET_ACCESS_KEY=... aws sts get-caller-identity
# GitHub
curl -s -H "Authorization: token ghp_..." https://api.github.com/user | jq '{login,type}'
# GitLab
curl -s -H "PRIVATE-TOKEN: glpat-..." https://gitlab.example/api/v4/user | jq '{username}'
# Slack (KeyHacks)
curl -sX POST https://slack.com/api/auth.test -H "Authorization: Bearer xoxb-..."
```

More formats and their safest validation call: KeyHacks (https://github.com/streaak/keyhacks). Never list, read or write resources with the key.

## 7. Heap dump triage

```bash
file heap.hprof; head -c 20 heap.hprof           # "JAVA PROFILE 1.0.x" on HotSpot
java -jar JDumpSpider-<ver>-full.jar heap.hprof  # data sources, Spring properties, Shiro keys, cloud keys
strings -n 8 heap.hprof | grep -Ei 'password|secret|token|jdbc:|AKIA|Authorization: Bearer' | sort -u | head -50
# Eclipse MAT OQL for request headers or properties if JDumpSpider misses them
```

## 8. Edge and storage debug probes (from "Pwned as intended", 2026-12-12)

```text
Pragma: akamai-x-get-extracted-values        # read X-Akamai-Session-Info in the response
Pragma: akamai-x-cache-on, akamai-x-get-cache-key, akamai-x-get-true-cache-key
X-Envoy-Force-Trace: 1                        # look for x-request-id / trace headers in response
?response-content-type=text/html              # S3-style override on a static object (XSS if the body is attacker-influenced)
?response-content-disposition=inline
```

Use the header wordlist shipped in https://github.com/d0ge/bart with Param Miner "Guess headers". The Envoy retry headers in that research cause request amplification: do not send them on production targets without explicit permission.
