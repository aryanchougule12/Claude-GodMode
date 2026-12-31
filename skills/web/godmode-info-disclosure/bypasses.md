# Information Disclosure Bypass Ladder — `godmode-info-disclosure`

Ways to reach a file or endpoint that a deny rule, WAF or CDN is supposed to hide. Authorized testing only. Each rung names the defence it defeats. Stop at the first rung that returns content and prove it with the least data possible.

---

## 1. Deny rule matches the directory, not the file

**Defeats:** `location /.git/ { deny all; }` or `RedirectMatch 404 /\.git$` style rules.

```text
/.git            -> 403   but   /.git/HEAD   /.git/config   /.git/logs/HEAD   -> 200
/.git/           -> 404   but   /.git/index  -> 200
```

## 2. Path normalization differences between proxy and origin

**Defeats:** string-matching rules at a proxy or WAF in front of a server that normalizes differently.

```text
/%2egit/HEAD          /.%67it/HEAD          /./.git/HEAD          //.git/HEAD
/static/../.git/HEAD  /static/..%2f.git/HEAD   (proxy forwards, origin resolves)
/.GIT/HEAD            (IIS and other case-insensitive file systems)
/actuator;/env        /actuator/env;        /actuator/;/env       (Tomcat/Spring strip ;params)
/api/..;/actuator/env                                             (..;/ treated as .. by Tomcat, as a segment by the proxy)
/actuator/env/        /actuator/env.json   /actuator//env
```

See `godmode-path-traversal` and `godmode-access-control` for the full normalization matrix.

## 3. Alternate entry points to the same origin

**Defeats:** protection applied only at one CDN hostname.

- Origin IP or origin hostname found through DNS history, certificates or `X-Backend` headers (see `godmode-asset-discovery`).
- Sibling vhosts: `dev.`, `staging.`, `old.`, `api-internal.` (fuzz `Host` with `godmode-host-header`).
- Management port: actuator on `:8081`, `:9090`; check every open port from the asset inventory.

## 4. Build artefacts outside the current build

**Defeats:** "we removed source maps" when only the latest build changed.

- Old chunk hashes from Wayback/URLScan/CommonCrawl URLs still served by the bucket or CDN.
- `main.js.map` removed but `main.<hash>.js.map` or `/static/js/*.map` of previous builds still present.
- Inline `//# sourceMappingURL=data:application/json;base64,...` maps survive removal of `.map` files.

## 5. Method and header variants

**Defeats:** rules keyed on GET only, or on a header that a proxy rewrites.

```text
HEAD /actuator/heapdump            (reveals Content-Length without download)
POST /.git/HEAD                    (git-dumper -X POST exists for targets that only serve this way)
Range: bytes=0-63                  (read a header of a huge artefact; also defeats size-based blocks)
X-Original-URL: /actuator/env      X-Rewrite-URL: /actuator/env      (IIS/URL-rewrite fronts)
```

## 6. Error paths that skip filters

**Defeats:** response-body filters that strip stack traces from 200 responses only.

- Trigger 4xx/5xx in a different content type (`Accept: application/xml`, `Accept: text/plain`).
- Use the API host or mobile API, which often lack the web tier's custom error handler.
- Oversized headers or bodies make some fronts return raw backend errors (see "Pwned as intended" for debug pathways at the edge).

## 7. Secret masking gaps

**Defeats:** Spring Boot `show-values=never` masking of `/actuator/env`.

- `/actuator/heapdump` and `/actuator/threaddump` are not masked.
- `/actuator/configprops` and `/actuator/env/<property>` follow the same `show-values` rules as `env`; check each separately rather than assuming.
- `/jolokia` (if present) can read MBean attributes that hold configuration.

Never use a bypass to download more than needed to prove the exposure.
