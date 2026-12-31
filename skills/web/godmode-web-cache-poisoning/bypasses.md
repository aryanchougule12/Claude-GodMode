# Cache-Key Discrepancy Tree — `godmode-web-cache-poisoning`

Every way the **cache key** and the **origin's effective input** diverge, mapped to the CDN behavior it exploits and the observable it leaves. The unifying primitive: find input the origin *uses* that the cache key *ignores* (poisoning), or make the cache store a response under a key it shouldn't (deception/DoS). **Authorized testing only** — always cache-bust and prove on a self-created key. `SKILL.md` carries the curated subset.

---

## 1. Discrepancy taxonomy

```text
Cache key vs origin-effective-input — where do they diverge?
├─ unkeyed request HEADER reflected into the response      (classic poisoning)
├─ request BODY on a GET, key is URL-only                  (fat GET)
├─ cloaked PARAMETER behind an ignored delimiter           (cloaking)
├─ PATH normalization / delimiter parsed differently       (Gotta cache 'em all)
├─ suffix/EXTENSION keying vs origin ignoring the suffix   (deception)
├─ VARY omission (response varies on an unkeyed header)    (poisoning/incorrect serve)
└─ framework CACHE-CONTROL / props handling gap            (Next.js/Nuxt CVE class)
```

## 2. Unkeyed-header poisoning

| Exploits | A header the origin reflects into the response but the cache doesn't key on |
|---|---|
| Find | Param Miner (cache-buster on); diff responses with/without the header |
| Confirm | poison your buster key, re-request the SAME key clean → payload served `X-Cache: HIT` |
| Gadgets | `<script src>`/`<link>`/`<base>` import, `Location` redirect, canonical, JSON blob, error-500 DoS |
| Observable | cached responses referencing an unexpected external host |

## 3. Fat GET

```text
Exploits: cache keys the URL only; origin reads parameters from the GET BODY.
Requirement: a stack/framework that reads GET request bodies.
Key benign (?param=benign), body malicious -> poisoned entry under an innocuous key.
```

## 4. Parameter cloaking

```text
Exploits: cache ignores a delimiter the back-end parses (';' Rails/Rack, encoded '&', dup params).
/?utm=1;evil=payload  -> cache keys the "clean" URL, app honors evil=payload.
Pairs with godmode-parameter-pollution. Observable: cache entry keyed on one value, serving another.
```

## 5. Path / delimiter / normalization (Gotta cache 'em all, 2024)

| CDN/origin disagreement | Probe |
|---|---|
| encoded slash `%2f` decoded by one side | `/a%2f%2e%2e%2fstatic/x` |
| dot-segment `%2e%2e` normalized differently | `/..%2f..%2fadmin` |
| delimiter `;` `#` `%00` `%09` `%20` | `/profile;.css`, `/profile%00.css` |
| trailing-slash / case normalization | `/PATH/` vs `/path` |

The cache key maps to one resource (e.g. a static asset it will cache) while the origin serves another (e.g. a dynamic/private page). Enables **both** poisoning and deception.

## 6. Suffix / extension keying → cache deception

```text
Exploits: cache stores by extension (*.css/*.js/*.png) or static prefix (/static/*), origin ignores
          the suffix and serves the authenticated page.
/account/settings/x.css  /account/settings;.css  /account/settings%0a.css
Victim (authenticated) visits -> origin returns their page -> cache stores under the attacker key.
Prove with YOUR OWN two accounts. Observable: CDN entries for *.css/*.js keys returning HTML/account pages.
```

## 7. Vary omission

```text
Exploits: response legitimately varies on a header (Accept, Accept-Language, Accept-Encoding, a
          custom header) that the cache does NOT include in the key.
=> one user's variant is served to another, or an attacker-chosen variant is cached for all.
Fix side: add the header to Vary (or strip it at the edge).
```

## 8. Framework cache-control / props gaps (modern)

```text
Next.js (CVE-2024-46982): x-now-route-matches request header makes a non-dynamic Pages Router SSR route
  pass the internal SSG check, so Next.js itself caches it (s-maxage=1, stale-while-revalidate); with
  __nextDataReq the JSON pageProps is cached for the HTML route (DoS), and reflected getServerSideProps
  values become stored XSS. Fixed 13.5.7 / 14.2.10. Defeats: CDN-side key hardening, because the cache
  that is poisoned is the framework's own.
RSC/flight payloads cached under a shared key.
Nuxt (CVE-2025-27415): /?/_payload.json + a CDN that ignores the query string. Fixed 3.16.0.
Probe on a cache-busted key; verify it caches cross-user.
```

## 9. Smuggling-assisted cache poisoning

```text
A request-smuggling desync (godmode-request-smuggling) can inject a poisoned response directly into
the shared cache — the front-end associates your malicious response with another user's request/key.
High blast radius; strictly within scope + self-keyed PoC only.
```

## 10. What is NOT poisoning (avoid false positives)

```text
- A reflection that does NOT persist in the cache -> plain reflection, not poisoning. Always prove
  the X-Cache: HIT / Age>0 step on the SAME key.
- A response only YOU receive (self-cached, keyed on a header unique to you) -> no cross-user reach.
- Short TTL + no gadget -> transient, low impact; report honestly.
- Cache keys you can't see (internal normalization, Vary, device class) may block cross-user reach;
  confirm the key conceptually before claiming mass impact.
```

## 11. Detection note (for the report)

Tells: requests with unusual `X-Forwarded-*`/`X-Host`/`X-Original-URL` reflected and cached; GET requests with bodies; odd delimiters/encoded traversal in paths; cache entries whose content doesn't match their key; `*.css`/`*.js` keys returning HTML/account pages (deception); `Age>0` on responses that should be `no-store`; site-wide identical redirects/scripts (classic poisoning symptom). Tie the chosen discrepancy to the specific CDN's keying behavior and whether the client's monitoring caught the cross-user serve.
