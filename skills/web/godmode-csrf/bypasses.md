# CSRF Defense-Bypass Playbook — `godmode-csrf`

Every bypass paired with the exact control it defeats and the observable it leaves. **Authorized testing only.** `SKILL.md` carries the curated subset; this is the exhaustive tree.

---

## 1. SameSite decision tree (read the attribute exactly — it decides everything)

```text
Inspect Set-Cookie on the SESSION cookie:
├─ SameSite=None; Secure         -> cookie sent on all cross-site requests
│                                   => classic cross-site form/GET CSRF works (token permitting)
├─ SameSite=Lax  (attr present)  -> sent only on top-level cross-site GET navigations
│                                   NO POST grace period. Need: a GET-triggerable sink, OR a
│                                   same-site gadget (Strict-style bypass below)
├─ (no SameSite attribute)       -> Chromium defaults to Lax. Historically the "Lax+POST" 2-minute
│                                   window applied to top-level POST navigations (refreshable).
│                                   This is BROWSER-VERSION-SENSITIVE and contested in recent Chrome
│                                   — verify live; never rely on it in a report as a guarantee.
└─ SameSite=Strict               -> never sent cross-site. Need a SAME-SITE execution context:
                                     client-side redirect gadget OR sibling-domain XSS/takeover.
```

Only Chromium (Chrome/Edge) applies Lax-by-default and its 2-minute grace period, which the Chromium SameSite FAQ calls temporary. Firefox and Safari treat an attributeless cookie as `None` (PortSwigger SameSite docs), subject to their default third-party cookie blocking. Test the browsers the target's real users have and state the browser/version in the finding.

## 2. Lax+POST 2-minute window — conditions & refresh

| Defeats | `SameSite` default (attributeless cookie) relying on Lax to block POST |
|---|---|
| Requires | cookie has **no** SameSite attribute; forged request is a **top-level navigation POST** (auto-submit form, not `fetch`/XHR); within ~2 min of cookie issuance |
| Refresh | re-issue the cookie just before firing — `window.open()` an SSO/login-refresh endpoint that sends `Set-Cookie`; each issuance reopens the window |
| Does NOT apply | explicit `SameSite=Lax`; background (non-top-level) requests; browsers that dropped the grace period |
| Observable | top-level POST arriving shortly after a cookie refresh from an external referrer |

## 3. SameSite=Strict bypass — client-side redirect gadget

| Defeats | `SameSite=Strict` (and path-restricted cookies) |
|---|---|
| Mechanism | a JS redirect **within** the target site counts as a same-site navigation, so Strict cookies ARE sent on the resulting request |
| Find | a page doing `location = '/x/' + param` / `location.href = userInput` / `window.open(param)` on the target origin |
| Weaponize | supply a `param` that path-traverses/encodes to the state-changing endpoint |

```text
https://target.example/post/comment/confirmation?postId=../../account/email%3Femail=attacker@evil.test
# browser issues the follow-up AS same-site -> Strict cookie included
```

Only **client-side** redirects (JS). An HTTP 3xx (`Location:`) redirect does **not** inherit same-site context for this purpose. See `godmode-open-redirect` for finding the gadget.

## 4. SameSite=Strict bypass — sibling-domain XSS / subdomain takeover

| Defeats | `SameSite=Strict` (all SameSite values, actually — it's same-site execution) |
|---|---|
| Mechanism | cookies are shared across a site's subdomains; all subdomains are "same-site" |
| Find | any XSS (stored/reflected/DOM) or subdomain takeover on `*.target.example` |
| Weaponize | run JS there to issue the mutating request (or a WebSocket — CSWSH) with Strict cookies attached |
| Observable | request originates from a trusted subdomain context; often invisible to cross-origin monitoring |

## 5. Anti-CSRF token flaw tree

```text
Token present on the request?
├─ NO  -> CSRFable if SameSite permits (above)
└─ YES -> probe (each "accepted" is a finding):
    ├─ remove param entirely      -> "validated only if present"
    ├─ empty value (csrf=)        -> empty accepted
    ├─ another user's token       -> NOT tied to session  => bake your own token into the PoC
    ├─ random same-length token   -> only length/format checked
    ├─ POST->GET downgrade        -> token enforced only on POST
    ├─ predictable/static token   -> guessable/replayable
    ├─ settable double-submit     -> cookie half settable (subdomain/injection) => forge both halves
    └─ token leaks via Referer/URL-> disclosure => replay
```

Double-submit specifics: if the "secret" is just a cookie compared to a body field, and you can set that cookie from a sibling subdomain (or via a cookie-injection/CRLF gadget), set the cookie and the body field to the same attacker value. Signed double-submit (HMAC of session) defeats this.

## 6. Referer / Origin validation weaknesses

| Server logic | Bypass |
|---|---|
| Allows request when `Referer` is **absent** | strip it: `<meta name="referrer" content="no-referrer">`, or `Referrer-Policy: no-referrer` on the PoC |
| `Referer`/`Origin` must **contain** `target.example` | `https://target.example.attacker.test/`, `https://attacker.test/?target.example` |
| Must **start with** `https://target.example` | `https://target.example.attacker.test/` (own the parent) |
| Checks host but not scheme | `http://` downgrade where mixed content is tolerated |
| `Origin` validated **only when present** | some server-side proxies drop `Origin`; downgrade/strip paths |
| Full-origin **exact equality** | no bypass — this is the correct control; pivot to token/SameSite |

## 7. Content-type / method coverage gaps (route past strict JSON checks)

- Server enforces `application/json` on the main route but a **legacy/alias route** accepts form bodies → forge the alias.
- `?_method=` / `X-HTTP-Method-Override` overrides let a simple POST form reach PUT/DELETE/PATCH handlers (Rails/Laravel/Symfony/Spring).
- GraphQL over GET (`?query=mutation{...}`) where the server allows mutations via GET → GET CSRF.
- Some frameworks parse `text/plain` or `multipart/form-data` into the same model as JSON → forge with a simple content type (no preflight).

## 7b. Fetch Metadata (`Sec-Fetch-Site`) policy gaps

| Server policy | Gap to test | Route |
|---|---|---|
| rejects only `cross-site` | `same-site` accepted | sibling-subdomain XSS or takeover sends the request |
| header absent -> allow (fail-open, e.g. Go `http.CrossOriginProtection` when neither `Sec-Fetch-Site` nor `Origin` is present) | requests without the header | clients or proxies that strip it; confirm in the target's real browser before reporting |
| safe methods exempt (GET/HEAD/OPTIONS) | state-changing GET, GraphQL mutations over GET, `?_method=` overrides | top-level GET navigation |
| any header check | request is same-origin | client-side path traversal in a front-end `fetch()` path (CSPT2CSRF, `godmode-cspt`) |

Browsers set `Sec-Fetch-*` themselves and page JS cannot change them, so do not report "header spoofing" from Burp as a bypass: it is not reachable from a victim's browser.

## 8. CORS-assisted CSRF (when a custom header is required)

If the endpoint requires a header a form can't set, but the server reflects the attacker `Origin` with `Access-Control-Allow-Credentials: true`, attacker JS can send the credentialed request *and* set the header, and read the response. That is a CORS flaw enabling a CSRF-class action — triage with `godmode-cors`.

## 9. Detection note (for the report)

Each bypass leaves tells: state-changing requests with an external `Origin`/`Referer`; top-level POST shortly after a cookie refresh (Lax window); requests from a trusted subdomain executing unexpected mutations (sibling XSS); double-submit cookie/body pairs set from an unexpected path; missing/duplicated tokens on successful mutations. The bypass succeeding silently against the client's monitoring *is* the finding — tie each to what their controls did or didn't catch.
