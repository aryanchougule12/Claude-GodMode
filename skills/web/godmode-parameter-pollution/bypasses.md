# HPP / Parser-Differential Bypass Tree — `godmode-parameter-pollution`

Every parser-differential class mapped to the WAF+stack combination it defeats and the observable it leaves. The unifying principle: **the WAF and the application must disagree about the request**, so the malicious value is only ever assembled *after* inspection. **Authorized testing only.** `SKILL.md` carries the curated subset.

---

## 1. The differential taxonomy

```text
Where can the WAF and app disagree?
├─ duplicate-parameter resolution   (first vs last vs comma-join vs array)
├─ parameter LOCATION precedence    (query vs body vs cookie vs header)
├─ JSON key selection               (first vs last duplicate key)
├─ JSON type coercion               (scalar vs array vs object)
├─ multipart part selection         (duplicate names, boundary parsing)
├─ content-type interpretation      (WAF models form, app parses JSON — or vice versa)
└─ delimiter/cloaking               (';', encoded '&', array '[]')
```

## 2. Duplicate-resolution mismatch

| WAF reads | App reads | Attack |
|---|---|---|
| first value | last value | put benign in first copy, payload in last (`?p=ok&p=<payload>`) |
| last value | first value | reverse |
| each value in isolation | comma-joined whole | ASP.NET split (`?q=1'&q=alert(1)&q='2`) |
| scalar | array | `?p[]=ok&p[]=<payload>` / Express `qs` |

Resolve the app's behavior empirically (`?p=a&p=b`), then infer the WAF's by putting a clearly-malicious token in one copy and the real payload in another and seeing which is blocked vs which executes.

## 3. ASP.NET comma-join split — the defeat

```text
Defeats: signature WAFs that inspect each parameter value in isolation.
Mechanism: HttpUtility.ParseQueryString() rebuilds ?q=a&q=b as "a,b". The comma must be legal where
           it lands: a JS comma operator, an SQL select-list separator, inside a comment or a
           quoted attribute value (validated shapes: arsenal.md section 7).
Stack requirement: comma-join (ASP.NET / classic ASP) or a Node sink that stringifies an array. Inert where the sink keeps an array (Go, Zope).
Observable: multiple identical param names whose comma-join forms a suspicious token.
```

## 4. Location-precedence mismatch

```text
Defeats: a WAF that inspects only the body (or only the query) while the app trusts the other.
Test matrix: query vs body ; body vs JSON (mixed CT) ; cookie vs query ; header vs body.
Example: POST /transfer?account=victim  with body account=attacker -> app may act on body.
Observable: same security-relevant name present in two locations with different values.
```

## 5. JSON differentials

```text
duplicate key      {"role":"user","role":"admin"}      -> WAF validates "user", app uses "admin"
type coercion      {"filter":["ok","' OR 1=1-- -"]}    -> WAF sees array of strings, app concatenates
two objects     {"a":"ok"} {"a":"<payload>"}         -> streaming decoders (Go json.Decoder) read the first and tolerate the rest; strict parsers reject
comment/trailing   {"a":"<payload>"}//                  -> some parsers tolerate JS-style trailing
Defeats: WAFs whose JSON model differs from the app's parser (WAFFLED: 1,207 bypasses across
         AWS/Azure/Cloud Armor/Cloudflare/ModSecurity).
```

## 6. Multipart differentials (WAFFLED)

```text
- duplicate Content-Disposition name="p": WAF inspects one part, app binds the other.
- boundary with trailing spaces / case-varied "Content-Disposition" header.
- nested boundary or part-level charset= that the WAF doesn't follow.
- CRLF vs LF-only line endings parsed differently by WAF vs app multipart reader.
Defeats: signature WAFs that reassemble multipart bodies differently than the back-end framework.
```

## 7. Content-type confusion

```text
- Send the parameter as JSON when the WAF only models form bodies (or vice versa).
- Mismatched/absent Content-Type that the app sniffs but the WAF trusts literally.
- charset tricks (utf-7/utf-16) so the WAF decodes differently than the app.
```

## 8. Cloaking delimiters

```text
Rails/Rack ';'        /path?utm=1;malicious=payload
encoded '&' %26       /path?a=1%26malicious=payload
array '[]'            /path?p[]=admin&p[]=user
leading/extra '&'     /path?&malicious=payload
Defeats: a front-end/cache that keys/inspects only the "clean" portion while the back-end parses
         the cloaked parameter. Pairs with cache poisoning.
```

## 9. Dead ends (avoid wasted effort)

```text
- Frameworks that REJECT duplicate parameters outright -> move on.
- Splitting where the sink does NOT reassemble into one executable value -> inert.
- Pollution that a CDN/inner proxy strips before the back-end -> test the FULL chain.
- Array/type confusion that only produces 500s -> note it, but it's not the goal; keep PoCs clean.
```

## 10. Detection note (for the report)

Tells: repeated identical parameter names in one request; the same name in query and body; JSON duplicate keys; comma-joined values reassembling to suspicious tokens; multipart with duplicate `Content-Disposition` names or odd boundaries; a cache entry keyed on one value but serving another. Defenders should normalize/canonicalize **before** matching and alert on arity > 1 for sensitive names. Tie the chosen differential to exactly what the client's WAF+parser pairing did or didn't catch.
