# SAML Signature-Validation Bypass Playbook — `godmode-saml`

SAML "bypasses" are structural (how the SP resolves and validates XML), not payload-encoding. Each is tied to the SP behaviour it defeats and the observable it leaves. Authorized testing only; forge for test identities only.

---

## 1. "Is anything signed, and is it the right thing?" ladder

| SP behaviour | Bypass |
|---|---|
| validates signature only when present | strip `<Signature>` entirely -> unsigned forged assertion |
| signs Response, reads Assertion (or vice-versa) | edit the UNSIGNED element; if honored -> wrong-scope signature |
| resolves assertion by position/"first match" | XSW: inject a forged sibling/child the resolver picks |
| resolves by ID | XSW5/XSW8: copy the signed element's ID onto your forged one |
| trusts any valid signer | self-sign with your own cert (SAML Raider) -> forge freely |
| pins IdP cert | move from resigning to wrapping / parser differential |

## 2. XSW placement sweep (when one variant fails)

```text
# Vary, until the SP's resolver picks your forged node:
- forged element BEFORE vs AFTER the signed one
- forged INSIDE the signed element's <Object>/<Extensions> vs as a sibling
- forged ID: none / same as signed / unique
- Response-level vs Assertion-level signature target
- duplicate IDs (two elements, same ID) to confuse ID-based resolution
- SAML Raider applies XSW1..XSW8; if all fail, try manual <Extensions> / <Object> nesting
```

## 3. Comment / canonicalization / text-node bypasses (NameID truncation)

```text
# Hit the specific text-extractor behaviour:
<NameID>admin<!---->@attacker.com</NameID>     # getFirstChild returns "admin"
<NameID><!---->admin</NameID>                   # leading comment
<NameID>admin<!-- x -->trailer</NameID>         # non-empty comment
<NameID>admin&#x00;.evil</NameID>               # null byte
# Try empty vs non-empty comments, leading/middle/trailing placement, and &#x00; / &#9; whitespace.
# Canonicalization (C14N) differences: exclusive vs inclusive c14n may include/exclude namespaces the
#   verifier didn't account for. Void canonicalization (CVE-2025-66568): a relative namespace URI
#   (xmlns:ns="1") makes libxml2 C14N fail, Nokogiri returns "" and the digest is taken over "".
```

## 4. Parser-differential / namespace confusion (ruby-saml class)

```text
# The structural bug: verifier and reader are two parsers (REXML vs Nokogiri) or two XPath resolvers.
# Craft a document where:
#   - the verifier's XPath selects a signed, benign node
#   - the application's XPath selects your injected node
# Namespace confusion: redeclare/shadow a namespace prefix so the two parsers bind it differently.
# XML round-trip: a document that re-serializes to different bytes than it parsed from -> sign-vs-read gap.
# Attribute pollution (Fragile Lock): ID vs samlp:ID resolve differently in libxml2 and REXML.
# Check library + version against the bypasses CVE-2024-45409, CVE-2025-25291/25292, CVE-2025-66567/66568
#   (ruby-saml fixed 1.18.0). CVE-2025-54572 is a DoS fixed in 1.18.1, not a bypass.
```

## 5. Replay / recipient / audience bypasses

```text
# No one-time-use: replay the same valid assertion (parallelize to beat late ID tracking).
# NotOnOrAfter not enforced: replay after expiry.
# Missing AudienceRestriction/Recipient check: reuse an assertion minted for SP-A at SP-B.
# IdP-initiated path skips InResponseTo: submit a Response with absent/forged InResponseTo.
# Destination not checked: relay the assertion to a different ACS URL.
```

## 6. Transport layer (rarely relevant)

```text
# Signature-validation libraries seldom sit behind a WAF. If a WAF inspects the SAMLResponse param:
- it is base64 (and deflate for redirect) encoded, so signature-based WAF rules rarely match
- switch POST<->redirect binding; some WAFs model only one
```

## Detection note (for the report)
Tie the working bypass to the exact failed validation: unsigned response accepted, signature over the wrong element, self-signed signer accepted, multiple/duplicate assertion IDs, comment markup in `NameID`, library in a known-vulnerable version range, or cross-SP/replay acceptance. A forged login that lands as a privileged user with no matching IdP auth event *is* the finding.
