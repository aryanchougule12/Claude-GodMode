---
name: godmode-tls-attacks
description: "TLS/SSL transport-security testing for authorized pentest and config review: protocol and cipher downgrade (SSLv2/3, TLS 1.0/1.1, EXPORT/anon/RC4/3DES, FREAK/Logjam/DROWN class), historic chosen-plaintext/oracle issues as config checks (POODLE, BEAST, CRIME/BREACH, Heartbleed, ROBOT, Sweet32, Lucky13), certificate-validation flaws (hostname/CN/SAN mismatch, expired/self-signed/weak-key/MD5-SHA1 chains, name-constraint and trust bugs), certificate/public-key pinning bypass on mobile and thick clients, STARTTLS stripping, SSH Terrapin prefix-truncation downgrade (CVE-2023-48795), and TLS 1.3 0-RTT early-data replay. Covers testing with testssl.sh, sslyze, nmap ssl-enum-ciphers, and openssl s_client. Load when assessing an HTTPS/TLS endpoint, MITM posture, mTLS, or a client that pins certificates."
version: "1.2.0"
last_verified: "2026-12-25"
category: crypto
surface: "TLS/SSL transport security (servers, clients, mTLS, mobile pinning)"
severity: high
difficulty: advanced
triggers:
  - "tls testing"
  - "ssl scan"
  - "cipher downgrade"
  - "testssl"
  - "sslyze"
  - "certificate validation bypass"
  - "certificate pinning bypass"
  - "poodle beast heartbleed"
  - "robot attack"
  - "terrapin"
  - "0-rtt replay"
  - "starttls stripping"
  - "weak ciphers"
tags:
  - tls
  - ssl
  - mitm
  - certificates
  - pinning
  - downgrade
mitre:
  - T1557
  - T1600.001
  - T1040
cwe:
  - CWE-295
  - CWE-326
  - CWE-327
  - CWE-757
  - CWE-297
capec:
  - CAPEC-94
  - CAPEC-220
  - CAPEC-459
tools:
  - testssl.sh
  - sslyze
  - nmap
  - openssl
  - mitmproxy
  - frida
  - objection
prerequisites:
  - godmode-rules-of-engagement
related:
  - godmode-crypto-attacks
  - godmode-jwt
authorization: required
sources:
  - title: "testssl.sh — TLS/SSL command-line tester"
    url: "https://testssl.sh/"
    kind: tool
  - title: "SSLyze — fast TLS configuration scanner"
    url: "https://github.com/nabla-c0d3/sslyze"
    kind: tool
  - title: "OWASP WSTG — Testing for Weak Transport Layer Security (WSTG-CRYP-01)"
    url: "https://owasp.org/www-project-web-security-testing-guide/stable/4-Web_Application_Security_Testing/09-Testing_for_Weak_Cryptography/01-Testing_for_Weak_Transport_Layer_Security"
    kind: standard
  - title: "Terrapin Attack (SSH prefix truncation) — CVE-2023-48795"
    url: "https://terrapin-attack.com/"
    date: "2023-12"
    kind: research
  - title: "RFC 8446 — The Transport Layer Security (TLS) Protocol Version 1.3 (0-RTT replay §8, E.5)"
    url: "https://www.rfc-editor.org/rfc/rfc8446"
    date: "2018-08"
    kind: standard
  - title: "ROBOT Attack — Return Of Bleichenbacher's Oracle Threat"
    url: "https://robotattack.org/"
    date: "2017-12"
    kind: research
  - title: "CVE-2024-12797 — OpenSSL raw public keys (RPK) in TLS/DTLS: client may miss server auth failure (MITM)"
    url: "https://openssl-library.org/news/secadv/20250211.txt"
    date: "2025-02"
    kind: advisory
  - title: "CVE-2025-66199 — OpenSSL TLS 1.3 certificate-compression excessive memory allocation (handshake DoS)"
    url: "https://cve.circl.lu/cve/CVE-2025-66199"
    date: "2025"
    kind: cve
  - title: "RFC 8996 — Deprecating TLS 1.0 and TLS 1.1"
    url: "https://www.rfc-editor.org/rfc/rfc8996"
    date: "2021-03"
    kind: standard
  - title: "Terrapin scanner — SSH prefix-truncation downgrade detection"
    url: "https://github.com/RUB-NDS/Terrapin-Scanner"
    date: "2023-12"
    kind: tool
  - title: "HackTricks — Pentesting SSL/TLS (443) and pinning bypass"
    url: "https://book.hacktricks.wiki/en/network-services-pentesting/pentesting-web/index.html"
    kind: research
  - title: "Frida 17.0.0 release notes (API removals, bridges split out)"
    url: "https://frida.re/news/2025/05/17/frida-17-0-0-released/"
    date: "2025-05-17"
    kind: docs
  - title: "objection CLI source (1.12: -n/start replace -g/explore)"
    url: "https://github.com/sensepost/objection/blob/master/objection/console/cli.py"
    date: "2025-11"
    kind: tool
---

# TLS/SSL Attacks — Offensive Testing Methodology

Most TLS findings on a modern engagement are *configuration* findings: legacy protocols still enabled, weak cipher suites negotiable, a certificate chain that clients shouldn't trust, or a client that fails to validate the server at all. The spectacular named attacks (POODLE, BEAST, Heartbleed, ROBOT) are now mainly used as **config checks** — their presence proves a server is years behind. The still-live, high-value work is downgrade/MITM positioning, certificate-validation and pinning bypass on clients, and TLS 1.3 0-RTT replay.

> **Authorization:** Active MITM, downgrade, and certificate interception affect live traffic and clients. Only test endpoints and apps within written scope or your own lab. Pinning bypass on a mobile app is usually fine on a device you own; intercepting a third party's traffic is not. See `godmode-rules-of-engagement`.

## Quick Workflow

1. **Baseline scan** the endpoint: protocols, cipher suites, cert chain, known-vuln flags (`testssl.sh`, `sslyze`, `nmap --script ssl-enum-ciphers`).
2. **Triage protocol/cipher downgrade:** is SSLv3/TLS1.0/1.1, RC4, 3DES, EXPORT, or anon/NULL negotiable? Each is a finding and a MITM lever.
3. **Validate the certificate** the way a real client should (hostname, chain, expiry, key size, signature alg) — and check whether the *client* actually does.
4. **For clients/mobile:** attempt interception with your CA; if it fails, identify and bypass pinning.
5. **Check STARTTLS / 0-RTT / renegotiation** edge cases.
6. **Report** with the concrete weak config lines and the remediated baseline.

---

## Reconnaissance & Baseline Scanning

```bash
# testssl.sh — the most complete single-command assessment
testssl.sh --full https://target:443
testssl.sh -p -s -P -S target:443     # protocols, std ciphers, preference, cert
testssl.sh --vulnerable target:443    # POODLE/BEAST/CRIME/ROBOT/Heartbleed/Sweet32/Logjam...

# sslyze — fast, scriptable, JSON output for CI
sslyze --regular target:443
sslyze --json_out out.json target:443

# nmap enumeration + per-suite strength grading
nmap -sV --script ssl-enum-ciphers -p 443 target

# manual negotiation to confirm a specific weak protocol/cipher is accepted
openssl s_client -connect target:443 -tls1            # legacy proto accepted?
openssl s_client -connect target:443 -cipher 'DEFAULT@SECLEVEL=0:RC4'  # weak cipher?
openssl s_client -connect target:443 -servername target -showcerts    # chain + SNI
```

Interpreting results: a clean report shows **only TLS 1.2/1.3**, forward-secret AEAD suites (ECDHE + AES-GCM/ChaCha20-Poly1305), a valid chain to a trusted root, and no vuln flags.

---

## Protocol & Cipher Downgrade

A server that still offers legacy protocols/ciphers lets a MITM force a weak channel (or enables the historic oracle attacks). Flag and, where in scope, demonstrate negotiation:

| Weak item | Why it matters | Associated attack |
|---|---|---|
| SSLv2 | export ciphers, shared RSA key reuse across servers | **DROWN** (CVE-2016-0800) |
| SSLv3 | CBC MAC-then-encrypt padding | **POODLE** (CVE-2014-3566) |
| TLS 1.0/1.1 | CBC IV predictability; deprecated (RFC 8996) | **BEAST** (CVE-2011-3389) |
| RC4 | biased keystream | plaintext recovery over many sessions |
| 3DES (64-bit block) | birthday bound on long connections | **Sweet32** (CVE-2016-2183) |
| EXPORT RSA/DH | 512-bit keys factorable/computable | **FREAK**, **Logjam** (CVE-2015-0204 / CVE-2015-4000) |
| anon/NULL/no-FS | no auth / no forward secrecy | trivial MITM |
| RSA key exchange + PKCS#1v1.5 | padding oracle on TLS handshake | **ROBOT** (2017), **Marvin** timing |

Downgrade in practice: as an active MITM, strip ALPN/offered versions or tamper the ClientHello so the server/client settle on the weakest mutually supported option. TLS 1.3 adds downgrade-protection sentinels in the server random; TLS 1.2 `fallback` abuse is blunted by `TLS_FALLBACK_SCSV` — check both are enforced.

---

## Historic Oracle/Chosen-Plaintext Attacks (as config checks)

Treat these as "is the server patched/hardened?" indicators; full exploitation is rarely needed to call the finding.

- **Heartbleed (CVE-2014-0160):** OpenSSL heartbeat over-read leaks up to 64 KB of server memory (keys, sessions). `testssl.sh -H target` or `nmap --script ssl-heartbleed`. Still found on forgotten appliances.
- **POODLE (SSLv3) / BEAST (TLS1.0 CBC):** CBC plaintext recovery via a padding/IV weakness; disable SSLv3/TLS1.0.
- **CRIME / BREACH:** compression oracle (TLS-level CRIME; HTTP-level BREACH) recovering secrets from length side-channel — disable TLS compression; for BREACH, mitigate at app layer (no secrets in compressed responses with reflected input).
- **ROBOT (2017):** modern return of Bleichenbacher's RSA PKCS#1v1.5 oracle in many vendors' TLS stacks — any RSA-key-exchange suite is suspect; prefer ECDHE-only and verify with testssl `--vulnerable`.
- **Lucky13 / Sweet32:** timing on CBC MAC; 64-bit-block birthday — disable CBC-MtE and 3DES.

---

## Certificate Validation Flaws

Two questions: (1) is the *server's* chain actually valid, and (2) does the *client* properly reject bad certs?

Server-side checks (what a client *should* enforce):
```bash
openssl s_client -connect target:443 -servername target 2>/dev/null </dev/null \
 | openssl x509 -noout -subject -issuer -dates -ext subjectAltName -pubkey
# Flag: CN/SAN mismatch, expired/not-yet-valid, self-signed/untrusted root,
#       RSA < 2048 / weak curve, MD5/SHA-1 signature, missing SAN (CN-only),
#       wildcard scope too broad, name-constraint violations.
```

Client-side validation testing (the high-impact finding): stand up a MITM with your own CA and see what the client accepts.
```bash
mitmproxy --mode regular    # client -> mitmproxy -> target; install mitm CA on your test device only
```
A client that connects through your proxy **without** your CA installed is not validating the chain (CWE-295). Also test: wrong-hostname cert (does it check SAN?), expired cert, self-signed, and a cert for a *different* in-scope host (name confusion).

---

## Certificate / Public-Key Pinning Bypass (mobile & thick clients)

Pinning makes a client reject even a valid CA-signed cert unless it matches a pinned cert/SPKI. To intercept a pinned app on a device **you own**:

```bash
# Android/iOS, dynamic unpinning with Frida (device you control, debuggable build)
frida -U -f com.target.app -l frida-multiple-unpinning.js
# objection wraps common bypasses
objection -n com.target.app start
#   android sslpinning disable        # OkHttp/TrustManager/Conscrypt/WebView hooks
#   ios sslpinning disable
# static route: patch smali/network_security_config, or repackage with a user-CA trust anchor
```

Common pin locations to hook: `OkHttpClient`/`CertificatePinner`, `X509TrustManager.checkServerTrusted`, `TrustManagerImpl.verifyChain`, Conscrypt, Flutter (`ssl_crypto_x509_session_verify_cert_chain` in `libflutter`), Xamarin, and native BoringSSL `SSL_CTX_set_custom_verify`. Flutter and native-pinned apps often need a native-level Frida hook, not the Java-only bypass.

---

## STARTTLS, Renegotiation, 0-RTT

- **STARTTLS stripping:** on SMTP/IMAP/POP3/FTP/XMPP, an active MITM can delete the `STARTTLS` capability from the plaintext banner so the client never upgrades (CWE-319). Test by removing/garbling the capability and confirming the client falls back to cleartext. Also test STARTTLS command injection / buffering (plaintext commands accepted before TLS).
- **Insecure renegotiation (CVE-2009-3555):** client-initiated or unauthenticated renegotiation allowing prefix injection — `openssl s_client` then type `R`; confirm RFC 5746 secure renegotiation is required.
- **TLS 1.3 0-RTT (early data) replay:** early-data is **replayable by design** (RFC 8446 §8, §E.5). If the app accepts *state-changing* requests over 0-RTT, a captured early-data record can be replayed to repeat the action (e.g. a non-idempotent POST). Test by replaying a captured 0-RTT request and watching for duplicate side effects. Remediation is app-layer: only idempotent GETs over 0-RTT, or disable early data.
- **SSH Terrapin (CVE-2023-48795):** not TLS, but the same engagement surface — a prefix-truncation **downgrade** on the SSH transport (ChaCha20-Poly1305 / CBC-EtM with BPP sequence numbers) lets a MITM silently drop extension-negotiation messages, weakening the connection. Detect with the Terrapin scanner; remediate by enabling `strict kex` (modern OpenSSH).

---

## Current Techniques & Recent CVEs

| Date | Technique / CVE | Applies to | Notes / Source |
|---|---|---|---|
| 2025-02 | **CVE-2024-12797** — TLS/DTLS **raw public keys (RPK)**: a client may fail to detect that the server was not authenticated, enabling MITM | OpenSSL 3.2–3.4 apps using `SSL_VERIFY_PEER` + RPK | RPK off by default; fixed 3.4.1/3.3.3/3.2.4; high severity — OpenSSL advisory 2025-02-11 |
| 2025 | **CVE-2025-66199** — TLS 1.3 **certificate-compression** triggers excessive memory allocation → handshake DoS (no memory corruption / disclosure) | OpenSSL 3.3–3.6 servers/clients with cert compression | low severity; patch or cap decompressed cert size |
| 2023-12 | **Terrapin — CVE-2023-48795** prefix-truncation downgrade | SSH (ChaCha20-Poly1305, CBC-EtM) | fixed by strict-kex; also AsyncSSH CVE-2023-46445/46446 — terrapin-attack.com |
| 2023-09 | **Marvin** RSA PKCS#1v1.5 timing oracle (ROBOT successor) | TLS stacks still offering RSA kex / libs | prefer ECDHE-only; see godmode-crypto-attacks |
| ongoing | **0-RTT early-data replay** | TLS 1.3 servers accepting non-idempotent early data | RFC 8446 §8 — restrict to idempotent requests |
| ongoing | **Post-quantum / hybrid KEX rollout** (`X25519MLKEM768` becoming a default group) — downgrade/negotiation edge cases & group-selection bugs (cf. OpenSSL `DEFAULT`-keyword group-pref issue) | TLS 1.3 servers/clients with PQ hybrid groups | new config-review surface: verify the preferred group actually negotiates and legacy groups aren't a downgrade lever |
| 2021-03 | **TLS 1.0/1.1 formally deprecated (RFC 8996)** | any endpoint still offering them | now a baseline finding |

Verify every CVE and affected-version range against the vendor advisory before reporting.

---

## Technique Arsenal

The commands above cover the common path. The **full arsenal** — every weak-protocol/cipher confirmation one-liner, per-vuln `testssl.sh`/`sslyze`/`nmap` flag, certificate-abuse recipes (hostname/SAN/chain/weak-key/expired), the complete per-framework pinning-bypass script set (OkHttp/TrustManager/Conscrypt/Flutter/Xamarin/BoringSSL/Cordova), STARTTLS-strip harnesses, 0-RTT replay capture/replay, and the Terrapin check — is in [`arsenal.md`](arsenal.md). Load it for the exhaustive per-weakness set.

```bash
# baseline + machine-readable output for CI/diffing
testssl.sh --full --jsonfile out.json target:443
sslyze --json_out out.json target:443
nmap -sV --script ssl-enum-ciphers,ssl-cert,ssl-dh-params -p 443 target
# confirm a specific weak item is actually negotiable (offer != accept)
openssl s_client -connect target:443 -tls1_1 </dev/null              # legacy proto?
openssl s_client -connect target:443 -cipher 'DEFAULT@SECLEVEL=0:3DES:RC4' </dev/null
# pinning bypass on an owned device
objection -n com.target.app start   # android sslpinning disable
frida -U -f com.target.app -l frida-multiple-unpinning.js
```

## Bypass Playbook

Getting past the transport defence itself — downgrade enforcement, HSTS, pinning, mTLS, and 0-RTT protections — each tied to what it defeats and what it leaves observable. The **full playbook** (active-MITM ClientHello tampering, `TLS_FALLBACK_SCSV` probing, HSTS-strip/`sslstrip`+preload nuances, SNI/ALPN confusion, mTLS client-cert theft/reuse, Flutter/native deep-pinning, root/integrity-detection defeat ordering) is in [`bypasses.md`](bypasses.md).

```text
Downgrade protection (FALLBACK_SCSV) -> only matters if a weak proto is offered at all; prove the weak proto is negotiable first
HSTS                                  -> first-visit / non-preloaded hosts strippable; preload+includeSubDomains closes it
Certificate pinning (Java layer)      -> Frida/objection hooks; Flutter/native need BoringSSL-level hooks
Pinning + root/integrity detection    -> defeat detection FIRST (Frida RootBeer/SafetyNet hooks), then the pin
mTLS                                   -> extract client cert+key from the app/keystore, replay via mitmproxy --set client_certs
```

---

## Proving Impact (Safe PoC)

- For weak config, the PoC is the **scan output line** showing the negotiated weak protocol/cipher, plus an `openssl s_client` handshake confirming acceptance — non-destructive.
- For client validation/pinning, show the intercepted plaintext request/response in mitmproxy on a device you own, with the sensitive values redacted.
- For 0-RTT replay, demonstrate a single duplicated *benign* action (e.g. a test item added twice), not a destructive one.
- Do **not** mass-dump memory with Heartbleed on production — a single small over-read confirming the leak is sufficient.

## Detection / Defender View

- **Scanning:** repeated full handshakes cycling protocols/ciphers from one source (testssl/sslyze/nmap fingerprint); Heartbleed probes = malformed heartbeat requests.
- **MITM/downgrade:** unexpected CA in client cert chains, certificate-change alerts, HSTS/HPKP (where used) violations, sudden drop to legacy protocol versions.
- **STARTTLS stripping:** connections that stay plaintext when policy requires TLS; monitor for missing STARTTLS upgrades.
- **0-RTT:** duplicate early-data requests / idempotency-key collisions.
- **Hunt:** TLS inventory drift (new weak suites enabled), expired/soon-expiring certs, and clients connecting with unexpected trust anchors.

## Remediation

- **Protocols:** TLS 1.2 + 1.3 only; disable SSLv2/3, TLS 1.0/1.1 (RFC 8996). Enable downgrade protection (`TLS_FALLBACK_SCSV`).
- **Ciphers:** forward-secret AEAD only (ECDHE + AES-GCM / ChaCha20-Poly1305); remove RC4, 3DES, EXPORT, anon/NULL, and RSA key exchange (ROBOT/Marvin). Disable TLS compression (CRIME).
- **Certificates:** 2048-bit+ RSA or P-256+/Ed25519, SHA-256 signatures, valid SAN, automated renewal; enable OCSP stapling; deploy HSTS (`includeSubDomains; preload`).
- **Clients:** validate the full chain + hostname; pin to SPKI (not leaf cert) with a backup pin and a safe rotation plan; never ship debug trust-all `TrustManager`/`verify` overrides.
- **STARTTLS:** enforce TLS (MTA-STS/DANE for mail); reject commands before TLS; require RFC 5746 secure renegotiation.
- **0-RTT:** restrict to idempotent requests or disable early data.
- **SSH:** enable strict-kex (Terrapin); prefer modern KEX/MACs.

## Engagement Cheatsheet

```bash
# 1. baseline
testssl.sh --full target:443 ; sslyze --regular target:443
nmap -sV --script ssl-enum-ciphers -p 443 target
# 2. confirm a weak proto/cipher is actually accepted
openssl s_client -connect target:443 -tls1 </dev/null
# 3. inspect cert
openssl s_client -connect target:443 -servername target </dev/null | openssl x509 -noout -subject -dates -ext subjectAltName
# 4. client/mobile interception
mitmproxy --mode regular        # then on owned device:
objection -n com.target.app start   # android sslpinning disable
# 5. SSH downgrade
./terrapin_scanner -connect target:22
```

## Pitfalls & OPSEC

- A cipher *offered* isn't always *negotiable* with a given client — confirm with an actual handshake, not just the capability list.
- Heartbleed/weak-config scanners can crash fragile appliances — throttle and warn the client.
- Pinning bypass needs an owned/debuggable device; some apps add integrity/root detection that must be handled first.
- 0-RTT replay only matters for non-idempotent endpoints — don't over-call it on GETs.
- testssl/sslyze versions matter: use current builds so new checks (e.g. Terrapin, TLS 1.3 nuances) are included.

## Key References

- CWE-295 (improper cert validation), CWE-326/327 (weak/ broken crypto), CWE-297 (host mismatch), CWE-757 (downgrade); CAPEC-94/220/459; ATT&CK T1557, T1600.001, T1040.
- testssl.sh — https://testssl.sh/ ; SSLyze — https://github.com/nabla-c0d3/sslyze
- OWASP WSTG-CRYP-01 — https://owasp.org/www-project-web-security-testing-guide/
- Terrapin — https://terrapin-attack.com/ ; ROBOT — https://robotattack.org/
- RFC 8446 (TLS 1.3, 0-RTT) — https://www.rfc-editor.org/rfc/rfc8446 ; RFC 8996 (deprecate TLS 1.0/1.1) — https://www.rfc-editor.org/rfc/rfc8996
- OpenSSL advisories: CVE-2024-12797 (RPK MITM) — https://openssl-library.org/news/secadv/20250211.txt ; CVE-2025-66199 (cert-compression DoS) — https://cve.circl.lu/cve/CVE-2025-66199
- HackTricks TLS/pinning — https://book.hacktricks.wiki/
- Companion files: [`arsenal.md`](arsenal.md) (full scan/cert/pinning recipes), [`bypasses.md`](bypasses.md) (downgrade/HSTS/pinning/mTLS bypass playbook)
- Frida 17.0.0 release notes (API removals, bridges split out) — https://frida.re/news/2025/05/17/frida-17-0-0-released/
- objection CLI source (1.12: -n/start replace -g/explore) — https://github.com/sensepost/objection/blob/master/objection/console/cli.py
