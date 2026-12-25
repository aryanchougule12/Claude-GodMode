# TLS/SSL Testing Arsenal — `godmode-tls-attacks`

Exhaustive, copy-paste recipes for authorized TLS assessment and client/pinning bypass. `SKILL.md` carries the methodology and curated subset. Scanning is non-destructive; active MITM/downgrade and pinning bypass only on endpoints/devices in scope or that you own.

---

## 1. Baseline scans

```bash
# testssl.sh — most complete single-command assessment
testssl.sh --full target:443
testssl.sh -p target:443            # protocols only
testssl.sh -E target:443            # each cipher, per-protocol
testssl.sh -S target:443            # server preference / order
testssl.sh -x '3DES' target:443     # test a specific cipher pattern
testssl.sh -U target:443            # ALL vulnerabilities in one pass
testssl.sh --jsonfile out.json --severity LOW target:443   # machine-readable for CI/diff

# sslyze — fast, scriptable
sslyze --regular target:443
sslyze --json_out out.json target:443
sslyze --certinfo --reneg --heartbleed --robot --fallback --compression target:443

# nmap NSE
nmap -sV --script ssl-enum-ciphers -p 443 target           # per-suite A–F grading
nmap --script ssl-cert,ssl-dh-params,ssl-known-key -p 443 target
nmap --script ssl-heartbleed,ssl-poodle,ssl-ccs-injection -p 443 target
```

A clean result = **TLS 1.2 + 1.3 only**, ECDHE + AES-GCM/ChaCha20-Poly1305 (forward-secret AEAD), valid chain to a trusted root, no vuln flags, HSTS present.

---

## 2. Confirm a specific weak protocol/cipher is actually negotiable

"Offered" in a scanner ≠ "negotiable" with a real client. Prove it with a handshake:

```bash
openssl s_client -connect target:443 -ssl3        </dev/null   # SSLv3 (POODLE)
openssl s_client -connect target:443 -tls1        </dev/null   # TLS 1.0 (BEAST)
openssl s_client -connect target:443 -tls1_1      </dev/null   # TLS 1.1
openssl s_client -connect target:443 -cipher 'RC4'            </dev/null   # RC4
openssl s_client -connect target:443 -cipher '3DES'          </dev/null   # Sweet32
openssl s_client -connect target:443 -cipher 'EXPORT'        </dev/null   # FREAK/Logjam
openssl s_client -connect target:443 -cipher 'aNULL:eNULL'   </dev/null   # anon/NULL
openssl s_client -connect target:443 -cipher 'DEFAULT@SECLEVEL=0'  </dev/null  # force weak w/ modern openssl
# "Cipher is (NONE)" or handshake failure = NOT negotiable; a negotiated suite = finding.
```

Legacy-protocol testing needs an openssl built with them enabled; use a container with old openssl or `testssl.sh`'s bundled binaries if the host openssl refuses SSLv3/TLS1.0.

---

## 3. Historic named attacks (as config checks)

| Attack | CVE | Quick check |
|---|---|---|
| Heartbleed | CVE-2014-0160 | `testssl.sh -H target` / `nmap --script ssl-heartbleed` (one small over-read, never mass-dump prod) |
| POODLE | CVE-2014-3566 | SSLv3 + CBC negotiable → vuln; `testssl.sh -O` |
| BEAST | CVE-2011-3389 | TLS1.0 CBC negotiable |
| CRIME | CVE-2012-4929 | TLS compression on → `testssl.sh -C` |
| BREACH | — | HTTP response compression + reflected secret (app-layer) |
| Sweet32 | CVE-2016-2183 | 3DES/64-bit block negotiable → `testssl.sh -W` |
| FREAK | CVE-2015-0204 | EXPORT_RSA negotiable |
| Logjam | CVE-2015-4000 | EXPORT DHE / weak DH params (<1024) → `ssl-dh-params` |
| DROWN | CVE-2016-0800 | SSLv2 anywhere sharing the RSA key |
| ROBOT | 2017 | RSA key exchange + PKCS#1v1.5 → `sslyze --robot` / `robot-detect` |
| Lucky13 | CVE-2013-0169 | CBC MAC-then-encrypt timing |
| CCS Injection | CVE-2014-0224 | `nmap --script ssl-ccs-injection` |
| Raccoon | CVE-2020-1968 | DH key reuse + TLS ≤1.2 (timing) |

---

## 4. Certificate validation & abuse

```bash
# dump everything a client should validate
openssl s_client -connect target:443 -servername target </dev/null 2>/dev/null \
 | openssl x509 -noout -subject -issuer -dates -ext subjectAltName,keyUsage,basicConstraints -pubkey
# key size / signature algorithm
openssl s_client -connect target:443 </dev/null 2>/dev/null | openssl x509 -noout -text \
 | grep -Ei 'Public-Key|Signature Algorithm'
# chain completeness
openssl s_client -connect target:443 -showcerts </dev/null
# OCSP / revocation
openssl s_client -connect target:443 -status </dev/null | grep -A2 'OCSP Response'
```

Flag: CN/SAN mismatch, expired/not-yet-valid, self-signed/untrusted root, RSA < 2048 / weak curve, MD5/SHA-1 signature, missing SAN (CN-only), over-broad wildcard, name-constraint violation, missing OCSP stapling.

### Client-side validation test (the high-impact finding)

```bash
mitmproxy --mode regular        # client -> mitmproxy -> target; install mitm CA on your test device ONLY
# Then, WITHOUT installing the CA, route the client through the proxy and watch:
#   connects anyway  -> client not validating the chain (CWE-295)
#   wrong-hostname cert accepted -> not checking SAN (CWE-297)
#   expired/self-signed accepted -> no validation
mitmproxy --mode regular --set confdir=~/.mitmproxy  # reuse your CA for repeat tests
```

---

## 5. Certificate / public-key pinning bypass (owned devices)

```bash
# Generic dynamic unpinning
frida -U -f com.target.app -l frida-multiple-unpinning.js --no-pause
objection -g com.target.app explore
#   android sslpinning disable        # OkHttp/TrustManager/Conscrypt/WebView
#   ios sslpinning disable
```

Hook targets by framework:

```javascript
// OkHttp CertificatePinner
Java.use('okhttp3.CertificatePinner').check.overload('java.lang.String','java.util.List')
   .implementation = function(h,p){ return; };
// Default TrustManager
Java.use('javax.net.ssl.X509TrustManager');  // replace with a trust-all in SSLContext.init
// Conscrypt / platform
Java.use('com.android.org.conscrypt.TrustManagerImpl').verifyChain
   .implementation = function(a,b,c,d,e,f){ return a; };
// WebView
Java.use('android.webkit.WebViewClient').onReceivedSslError
   .implementation = function(v,h,e){ h.proceed(); };
```

Native / Flutter (Java-layer hooks won't work — hook BoringSSL):

```bash
# Flutter apps pin in libflutter.so via BoringSSL ssl_crypto_x509_session_verify_cert_chain
# Use disable-flutter-tls-verification / reFlutter, or pattern-scan libflutter and patch the verify fn.
frida -U -f com.target.app -l disable-flutter-tls.js --no-pause
```

Static routes: patch `smali`/`network_security_config.xml` to trust user CAs, or repackage with a user-CA trust anchor and re-sign.

Order of operations when the app has defences: defeat **root/emulator/integrity detection first** (Frida hooks for RootBeer/SafetyNet/Play Integrity), then the pin — otherwise the app exits before you reach the TLS layer.

---

## 6. STARTTLS stripping & command injection

```bash
# confirm STARTTLS is advertised, then test stripping as an active MITM
openssl s_client -starttls smtp -connect mail:25 </dev/null     # smtp (also: imap, pop3, ftp, xmpp, ldap)
testssl.sh -t smtp mail:25
# strip test: as MITM, delete the STARTTLS capability from the plaintext banner;
#   a client that then sends creds in cleartext = CWE-319 finding.
# command-injection/buffering: send plaintext commands before TLS; accepted = vuln.
```

---

## 7. Renegotiation & 0-RTT

```bash
# insecure renegotiation
openssl s_client -connect target:443 </dev/null   # then type: R  (watch for renegotiation; confirm RFC 5746)
testssl.sh -R target:443
# TLS 1.3 0-RTT early-data replay (capture a benign non-idempotent request, replay it)
openssl s_client -connect target:443 -tls1_3 -early_data req.txt </dev/null
#   duplicate side effect (e.g. test item added twice) = replayable 0-RTT finding (RFC 8446 §8).
```

---

## 8. SSH Terrapin (same engagement surface)

```bash
./Terrapin-Scanner --connect target:22      # or: terrapin_scanner -connect target:22
# vulnerable = ChaCha20-Poly1305 or CBC-EtM without strict-kex. Remediate: enable strict kex (modern OpenSSH).
```

---

## 9. Modern / PQ config review notes

- Expect **hybrid post-quantum key exchange** groups (`X25519MLKEM768`, `X25519Kyber768`) on current stacks; verify the server actually prefers a PQ-hybrid group where configured and that legacy groups aren't a silent downgrade lever (cf. OpenSSL `DEFAULT`-keyword group-preference edge case).
- **Raw public keys (RPK)** are off by default but, if enabled, re-test client auth-failure handling (CVE-2024-12797) — a client that doesn't abort on RPK auth failure is MITM-able.
- **Certificate compression** (RFC 8879) enabled → confirm the implementation caps decompressed size (CVE-2025-66199 DoS class).
