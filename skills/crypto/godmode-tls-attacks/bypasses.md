# TLS Transport-Defence Bypass Playbook — `godmode-tls-attacks`

Getting past the transport defence itself. Each item names what it defeats and the observable it leaves. Active MITM/downgrade affects live traffic — in-scope endpoints and owned devices only.

---

## 1. Protocol/cipher downgrade (active MITM)

**Defeats:** a server/client that *offers* weak options "for compatibility."

As an on-path MITM, tamper the ClientHello (strip `supported_versions`, remove strong cipher suites / ALPN, drop the `supported_groups` you don't want) so both sides settle on the weakest mutually supported option. Then exploit the resulting legacy channel (POODLE/BEAST/RC4/Sweet32).

```text
Defeated by: TLS 1.3 downgrade sentinels in ServerRandom (last 8 bytes DOWNGRD\x01/\x00) and TLS_FALLBACK_SCSV.
Prove first:  the weak protocol/cipher is actually negotiable (arsenal.md §2) — otherwise downgrade is moot.
Observable:   sudden drop to a legacy version/suite; ServerRandom sentinel mismatch; FALLBACK_SCSV inhibited_subprotocol alert.
```

## 2. HSTS

**Defeats:** HTTP→HTTPS redirect-only sites (sslstrip-style cleartext interception).

- **First-visit / TOFU gap:** a host not in the browser's HSTS cache and **not preloaded** is strippable on the user's first contact — downgrade the initial HTTP request and keep the user on cleartext.
- **Scope gaps:** HSTS without `includeSubDomains` leaves subdomains strippable; `max-age=0` or short max-age weakens it.
- **Closed by:** HSTS with `includeSubDomains; preload` + submission to the preload list (shipped in browsers → no TOFU window).
- **Observable:** cleartext HTTP where policy requires TLS; missing/weak `Strict-Transport-Security` header.

## 3. Certificate / public-key pinning

**Defeats:** a client that rejects even a valid CA-signed cert unless it matches the pin.

Layered approach (device you own):
1. **Java/Kotlin layer** — Frida/objection hooks on `CertificatePinner`, `X509TrustManager.checkServerTrusted`, `TrustManagerImpl.verifyChain`, Conscrypt, WebView `onReceivedSslError`.
2. **Native/Flutter/Xamarin** — Java hooks fail; hook BoringSSL `ssl_crypto_x509_session_verify_cert_chain` in `libflutter.so`/`libssl`, or use `disable-flutter-tls-verification`/reFlutter.
3. **Static** — patch `network_security_config.xml` / smali, repackage with a user-CA anchor, re-sign.

```text
Defeated by: pin to SPKI (not leaf) with a backup pin; native/obfuscated pinning; attestation.
Order:       beat root/emulator/integrity detection (RootBeer/SafetyNet/Play Integrity) BEFORE the pin, or the app exits early.
Observable:  Frida server / injected gadget on device; repackaged+re-signed APK; traffic suddenly visible in mitmproxy.
```

## 4. mTLS (client-certificate auth)

**Defeats:** a server that requires a valid client certificate.

- **Extract** the client cert+key from the app's keystore/bundle (often a `.p12`/`.bks` with a hardcoded or recoverable password, or in the Keychain/KeyStore — pull with Frida).
- **Replay** it from your interception proxy: `mitmproxy --set client_certs=/path/client.pem`.
- If the key is in a hardware-backed keystore and non-exportable, you must proxy *through* the app (hook the TLS call) rather than extract.

```text
Defeated by: hardware-backed non-exportable keys + attestation; short-lived certs.
Observable:  client cert used from an unexpected host/IP; cert serial reuse across sources.
```

## 5. SNI / ALPN / host confusion

**Defeats:** front-end routing and WAF/CDN that key on SNI.

- **SNI vs Host mismatch:** send SNI for an allowed vhost but a `Host:` header for a restricted one (domain fronting–style) where the edge trusts SNI only.
- **ALPN confusion:** offer/deny `h2`/`http/1.1` to steer which backend parser handles the request (pairs with request smuggling — see `godmode-request-smuggling`).
- **Encrypted ClientHello (ECH):** where deployed, SNI-based filtering is blind — note it as a monitoring gap, not an attack.

## 6. Origin-direct (bypass the TLS edge entirely)

**Defeats:** a cloud TLS front (Cloudflare/Akamai) doing the inspection/termination.

Find the origin IP (crt.sh / historical DNS / SSRF leak / favicon hash / misconfigured mail record) and connect directly, skipping the edge's TLS policy and WAF:

```bash
curl --resolve target.com:443:<origin-ip> https://target.com/           # direct to origin
openssl s_client -connect <origin-ip>:443 -servername target.com </dev/null
```

Observable: origin receiving traffic that didn't traverse the edge; cert on origin differs from edge.

## 7. 0-RTT replay (protection bypass)

**Defeats:** TLS 1.3 servers that accept early data for state-changing requests.

Capture a benign early-data request and replay the 0-RTT record; a duplicated side effect proves it. Anti-replay (single-use tickets / strike registers / idempotency keys) closes it. Only meaningful on non-idempotent endpoints — don't over-call it on GETs.

## Detection note (for the report)

Downgrade/MITM shows up as unexpected CA in client chains, certificate-change alerts, ServerRandom downgrade-sentinel mismatches, and sudden legacy-protocol negotiation. Pinning bypass leaves a Frida/gadget footprint and a repackaged app. The finding that matters is *which transport defence the client relied on and the exact gap that defeated it* — tie it to the remediated baseline (TLS 1.2/1.3 AEAD-only, HSTS preload, SPKI pin + backup, hardware-backed mTLS keys, 0-RTT restricted).
