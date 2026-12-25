# Crypto Oracle & Countermeasure Bypass Playbook — `godmode-crypto-attacks`

Defeating the defences meant to close a crypto oracle. Each item is tied to the countermeasure it beats and the observable it leaves. Authorized testing only — oracle attacks are high-volume and high-impact.

---

## 1. Generic error page / merged failure responses

**Defeats:** the "we return the same 500 for all decrypt failures" countermeasure.

The error *string* may be uniform while the side channels are not. Switch your distinguisher to:
- **Response length** — a valid-padding path often continues to a parse/DB step that changes body length.
- **Response time** — valid padding triggers extra work (MAC verify, deserialization); invalid short-circuits.
- **HTTP status nuance** — 500 vs 502 vs connection-reset, or a subtly different redirect.
- **Second-order effects** — a valid decrypt enqueues a job, writes a log, or sets a cookie you can observe elsewhere.

```python
# turn timing into a boolean oracle: median of k samples, compare against a known-bad baseline
import statistics, time
def timed(send, payload, k=15):
    xs = []
    for _ in range(k):
        t = time.perf_counter(); send(payload); xs.append(time.perf_counter()-t)
    return statistics.median(xs)
def oracle(payload, bad_baseline, thresh): return timed(send, payload) > bad_baseline + thresh
```

## 2. Constant-time MAC comparison

**Defeats:** encrypt-then-MAC with a constant-time tag compare (the "right" fix for Lucky13-style attacks).

If the MAC check is constant-time but the **padding check runs first or separately**, you still have a CBC padding oracle. Likewise for PKCS#1: the HMAC/signature compare may be hardened while the **PKCS#1 parse** (type-byte/separator scan) is not — that's exactly the Marvin surface. Attack the *earliest* non-constant-time step in the pipeline, not the final compare.

## 3. Rate limits / anti-automation on the oracle endpoint

**Defeats:** per-IP/-session request throttling intended to make oracle attacks impractical.

- **Maximise information per query** — binary-search bytes; for Bleichenbacher, prefer the trimming/parallel variants (Bardou et al. optimisations) that cut query counts by 1–2 orders of magnitude.
- **Parallelise across sessions/sources** within RoE; resume from saved interval state so a throttle/crash doesn't restart the attack.
- **Checkpoint** recovered intermediate bytes / intervals to disk — these attacks run for hours.
- **Timing oracles** need *more* samples under jitter; co-locate (same VPC/region) and use statistical tests (box test, Mann–Whitney) rather than single measurements.

## 4. "We use AES/RSA, so we're secure" (primitive-focus fallacy)

**Defeats:** the assumption that a strong primitive implies a strong system.

Always attack the **seam**, never the cipher:
- Mode of operation (ECB structure, CBC malleability, CTR/GCM nonce reuse).
- IV/nonce generation (predictable, counter reuse, static IV).
- MAC construction (`H(secret||msg)` length-extension vs HMAC; MAC-then-encrypt vs encrypt-then-MAC).
- Padding scheme (PKCS#7 oracle, PKCS#1v1.5 oracle).
- Key/nonce/token randomness (non-CSPRNG → PRNG recovery).
- Signature verification (accepts `alg:none`, missing checks, ECDSA `s`/`r` range).

## 5. Padding-oracle hardening (random-padding / fixed-response)

**Defeats:** servers that try to mask padding errors by returning a fixed response or decrypting to random on failure.

- The **timing** of the downstream processing still differs; fall back to a timing oracle.
- If the server replaces invalid plaintext with random and still *processes* it, a **format/parse oracle** (does the app accept the "plaintext"?) can replace the padding oracle.
- For AEAD done wrong (decrypt-then-use-before-verify — "release of unverified plaintext", RUP), the use of unverified plaintext is itself the oracle.

## 6. Deterministic-signature / RFC 6979 claims

**Defeats:** "we use RFC 6979 so nonces are safe."

- Verify it's actually deterministic: sign the *same* message twice and compare `r` — a differing `r` on identical input means non-deterministic `k` (re-opens reuse/bias attacks).
- Fault/glitch on deterministic ECDSA still recovers the key (one correct + one faulted signature of the same message) — note it where fault injection is in scope.
- Partial nonce leakage (cache/branch side channels) defeats determinism too — see the lattice/HNP recovery in `arsenal.md`.

## Detection note (for the report)

Every oracle attack is **loud**: thousands–millions of near-identical decrypt/sign submissions to one endpoint, elevated "decryption/padding/parse failed" counters, and (for timing) a client taking precise repeated measurements from a close network vantage. The bypass that matters in the writeup is *which countermeasure the client thought protected them and why it didn't* — tie the finding to that gap and recommend AEAD + OAEP/PSS + CSPRNG + deterministic-or-verified nonces.
