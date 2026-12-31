# WPA2/WPA3-Enterprise Bypass & OPSEC Playbook — `godmode-wpa-enterprise`

Each enterprise control mapped to the technique that beats it (or that it defeats), and the observable it leaves. Cross-cutting Wi-Fi controls live in the umbrella `godmode-wifi/bypasses.md` — read both. You handle **real credentials**: authorized/in-scope only, strict storage/destruction per ROE.

---

## 1. The EAP method matrix drives everything

```
AUTH MGT (802.1X) ─ inspect eap.type first
 ├─ EAP-TLS (13) ──────── mutual certs; no password ─► evil-twin yields nothing; steal client key/cert or pivot
 ├─ PEAP (25) ─────────── MSCHAPv2 inner ─► if cert not validated: harvest+crack, or CVE-2023-52160 no-cred associate
 ├─ EAP-TTLS (21) ─────── PAP inner = CLEARTEXT; MSCHAPv2 inner = crackable
 ├─ EAP-GTC (6) ───────── cleartext token ─► the downgrade target
 └─ EAP-FAST (43) ─────── PAC-based; anonymous provisioning can be abused on misconfig
```

Harvest usernames passively first (`crEAP`) to know who you're targeting and to build a spray list.

## 2. Server-certificate validation — the one control that matters

Evil-twin RADIUS works **only** when the client fails to properly validate the RADIUS server certificate. Failure modes, weakest to strongest:

| Client config | Attacker outcome |
|---|---|
| No validation ("don't check certificate") | full MSCHAPv2 harvest; **CVE-2023-52160** can skip phase-2 and associate the victim with no creds |
| CA pinned, server name NOT pinned | any cert issued by that CA (often a public CA) is accepted → look-alike cert from the same CA works |
| CA + server name/subject pinned, user cannot override | evil-twin **fails** — the correct config; report as a working control |
| EAP-TLS mutual certs | no password at all; attack the endpoint/private key |

**CVE-2023-52160** (wpa_supplicant ≤2.10) raised the stakes: unverified-cert PEAP is now a direct *association* bypass (EAP-TLV Success before phase-2), not merely a cred-capture risk. Patch >2.10 closes it regardless of profile.

## 3. When the password is too strong to crack — relay

MSCHAPv2 with a strong random password may resist offline cracking. **EAP relay (wpa_sycophant + hostapd-mana)** sidesteps cracking entirely: relay the victim's inner authentication live to the real AP so the attacker's own supplicant authenticates. No password is ever recovered — you get network access directly. Needs a victim to authenticate against your twin while you hold a live session to the real AP.

## 4. Method downgrade (GTC / PAP)

The AP drives EAP method negotiation, so a rogue AP steers clients to the weakest method they'll accept:
- **GTC downgrade** → cleartext token (no crack). eaphammer `--negotiate gtc-downgrade`, or `--negotiate weakest`.
- **TTLS-PAP** inner → cleartext credentials in the captured inner tunnel.
- Mobile clients often renegotiate readily; upstream hostapd has no planned structural fix, so this stays viable against permissive clients. Defeated by disabling weak inner methods on clients.

## 5. MSCHAPv2 → NT hash → pass-the-hash

MSCHAPv2 reduces to recovering the NT hash via three DES operations on the same challenge hash. The NT hash is zero-padded to 21 bytes, so the third DES key has only 2^16 unknown values, and the first two 56-bit keys fall to a single 2^56 DES sweep (Marlinspike/Hulton 2012; Microsoft MSRC, 2012-08-20). That recovers the NT hash whatever the *password* strength. The hosted crack.sh service has been down since at least 2022, so run the search yourself with `hashcat -m 14000` after `ntlmv1-multi --mschapv2` (a full 2^56 search; plan for multi-GPU time), or shuck with `hashcat -m 27000` against known NT hashes. The NT hash alone enables **pass-the-hash** into Active Directory — coordinate with `godmode-ad-recon` and `godmode-lateral-movement`. A single captured domain credential usually unlocks far more than the Wi-Fi.

## 6. WPA3-Enterprise / 192-bit (CNSA)

Mandates stronger crypto, **server-cert validation**, and PMF — raising the bar. Where properly deployed, evil-twin should fail. Standard WPA2-Enterprise (and transition configs) remain the soft target; confirm which the client actually runs.

## 7. OPSEC checklist (enterprise engagements)

- You are impersonating the corporate SSID and capturing **real employee creds** — tightest handling of all Wi-Fi attacks. Designated test account/device where possible.
- The twin **transmits** and shows to WIPS as a same-SSID/unexpected-BSSID/OUI AP; RADIUS logs show EAP to an unknown NAS, MSCHAPv2 failures, and GTC/weak-method requests. Minimize airtime, match OUI/RSN, prefer one targeted client.
- eaphammer's negotiation produces **EAP-Nak storms** a WIDS can flag — expect to be logged.
- Deauth-to-migrate is noisy and hits bystanders — minimize, respect PMF, only if permitted.
- Look-alike certs raise success but increase detectability and legal sensitivity — stay in scope.
- Store captured creds encrypted, redact usernames in reports as agreed, destroy on schedule; never reuse beyond proof-of-impact.
