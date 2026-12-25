---
name: godmode-wifi
description: "802.11 Wi-Fi attack-surface overview and entrypoint for authorized wireless assessments: standards (802.11a/b/g/n/ac/ax/be), 2.4/5/6 GHz bands and channels, security modes (Open/OWE, WEP, WPA/WPA2-PSK, WPA3-SAE, WPA/WPA2/WPA3-Enterprise 802.1X, WPS), frame types, and how MFP/802.11w changes the game. Routes you to the right godmode-wifi-* skill for recon, WPA2-PSK handshake/PMKID cracking, WPA3-SAE/Dragonblood, WPA-Enterprise evil-twin RADIUS, WPS Pixie Dust, or evil-twin/rogue-AP. Load this first when scoping any Wi-Fi/wireless engagement or when you need to pick the correct wireless sub-skill."
version: "1.0.0"
last_verified: "2026-12-25"
category: wireless
surface: "802.11 wireless networks"
severity: high
difficulty: beginner
triggers:
  - "wifi pentest"
  - "wireless assessment"
  - "802.11 attack"
  - "which wifi skill"
  - "wireless security testing"
  - "wpa wpa2 wpa3"
  - "wifi engagement scoping"
  - "wireless red team"
tags:
  - wireless
  - wifi
  - 802-11
  - overview
  - entrypoint
mitre:
  - T1016
  - T1040
  - T1595
tools:
  - aircrack-ng
  - airodump-ng
  - hcxdumptool
  - hashcat
  - kismet
prerequisites:
  - godmode-rules-of-engagement
related:
  - godmode-wifi-recon
  - godmode-wpa2-psk
  - godmode-wpa3-sae
  - godmode-wpa-enterprise
  - godmode-wps
  - godmode-evil-twin
authorization: required
sources:
  - title: "Aircrack-ng — Documentation"
    url: "https://www.aircrack-ng.org/documentation.html"
    kind: docs
  - title: "HackTricks — Pentesting Wifi"
    url: "https://book.hacktricks.xyz/generic-methodologies-and-resources/pentesting-wifi"
    kind: research
  - title: "Wi-Fi Alliance — WPA3 Specification"
    url: "https://www.wi-fi.org/discover-wi-fi/security"
    kind: standard
  - title: "Mathy Vanhoef — Dragonblood: Attacking the Dragonfly Handshake of WPA3"
    url: "https://papers.mathyvanhoef.com/dragonblood.pdf"
    date: "2019-08"
    kind: research
  - title: "NVD — CVE-2023-52424 (SSID Confusion)"
    url: "https://nvd.nist.gov/vuln/detail/CVE-2023-52424"
    date: "2024-05"
    kind: cve
  - title: "FragAttacks — Fragmentation and Aggregation Attacks"
    url: "https://www.fragattacks.com/"
    date: "2021-05"
    kind: research
---

# Wi-Fi (802.11) — Attack Surface Overview & Router

This is the entrypoint for every authorized Wi-Fi engagement. Wireless differs from wired testing in one decisive way: **the medium is shared radio, so your actions affect everyone in range, including bystanders and systems outside scope.** Transmitting (deauth, rogue APs, injection) can disrupt third parties and, in many jurisdictions, interfering with radio communications is a separate offence from unauthorized computer access. Scope and legality must be nailed down before the first frame goes out.

> **Authorization & RF law:** Wi-Fi testing requires explicit written authorization **and** awareness of RF spillover. Deauthentication, jamming, and rogue APs radiate beyond the target premises and can hit neighbours, guests, and safety systems. Many countries treat intentional RF interference/jamming as illegal regardless of computer-access consent. Confirm the test window, physical location, allowed techniques (is deauth permitted? are rogue APs permitted?), and legal basis. See `godmode-rules-of-engagement`. This skill is for authorized red-team / pentest / CTF / owned-lab use only.

## Quick Workflow (how to use this library)

1. **Scope & legality** — confirm authorization, physical location, SSIDs/BSSIDs in scope, whether active transmission (deauth/rogue AP) is permitted → `godmode-rules-of-engagement`.
2. **Recon** — pick an adapter, enable monitor mode, scan all bands, map APs↔clients, identify security mode per target → `godmode-wifi-recon`.
3. **Classify each target by security mode**, then route to the right skill (table below).
4. **Attack within scope**, capturing the minimum needed to prove impact (a handshake/PMKID, a captured credential, portal creds).
5. **Crack offline** away from the RF environment (no further transmission needed).
6. **Prove impact & report** with remediation — segmentation, PMF, WPA3-only, 802.1X cert validation.

---

## Decision Tree — Which godmode-wifi-* skill?

```
What security mode is the target running? (airodump-ng "ENC/CIPHER/AUTH" columns)
│
├─ Need to find/fingerprint networks & clients first ──────────► godmode-wifi-recon
│
├─ WEP .......................... (legacy, rare) ...............► see note below (aircrack-ng -K/PTW)
│
├─ WPA2-PSK / WPA-PSK  (AUTH PSK, CIPHER CCMP) ...............► godmode-wpa2-psk
│     • 4-way handshake capture OR client-less PMKID
│     • crack hc22000 with hashcat -m 22000
│
├─ WPA3-SAE / WPA3-Personal  (AUTH SAE) .....................► godmode-wpa3-sae
│     • Dragonblood side-channels, transition-mode downgrade
│     • WPA2/WPA3 transition mode → downgrade to PSK handshake
│
├─ WPA2/WPA3-Enterprise  (AUTH MGT, 802.1X/EAP) .............► godmode-wpa-enterprise
│     • evil-twin RADIUS (hostapd-wpe / eaphammer)
│     • capture EAP identities & MSCHAPv2 challenge/response, GTC downgrade
│
├─ WPS enabled  (reaver/wash shows WPS locked=No) ...........► godmode-wps
│     • Pixie Dust offline, online PIN brute, null-PIN
│
└─ Open / captive-portal / client-hijack / KARMA ...........► godmode-evil-twin
      • rogue AP, MANA/KARMA, known-beacons, captive-portal creds
```

**WEP note:** If you still find WEP in scope (legacy OT/ICS, old printers), it is trivially broken — capture IVs with `airodump-ng`, crack with `aircrack-ng -K` (KoreK) or the default PTW attack. It is not worth a dedicated skill; recommend immediate decommissioning in the report.

---

## 802.11 In One Page (what you must know to scope)

### Standards & bands

| Gen | Standard | Band(s) | Notes for testing |
|---|---|---|---|
| Wi-Fi 4 | 802.11n | 2.4 / 5 GHz | HT, still everywhere on IoT |
| Wi-Fi 5 | 802.11ac | 5 GHz | VHT, wide channels |
| Wi-Fi 6 | 802.11ax | 2.4 / 5 GHz | OFDMA; **PMF often negotiated** |
| Wi-Fi 6E | 802.11ax | **6 GHz** | 6 GHz **mandates WPA3 + PMF**; needs a 6 GHz-capable adapter |
| Wi-Fi 7 | 802.11be | 2.4/5/6 GHz | MLO (multi-link); WPA3-only on 6 GHz |

- **2.4 GHz:** channels 1–13 (14 in Japan); non-overlapping 1/6/11. Long range, congested, most IoT.
- **5 GHz:** many channels incl. **DFS** channels (radar avoidance) — some adapters won't TX on DFS.
- **6 GHz:** 802.11ax/be only; WPA3/OWE + PMF mandatory; requires modern hardware to even see.

Your monitor-mode scan must cover **all in-scope bands** — a 2.4 GHz-only adapter silently misses 5/6 GHz targets. See `godmode-wifi-recon` for adapter/chipset selection.

### Security modes (and where each breaks)

| Mode | Auth | How it's attacked | Skill |
|---|---|---|---|
| Open | none | sniff; evil-twin / captive portal | `godmode-evil-twin` |
| OWE (Enhanced Open) | opportunistic ECDH | no PSK to crack; evil-twin still works (no server auth) | `godmode-evil-twin` |
| WEP | RC4 + weak IV | IV collection → `aircrack-ng` PTW (instant) | (legacy) |
| WPA/WPA2-PSK | 4-way handshake (PSK) | capture handshake/PMKID → offline dictionary | `godmode-wpa2-psk` |
| WPA3-SAE | Dragonfly/SAE | side-channel (Dragonblood), transition-mode downgrade | `godmode-wpa3-sae` |
| WPA2/3-Enterprise | 802.1X/EAP + RADIUS | evil-twin RADIUS, EAP cred capture, GTC downgrade | `godmode-wpa-enterprise` |
| WPS | PIN/PBC | Pixie Dust, PIN brute, null-PIN | `godmode-wps` |

### Frames you will touch

- **Management:** beacons (AP advertises SSID/caps/RSN), probe req/resp (clients hunt for known SSIDs — fuels KARMA), auth/assoc, **deauth/disassoc** (the classic eviction primitive).
- **Control:** RTS/CTS/ACK — rarely attacked directly.
- **Data:** the EAPOL 4-way handshake (M1–M4) rides here; so does the PMKID in the first EAPOL message / RSN PMKID field.

### The one thing that changed everything: PMF / 802.11w

**Protected Management Frames (802.11w)** cryptographically protect deauth/disassoc. When PMF is **required** (mandatory in WPA3 and on 6 GHz, optional/transitional in WPA2), spoofed deauth frames are ignored — the classic deauth-to-force-reconnect trick fails. This affects handshake capture (`godmode-wpa2-psk` leans on PMKID instead) and rogue-AP client migration (`godmode-evil-twin`). Always check the RSN capabilities (`MFPC`/`MFPR` bits) during recon.

---

## Current Techniques & Recent CVEs

| Date | Technique / CVE | Applies to | Notes |
|---|---|---|---|
| 2024-05 | **SSID Confusion — CVE-2023-52424** | all clients; WEP, WPA3 SAE-loop, 802.1X/EAP, Mesh AMPE, FILS | 802.11 does not bind SSID into key derivation; victim can be tricked onto a same-credential network with a different SSID, auto-disabling VPNs. Gollier & Vanhoef, WiSec '24. |
| 2021-05 | **FragAttacks — CVE-2020-24586/24587/24588** (+ impl. CVEs 26139–26147) | virtually all Wi-Fi devices since 1997 | design flaws in frame aggregation/fragmentation; plaintext injection / fragment-cache abuse. |
| 2019-08 | **Dragonblood — CVE-2019-9494/9495/9496/9497/9498/9499, CVE-2019-13377** | WPA3-SAE & EAP-pwd (hostapd/wpa_supplicant ≤2.8) | cache/timing side-channels + downgrade; see `godmode-wpa3-sae`. |
| 2018-08 | **PMKID client-less attack** (hash mode 22000/16800) | WPA/WPA2-PSK APs with PMKID in RSN IE | capture without a client; see `godmode-wpa2-psk`. |
| 2017-10 | **KRACK — CVE-2017-13077…13088** | WPA2 4-way/group-key handshake | key reinstallation; largely patched, still relevant on unpatched IoT/OT. |

Always verify CVE numbers and affected versions against the vendor/NVD advisory before putting them in a report — do not cite from memory.

---

## Reconnaissance & Surface Mapping (pointer)

Full methodology — adapter/chipset choice, `airmon-ng` monitor mode, `airodump-ng`/`kismet` multi-band scanning, war-driving, channel hopping, client/AP mapping — lives in **`godmode-wifi-recon`**. The one-liner to classify everything in range:

```bash
# all-channel survey; the ENC/CIPHER/AUTH columns drive the decision tree above
sudo airodump-ng --band abg wlan0mon   # a=5GHz, b/g=2.4GHz; add 6GHz band if adapter supports it
```

---

## Detection / Defender View

This overview-level guidance applies across all Wi-Fi attacks; per-attack specifics are in each sub-skill.

- **WIDS/WIPS** (Cisco CleanAir, Aruba/Mist, Ekahau, Kismet, WatchGuard, TP-Link Omada): detect rogue/evil-twin APs (same SSID, different BSSID/vendor OUI, abnormal signal), deauth/disassoc floods, and spoofed management frames.
- **PMF (802.11w):** with PMF required, spoofed deauths are dropped — both a mitigation and a detection signal (a burst of *unprotected* deauths is anomalous).
- **Rogue-AP correlation:** an SSID appearing on an unexpected channel, BSSID, or OUI; a known SSID suddenly advertised with weaker RSN (downgrade indicator for `godmode-wpa3-sae`/`godmode-wpa-enterprise`).
- **RADIUS logs:** evil-twin Enterprise attacks surface as EAP auth attempts to an unknown NAS / MSCHAPv2 failures (`godmode-wpa-enterprise`).
- **Spectrum/airtime anomalies:** jamming or heavy injection shows as airtime utilization spikes and elevated retransmits.

## Remediation

- **Kill legacy:** no WEP, no WPA/TKIP, no WPS. Prefer **WPA3-only**; if WPA3/WPA2 transition is required, understand the downgrade exposure (`godmode-wpa3-sae`).
- **Enforce PMF (802.11w = required)** everywhere it's supported to blunt deauth/evil-twin migration.
- **Enterprise done right:** EAP-TLS (client certs) or validated PEAP/EAP-TTLS with **server-certificate validation pinned and enforced on clients** (CA + server name), never "don't validate" (`godmode-wpa-enterprise`).
- **Strong PSKs:** long, random passphrases defeat offline dictionary cracking (`godmode-wpa2-psk`).
- **Segmentation:** treat Wi-Fi as untrusted; put guest/IoT on isolated VLANs; require VPN/zero-trust for sensitive access.
- **Deploy WIPS** with rogue-AP containment and monitor for the signals above.

## Engagement Cheatsheet

```bash
# 0. scope + legality (deauth/rogue AP permitted?) -> godmode-rules-of-engagement
# 1. recon: adapter -> monitor mode -> all-band survey
sudo airmon-ng start wlan0
sudo airodump-ng --band abg wlan0mon            # classify ENC/AUTH per target
# 2. route by security mode (decision tree above):
#    PSK      -> godmode-wpa2-psk   (handshake / PMKID -> hashcat -m 22000)
#    SAE      -> godmode-wpa3-sae   (downgrade / Dragonblood)
#    802.1X   -> godmode-wpa-enterprise (eaphammer evil-twin RADIUS)
#    WPS      -> godmode-wps        (pixiewps / reaver)
#    Open/OWE -> godmode-evil-twin  (rogue AP / captive portal / KARMA)
# 3. crack/analyze OFFLINE (no further TX), prove impact, report with remediation
```

## Pitfalls & OPSEC

- **RF spillover is real:** your deauth/rogue AP reaches neighbours and bystanders. Keep TX power low, prefer client-less/passive techniques (PMKID, sniffing) where possible, and never transmit outside the authorized window/location.
- **Legal double-jeopardy:** interfering with radio communications (jamming, mass deauth) can be a separate offence from unauthorized access. Get deauth/rogue-AP explicitly in writing.
- **Band blindness:** a 2.4 GHz-only adapter misses 5/6 GHz targets — scope is incomplete. Verify band coverage (`godmode-wifi-recon`).
- **PMF breaks old playbooks:** confirm MFP state before relying on deauth.
- **MAC/identity:** your adapter MAC and rogue-AP SSID are logged by WIPS — randomize MAC and plan for attribution in the report.
- Crack **offline and off-site** — once you have the capture, no more transmission is needed.

## Key References

- ATT&CK: T1016 (System Network Config Discovery), T1040 (Network Sniffing), T1595 (Active Scanning); T1557.004 (Evil Twin), T1498 (Network DoS) appear in sub-skills.
- Aircrack-ng documentation — https://www.aircrack-ng.org/documentation.html
- HackTricks — Pentesting Wifi — https://book.hacktricks.xyz/generic-methodologies-and-resources/pentesting-wifi
- Wi-Fi Alliance — Security / WPA3 — https://www.wi-fi.org/discover-wi-fi/security
- Dragonblood (Vanhoef & Ronen, 2019) — https://papers.mathyvanhoef.com/dragonblood.pdf
- FragAttacks (Vanhoef, 2021) — https://www.fragattacks.com/
- SSID Confusion — CVE-2023-52424 — https://nvd.nist.gov/vuln/detail/CVE-2023-52424
- KRACK (Vanhoef, 2017) — https://www.krackattacks.com/
