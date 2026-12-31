---
name: godmode-wifi
description: "802.11 Wi-Fi attack-surface overview and entrypoint for authorized wireless assessments: standards (802.11a/b/g/n/ac/ax/be), 2.4/5/6 GHz bands and channels, security modes (Open/OWE, WEP, WPA/WPA2-PSK, WPA3-SAE, WPA/WPA2/WPA3-Enterprise 802.1X, WPS), frame types, and how MFP/802.11w changes the game. Routes you to the right godmode-wifi-* skill for recon, WPA2-PSK handshake/PMKID cracking, WPA3-SAE/Dragonblood, WPA-Enterprise evil-twin RADIUS, WPS Pixie Dust, or evil-twin/rogue-AP. Load this first when scoping any Wi-Fi/wireless engagement or when you need to pick the correct wireless sub-skill."
version: "1.2.0"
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
  - title: "Framing Frames: Bypassing Wi-Fi Encryption by Manipulating Transmit Queues (USENIX Security 2023)"
    url: "https://www.usenix.org/conference/usenixsecurity23/presentation/schepers"
    date: "2023-08"
    kind: talk
  - title: "NVD — CVE-2022-47522 (client-isolation bypass / MacStealer)"
    url: "https://nvd.nist.gov/vuln/detail/CVE-2022-47522"
    date: "2023-04"
    kind: cve
  - title: "bettercap — Wi-Fi module documentation"
    url: "https://www.bettercap.org/modules/wifi/"
    kind: tool
  - title: "wifite2 (kimocoder fork) — automated Wi-Fi auditor"
    url: "https://github.com/kimocoder/wifite2"
    kind: tool
  - title: "hcxdumptool example workflow (BPF scoping, rcascan, 7.x)"
    url: "https://github.com/ZerBea/hcxdumptool/blob/master/docs/example.md"
    kind: docs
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
| 2025-05 | **CVE-2025-27558** — FragAttacks variant against 802.11 mesh (AMPE) | mesh networks in current 802.11 draft | NVD notes it stems from an *incorrect fix* of CVE-2020-24588; verify affected builds before reporting. |
| 2024-05 | **SSID Confusion — CVE-2023-52424** | all clients; WEP, WPA3 SAE-loop, 802.1X/EAP, Mesh AMPE, FILS | 802.11 does not bind SSID into key derivation; victim can be tricked onto a same-credential network with a different SSID, auto-disabling VPNs. Gollier & Vanhoef, WiSec '24. |
| 2023-04 | **"Framing Frames" / MacStealer — CVE-2022-47522** | hotspot/enterprise nets with client isolation; APs buffering for sleeping clients | abuse the unprotected power-save bit + security-context override to make the AP leak queued frames in plaintext / group-key / all-zero key, or to spoof a victim MAC past client isolation. Schepers, Ranganathan & Vanhoef, USENIX Sec '23. |
| 2022-01 | **CVE-2022-23303/23304** — SAE & EAP-pwd cache side-channels | hostapd/wpa_supplicant < 2.10 | *incomplete fix* of 2019-9494/9495; fixed in 2.10 (w1.fi/security/2022-1). See `godmode-wpa3-sae`. |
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

## Command Arsenal

Umbrella capture→crack pipeline and adapter/monitor-mode bring-up. The **exhaustive, per-tool, copy-paste set** — full aircrack-ng suite, hcxdumptool 6.3+/7.x flags (BPF scoping), bettercap `wifi.*`, wifite2, kismet, hashcat modes, and the end-to-end pipelines per security mode — is in [`arsenal.md`](arsenal.md). `godmode-wpa2-psk`, `godmode-wpa3-sae`, `godmode-wpa-enterprise` and `godmode-wps` each carry their own deeper `arsenal.md`; `godmode-wifi-recon` and `godmode-evil-twin` keep everything in their SKILL.md.

```bash
# --- 0. adapter + monitor mode (regulatory domain FIRST - sets legal channels/power) ---
sudo iw reg set US                       # correct country code for the TEST LOCATION
sudo airmon-ng check kill                # stop NetworkManager/wpa_supplicant tug-of-war
sudo airmon-ng start wlan0               # -> wlan0mon
sudo aireplay-ng --test wlan0mon         # MUST say "Injection is working!" before active work

# --- 1. classify everything in range (routes the decision tree) ---
sudo airodump-ng --band abg -w survey --wps --manufacturer wlan0mon

# --- 2a. WPA2-PSK: client-less PMKID (quietest) -> hashcat 22000 ---
sudo airmon-ng stop wlan0mon      # hcxdumptool manages the card itself (plain iface, no airmon)
sudo hcxdumptool -i wlan0 -c 6a --rds=1 --bpf=scope.bpf -w pmkid.pcapng   # scope.bpf from --bpfc
hcxpcapngtool -o hash.hc22000 pmkid.pcapng
hashcat -m 22000 hash.hc22000 rockyou.txt -r rules/best66.rule   # best64.rule before hashcat 7.0

# --- 2b. WPA2-PSK: 4-way handshake (passive, or ONE targeted deauth if permitted) ---
sudo airodump-ng -c <CH> --bssid <BSSID> -w cap wlan0mon
sudo aireplay-ng --deauth 1 -a <BSSID> -c <CLIENT> wlan0mon   # single frame, never a flood

# --- 2c. one-shot automation (wraps capture+convert+crack) ---
sudo wifite -i wlan0mon --kill --dict rockyou.txt             # add --wps / --pmkid / -5 as scoped

# --- 2d. bettercap interactive pipeline ---
sudo bettercap -iface wlan0; # then: wifi.recon on; set wifi.handshakes.file hs.pcap; wifi.assoc all
```

See the decision tree above to pick the path; hand off to the matching `godmode-wifi-*` skill for the full workflow and OPSEC per mode.

## Bypass Playbook & OPSEC

Modern Wi-Fi defenses (PMF/802.11w, client isolation, WIPS, NAC) change which attacks are even possible. The **full cross-cutting bypass playbook** — PMF-aware method selection, client-isolation bypass (MacStealer/Framing Frames), regulatory-domain and DFS handling, rogue-AP/WIPS detection avoidance, MAC-randomization correlation — is in [`bypasses.md`](bypasses.md). Headline mapping:

| Defense | What it blocks | Bypass / workaround |
|---|---|---|
| **PMF required (802.11w)** — WPA3, 6 GHz, hardened WPA2 | spoofed deauth/disassoc (classic eviction) | go **client-less PMKID** or **passive** capture; for Enterprise rely on method negotiation, not eviction; unprotected deauths are now *detection bait* |
| **Client isolation / "AP isolation"** | station-to-station traffic | **CVE-2022-47522** MAC-spoof + power-save security-context override to intercept victim-destined frames (`godmode-krack-fragattacks`) |
| **WIPS rogue-AP containment** | evil-twin / downgrade APs | match BSSID OUI + RSN exactly, minimize beacon airtime, prefer targeted (one-client) rather than broadcast operations, randomize source MAC |
| **Regulatory domain / DFS lockout** | TX on high/DFS 5 GHz + all 6 GHz | `iw reg set` to the correct domain; a mis-set domain silently hides channels and is the #1 cause of "incomplete scope" |
| **MAC randomization (modern clients)** | tracking stations by MAC | correlate by probe-content/timing/sequence number, not MAC alone (`godmode-wifi-recon`) |

---

## Detection / Defender View

This overview-level guidance applies across all Wi-Fi attacks; per-attack specifics are in each sub-skill.

- **WIDS/WIPS** (Cisco CleanAir, Aruba/Mist, Ekahau, Kismet, WatchGuard, TP-Link Omada): detect rogue/evil-twin APs (same SSID, different BSSID/vendor OUI, abnormal signal), deauth/disassoc floods, and spoofed management frames.
- **PMF (802.11w):** with PMF required, spoofed deauths are dropped — both a mitigation and a detection signal (a burst of *unprotected* deauths is anomalous).
- **Rogue-AP correlation:** an SSID appearing on an unexpected channel, BSSID, or OUI; a known SSID suddenly advertised with weaker RSN (downgrade indicator for `godmode-wpa3-sae`/`godmode-wpa-enterprise`).
- **RADIUS logs:** evil-twin Enterprise attacks surface as EAP auth attempts to an unknown NAS / MSCHAPv2 failures (`godmode-wpa-enterprise`).
- **Spectrum/airtime anomalies:** jamming or heavy injection shows as airtime utilization spikes and elevated retransmits.
- **NAC / 802.1X logging:** RADIUS/NAC (Cisco ISE, Aruba ClearPass, FreeRADIUS) records authentications per BSSID/NAS-Identifier and endpoint posture; unknown NAS, off-hours auths, and EAP method anomalies are the Enterprise-side tells (`godmode-wpa-enterprise`).
- **Known WIPS platforms:** Cisco CleanAir/DNA, Aruba/Mist AI, Ekahau, Arista (Mojo) AirTight, WatchGuard, TP-Link Omada — they baseline authorized BSSIDs and alert on new/spoofed ones and management-frame floods; assume anything transmitting is logged.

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
- Framing Frames / MacStealer — CVE-2022-47522, USENIX Sec '23 — https://www.usenix.org/conference/usenixsecurity23/presentation/schepers
- KRACK (Vanhoef, 2017) — https://www.krackattacks.com/
- Full command arsenal: [`arsenal.md`](arsenal.md) · Cross-cutting bypass/OPSEC: [`bypasses.md`](bypasses.md)
- hcxdumptool example workflow (BPF scoping, rcascan, 7.x) — https://github.com/ZerBea/hcxdumptool/blob/master/docs/example.md
