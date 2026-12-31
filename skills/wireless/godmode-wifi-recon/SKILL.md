---
name: godmode-wifi-recon
description: "Wireless reconnaissance for authorized 802.11 assessments: choose the right USB adapter/chipset for monitor mode and packet injection, enable monitor mode with airmon-ng (and kill interfering processes), scan 2.4/5/6 GHz with airodump-ng and kismet, war-drive with GPS, map APs to their clients, read RSN/security capabilities (PMF/MFP, WPS, cipher/auth), and plan channel hopping vs. locking. Load this before any Wi-Fi attack to enumerate targets, pick BSSIDs/channels, and decide which godmode-wifi-* attack applies. Covers hidden SSID discovery, client probe-request harvesting, and signal/location mapping."
version: "1.2.0"
last_verified: "2026-12-25"
category: wireless
surface: "802.11 wireless networks"
severity: medium
difficulty: beginner
triggers:
  - "wifi recon"
  - "monitor mode"
  - "airmon-ng"
  - "airodump-ng scan"
  - "wifi adapter chipset"
  - "kismet"
  - "war driving"
  - "find wifi clients"
  - "channel hopping"
tags:
  - wireless
  - recon
  - monitor-mode
  - scanning
  - wardriving
mitre:
  - T1595
  - T1040
  - T1016
  - T1422
capec:
  - CAPEC-158
  - CAPEC-613
cwe:
  - CWE-200
tools:
  - airmon-ng
  - airodump-ng
  - kismet
  - iw
  - hcxdumptool
  - wash
prerequisites:
  - godmode-rules-of-engagement
  - godmode-wifi
related:
  - godmode-wpa2-psk
  - godmode-wps
  - godmode-evil-twin
  - godmode-wpa-enterprise
authorization: required
sources:
  - title: "Aircrack-ng — airodump-ng documentation"
    url: "https://www.aircrack-ng.org/doku.php?id=airodump-ng"
    kind: docs
  - title: "Aircrack-ng — airmon-ng documentation"
    url: "https://www.aircrack-ng.org/doku.php?id=airmon-ng"
    kind: docs
  - title: "Kismet — Documentation"
    url: "https://www.kismetwireless.net/docs/"
    kind: docs
  - title: "Aircrack-ng — compatible adapters / chipsets"
    url: "https://www.aircrack-ng.org/doku.php?id=compatibility_drivers"
    kind: docs
  - title: "ZerBea — hcxdumptool"
    url: "https://github.com/ZerBea/hcxdumptool"
    kind: tool
  - title: "HackTricks — Pentesting Wifi"
    url: "https://book.hacktricks.xyz/generic-methodologies-and-resources/pentesting-wifi"
    kind: research
  - title: "WiGLE — Wireless Network Mapping (wardriving database)"
    url: "https://wigle.net/"
    kind: tool
  - title: "bettercap — Wi-Fi module documentation"
    url: "https://www.bettercap.org/modules/wifi/"
    kind: tool
  - title: "Kismet — GPS & wardriving / Kismet DB"
    url: "https://www.kismetwireless.net/docs/readme/gps/gps/"
    kind: docs
  - title: "Aircrack-ng — airodump-ng (hidden SSID, ENC/CIPHER/AUTH columns)"
    url: "https://www.aircrack-ng.org/doku.php?id=airodump-ng"
    kind: docs
  - title: "hcxdumptool example workflow (BPF scoping, rcascan, 7.x)"
    url: "https://github.com/ZerBea/hcxdumptool/blob/master/docs/example.md"
    kind: docs
  - title: "airodump-ng source (AKM to AUTH column mapping; no PMF column)"
    url: "https://github.com/aircrack-ng/aircrack-ng/blob/master/src/airodump-ng/airodump-ng.c"
    kind: tool
---

# Wi-Fi Reconnaissance — Adapters, Monitor Mode, Scanning & Mapping

Recon is where wireless engagements are won or lost. Before any attack you need: hardware that can monitor (and ideally inject) on every in-scope band, a clean capture environment, and an accurate map of APs, their clients, channels, and security modes. Getting the adapter and band coverage wrong means silently missing targets.

> **Authorization & RF:** Passive scanning is low-risk but still only for authorized/owned scope. Note that some steps here are passive (listening) while others — deauth-assisted hidden-SSID reveal, active probing — **transmit** and affect others; treat those as active techniques requiring explicit permission. See `godmode-rules-of-engagement` and `godmode-wifi`.

## Quick Workflow

1. **Pick an adapter** that supports monitor mode + injection on the bands in scope (2.4/5/6 GHz).
2. **Prep the host** — kill NetworkManager/wpa_supplicant interference (`airmon-ng check kill`).
3. **Enable monitor mode** (`airmon-ng start`), verify with `iw dev`.
4. **Wide survey** — hop all channels/bands with `airodump-ng --band abg` (or `kismet`) to inventory APs, security modes, WPS, and clients.
5. **Lock & deep-dive** each target — fix channel + BSSID, log to file, enumerate associated clients.
6. **Classify** each target (PSK/SAE/Enterprise/WPS/Open + PMF state) and route to the attack skill (`godmode-wifi`).

---

## Adapter & Chipset Selection

The adapter is the single most important choice. You need: **monitor mode**, **packet injection**, and **band coverage** for the scope. Verify against the Aircrack-ng compatibility list and your kernel's driver support.

| Chipset | Typical use | Notes |
|---|---|---|
| **Atheros AR9271** (e.g. Alfa AWUS036NHA) | 2.4 GHz workhorse | `ath9k_htc`, rock-solid injection, in-kernel; 2.4 GHz only |
| **Ralink RT3070/RT5372** | 2.4 GHz | well supported, cheap |
| **Realtek RTL8812AU** (Alfa AWUS036ACH) | 2.4/5 GHz dual-band | needs `8812au`/aircrack-ng `rtl8812au` DKMS driver; good injection |
| **Realtek RTL8812BU/8814AU** | 2.4/5 GHz, higher power | out-of-tree driver; check current fork |
| **MediaTek MT7612U** (Alfa AWUS036ACM) | 2.4/5 GHz | **mainline `mt76` driver**, excellent monitor/injection, DFS |
| **MediaTek MT7921AU/MT7925** | 2.4/5/**6 GHz** (Wi-Fi 6/6E) | needed to even *see* 6 GHz / Wi-Fi 6E targets; driver maturity varies |

Rules of thumb:
- **Mainline-driver chipsets (mt76, ath9k) are the least painful** — no DKMS breakage on kernel updates.
- To test **5 GHz** you must have a 5 GHz-capable adapter; for **Wi-Fi 6E / 6 GHz** you need modern silicon (MT7921/7925 class).
- Confirm **injection** works before relying on it (test below). Some cards monitor but inject poorly.
- Prefer an external antenna for range; keep TX power legal for your regulatory domain.

```bash
# set regulatory domain (affects available channels / legal TX power)
sudo iw reg set US            # use the correct country code for the test location
iw reg get

# confirm monitor + injection capability
iw list | grep -A8 "Supported interface modes"   # look for "monitor"
```

---

## Host Prep & Monitor Mode

```bash
# 1. identify the interface and driver
iw dev
sudo airmon-ng                     # lists PHY/interface/driver/chipset

# 2. kill processes that will yank the card back to managed mode
sudo airmon-ng check kill          # stops NetworkManager / wpa_supplicant (note what it killed)

# 3. enable monitor mode (creates wlan0mon)
sudo airmon-ng start wlan0
iw dev                             # confirm type "monitor"

# -- manual alternative (no airmon-ng) --
sudo ip link set wlan0 down
sudo iw dev wlan0 set type monitor
sudo ip link set wlan0 up

# 4. (optional) randomize MAC for attribution hygiene
sudo ip link set wlan0 down && sudo macchanger -r wlan0 && sudo ip link set wlan0 up
```

**Verify injection** before trusting it:

```bash
sudo aireplay-ng --test wlan0mon   # "Injection is working!" + lists APs it can reach
```

Restore when done: `sudo airmon-ng stop wlan0mon && sudo systemctl start NetworkManager`.

---

## Wide-Area Survey (inventory everything)

`airodump-ng` is the primary survey tool. The output columns drive the attack decision.

```bash
# all bands (a=5GHz, bg=2.4GHz). Add 6GHz if the adapter/driver support it.
sudo airodump-ng --band abg wlan0mon

# write everything to files for later analysis (pcap + csv + kismet + netxml)
sudo airodump-ng --band abg -w survey --output-format pcap,csv,kismet,netxml wlan0mon

# manufacturer lookup + WPS info in the display
sudo airodump-ng --band abg --manufacturer --wps wlan0mon
```

Reading the output:

| Column | Meaning | Drives |
|---|---|---|
| `BSSID` | AP MAC | target selection; OUI → vendor |
| `PWR` | signal (closer to 0 = stronger) | proximity / which band to work |
| `CH` | channel | lock target here |
| `ENC`/`CIPHER`/`AUTH` | `WPA2 CCMP PSK`, `WPA3 CCMP SAE`, `WPA2 CCMP MGT` (Enterprise), `OPN`, `WEP` | **which attack skill** |
| `ESSID` | network name (`<length: 0>` = hidden) | identify / KARMA fodder |
| lower table `STATION` / `BSSID` | clients and what they're associated to / probing for | client targeting, KARMA |

**MFP / PMF:** airodump-ng has no PMF column. Its AUTH column shows `SAE` (WPA3-Personal, PMF mandatory) or `CMAC` (a SHA-256/SHA-384 AKM, usually deployed with PMF), but the authoritative signal is the RSN capabilities in the beacon: MFPC = PMF capable (optional), MFPR = PMF required. Read them from the survey capture:

```bash
tshark -r survey-01.cap -Y 'wlan.fc.type_subtype == 8 && wlan.rsn.capabilities' \
  -T fields -e wlan.bssid -e wlan.ssid -e wlan.rsn.capabilities.mfpc -e wlan.rsn.capabilities.mfpr | sort -u
```

PMF required defeats spoofed deauth/disassoc; PMF optional only protects clients that negotiated it.

---

## Deep-Dive a Target (lock channel + BSSID)

Channel hopping misses packets; once you've chosen a target, **lock** to its channel and BSSID so you catch handshakes/PMKIDs and enumerate clients.

```bash
# fix channel (-c) and filter to one AP (--bssid); -w saves the capture
sudo airodump-ng -c 6 --bssid AA:BB:CC:DD:EE:FF -w target wlan0mon
# now the STATION rows under this BSSID are the associated clients (targets for deauth/handshake)
```

Channel-hopping vs. locking:
- **Hopping** (default, or `--channel 1,6,11`) = broad discovery, but you may miss the exact moment a handshake happens.
- **Locking** (`-c N`) = reliable capture on a known target. Use a **second adapter** to keep hopping/discovering while the first locks.

---

## Kismet (rich, passive, multi-source)

Kismet is excellent for longer passive surveys, hidden-SSID inference, client tracking, and GPS war-driving. It's passive by design (good OPSEC) and ingests multiple capture sources at once.

```bash
# start kismet on an interface (it puts the card in monitor mode itself)
sudo kismet -c wlan0
# then browse the web UI at http://localhost:2501 (first run sets a login)
# add GPS for wardriving: run gpsd, kismet auto-ingests location per device
sudo gpsd /dev/ttyUSB0 -F /var/run/gpsd.sock
```

Kismet logs to a `.kismet` SQLite DB → export to KML/CSV/WiGLE for mapping. Great for correlating a device's movement and inferring hidden SSIDs from probe/assoc behaviour.

---

## Specific Recon Tasks

### Hidden SSID discovery

A hidden SSID is only hidden in beacons; it's revealed on association. Options:
- **Passive (preferred):** wait for a legitimate client to (re)associate — the SSID appears in probe/assoc frames.
- **Active (transmits — authorization needed):** deauth a connected client to force reassociation and capture the SSID:

```bash
# forces the client to reconnect; the probe/assoc reveals the hidden ESSID
sudo aireplay-ng --deauth 1 -a <AP_BSSID> -c <CLIENT_MAC> wlan0mon
```

Use a **single** deauth, not a flood — minimize disruption. Respect PMF (if required, this won't work).

### Client probe-request harvesting (feeds KARMA/evil-twin)

Clients broadcast probe requests for SSIDs in their Preferred Network List. Harvesting these reveals networks devices "trust" — directly useful for `godmode-evil-twin` (KARMA / known-beacons).

```bash
# passively collect probes; the PROBE column in airodump shows requested SSIDs
sudo airodump-ng wlan0mon        # watch STATION rows' "Probe" field
# or hcxdumptool/hcxlabtool for structured probe + PMKID collection
```

### PMKID / handshake opportunistic capture during recon

`hcxdumptool` can passively/actively collect PMKIDs and handshakes across channels while you survey — feeds `godmode-wpa2-psk`:

```bash
# hcxdumptool 6.3+/7.x: plain interface (it sets monitor mode itself). Passive survey, no attack:
sudo hcxdumptool -i wlan0 --rcascan=passive --rds=3 -F
# opportunistic capture ONLY against in-scope BSSIDs (BPF from --bpfc; see godmode-wpa2-psk):
sudo hcxdumptool -i wlan0 -c 6a --rds=1 --bpf=scope.bpf -w recon.pcapng
```

### WPS enumeration

```bash
# list APs with WPS and whether WPS is locked (drives godmode-wps)
sudo wash -i wlan0mon
```

---

## Current Techniques & Recent CVEs

| Date | Technique | Applies to | Notes |
|---|---|---|---|
| ongoing | **6 GHz / Wi-Fi 6E recon** needs MT7921/7925-class adapters | Wi-Fi 6E/7 targets | 2.4/5 GHz-only cards miss 6 GHz entirely → incomplete scope |
| ongoing | **mac randomization in modern clients** | iOS/Android/Win probe recon | devices rotate MACs; correlate by probe content/timing, not just MAC |
| 2018+ | **hcxdumptool client-less PMKID harvest during recon** | WPA/WPA2-PSK | opportunistic PMKID collection → `godmode-wpa2-psk` |
| ongoing | **PMF-required networks** resist deauth-assisted hidden-SSID reveal | WPA3 / 6 GHz / hardened WPA2 | fall back to passive observation |

## Detection / Defender View

- **Monitor mode itself is passive and nearly invisible** — detection focuses on your *active* steps.
- **Deauth frames** (hidden-SSID reveal, client eviction) are the loudest signal; WIDS flags deauth/disassoc bursts, especially *unprotected* ones on PMF networks.
- **Rogue probe/association patterns** and anomalous new client MACs show up in WIPS client-tracking.
- **War-driving** is undetectable remotely but physically observable (someone with an antenna); covered by physical security.
- Defenders use Kismet/Cisco/Aruba/Mist WIDS to baseline legitimate BSSIDs and alert on new/rogue ones and management-frame anomalies.

## Remediation

- **Enable PMF (802.11w required)** to stop deauth-assisted recon and client eviction.
- **Don't rely on hidden SSIDs** as security — they're revealed on association and leak via client probes; they mainly add management overhead.
- **Deploy WIDS/WIPS** to baseline authorized BSSIDs/clients and alert on rogues and management-frame floods.
- **Client hygiene:** disable auto-join for open/legacy networks and prune stale PNL entries to reduce probe leakage (limits KARMA).
- **Reduce RF spillover:** tune AP power/placement so coverage stays inside the premises.

## Engagement Cheatsheet

```bash
# prep
sudo iw reg set US
sudo airmon-ng check kill
sudo airmon-ng start wlan0
sudo aireplay-ng --test wlan0mon              # confirm injection
# wide survey (all bands) -> inventory + classify
sudo airodump-ng --band abg -w survey --wps --manufacturer wlan0mon
# deep-dive a target (lock channel + bssid, enumerate clients)
sudo airodump-ng -c <CH> --bssid <BSSID> -w target wlan0mon
# wps inventory
sudo wash -i wlan0mon
# passive long survey + GPS mapping
sudo kismet -c wlan0
# classify ENC/AUTH -> route via godmode-wifi decision tree
```

## Pitfalls & OPSEC

- **Band blindness** is the #1 mistake — confirm you can see 5 GHz (and 6 GHz if in scope) before declaring the scan complete.
- **Regulatory domain** limits channels and TX power; set it correctly or you'll miss DFS/high channels (`iw reg set`).
- **Driver fragility:** Realtek out-of-tree drivers break on kernel updates — prefer mainline (mt76/ath9k). Test injection every session.
- **airmon-ng check kill** drops your own connectivity — expected; plan an alternate management path.
- **Deauth for hidden-SSID/handshake is active and noisy** — use the minimum, respect PMF, and only with explicit permission.
- **MAC randomize** your adapter; still, WIPS logs rogue behaviour — keep timestamps for your report.

## Key References

- ATT&CK: T1595 (Active Scanning), T1040 (Network Sniffing), T1016 (System Network Config Discovery), T1422 (IP/network discovery); CAPEC-158 (Sniffing Network Traffic), CAPEC-613 (WiFi MAC Tracking); CWE-200.
- Aircrack-ng — airodump-ng — https://www.aircrack-ng.org/doku.php?id=airodump-ng
- Aircrack-ng — airmon-ng — https://www.aircrack-ng.org/doku.php?id=airmon-ng
- Aircrack-ng — adapter/chipset compatibility — https://www.aircrack-ng.org/doku.php?id=compatibility_drivers
- Kismet documentation — https://www.kismetwireless.net/docs/
- ZerBea — hcxdumptool — https://github.com/ZerBea/hcxdumptool
- HackTricks — Pentesting Wifi — https://book.hacktricks.xyz/generic-methodologies-and-resources/pentesting-wifi
- hcxdumptool example workflow (BPF scoping, rcascan, 7.x) — https://github.com/ZerBea/hcxdumptool/blob/master/docs/example.md
- airodump-ng source (AKM to AUTH column mapping; no PMF column) — https://github.com/aircrack-ng/aircrack-ng/blob/master/src/airodump-ng/airodump-ng.c
