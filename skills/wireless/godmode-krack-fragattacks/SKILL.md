---
name: godmode-krack-fragattacks
description: "Wi-Fi protocol attacks against WPA/WPA2/WPA3 clients and APs: KRACK key-reinstallation (4-way, group, FT, TDLS, PeerKey, WNM-sleep handshakes), and FragAttacks fragmentation/aggregation design flaws (mixed-key, fragment-cache, A-MSDU injection) plus the plaintext/EAPOL-forwarding implementation bugs. Covers building a rogue-channel-based MitM, nonce/IV reuse to decrypt or replay frames, plaintext-frame and aggregation injection to exfiltrate data or punch packets into a protected network, supplicant/driver testing with Vanhoef's test suites, and mapping affected stacks (wpa_supplicant, hostap, Linux/Android/iOS/macOS/Windows, embedded). Load when assessing a WPA2/WPA3 network's resistance to key reinstallation or frame-fragmentation injection, or when testing a client supplicant/driver for these classes."
version: "1.2.0"
last_verified: "2026-12-25"
category: wireless
surface: "Wi-Fi (802.11) WPA/WPA2/WPA3 clients and access points"
severity: high
difficulty: advanced
triggers:
  - "krack"
  - "key reinstallation attack"
  - "fragattacks"
  - "wpa2 nonce reuse"
  - "wifi fragmentation attack"
  - "aggregation attack a-msdu"
  - "wpa3 downgrade"
  - "supplicant testing"
  - "mixed key attack"
tags:
  - wifi
  - 802-11
  - wpa2
  - wpa3
  - mitm
  - protocol
mitre:
  - T1557
  - T1040
  - T1200
cwe:
  - CWE-323
  - CWE-294
owasp:
  - "WSTG-CRYP-01"
tools:
  - krackattacks-scripts
  - fragattacks
  - hostapd
  - wpa_supplicant
  - aircrack-ng
  - wireshark
prerequisites:
  - godmode-rules-of-engagement
related:
  - godmode-deauth-disassoc
  - godmode-bluetooth-classic
authorization: required
sources:
  - title: "KRACK Attacks: Breaking WPA2 (Vanhoef & Piessens, official site)"
    url: "https://www.krackattacks.com/"
    date: "2017-10"
    kind: research
  - title: "Key Reinstallation Attacks: Forcing Nonce Reuse in WPA2 (CCS 2017 paper)"
    url: "https://papers.mathyvanhoef.com/ccs2017.pdf"
    date: "2017-10"
    kind: research
  - title: "krackattacks-scripts (test tool)"
    url: "https://github.com/vanhoefm/krackattacks-scripts"
    kind: tool
  - title: "FragAttacks: Fragmentation & Aggregation Attacks (official site)"
    url: "https://www.fragattacks.com/"
    date: "2021-05"
    kind: research
  - title: "Fragment and Forge: Breaking Wi-Fi Through Frame Aggregation and Fragmentation (USENIX Security 2021)"
    url: "https://papers.mathyvanhoef.com/usenix2021.pdf"
    date: "2021-08"
    kind: research
  - title: "fragattacks test tool"
    url: "https://github.com/vanhoefm/fragattacks"
    kind: tool
  - title: "NVD — CVE-2017-13077 (KRACK PTK-TK reinstallation)"
    url: "https://nvd.nist.gov/vuln/detail/CVE-2017-13077"
    date: "2017-10"
    kind: cve
  - title: "NVD — CVE-2020-24586 (FragAttacks fragment cache)"
    url: "https://nvd.nist.gov/vuln/detail/CVE-2020-24586"
    date: "2021-05"
    kind: cve
  - title: "NVD — CVE-2025-27558 (FragAttacks A-MSDU aggregation variant in 802.11 mesh / AMPE)"
    url: "https://nvd.nist.gov/vuln/detail/CVE-2025-27558"
    date: "2025-05-21"
    kind: cve
  - title: "hostap security advisories (w1.fi) — KRACK & FragAttacks fix versions"
    url: "https://w1.fi/security/"
    kind: advisory
  - title: "fragattacks README (research/ setup, fragattack.py test table)"
    url: "https://github.com/vanhoefm/fragattacks/blob/master/README.md"
    kind: tool
  - title: "krackattacks-scripts README (test-client and FT test usage)"
    url: "https://github.com/vanhoefm/krackattacks-scripts/blob/research/README.md"
    date: "2024-12"
    kind: tool
---

# KRACK & FragAttacks — Wi-Fi Protocol Attacks

KRACK (2017) and FragAttacks (2021), both from Mathy Vanhoef, are protocol- and implementation-level flaws in the 802.11 standard itself — they survive WPA2 *and* partly WPA3, and affect essentially every Wi-Fi stack ever shipped. They do not crack the PSK; they abuse how handshakes install keys and how frames are fragmented/aggregated to decrypt, replay, or inject frames into an encrypted network. These are precise, client-side MitM attacks: you win by owning the RF path to one supplicant, not by brute force.

> **Authorization:** Transmitting on Wi-Fi channels, operating a rogue AP, and forcing clients off their network is regulated in most jurisdictions and can disrupt production networks and bystanders. Only test devices and networks inside a written, authorized scope, ideally in RF-shielded conditions or a controlled lab. Confirm scope, channels, and spectrum rules first. See `godmode-rules-of-engagement`.

## Quick Workflow

1. **Scope the target supplicant/AP**: capture its OS/driver/firmware (vendor beacon, `wpa_supplicant`/`hostapd` version, chipset). Patch status per CVE is device- and firmware-specific — enumerate it, don't assume.
2. **Stand up the test rig**: a known-good Atheros/mt76 card for the attacker AP, Vanhoef's patched-`hostap` test scripts (they host their own test AP or act as the client, no MitM needed for detection). Live exploitation of an existing network needs a channel-based MitM (clone the AP on a *different* channel), not a classic same-channel race.
3. **KRACK**: run the key-reinstallation test suite against the handshake(s) the client uses (4-way, group, FT/802.11r, TDLS, WNM-sleep). A vulnerable client reinstalls the PTK/GTK → nonce/IV reuse → decrypt/replay.
4. **FragAttacks**: run the fragmentation/aggregation test suite. Prove mixed-key or fragment-cache reassembly, or A-MSDU/plaintext injection, to exfiltrate client data or inject frames into the protected network.
5. **Prove impact safely**: decrypt one benign frame, or inject a single marked packet to a controlled host; capture a PCAP. Never pivot into live client traffic beyond the minimal PoC.
6. **Report** per-CVE applicability, affected firmware, and remediation (`godmode-reporting`).

---

## Background: why these work

- **KRACK** abuses that a supplicant will *reinstall* an already-in-use session key (PTK-TK, GTK, IGTK, or peer keys) if it receives a retransmitted handshake message. Reinstalling resets the nonce/replay counter, so the same keystream is reused. The channel-based MitM is what lets the attacker withhold the client's handshake ACK and force the AP (or the client) to retransmit at the right moment.
- **FragAttacks** abuses 802.11 frame **fragmentation** and **aggregation (A-MSDU)**. Three are *design* flaws present even in correct implementations; the rest are widespread *implementation* flaws where stacks accept plaintext or mis-reassemble fragments.

### CVE map (cite the specific one in reports)

| CVE | Class | What reinstalls / is accepted |
|---|---|---|
| CVE-2017-13077 | KRACK design | Reinstall pairwise key (PTK-TK), 4-way handshake |
| CVE-2017-13078 | KRACK design | Reinstall group key (GTK), 4-way handshake |
| CVE-2017-13079 | KRACK design | Reinstall integrity group key (IGTK), 4-way handshake |
| CVE-2017-13080 | KRACK design | Reinstall GTK, group-key handshake |
| CVE-2017-13081 | KRACK design | Reinstall IGTK, group-key handshake |
| CVE-2017-13082 | KRACK design | Accept retransmitted FT (802.11r) Reassoc Req, reinstall PTK-TK |
| CVE-2017-13084 | KRACK design | Reinstall STK, PeerKey handshake |
| CVE-2017-13086 | KRACK design | Reinstall TPK, TDLS handshake |
| CVE-2017-13087 / 13088 | KRACK design | Reinstall GTK / IGTK on WNM-Sleep-Mode response |
| CVE-2020-24588 | FragAttacks design | Accept non-SPP A-MSDU frames (aggregation attack) |
| CVE-2020-24587 | FragAttacks design | Reassemble fragments encrypted under different keys (mixed-key) |
| CVE-2020-24586 | FragAttacks design | Fragments not cleared from memory on (re)connect (fragment cache) |
| CVE-2020-26140/26143 | FragAttacks impl | Accept plaintext (fragmented) data frames in a protected net |
| CVE-2020-26144 | FragAttacks impl | Accept plaintext A-MSDU starting with RFC1042/EAPOL EtherType |
| CVE-2020-26145 | FragAttacks impl | Accept plaintext broadcast fragments as full frames |
| CVE-2020-26139 | FragAttacks impl | Forward EAPOL frames from unauthenticated sender |
| CVE-2020-26146/26147 | FragAttacks impl | Reassemble non-consecutive PN / mixed enc+plaintext fragments |
| CVE-2020-26141/26142 | FragAttacks impl | Skip TKIP MIC on fragments / treat fragment as full frame |

---

## Reconnaissance & Surface Mapping

```bash
# Identify target BSSID, channel, cipher suite, 802.11r/w/k/v support
sudo airodump-ng --band abg wlan0mon            # note WPA2 vs WPA3 (AUTH column); read PMF/11r from the RSN/MDE fields in tshark
# Decode beacon/assoc capabilities for FT, PMF, TDLS
sudo tshark -i wlan0mon -Y 'wlan.fc.type_subtype==0x08' \
  -T fields -e wlan.ssid -e wlan.rsn.akms -e wlan.rsn.capabilities.mfpc -e wlan.rsn.capabilities.mfpr
```

- **PMF/MFP** (802.11w) does **not** fix KRACK/FragAttacks (it protects management frames, not key install / fragmentation), but it blocks the deauth you may want for forcing reconnects — plan the MitM accordingly.
- **802.11r (FT)** enables CVE-2017-13082, a particularly reliable KRACK variant because FT reassoc does not need the client to first disconnect.
- Record the client's exact driver/firmware: KRACK patching is per-supplicant (`wpa_supplicant` ≥ 2.7 fixed most), FragAttacks impl bugs are per-driver/chipset.

---

## Detection & Triage (is the target vulnerable?)

Use the author's test suites — they are the ground truth and non-destructive.

### KRACK — test a client

```bash
git clone https://github.com/vanhoefm/krackattacks-scripts
cd krackattacks-scripts/krackattack && ./build.sh && ./pysetup.sh
sudo ./disable-hwcrypto.sh            # then reboot; every session: sudo su; source venv/bin/activate
./krack-test-client.py                # 4-way handshake PTK reinstall (most important test)
./krack-test-client.py --tptk         # same after a forged M1 (also --tptk-rand)
./krack-test-client.py --group        # group-key handshake GTK reinstall
./krack-test-client.py --replay-broadcast ; ./krack-test-client.py --gtkinit
# Verdicts: "IV reuse detected ... Client reinstalls the pairwise key in the 4-way handshake (this is bad)",
#           "usage of all-zero key detected ... (this is very bad)", or "client DOESN'T reinstall ... (this is good)"
```

The script hosts its own test AP (SSID `testnetwork`, PSK `abcdefgh`, interface set in `hostapd/hostapd.conf`); join the target to it and let it take a DHCP lease. It is a test harness, not a MitM.

### FragAttacks — test a client or AP

```bash
git clone https://github.com/vanhoefm/fragattacks.git fragattacks
cd fragattacks/research && ./build.sh && ./pysetup.sh     # every session: sudo su; source venv/bin/activate
# --ap = test a CLIENT (tool hosts testnetwork/abcdefgh); omit --ap and fill client.conf to test an AP
./fragattack.py wlan0 --ap ping                 # sanity: must succeed
./fragattack.py wlan0 --ap ping I,E,E           # sanity: normal fragmented ping
./fragattack.py wlan0 --ap ping I,E --amsdu     # non-SPP A-MSDU accepted (CVE-2020-24588)
./fragattack.py wlan0 --ap ping I,F,BE,AE       # mixed key (CVE-2020-24587)
./fragattack.py wlan0 --ap ping I,E,R,AE        # fragment cache (CVE-2020-24586)
./fragattack.py wlan0 --ap ping I,P             # plaintext frame accepted (CVE-2020-26140/26143)
```

`TEST COMPLETED SUCCESSFULLY` means that path is accepted → vulnerable; `Test timed out!` means not shown (cache tests are flaky, repeat them). Full test-to-CVE table: [arsenal](arsenal.md).

---

## Exploitation

### Channel-based Machine-in-the-Middle (the enabler)

Both families need a MitM that can **selectively drop/forward/delay** frames without breaking encryption. Clone the real AP on a **different channel**:

```bash
# The public scripts test for the flaw; they do not stand up this MitM. Conceptually:
# 1. rogue AP = same SSID/BSSID, DIFFERENT channel (CSA beacon lures the client over)
# 2. attacker relays encrypted frames both ways, choosing when to withhold ACKs
#    so the AP/client retransmits a handshake message at the chosen moment.
# FT/11r AP test: wrap your own wpa_supplicant (key_mgmt=FT-PSK), then roam with wpa_cli
./krack-ft-test.py wpa_supplicant -D nl80211 -i wlan0 -c network.conf
```

Because the frames stay encrypted on the real network and you only control *timing*, this works even though you never learn the PMK.

### KRACK — decrypt / replay after reinstallation

Once the client reinstalls a key, nonce/replay counters reset and keystream is reused:

- **TKIP/GCMP**: keystream reuse → XOR known-plaintext frames to recover keystream, decrypt subsequent frames; GCMP additionally leaks the authentication key, enabling forging *both* directions.
- **CCMP**: primarily enables **replay** and one-directional decryption of captured frames.
- Practical PoC: force group-key reinstallation (CVE-2017-13080) → replay a broadcast/multicast frame the client accepts.

### FragAttacks — inject into a protected network

- **Mixed-key (CVE-2020-24587)**: send fragment 1 under the old key and fragment 2 after a rekey; a vulnerable stack reassembles them, letting you smuggle an attacker-chosen packet.
- **Fragment-cache (CVE-2020-24586)**: inject fragment 1 before the victim connects; when the victim connects and sends fragment 2, the cache completes your packet (e.g., a forged ICMP/DNS response) → exfiltration primitive.
- **A-MSDU (CVE-2020-24588)**: craft a frame whose plaintext payload is interpreted as an A-MSDU subframe; the first subframe's destination is attacker-chosen. The classic PoC marshals this into a packet routed to the attacker (the "crafting IP packets" trick in the paper).
- **Plaintext injection (CVE-2020-26140/26144/26145)**: on stacks that accept plaintext in a protected net, inject frames with no encryption at all — the simplest and most devastating impl bug; test these first.

### WPA3 relevance

WPA3-SAE fixes the PSK-cracking angle but **not** KRACK group-key or FragAttacks: SAE still uses the 4-way handshake for key derivation and 802.11 fragmentation/aggregation unchanged. Also check for Dragonblood downgrade (separate skill scope) if WPA3-Transition is enabled.

---

## Command Arsenal

Curated bring-up + test-suite subset below. The **exhaustive set** — rig/driver selection, `disable-hwcrypto.sh`, every `krack-test-client.py` and `fragattack.py` test case mapped to its CVE, channel-based MitM, safe-PoC captures, and the per-stack patch-landmark table — is in [`arsenal.md`](arsenal.md). The suites are the ground truth; validate the rig with the `ping` sanity test before trusting any "not vulnerable" verdict.

```bash
# --- recon: which handshakes/features expose which CVE ---
sudo tshark -i wlan0mon -Y 'wlan.fc.type_subtype==0x08' \
  -T fields -e wlan.ssid -e wlan.rsn.akms \
  -e wlan.rsn.capabilities.mfpc -e wlan.rsn.capabilities.mfpr   # PMF/MFP state
sudo tshark -i wlan0mon -Y 'wlan.tag.number==54'                # Mobility Domain element = FT/802.11r (CVE-2017-13082)

# --- KRACK: key-reinstallation test suite (root shell + venv, see Detection) ---
cd krackattacks-scripts/krackattack
./krack-test-client.py                     # 4-way PTK reinstall (CVE-2017-13077); target joins testnetwork
./krack-test-client.py --tptk              # forged-M1 variant (also --tptk-rand)
./krack-test-client.py --group             # group-key handshake GTK reinstall (CVE-2017-13080)
./krack-ft-test.py wpa_supplicant -D nl80211 -i wlan0 -c network.conf   # 802.11r FT AP test (CVE-2017-13082)

# --- FragAttacks: fragmentation/aggregation suite (research/ dir, root + venv) ---
./fragattack.py wlan0 --ap ping                     # SANITY first
./fragattack.py wlan0 --ap ping I,P                 # plaintext accepted (impl bugs, often most practical)
./fragattack.py wlan0 --ap ping I,F,BE,AE           # CVE-2020-24587 (mixed key)
./fragattack.py wlan0 --ap ping I,E,R,AE            # CVE-2020-24586 (fragment cache)
./fragattack.py wlan0 --ap ping I,E --amsdu         # CVE-2020-24588 (A-MSDU aggregation)
```

**Required hardware:** an ath9k/ath10k or mt76 radio for the attacker AP (a bad card = false negatives), plus the real target device under test. See [`arsenal.md`](arsenal.md) for the chipset table and the patch-state verification commands.

## Bypass Playbook & OPSEC

Modern hardening (PMF, WPA3, FT, disabled handshakes) changes which variant is reachable but rarely closes these flaws outright. The **full mapping** — PMF-required → use CSA not deauth; WPA3 still exposes group-key + fragments; cipher-dependent severity (TKIP/GCMP forge vs CCMP replay); driver false-negative traps; E2E-encryption blunting — is in [`bypasses.md`](bypasses.md). Headline:

| Control | Still works? | Your move |
|---|---|---|
| **PMF required** (WPA3, 6 GHz) | **Yes** — protects mgmt frames, not key install/fragments | move the client with **CSA**, not spoofed deauth; FT reassoc needs no disconnect |
| **WPA3-SAE** | **Yes** — group-key + fragmentation unchanged | run the suites anyway; add Dragonblood downgrade if Transition mode |
| **CCMP only (no TKIP)** | partial | reinstall → **replay**/one-way decrypt (TKIP/GCMP reinstall = full forge) |
| **FT/802.11r enabled** | **amplifies** | CVE-2017-13082 is the most reliable KRACK variant (no client disconnect) |
| **TDLS/WNM/PeerKey disabled** | removes those variants | don't test handshakes the target never negotiates |

**OPSEC:** the channel-based MitM, CSA beacons, and forced reconnects are loud (duplicate BSSID on a 2nd channel + EAPOL M3 retransmit bursts). Run in an isolated/RF-shielded lab, keep the target set to authorized device(s), get rogue-AP/injection in writing, and prove impact with nonce/IV reuse or a single tagged test packet — never pivot into live client traffic.

---

## Current Techniques & Recent CVEs

| Date | Technique / CVE | Applies to | Notes / Source |
|---|---|---|---|
| 2025-05 | **CVE-2025-27558** — FragAttacks A-MSDU variant in 802.11 **mesh (AMPE)** | mesh nets (WPA/WPA2/WPA3/WEP) in 802.11 REVme D1.1–D7.0 | NVD: stems from an **incorrect fix of CVE-2020-24588**; non-SSP A-MSDU injection toward mesh peers; CVSS 9.1. Mitigation: disable mesh if unused. Verify affected builds. |
| 2024-05 | **SSID Confusion (CVE-2023-52424)** | 802.11 standard | adjacent MitM/VPN-drop vector; pairs well with these as the lure — see `godmode-deauth-disassoc` |
| 2021-05 | **FragAttacks** design flaws (CVE-2020-24586/24587/24588) | every Wi-Fi device (standard-level) | Vanhoef USENIX 2021; test with `fragattacks` suite. Kernel `mac80211`/supplicant fixes landed 2021-05. |
| 2021-05 | **Plaintext/A-MSDU impl bugs** (CVE-2020-26139…26147) | per-driver/firmware | often unpatched in embedded/IoT Wi-Fi; **test these first** (simplest, most devastating) |
| 2017-10 | **KRACK** key reinstallation (CVE-2017-13077…13088) | WPA/WPA2 supplicants; `wpa_supplicant ≤ 2.6` all-zero-key bug | Android 6/Linux `wpa_supplicant` 2.4–2.6 reinstalled an **all-zero TK** — trivially decryptable; broadly fixed in `wpa_supplicant` 2.7 |

Verify per-device firmware fix versions against the vendor advisory before asserting "patched" — do not infer from OS version alone. The `arsenal.md` patch-landmark table lists the fix versions per stack. Treat the SentinelOne "RCE" framing of CVE-2025-27558 as unverified — NVD describes frame injection, not code execution.

---

## Proving Impact (Safe PoC)

- Capture a PCAP showing **nonce/IV reuse** (two encrypted frames with the same PN after a forced reinstall), or a **test ping reply** from the FragAttacks suite — both are definitive and non-destructive.
- For injection, inject a **single uniquely-tagged** packet (e.g., ICMP echo with a magic payload) to a host *you control* on the network, and show it arriving. Do not inject into live client sessions or alter real traffic.
- Record the exact handshake/variant, the CVE, and the device firmware. Screenshot the tool's VULNERABLE verdict.

---

## Detection / Defender View

- **RF/WIDS**: a WIDS should flag a **duplicate BSSID on a second channel** (channel-based MitM), unexpected **CSA (Channel Switch Announcement)** beacons, and bursts of **retransmitted EAPOL handshake messages** (message 3 retransmits are the KRACK tell).
- **Frame anomalies**: plaintext data frames inside a protected BSS, A-MSDU frames from clients that negotiated SPP-only, fragments with non-consecutive packet numbers, or EAPOL forwarded before authentication — all are FragAttacks signatures observable in a monitor-mode capture / enterprise WIPS.
- **Client telemetry**: unexpected reconnects, GTK rekeys, and FT reassociations clustered in time; `wpa_supplicant` debug logs showing repeated handshake message 3.
- **Hunt**: correlate a client roaming to a same-SSID BSSID on an unusual channel with a spike in EAPOL retransmits.

## Remediation

- **Patch every supplicant, driver, and AP firmware** to the vendor's KRACK (2017) and FragAttacks (2021) fixes; this is the only real fix. Track the specific CVEs per device.
- Enable **802.11w (PMF/MFP) as required** — it does not fix these but hardens the surrounding management-frame attacks and is good hygiene.
- Prefer **WPA3-SAE** and disable **WPA3-Transition** mixed mode where feasible; disable **TKIP** entirely (GCMP/CCMP only).
- Disable unused handshakes/features where possible: **802.11r (FT)**, **TDLS**, and **WNM-sleep** if not needed, shrinking the KRACK surface.
- For sensitive traffic, enforce **end-to-end encryption (TLS/VPN)** so a decrypt/inject primitive on L2 yields little.
- Reject **plaintext frames and non-SPP A-MSDU** at the driver (the FragAttacks impl fixes do exactly this).

## Engagement Cheatsheet

```bash
# 1. recon capabilities (PMF, 11r, cipher)
sudo airodump-ng --band abg wlan0mon
# 2. KRACK client test
./krack-test-client.py            # +--tptk, --tptk-rand, --group, --replay-broadcast, --gtkinit
./krack-ft-test.py wpa_supplicant -D nl80211 -i wlan0 -c network.conf   # 802.11r FT (CVE-2017-13082)
# 3. FragAttacks (fragattacks/research, root + venv); --ap when the target is a client
./fragattack.py wlan0 --ap ping                   # baseline, must succeed
./fragattack.py wlan0 --ap ping I,P               # plaintext inject (impl bugs)
./fragattack.py wlan0 --ap ping I,F,BE,AE         # mixed key (design flaw)
./fragattack.py wlan0 --ap ping I,E,R,AE          # fragment cache (design flaw)
./fragattack.py wlan0 --ap ping I,E --amsdu       # A-MSDU (design flaw)
# 4. capture nonce reuse / received-ping as PoC, map CVE + firmware, report
```

## Pitfalls & OPSEC

- **Card/driver matters**: use the author's recommended chipsets (ath9k/ath10k, mt76). Many cards silently drop or reorder injected frames and produce false negatives — validate with the suite's `ping` sanity test first.
- **False negatives ≠ patched**: a failed test can mean a bad RF rig, wrong channel, or active PMF. Re-run with the recommended hardware before concluding "not vulnerable."
- **Noise/disruption**: the channel-based MitM, CSA beacons, and forced reconnects are disruptive and loud to a WIDS; coordinate timing and keep the target set minimal.
- **Legality**: operating a rogue AP / transmitting on licensed Wi-Fi channels and jamming/deauthing to force reconnects is regulated; confirm RF and legal scope before any transmit.
- **WPA3 ≠ immune**: don't skip these tests on WPA3 networks — group-key and fragmentation paths remain.

## Key References

- CWE-323 (nonce/IV reuse), CWE-294 (authentication bypass by capture-replay); ATT&CK T1557 (AiTM), T1040 (Network Sniffing), T1200 (Hardware Additions).
- KRACK — https://www.krackattacks.com/ and CCS 2017 paper — https://papers.mathyvanhoef.com/ccs2017.pdf
- FragAttacks — https://www.fragattacks.com/ and USENIX 2021 paper — https://papers.mathyvanhoef.com/usenix2021.pdf
- Test tools: krackattacks-scripts — https://github.com/vanhoefm/krackattacks-scripts ; fragattacks — https://github.com/vanhoefm/fragattacks
- CVEs: CVE-2017-13077…13088 (KRACK); CVE-2020-24586/24587/24588 + CVE-2020-26139…26147 (FragAttacks); CVE-2025-27558 (mesh/AMPE A-MSDU variant) — verify affected firmware on the vendor advisory and NVD.
- hostap fix versions / advisories — https://w1.fi/security/
- Full command arsenal: [`arsenal.md`](arsenal.md) · Defense bypass & OPSEC: [`bypasses.md`](bypasses.md)
- fragattacks README (research/ setup, fragattack.py test table) — https://github.com/vanhoefm/fragattacks/blob/master/README.md
- krackattacks-scripts README (test-client and FT test usage) — https://github.com/vanhoefm/krackattacks-scripts/blob/research/README.md
