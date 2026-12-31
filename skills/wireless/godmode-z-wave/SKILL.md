---
name: godmode-z-wave
description: "Z-Wave (sub-GHz 868/908/916 MHz home-automation mesh) offensive testing: capturing and decoding frames, the S0 security weakness (network key exchanged under the hard-coded all-zero temporary key at inclusion → key recovery), the Z-Shave S2→S0 downgrade attack (coerce a device to include with weak S0), S2 commissioning analysis (DSK/QR-code out-of-band PIN, ECDH authentication) and its realistic weak points, replay of unauthenticated frames, and hub/controller pivots. Covers tooling with EZ-Wave, Z-Force/Scapy-radio, Z-Attack, and SDR (HackRF/RTL-SDR/YARD Stick One) plus the Zniffer/UZB controller. Load when assessing a Z-Wave device, lock, or controller, sniffing 868/908 MHz Z-Wave, or testing inclusion/pairing security."
version: "1.2.0"
last_verified: "2026-12-25"
category: wireless
surface: "Z-Wave sub-GHz home-automation mesh (868/908/916 MHz)"
severity: high
difficulty: advanced
triggers:
  - "z-wave hacking"
  - "zwave security"
  - "z-shave"
  - "z-wave s0 downgrade"
  - "z-wave s2 dsk"
  - "ez-wave"
  - "z-wave sniffing"
  - "sub-ghz home automation"
tags:
  - z-wave
  - sub-ghz
  - iot
  - sdr
  - mesh
  - downgrade
mitre:
  - T1557
  - T1040
  - T1200
cwe:
  - CWE-321
  - CWE-757
  - CWE-294
owasp:
  - "WSTG-CRYP-01"
tools:
  - ez-wave
  - scapy-radio
  - z-force
  - hackrf
  - yardstickone
  - zniffer
prerequisites:
  - godmode-rules-of-engagement
related:
  - godmode-zigbee-thread-matter
  - godmode-lorawan-sub-ghz
authorization: required
sources:
  - title: "Z-Shave: Exploiting Z-Wave downgrade attacks (Pen Test Partners)"
    url: "https://www.pentestpartners.com/security-blog/z-shave-exploiting-z-wave-downgrade-attacks/"
    date: "2018-05"
    kind: research
  - title: "Security Evaluation of Z-Wave (Fouladi & Ghanoun, Black Hat USA 2013 — Z-Force)"
    url: "https://sensepost.com/blog/2013/z-wave-security/"
    date: "2013-08"
    kind: research
  - title: "EZ-Wave — Z-Wave evaluation tools for SDRs (AFIT, Hall & Ramsey)"
    url: "https://github.com/cureHsu/EZ-Wave"
    kind: tool
  - title: "scapy-radio — GNU Radio + Scapy for RF (incl. Z-Wave) (Bastille)"
    url: "https://github.com/BastilleResearch/scapy-radio"
    kind: tool
  - title: "Silicon Labs — Z-Wave S2 security (DSK, ECDH) overview"
    url: "https://www.silabs.com/wireless/z-wave"
    kind: docs
  - title: "Z-Wave Alliance — S2 security requirement (post-April 2017 certification)"
    url: "https://z-wavealliance.org/"
    kind: standard
  - title: "CERT/CC VU#142629 — Z-Wave legacy-chip encryption/replay issues (CVE-2020-9057/9058/9059)"
    url: "https://kb.cert.org/vuls/id/142629"
    date: "2020-03"
    kind: advisory
  - title: "Silicon Labs — Decrypt Z-Wave RF frames using the Zniffer (S2 + SPAN)"
    url: "https://www.silabs.com/documents/public/training/wireless/decrypt-z-wave-rf-frames-using-the-zniffer.pdf"
    kind: docs
  - title: "Z-Wave JS (node-zwave-js) — open-source Z-Wave controller stack"
    url: "https://github.com/zwave-js/node-zwave-js"
    kind: tool
  - title: "scapy-radio README (switch_radio_protocol, sniffradio, Z-Wave tools)"
    url: "https://github.com/BastilleResearch/scapy-radio/blob/master/README.md"
    kind: tool
---

# Z-Wave — Sub-GHz Home-Automation Mesh Testing

Z-Wave runs in the sub-GHz ISM bands (868 MHz EU, 908/916 MHz US) and dominates smart locks, alarms, and energy devices — exactly the high-impact targets. Its security pivots on the **inclusion (pairing)** process: legacy **S0** exchanges the network key under a hard-coded temporary key, and the **S2** upgrade is sound *unless* an attacker can force a **downgrade to S0** (Z-Shave). Because it's sub-GHz with adaptive behavior, capture needs the right radio; the leverage is in the inclusion crypto and in unauthenticated command classes.

> **Authorization:** Z-Wave devices include door locks and alarms; sniffing and especially injecting/forcing re-inclusion affects real security systems, and transmitting in 868/908 MHz ISM bands is regulated. Test only within a written, authorized scope, ideally RF-isolated, and never unlock/disarm production security devices outside a controlled lab. See `godmode-rules-of-engagement`.

## Quick Workflow

1. **Set the region/frequency**: EU 868.42 MHz, US 908.42 MHz (plus 916 for long-range). Capture to confirm the network and frame format.
2. **Observe inclusion**: the one moment the network key is exchanged. Determine whether the device includes with **S0**, **S2**, or no security.
3. **S0 path**: capture the key exchange and recover the network key (S0 encrypts the real key under the **all-zero temporary key** — trivially decryptable).
4. **Z-Shave (downgrade)**: during inclusion, coerce an S2-capable device/controller into **S0** (impersonate a non-S2 controller / suppress S2), then recover the weak S0 key.
5. **S2 path**: if true S2 is enforced, go after the **DSK/QR out-of-band authentication**, open inclusion windows, and implementation bugs (the ECDH itself is strong).
6. **Inject/replay** unauthenticated command-class frames (or forged frames once keyed); **prove impact safely** and report.

---

## Reconnaissance & Capture

```bash
# SDR capture (HackRF/RTL-SDR) tuned to region frequency; decode with scapy-radio
# EU 868.42 MHz / US 908.42 MHz. Z-Wave uses FSK/GFSK, multiple data rates (9.6/40/100 kbps).
# scapy-radio (Python 2 + GNU Radio; stock Z-Wave flowgraph is EU 868 MHz) - launch its shell:
scapy-radio
#   >>> switch_radio_protocol("ZWave")
#   >>> pkts = sniffradio(radio="ZWave", count=50)
#   >>> pkts.summary(); wrpcap("zwave.pcap", pkts)

# EZ-Wave (cureHsu/EZ-Wave; Python 2.7 + GNU Radio 3.7 + scapy-radio, default config = 2x HackRF One)
ezstumbler.py --passive                      # passive discovery of Home IDs / nodes
ezstumbler.py --active --homeid=0x1a2b3c4d   # active enumeration of one network
ezrecon.py 0x1a2b3c4d 20                     # interrogate node 20: vendor, firmware, command classes
ezfingerprint.py 0x1a2b3c4d 20               # module generation (3rd vs 5th gen) via preamble tricks
```

- The **Home ID** (4 bytes, controller-assigned) + **Node ID** identify the network/device; frames carry command classes (BINARY_SWITCH, DOOR_LOCK, ALARM, etc.).
- A genuine **Silicon Labs Zniffer** (with a UZB/500-series stick in Zniffer firmware) is the most reliable capture tool and shows security class per frame — useful to confirm S0 vs S2 during inclusion.

---

## S0 Security Weakness & Key Recovery

Legacy **S0** (COMMAND_CLASS_SECURITY) establishes the network key at inclusion like this:

1. Controller and node derive a **temporary key** from a **hard-coded, all-zero (0x00…00) key** (AES-encrypted with the known value).
2. The controller sends the **real network key** encrypted under that temporary key.
3. An attacker who **captures the inclusion** can decrypt step 2 (the temp key is derivable from a known constant) and recover the **network key**.

```text
# Concept:
# 1. capture frames during device inclusion (the only time the key is sent)
# 2. the S0 temp key = AES-ECB(0x00..00, nonce material) -> known -> decrypt key-set frame
# 3. recover the network key -> decrypt all S0 traffic, forge valid S0 commands
```

Once the network key is known, S0 traffic is fully readable and you can **forge authenticated commands** (e.g., DOOR_LOCK operation) — which is why S0 is considered broken for high-security devices.

---

## Z-Shave — S2 → S0 Downgrade (Pen Test Partners, 2018)

S2 fixes S0 by using **ECDH (Curve25519)** key exchange authenticated out-of-band by the device's **DSK** (printed on a label/QR). But backward compatibility allows a device to fall back to **S0** during inclusion. Z-Shave abuses this:

- An attacker in RF range during inclusion makes the pairing proceed over **S0** instead of S2 (e.g., by presenting as a non-S2 controller, or because an uncertified controller silently downgrades without warning). The resulting **S0 key is then recovered** as above.
- Pen Test Partners demonstrated this against a Yale Conexis L1 smart lock. Silicon Labs' position: controllers *should* warn on downgrade, but many device UIs don't surface the warning — so in practice downgrade is often silent.
- **Test**: attempt inclusion while suppressing/denying S2 and see whether the controller/device completes over S0 without a hard failure or user-visible warning.

Note: devices certified after **2 April 2017 must support S2**, but *supporting* S2 ≠ *refusing* S0 downgrade — that's the gap.

---

## S2 Commissioning Analysis (when S2 is actually enforced)

- **DSK (Device Specific Key)**: a code (often a QR / 5-digit PIN fragment) used to authenticate the ECDH exchange. The realistic attacks are **obtaining the DSK** (read the label/QR, or sniff it from a hub's companion app / provisioning backup) and **SmartStart** provisioning abuse (pre-provisioned QR lists).
- **Open inclusion windows**: if the controller is left in inclusion mode, an attacker in range may include a rogue node.
- **Implementation bugs**: ECDH/S2 nonce handling, Z/IP gateway and hub firmware flaws — fuzz and check vendor advisories. The S2 crypto itself (ECDH + AES-CCM with per-frame nonces + sequence numbers to stop replay) is strong; don't attack the math, attack the provisioning and implementation.

---

## Injection, Replay & Unauthenticated Command Classes

- Many Z-Wave command classes are sent **without security** on devices that only secured a subset — compare the command classes `ezrecon.py` reports with those listed under the Security CC, test which ones the node acts on **unencrypted**, and inject those directly (e.g., a basic BINARY_SWITCH on a light).
- **Replay**: S0 lacked strong per-frame replay protection in some implementations; capture and replay a command frame and observe whether it re-executes. (S2 adds nonce/sequence protection — replay should fail.)
- Once you hold the S0 network key, **forge** valid commands outright.

```bash
# EZ-Wave has no transmit tool: craft the frame in scapy-radio and send it (srradio/srradio1);
# scapy-radio's tools/zwave/Automaton_stop_alarm.py is a worked example that sends switch frames.
# Lab node only (a benign light/switch), never a production lock or alarm.
```

## Hub / Controller Pivots

The controller/hub (SmartThings, Vera, Home Assistant + Z-Wave stick, Z/IP gateway) often stores the **network key** and bridges Z-Wave to IP. Compromising the hub (web/API/firmware — see cloud/web/mobile skills) yields the keys and full mesh control without any RF work. Conversely, RF-recovered keys can be cross-checked against hub backups. Always consider the hub as the softer target.

---

## Command Arsenal

Curated subset below. The **exhaustive set** — the hardware→capability map, region/frequency setup, scapy-radio/EZ-Wave/Zniffer/YARD-Stick/Z-Wave-JS capture, S0 temp-key recovery, Z-Shave downgrade procedure, S2/DSK analysis, injection/replay, and the hub pivot — is in [`arsenal.md`](arsenal.md). **Set the region frequency first (EU 868.42 / US 908.42 / LR 912–920 MHz) or you capture nothing.**

```bash
# --- survey + enumerate (which command classes are accepted UNENCRYPTED = high value) ---
ezstumbler.py --timeout=30                        # 30 s passive, then active scan
ezrecon.py 0x1a2b3c4d 20                          # node 20: vendor, firmware, command classes

# --- capture inclusion (the ONLY moment the network key is sent) ---
#   scapy-radio Z-Wave flowgraph -> join.pcap, OR Silicon Labs Zniffer (UZB + Zniffer fw)
#   Zniffer shows security class (none/S0/S2) per frame = definitive S0-vs-S2 confirmation

# --- S0: recover network key (temp key = AES-ECB over all-zero constant) ---
#   capture inclusion -> derive temp key -> decrypt key-set frame -> network key -> decrypt/forge

# --- Z-Shave: deny S2 during inclusion, watch whether it completes over S0 (no warning) ---

# --- inject / replay a BENIGN command to a LAB node (never a production lock) ---
#   scapy-radio: build the frame, srradio1(frame) ; see tools/zwave/Automaton_stop_alarm.py
```

**Required hardware:** Zniffer → UZB7 / 500-/700-series stick in **Zniffer firmware** (most reliable, decodes S2 with network key + SPAN); EZ-Wave → two HackRF One SDRs by default (other SDRs by editing its GRC flowgraphs), Python 2.7 / GNU Radio 3.7; scapy-radio → HackRF/RTL-SDR + GNU Radio Z-Wave flowgraph (Python2, expect setup friction); hub pivot → Z-Wave JS controller stick. **Zniffer v4.65+** supports Z-Wave Long Range.

## Bypass Playbook & OPSEC

Security class (none/S0/S2) is the whole game; the **full mapping** — S0 all-zero recovery, Z-Shave downgrade, S2/DSK provisioning weak points, legacy-chip plaintext (CVE-2020-9057/8/9), replay as an S2 positive-control, and the hub-is-softer pivot — is in [`bypasses.md`](bypasses.md). Headline:

| Control | Defeated? | Your move |
|---|---|---|
| **No security on some classes** | **Yes** | enumerate unsecured classes, inject directly |
| **S0** | **broken** | capture inclusion → all-zero temp key → recover network key |
| **S2 (ECDH + AES-CCM)** | not the crypto | **Z-Shave downgrade** to S0, DSK exposure, open inclusion windows, hub |
| **S2 *supported* but S0 not refused** | **Yes** | deny S2 at inclusion → silent S0 fallback (often no UI warning) |
| **Legacy 100/200/300/500 chips** | **Yes (spec-level)** | plaintext/replay — firmware can't fix; report move to 700/800 + S2 |

**OPSEC:** region/frequency must match; you must catch inclusion for S0/Z-Shave (forcing re-include is disruptive and may re-key with S2); transmitting in ISM is regulated — get it in writing; **never operate a production lock/alarm** — toggle a benign lab device. S2 is genuinely strong — attack downgrade/provisioning/hub, not the math.

---

## Current Techniques & Recent CVEs

| Date | Technique / CVE | Applies to | Notes / Source |
|---|---|---|---|
| 2020-03 | **CVE-2020-9057/9058/9059** (CERT/CC VU#142629) | Si Labs 100/200/300/500-series legacy chips | 100/200/300 = no encryption (capture/replay, CVSS 8.8); 500 CRC-16 = no enc/replay protection; 500 S0 = battery-exhaustion DoS. **Spec/chip-level — firmware can't fix**; remediate to 700/800 + S2 |
| 2018-05 | **Z-Shave S2→S0 downgrade** | S2-capable devices/controllers permitting S0 fallback | force inclusion over S0, recover weak key; often silent (no UI warning). Yale Conexis L1 PoC |
| 2013-08 | **S0 all-zero temp-key recovery** | all S0 devices | network key sent under hard-coded 0x00…00 temp key → recoverable at inclusion (Fouladi & Ghanoun, Black Hat) |
| ongoing | **Unauthenticated command-class injection** | devices securing only a subset of classes | inject BINARY_SWITCH/etc. unencrypted |
| ongoing | **DSK / SmartStart provisioning exposure** | S2 devices | obtain DSK from label/QR/app → authenticate rogue inclusion |
| ongoing | **Hub / Z-IP gateway / Z-Wave JS firmware & API flaws** | Z-Wave controllers/hubs | often the softest path to the network key (hub stores S0/S2 keys); check vendor advisories |

Verify any specific Z-Wave/Silicon Labs/Z/IP CVE number and affected firmware against the vendor advisory before citing — do not invent CVE numbers. Note: 800-series parts (ZG23/ZGM230S) store keys in SecureVault High, resisting on-device key extraction — note the chip generation in scope.

## Proving Impact (Safe PoC)

- **S0/Z-Shave**: show the captured inclusion and the recovered network key, and decrypt a PCAP — do **not** operate a production lock. If actuation is needed for the report, toggle a **benign lab device** (a light switch), not a door lock/alarm.
- **Downgrade**: demonstrate that an S2-capable device completed inclusion over **S0** (Zniffer security-class view) without a hard failure/warning.
- **Unauthenticated injection**: send one benign command to a lab node and capture before/after state.
- Record Home ID, node, frequency/region, and frames so the test is bounded.

## Detection / Defender View

- **RF monitoring**: a Z-Wave-aware sensor/Zniffer flags **inclusion events outside maintenance windows**, **S0 usage where S2 is expected** (downgrade signature), and **unencrypted command-class frames** to normally-secured nodes.
- **Controller logs**: unexpected node inclusions, security-class downgrades, failed S2 authentications, and SmartStart provisioning changes.
- **Mesh anomalies**: replayed command frames, commands from unknown node IDs, and devices responding to the all-zero-derived S0 key.
- **Hunt**: correlate a lock/alarm state change with a prior inclusion or S0 frame burst; alert on any traffic decryptable under the all-zero S0 temp key.

## Remediation

- **Require S2 and refuse S0 downgrade** for high-security devices (locks/alarms); use S2 Access Control class. Prefer controllers that **warn (loudly) on any downgrade** and devices that can be configured to reject S0.
- **Secure every sensitive command class** (no unencrypted DOOR_LOCK/BINARY_SWITCH on security devices); don't leave a mix of secured/unsecured classes.
- **Protect the DSK/QR** physically and in provisioning systems; close inclusion windows immediately after pairing; audit SmartStart lists.
- **Perform inclusion in a trusted, RF-quiet setting** (the key exchange is the critical moment); re-include if a device may have paired insecurely.
- **Harden and patch the hub/gateway** (it holds the keys and bridges to IP) and segment it.

## Engagement Cheatsheet

```bash
# 1. set region + capture (US 908.42 / EU 868.42 MHz)
#    scapy-radio Z-Wave flowgraph, or Zniffer (UZB + Zniffer fw)
# 2. survey + enumerate
ezstumbler.py --timeout=30 ; ezrecon.py 0x1a2b3c4d 20
# 3. capture inclusion; recover S0 key (all-zero temp key); check for S2->S0 downgrade
# 4. decrypt PCAP; inject a BENIGN command to a lab node
#    (scapy-radio srradio1(frame), or a lab Z-Wave JS controller)
# 5. consider hub/API as the softer path to keys; report with S2-enforce remediation
```

## Pitfalls & OPSEC

- **Region/frequency must match** (EU 868 vs US 908/916) or you capture nothing — confirm the device's region first.
- **You must catch inclusion** to recover the S0/downgraded key — if the mesh is stable you'd have to force a re-include, which is disruptive and may re-key with S2.
- **Radio choice**: EZ-Wave expects two HackRF One SDRs and a Python 2.7 / GNU Radio 3.7 stack (tested on Ubuntu 14.04); scapy-radio needs a working GNU Radio Z-Wave flowgraph (older Python2 tooling — expect setup friction); a genuine **Zniffer** is the most reliable for confirming S0 vs S2.
- **Don't operate production security devices** — unlocking a real door/disarming an alarm as "PoC" is both dangerous and often out of scope; use a lab device.
- **S2 is genuinely strong** — if enforced and no downgrade, pivot to DSK exposure, inclusion windows, and the hub rather than the crypto.
- **Legality**: transmitting in 868/908 MHz ISM and forcing re-inclusion are regulated/disruptive; confirm RF/legal scope first.

## Key References

- CWE-321 (hard-coded key), CWE-757 (algorithm downgrade), CWE-294 (capture-replay); ATT&CK T1557 (AiTM), T1040 (Network Sniffing), T1200 (Hardware Additions).
- Z-Shave — https://www.pentestpartners.com/security-blog/z-shave-exploiting-z-wave-downgrade-attacks/
- Z-Force / Security Evaluation of Z-Wave — https://sensepost.com/blog/2013/z-wave-security/
- EZ-Wave — https://github.com/cureHsu/EZ-Wave ; scapy-radio — https://github.com/BastilleResearch/scapy-radio
- S2 security (DSK/ECDH) — https://www.silabs.com/wireless/z-wave ; Z-Wave Alliance — https://z-wavealliance.org/
- CERT/CC VU#142629 (CVE-2020-9057/9058/9059) — https://kb.cert.org/vuls/id/142629
- Zniffer S2 decryption guide — https://www.silabs.com/documents/public/training/wireless/decrypt-z-wave-rf-frames-using-the-zniffer.pdf ; Z-Wave JS — https://github.com/zwave-js/node-zwave-js
- Full command arsenal: [`arsenal.md`](arsenal.md) · Defense bypass & OPSEC: [`bypasses.md`](bypasses.md)
- scapy-radio README (switch_radio_protocol, sniffradio, Z-Wave tools) — https://github.com/BastilleResearch/scapy-radio/blob/master/README.md
