---
name: godmode-lorawan-sub-ghz
description: "LoRaWAN and generic sub-GHz (433/868/915 MHz ISM) RF offensive testing: LoRaWAN key/join attacks (ABP frame-counter replay, OTAA DevNonce/join-request replay and join-flood DoS, MIC brute-force and default/weak AppKey recovery, bit-flipping), analysis with the LoRaWAN Auditing Framework (LAF), ChirpOTLE, LoRaPWN, and gr-lora; plus fixed-code and rolling-code remote attacks — simple replay of fixed-code (OOK/ASK) remotes, RollJam and RollBack against rolling-code (KeeLoq/Hitag) keyfobs/garages, and TPMS sniffing/spoofing — with rtl_433, Universal Radio Hacker (URH), rfcat/YARD Stick One, HackRF and Flipper Zero. Load when assessing a LoRaWAN sensor/gateway, or any sub-GHz remote, sensor, keyfob, garage, or TPMS, or decoding/replaying an unknown sub-GHz signal."
version: "1.0.0"
last_verified: "2026-12-25"
category: wireless
surface: "LoRaWAN IoT + generic sub-GHz ISM RF (433/868/915 MHz)"
severity: high
difficulty: advanced
triggers:
  - "lorawan security"
  - "lorawan replay"
  - "otaa abp attack"
  - "sub-ghz replay"
  - "rolljam"
  - "keeloq"
  - "rtl_433"
  - "tpms spoofing"
  - "garage remote replay"
  - "universal radio hacker"
tags:
  - lorawan
  - sub-ghz
  - sdr
  - replay
  - iot
  - rolling-code
mitre:
  - T1557
  - T1040
  - T1200
cwe:
  - CWE-294
  - CWE-321
  - CWE-330
owasp:
  - "WSTG-CRYP-01"
tools:
  - lorawan-auditing-framework
  - chirpotle
  - rtl_433
  - universal-radio-hacker
  - rfcat
  - hackrf
prerequisites:
  - godmode-rules-of-engagement
related:
  - godmode-z-wave
  - godmode-deauth-disassoc
authorization: required
sources:
  - title: "LoRaWAN Auditing Framework (LAF) — IOActive"
    url: "https://github.com/IOActive/laf"
    kind: tool
  - title: "Gauging LoRaWAN Communication Security with LoRaPWN (Trend Micro)"
    url: "https://www.trendmicro.com/en_us/research/21/b/gauging-lorawan-communication-security-with-lorapwn.html"
    date: "2021-02"
    kind: research
  - title: "ChirpOTLE — LoRaWAN security evaluation framework (SEEMOO Lab)"
    url: "https://github.com/seemoo-lab/chirpotle"
    kind: tool
  - title: "rtl_433 — decode 433/868/915 MHz ISM devices"
    url: "https://github.com/merbanan/rtl_433"
    kind: tool
  - title: "Universal Radio Hacker (URH) — SDR protocol analysis/replay"
    url: "https://github.com/jopohl/urh"
    kind: tool
  - title: "RollBack: A New Time-Agnostic Replay Attack Against Rolling-Code Key Fobs (Black Hat USA 2022)"
    url: "https://i.blackhat.com/USA-22/Thursday/US-22-Csikor-RollBack-A-New-Time-Agnostic-Replay-Attack.pdf"
    date: "2022-08"
    kind: talk
  - title: "KeeLoq cipher & code-hopping (background)"
    url: "https://en.wikipedia.org/wiki/KeeLoq"
    kind: research
  - title: "rfcat / YARD Stick One (sub-GHz TX/RX)"
    url: "https://github.com/atlas0fd00m/rfcat"
    kind: tool
---

# LoRaWAN & Sub-GHz RF — Offensive Testing

Two related worlds share the sub-GHz ISM bands (433/868/915 MHz): **LoRaWAN** (long-range IoT — utility meters, agriculture, industrial sensors, asset trackers) and the vast ecosystem of **simple RF remotes and sensors** (garage/gate remotes, car keyfobs, doorbells, weather/TPMS sensors, alarm sensors). LoRaWAN has real crypto (AES-128) whose weaknesses are in **key provisioning and replay**; the remote ecosystem is often **unauthenticated fixed codes** (trivial replay) or **rolling codes** vulnerable to jam-and-replay (RollJam/RollBack). The craft is SDR capture + protocol identification, then the right attack per scheme.

> **Authorization:** Transmitting in ISM bands is regulated, and these targets include utility meters, industrial sensors, vehicles, and physical-access remotes. Replaying a garage/car remote or spoofing a meter affects real property and safety. Test only within a written, authorized scope, ideally RF-isolated, and never actuate real vehicles/doors/meters outside a controlled lab or with explicit owner consent. See `godmode-rules-of-engagement`.

## Quick Workflow

1. **Survey the band**: scan 433/868/915 MHz with an SDR; identify the modulation (OOK/ASK, FSK/GFSK, LoRa chirp) and whether it's LoRaWAN or a simple remote/sensor.
2. **LoRaWAN**: capture join/uplinks; determine **ABP vs OTAA**; attempt frame-counter replay (ABP), DevNonce/join replay and join-flood (OTAA), and default/weak-key MIC cracking (LAF/LoRaPWN).
3. **Fixed-code remote**: capture one transmission → replay it (URH/rtl_433/Flipper) — done.
4. **Rolling-code remote**: capture + jam (RollJam) or exploit counter desync (RollBack) to obtain a replayable code.
5. **Sensors (TPMS/weather/meters)**: decode with rtl_433; test spoofing where the receiver trusts unauthenticated data.
6. **Prove impact safely** (decode + minimal replay on an authorized device) and report.

---

## RF Survey & Signal Identification

```bash
# Broad survey (waterfall) with any SDR to find active frequencies/modulation
# (GQRX / SDR++ visually; or sweep with hackrf_sweep)
hackrf_sweep -f 300:1000 -w sweep.csv            # 300–1000 MHz power scan

# Decode known ISM devices automatically (huge device db: TPMS, weather, remotes, meters)
rtl_433 -f 433.92M                               # 433 MHz
rtl_433 -f 868M -s 1024k                         # 868 MHz
rtl_433 -F json -f 915M                          # JSON output for parsing

# Capture + analyze/replay an unknown signal interactively
urh                                              # Universal Radio Hacker GUI:
#   record -> auto-detect bits/modulation -> label fields -> generate/replay
```

Decision from modulation:
- **LoRa chirp (CSS)** → LoRaWAN path (below).
- **OOK/ASK short bursts, same every press** → fixed-code remote (replay).
- **OOK/FSK bursts that change every press** → rolling code (RollJam/RollBack).
- **Periodic FSK/manchester telemetry** → sensor (rtl_433; TPMS/weather/meter).

---

## LoRaWAN — Key & Join Attacks

LoRaWAN secures traffic with AES-128: the **NwkSKey** (MIC/integrity) and **AppSKey** (payload confidentiality), derived (OTAA) or pre-provisioned (ABP) from a root **AppKey** (1.0.x) / **AppKey+NwkKey** (1.1).

### ABP vs OTAA

- **ABP (Activation By Personalization)**: session keys and DevAddr are **static, burned in**. No join. The known weakness is the **frame counter** — if a device/network resets the counter (or on overflow), captured uplinks become **replayable**, causing duplicate processing or DoS. (LoRaWAN **1.0.4** mandates ABP counter persistence for the device lifetime — pre-1.0.4 or non-compliant devices are exposed.)
- **OTAA (Over-The-Air Activation)**: device sends a **join-request** (DevEUI, AppEUI, **DevNonce**); server replies with a join-accept; session keys derived per join.

### Attacks

```bash
# LoRaWAN Auditing Framework (LAF, IOActive): parse/craft/analyze + crack weak keys
# (requires a gateway feeding packets; listens to uplinks)
#   - parse captured frames, test default/weak AppKeys, brute MIC to recover AppKey
# ChirpOTLE (SEEMOO): testbed framework for DoS, ADR-spoofing, replay experiments
# LoRaPWN (Trend Micro): decode frames, test keys, demonstrate ABP replay/DoS
```

- **Default / weak AppKey recovery**: many deployments ship with **default or guessable AppKeys** (all-zeros, vendor defaults, DevEUI-derived). LAF/LoRaPWN brute the **MIC** against candidate keys; a recovered AppKey → decrypt everything and forge joins.
- **OTAA DevNonce replay (pre-1.0.4)**: if the server doesn't track used DevNonces, a **replayed join-request** can force a re-join / key reset (1.0.3 and earlier used a random DevNonce with weak replay tracking; 1.0.4/1.1 use a monotonic counter and reject reuse).
- **OTAA join-flood DoS**: flooding valid-credential join-requests can make the network server shut down / throttle the gateway (observed in research); invalid-credential floods are usually ignored by the end node.
- **ABP replay / counter overflow**: replay captured uplinks after a counter reset/overflow → duplicate processing or DoS.
- **Bit-flipping**: because NwkSKey (MIC) and AppSKey (payload) are separate, in some setups a malicious/colluding network server can flip application payload bits the application server can't detect without end-to-end integrity — relevant in multi-tenant/roaming threat models.

A recovered session/root key turns LoRaWAN into plaintext: decode uplinks (meter readings, sensor data) and forge downlinks/uplinks.

---

## Fixed-Code Remotes — Replay (trivial)

Older garage doors, gates, barriers, some alarm sensors, and cheap remotes send the **same code every time** (OOK/ASK on 300–433 MHz). Capture once, replay forever.

```bash
# URH: record a button press, then replay the captured samples
#   (record -> select the burst -> "Send" with the same modulation params)
# rtl_433 can identify many remotes; for raw capture+replay use URH or:
# rpitx / HackRF transmit of the recorded IQ, or a Flipper Zero (Sub-GHz -> Read/Save/Send)
```

If the captured press works on replay with no change, it's fixed-code → report as unauthenticated replay.

---

## Rolling-Code Remotes — RollJam / RollBack

Rolling codes (**KeeLoq**, NXP **Hitag-2**) increment a counter each press so a naive replay fails (the receiver advances past used codes). Two defeats:

### RollJam (Samy Kamkar, 2015)

```text
# 1. JAM the remote's frequency (narrowband) so the receiver never hears the press,
#    while the attacker (on a slightly offset RX) CAPTURES code #1.
# 2. victim presses again (still jammed); capture code #2; now REPLAY code #1
#    (opens the door now) -> victim thinks it worked.
# 3. attacker retains unused code #2 to open later.
```

Needs simultaneous jam + capture (two radios, or a device like a HackRF + careful filtering; purpose-built "RollJam" rigs exist). High skill, very effective on jam-tolerant receivers.

### RollBack (Black Hat USA 2022, Csikor et al.)

```text
# No jamming needed. Capture a few CONSECUTIVE rolling codes once.
# Replaying them in the original order can resynchronize/roll the receiver's
# counter BACK into a state where the captured codes are valid again -> reusable.
```

RollBack is **time-agnostic** and does not require jamming — capture several presses now, replay later. Affected many keyfob implementations across vendors; verify per target.

---

## Sensors — TPMS, Weather, Meters (spoofing)

```bash
# rtl_433 decodes TPMS (tire pressure), weather stations, energy/water meters, etc.
rtl_433 -f 433.92M -R <device-protocol-number>    # focus one decoder
```

- **TPMS**: each sensor broadcasts an ID + pressure/temperature, **unauthenticated**. You can **track vehicles by TPMS ID** and **spoof** low-pressure alerts (or trigger dash warnings) by transmitting forged frames — a known automotive privacy/safety issue.
- **Utility/smart meters & industrial sensors**: many broadcast unauthenticated readings; receivers that trust them can be fed **spoofed values** (fraud, false alarms). Decode first, then test whether the receiver validates.
- **Alarm door/window sensors (OOK)**: often fixed-code — replay a "closed/OK" state to mask an opening (classic alarm-defeat; lab/authorized only).

---

## Current Techniques & Recent CVEs

| Date | Technique / CVE | Applies to | Notes / Source |
|---|---|---|---|
| 2022-08 | **RollBack** time-agnostic replay | rolling-code keyfobs (KeeLoq/Hitag-class) | capture consecutive codes → resync receiver → reuse; no jamming (Black Hat 2022) |
| 2021-02 | **LoRaWAN default/weak AppKey + MIC brute / ABP replay** | LoRaWAN 1.0.x deployments | LAF/LoRaPWN; default/zero AppKeys common; ABP counter reset → replay/DoS |
| 2015 | **RollJam** jam-and-replay | rolling-code remotes/cars/garages | jam press, capture, replay withheld code (Samy Kamkar) |
| ongoing | **Fixed-code remote replay** | legacy garages/gates/alarm sensors | capture once, replay (URH/Flipper) |
| ongoing | **TPMS / unauthenticated sensor spoofing & tracking** | vehicles, meters, industrial telemetry | rtl_433 decode → forge frames |
| LoRaWAN 1.0.4 | **ABP counter-persistence fix** | updated devices | mandates lifetime frame-counter persistence (mitigates ABP replay) |

Confirm any vendor/CVE specifics (keyfob chipset, meter model, LoRaWAN stack) against the advisory before asserting exploitability — do not invent CVE numbers.

## Proving Impact (Safe PoC)

- **LoRaWAN**: show a decoded uplink using a recovered/default key, or a successful ABP replay on a **lab** device/network; demonstrate a join-flood's throttling effect only in a controlled testbed. Do not disrupt a production utility/industrial network.
- **Fixed/rolling remote**: on an **authorized, owned** device (your lab garage/keyfob), capture and replay one actuation to prove the flaw. Never actuate someone else's vehicle/door.
- **TPMS/sensor**: decode and display the unauthenticated data and demonstrate one spoofed frame to a lab receiver; show tracking-by-ID without transmitting.
- Log exact frequency, modulation, device/protocol, and sample counts; keep transmissions minimal and brief.

## Detection / Defender View

- **RF monitoring/spectrum**: sudden **narrowband jamming** on a remote's frequency (RollJam signature), bursts of **duplicate/replayed frames**, and **anomalous join-request rates** (LoRaWAN OTAA flood) are detectable with a spectrum monitor / network-server analytics.
- **LoRaWAN network server**: alert on **frame-counter resets/rollbacks**, **duplicate DevNonce** (replayed joins), **MIC failures** (key brute-force attempts), and join-request floods; LAF-style anomalies.
- **Receivers**: a rolling-code receiver logging a large counter jump (RollJam withheld code) or a resync (RollBack) is suspicious; TPMS/meter receivers seeing impossible value jumps indicate spoofing.
- **Hunt**: correlate a physical-access event (gate opens) with a prior jamming burst; for LoRaWAN, correlate payload anomalies with counter/MIC events.

## Remediation

- **LoRaWAN**: use **OTAA (not ABP)**; provision **unique, random AppKeys per device** (never defaults/zeros); deploy **LoRaWAN 1.0.4+ / 1.1** for monotonic DevNonce and ABP counter persistence; enforce **frame-counter checks** and rate-limit joins on the network server; consider **end-to-end application-layer encryption** so a network-server compromise can't read/forge payloads.
- **Remotes**: replace **fixed-code** systems entirely; use **rolling codes with authenticated challenge-response** or bidirectional protocols resistant to jam-and-replay; add **receiver-side jamming detection** and tighter counter-window policies to resist RollJam/RollBack.
- **Sensors (TPMS/meters)**: authenticate/sign telemetry where safety or billing depends on it; detect impossible value jumps; rotate IDs to limit tracking.
- Treat sub-GHz physical-access control as inherently replay/jam-exposed and add a second factor for high-value actuation.

## Engagement Cheatsheet

```bash
# 1. survey + identify modulation
hackrf_sweep -f 300:1000 -w sweep.csv ; rtl_433 -f 433.92M
# 2. LoRaWAN: parse + test keys (LAF/LoRaPWN/ChirpOTLE), ABP replay / OTAA join-flood (lab)
# 3. unknown remote: URH record -> auto-detect -> replay
urh
# 4. fixed-code -> replay; rolling-code -> RollJam (jam+capture) or RollBack (consecutive capture)
# 5. sensors -> rtl_433 decode -> spoof to lab receiver; prove impact safely, report
```

## Pitfalls & OPSEC

- **Legality is sharpest here**: transmitting in ISM bands, jamming (RollJam), and actuating vehicles/doors/meters are heavily regulated and often criminal outside explicit authorization — jamming especially. Confirm written scope and local RF law before **any** transmit.
- **Fixed vs rolling**: don't waste time replaying a rolling code naively — identify the scheme first (does the code change per press?).
- **RollJam needs precise jam+capture**: frequency offset, filtering, and timing matter; it's easy to jam yourself blind. Practice on owned hardware.
- **LoRaWAN needs a gateway/feed**: LAF listens to uplinks via a gateway; you can't audit keys from thin air — set up a receive gateway in scope.
- **SDR calibration**: wrong sample rate / center frequency / gain yields garbage demod and false negatives; verify decode on a known device (rtl_433 on a weather sensor) first.
- **Don't spoof production meters/TPMS/alarms** — safety, billing, and legal consequences; use lab receivers.

## Key References

- CWE-294 (capture-replay), CWE-321 (hard-coded key), CWE-330 (insufficient randomness); ATT&CK T1557 (AiTM), T1040 (Network Sniffing), T1200 (Hardware Additions).
- LoRaWAN Auditing Framework — https://github.com/IOActive/laf ; LoRaPWN — https://www.trendmicro.com/en_us/research/21/b/gauging-lorawan-communication-security-with-lorapwn.html ; ChirpOTLE — https://github.com/seemoo-lab/chirpotle
- rtl_433 — https://github.com/merbanan/rtl_433 ; URH — https://github.com/jopohl/urh ; rfcat/YARD Stick One — https://github.com/atlas0fd00m/rfcat
- RollBack (Black Hat 2022) — https://i.blackhat.com/USA-22/Thursday/US-22-Csikor-RollBack-A-New-Time-Agnostic-Replay-Attack.pdf ; KeeLoq — https://en.wikipedia.org/wiki/KeeLoq
