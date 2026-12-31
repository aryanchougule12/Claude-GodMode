---
name: godmode-lorawan-sub-ghz
description: "LoRaWAN and generic sub-GHz (433/868/915 MHz ISM) RF offensive testing: LoRaWAN key/join attacks (ABP frame-counter replay, OTAA DevNonce/join-request replay, DevNonce-saturation and join-flood DoS, MIC brute-force and default/weak AppKey recovery, bit-flipping), analysis with the LoRaWAN Auditing Framework (LAF: PacketParser/BruteForcer/PacketCrafter/UdpSender), ChirpOTLE, LoRaPWN, Loracrack, and gr-lora; plus fixed-code and rolling-code remote attacks — simple replay of fixed-code (OOK/ASK) remotes, RollJam and RollBack against rolling-code (KeeLoq/Hitag) keyfobs/garages, and TPMS sniffing/spoofing — with rtl_433, Universal Radio Hacker (urh_cli), rfcat/YARD Stick One, HackRF/LimeSDR and Flipper Zero. Load when assessing a LoRaWAN sensor/gateway, or any sub-GHz remote, sensor, keyfob, garage, or TPMS, or decoding/replaying an unknown sub-GHz signal."
version: "1.2.0"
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
  - title: "LoRa Alliance — LoRaWAN 1.0.x join synch issues & remedies (DevNonce replay guidance)"
    url: "https://lora-alliance.org/wp-content/uploads/2020/11/lorawan-1.0.x-join-synch-issues-remedies-v1.0.0.pdf"
    date: "2020-11"
    kind: standard
  - title: "LoRaWAN attack in military use case — join-request & uplink replay experiments (arXiv)"
    url: "https://arxiv.org/abs/2412.18447"
    date: "2024-12"
    kind: research
  - title: "Loracrack — LoRaWAN session-key cracker via MIC (Applied Risk)"
    url: "https://github.com/applied-risk/Loracrack"
    kind: tool
  - title: "Implementation flaws make LoRaWAN networks vulnerable to attack (CSO Online, on IOActive LAF)"
    url: "https://www.csoonline.com/article/568867/implementation-flaws-make-lorawan-networks-vulnerable-to-attack.html"
    kind: blog
  - title: "hackrf_sweep usage (-w FFT bin width, -r output file)"
    url: "https://github.com/greatscottgadgets/hackrf/blob/master/host/hackrf-tools/src/hackrf_sweep.c"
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
hackrf_sweep -f 300:1000 -r sweep.csv            # 300–1000 MHz power scan (-r = output file; -w is FFT bin width in Hz)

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

Needs simultaneous jam + capture (two radios, or a device like a HackRF + careful filtering; purpose-built "RollJam" rigs exist). High skill, very effective on jam-tolerant receivers. **This skill gives no jamming command:** deliberate jamming is illegal for licence-exempt operators in most jurisdictions and is out of scope; prove the rolling-code weakness with RollBack-style capture/replay or counter-window analysis instead, or in a shielded lab under written, regulator-compliant terms.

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

## Command Arsenal

Curated, copy-paste commands per path. The **exhaustive set** — full LAF tool reference (PacketParser / BruteForcer / PacketCrafter / MicGenerator / UdpSender / UdpProxy / TcpProxy), every `rtl_433`/`urh_cli`/`rfcat` capture-replay invocation, Flipper Sub-GHz workflow, and hardware notes per SDR — is in [`arsenal.md`](arsenal.md). Load it when you need the long tail for a specific radio or stack.

### Hardware quick-reference

| Task | Minimum radio | Notes |
|---|---|---|
| Decode 433/868/915 sensors/remotes (RX only) | RTL-SDR (R820T2/V3/V4) | cheapest; **cannot transmit** |
| Capture + **replay/transmit** sub-GHz | HackRF One, YARD Stick One (`rfcat`), LimeSDR | HackRF 1 MHz–6 GHz half-duplex; YS1 is a cc1111 TX/RX dongle |
| LoRa chirp capture | HackRF/LimeSDR + gr-lora / `rtl_433 -R 189` (some), or a LoRa gateway/concentrator | LAF needs a **gateway/packet-forwarder feed**, not raw IQ |
| Field capture + replay (no laptop) | Flipper Zero (Sub-GHz: Read/Save/Send, Read RAW) | ≤~1 MHz bands; FSK TPMS often needs URH/SDR |

### LoRaWAN — audit with LAF (gateway feed required)

```bash
# Stand up LAF (tools + PostgreSQL + PgAdmin) and drop into the tools shell
git clone https://github.com/IOActive/laf.git && cd laf && docker-compose up --build
docker exec -ti laf_tools_1 /bin/bash                       # work from inside

# Parse a captured Base64 PHYPayload (join or data frame)
python3 tools/lorawan/PacketParser.py -d AE0jb3GsOdJVAwD1HInrJ7i3yXAFxKU=
python3 tools/lorawan/PacketParser.py -d <PHYPayload_b64> -k <AppKey_hex>   # decrypt if key known

# Brute-force the AppKey from a captured JoinRequest + JoinAccept pair
python3 tools/lorawan/BruteForcer.py -a <JoinAccept_b64> -r <JoinRequest_b64> -k ./candidates.txt
#   candidates.txt: default/zero AppKeys, vendor defaults, DevEUI-derived guesses

# Recalculate / verify a MIC under a candidate key (confirm a key is right)
python3 tools/lorawan/MicGenerator.py -d <PHYPayload_b64> -k 00112233445566778899AABBCCDDEEFF

# Forge an uplink/join and push it to a network server via the UDP packet-forwarder path
python3 tools/lorawan/PacketCrafter.py -j '{"mhdr":{"mType":"JoinRequest","major":"LoRaWANR1"},...}'
python3 tools/UdpSender.py --dst-ip <NS_ip> --dst-port 1700 --key <NwkSKey_hex> --data <b64>

# Loracrack (alternative session-key cracker via MIC)
./loracrack -k <AppKey_hex> -p <raw_packet_hex>
```

### Unknown sub-GHz remote/sensor — `rtl_433` + `urh_cli`

```bash
# Auto-decode known ISM devices (TPMS, weather, meters, remotes)
rtl_433 -f 433.92M                        # 433 MHz   |  -f 868M  |  -F json -f 915M
rtl_433 -A -f 433.92M                      # pulse/modulation analyzer (unknown signals)
rtl_433 -R 60 -f 433.92M                   # focus one decoder (e.g. Schrader TPMS)

# Capture to IQ, inspect, then replay with urh_cli (short flags matter: -file not --file)
urh_cli -d HackRF -f 433.92e6 -s 2e6 -rx -file capture.complex -rt 10        # record 10 s
urh_cli -d HackRF -f 433.92e6 -s 2e6 -g 40 -tx -r -file capture.complex       # raw replay (-r)
#   fixed-code remote: raw replay opens it; rolling-code: raw replay FAILS (need RollJam/RollBack)
```

## Current Techniques & Recent CVEs

| Date | Technique / CVE | Applies to | Notes / Source |
|---|---|---|---|
| 2024-12 | **OTAA join-request & uplink replay deauth** — replaying a captured JoinRequest (reused DevNonce) or uplink (reused FCnt) deauthenticated devices on LNS platforms other than TTN; TTN rejected reused DevNonces | LoRaWAN 1.0.x on servers with weak DevNonce/FCnt tracking | arXiv 2412.18447 (military use case); confirms per-LNS variance |
| 2024 | **DevNonce-saturation DoS** — exhaust the OTAA DevNonce space / force join-sync loss; research also flagged a ChirpStack v3.12.0-specific issue | OTAA devices + network servers that reject "replayed" DevNonces | describe as research; verify ChirpStack fix status before citing a CVE |
| 2022-08 | **RollBack** time-agnostic replay | rolling-code keyfobs (KeeLoq/Hitag-class) | capture consecutive codes → resync receiver → reuse; no jamming (Black Hat 2022) |
| 2021-02 | **LoRaWAN default/weak AppKey + MIC brute / ABP replay** | LoRaWAN 1.0.x deployments | LAF/LoRaPWN/Loracrack; default/zero AppKeys common; ABP counter reset → replay/DoS |
| 2015 | **RollJam** jam-and-replay | rolling-code remotes/cars/garages | jam press, capture, replay withheld code (Samy Kamkar) |
| ongoing | **Fixed-code remote replay** | legacy garages/gates/alarm sensors | capture once, replay (urh_cli -r / Flipper Send) |
| ongoing | **TPMS / unauthenticated sensor spoofing & tracking** | vehicles, meters, industrial telemetry | rtl_433 decode → forge frames (URH + HackRF) |
| LoRaWAN 1.0.4 | **ABP counter-persistence fix** | updated devices | mandates lifetime frame-counter persistence (mitigates ABP replay) |

The LoRa Alliance's own join-synch remedies note that keeping *all* historical DevNonces is "not practical," so most 1.0.x servers keep a window — the gap replay/saturation research targets. Confirm any vendor/CVE specifics (keyfob chipset, meter model, LoRaWAN stack/LNS version) against the advisory before asserting exploitability — do not invent CVE numbers.

## Bypass Playbook & RF OPSEC

How each defense is defeated and what it leaves behind. The **full playbook** — jam-and-capture geometry, counter-window math, LoRaWAN rate-limit evasion, and signature-reduction tradecraft — is in [`bypasses.md`](bypasses.md).

| Defense | Bypass | Observable it leaves |
|---|---|---|
| Rolling code (counter advances past replays) | **RollJam** (jam RX, capture held code) / **RollBack** (replay consecutive codes to resync counter) | narrowband jamming burst (RollJam); large counter jump / resync in RX logs |
| ABP frame-counter check | replay only after a **counter reset/overflow**; target devices that reset on power-cycle | duplicate FCnt / counter-rollback event on the LNS |
| OTAA DevNonce replay tracking | exploit **windowed** (not full-history) DevNonce storage; or **saturate** the nonce space to force a reset | burst of JoinRequests; MIC/DevNonce anomalies |
| LoRaWAN MAC-layer AES | **default/zero/DevEUI-derived AppKey** → recover session keys offline (LAF/Loracrack) | nothing on the air until a forged frame appears |
| Jam-tolerant receiver | **frequency-offset capture** (RX slightly off the TX center while jamming the RX passband) | two signals near one center; desync in RX |
| Network-server rate limiting | spread forged joins across time/DevEUIs; use `UdpProxy` MITM instead of raw flood | join-rate spike or gateway throttle |

Downgrade note: unlike Z-Wave/Matter, LoRaWAN has no in-band "security level" to downgrade — the leverage is **weak provisioning (ABP, default keys)** and **version lag** (pre-1.0.4 counter/DevNonce handling). Push targets toward 1.0.4/1.1 in remediation.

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
hackrf_sweep -f 300:1000 -r sweep.csv ; rtl_433 -f 433.92M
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
- LoRaWAN Auditing Framework (PacketParser/BruteForcer/PacketCrafter/MicGenerator/UdpSender) — https://github.com/IOActive/laf ; LoRaPWN — https://www.trendmicro.com/en_us/research/21/b/gauging-lorawan-communication-security-with-lorapwn.html ; ChirpOTLE — https://github.com/seemoo-lab/chirpotle ; Loracrack — https://github.com/applied-risk/Loracrack
- rtl_433 — https://github.com/merbanan/rtl_433 ; URH/urh_cli — https://github.com/jopohl/urh ; rfcat/YARD Stick One — https://github.com/atlas0fd00m/rfcat
- RollBack (Black Hat 2022) — https://i.blackhat.com/USA-22/Thursday/US-22-Csikor-RollBack-A-New-Time-Agnostic-Replay-Attack.pdf ; KeeLoq — https://en.wikipedia.org/wiki/KeeLoq
- LoRa Alliance — LoRaWAN 1.0.x join synch issues & remedies — https://lora-alliance.org/wp-content/uploads/2020/11/lorawan-1.0.x-join-synch-issues-remedies-v1.0.0.pdf ; LoRaWAN military replay experiments (arXiv 2412.18447, 2024) — https://arxiv.org/abs/2412.18447
- Companion files: [`arsenal.md`](arsenal.md) (full command set), [`bypasses.md`](bypasses.md) (jam/counter/downgrade playbook).
- hackrf_sweep usage (-w FFT bin width, -r output file) — https://github.com/greatscottgadgets/hackrf/blob/master/host/hackrf-tools/src/hackrf_sweep.c
