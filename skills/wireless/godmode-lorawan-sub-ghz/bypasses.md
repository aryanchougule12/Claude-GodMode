# Sub-GHz / LoRaWAN Bypass & RF OPSEC Playbook — `godmode-lorawan-sub-ghz`

How each sub-GHz defense is defeated or sidestepped, what it leaves behind, and the RF/legal discipline to keep. Authorized, own-lab or sanctioned-device testing only. **Jamming and replay against third-party, shared-spectrum, or safety-critical systems is illegal and out of scope — attack only devices you own or are explicitly contracted to test, and respect the local RF regulatory domain and duty-cycle limits.**

Legend: 🔴 = disruptive/potentially unlawful off a controlled bench — gate hard.

---

## 1. Fixed-code remotes — no real defense

| | |
|---|---|
| "Defense" | None beyond obscurity (OOK/ASK static code) |
| Defeated by | Capture once with `rtl_433`/URH, replay verbatim (`urh_cli`, Flipper Sub-GHz) |
| Observable | Identical frame seen twice; a receiver logging RSSI/timestamps sees a duplicate |
| Note | Trivial by design; the finding is "fixed code in use" — recommend rolling code |

## 2. Rolling-code remotes — RollJam / RollBack

| | |
|---|---|
| Defense | Rolling counter (KeeLoq-style); a replayed old code is rejected |
| Defeated when | Counter window is wide, or the attacker **jams + captures** two presses, replays the first, and keeps the second 🔴 (RollJam); some ECUs accept a resynchronizing sequence (RollBack) |
| Sidestep geometry | Narrowband jam on the receiver's exact frequency while capturing on an offset; replay the stored valid code later |
| Observable | A jam burst (raised noise floor) followed by a delayed valid actuation; counter desync in device logs |
| Mitigation | Short counter window, timestamped/challenge-response codes, jam detection |

## 3. LoRaWAN — OTAA key security

| | |
|---|---|
| Defense | AppKey-derived session keys (1.0.x) / split NwkKey+AppKey (1.1), per-join nonces |
| Defeated when | AppKey extracted from firmware/flash or a shared/default key is used; DevNonce reuse accepted (1.0.x) enabling **join replay**; weak counter handling allows frame replay |
| Sidestep | Pull AppKey via hardware (SWD/UART/flash dump) then derive sessions with the LoRaWAN Auditing Framework (LAF); replay captured joins where DevNonce isn't tracked; bit-flip confirmed-uplink ACKs where MIC scope is weak |
| Observable | Duplicate DevNonce, out-of-order frame counters, MIC failures at the network server |
| Mitigation | LoRaWAN 1.1, DevNonce tracking, secure element for key storage, frame-counter enforcement |

## 4. LoRaWAN — ADR / rate-limit evasion

| | |
|---|---|
| Defense | Network-server rate limits, duty-cycle, ADR |
| Defeated when | Spoofed uplinks within duty budget; forcing ADR down to a slower DR to extend airtime windows |
| Sidestep | Craft minimal-size frames (LAF PacketCrafter) to stay under duty-cycle scrutiny; spread across channels |
| Observable | Device transmitting above its historical cadence, channel-use anomalies |

## 5. Sensor spoofing (TPMS, weather, meters)

| | |
|---|---|
| Defense | Usually none (unauthenticated telemetry) |
| Defeated by | Decode with `rtl_433`, re-encode with spoofed values, transmit 🔴 |
| Observable | Implausible value jumps, two IDs transmitting, RSSI inconsistent with claimed sensor location |
| Mitigation | Signed/authenticated telemetry, plausibility checks |

---

## RF OPSEC & signature reduction (defensive awareness, not evasion-for-abuse)
- **Duty-cycle & power:** stay within the regulatory domain; excess power and continuous TX are both unlawful and trivially direction-found.
- **Direction finding:** any sustained transmitter can be located; a jam-and-replay bench leaves a clear spectral signature. On a real engagement this is itself detectable — document it.
- **Counter-window math:** when demonstrating RollJam-class issues, record exactly how many captures/presses were needed and the counter gap used; that number is the severity.

## Detection note (for the report)
Sub-GHz attacks leave RF tells: a raised noise floor during jamming, duplicate frames/IDs, counter desync, MIC failures, and value implausibility. Recommend the client deploy jam detection (noise-floor monitoring), authenticated/rolling protocols with tight windows, and secure key storage. Frame the whole finding around "unauthenticated or replayable RF control" rather than any specific transmit recipe.
