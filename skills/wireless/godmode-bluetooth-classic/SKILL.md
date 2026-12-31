---
name: godmode-bluetooth-classic
description: "Bluetooth Classic (BR/EDR) offensive testing: device discovery and SDP service enumeration, pairing/authentication attacks — KNOB entropy downgrade (CVE-2019-9506), BIAS impersonation (CVE-2020-10135), BLUFFS forward/future-secrecy session-key break (CVE-2023-24023), legacy PIN/SSP Just-Works downgrade — plus the BlueBorne RCE/MitM class (CVE-2017-0781/0782/0783/0785, CVE-2017-1000250/251), BrakTooth fuzzing crashes, unauthenticated HID/keyboard injection (CVE-2023-45866), and RFCOMM/OBEX/PBAP abuse. Covers hcitool/bluetoothctl/sdptool recon, Ubertooth BR/EDR survey, and internalblue/firmware-level LMP control. Load when assessing a BR/EDR device (headset, car infotainment, keyboard, speaker, PoS, legacy peripheral), testing pairing strength/impersonation, or SDP service exposure."
version: "1.2.0"
last_verified: "2026-12-25"
category: wireless
surface: "Bluetooth Classic (BR/EDR) devices"
severity: high
difficulty: advanced
triggers:
  - "bluetooth classic"
  - "br/edr"
  - "knob attack"
  - "bias attack"
  - "blueborne"
  - "sdp enumeration"
  - "bluetooth hid spoofing"
  - "braktooth"
  - "bluetooth pairing attack"
tags:
  - bluetooth
  - br-edr
  - pairing
  - sdp
  - impersonation
  - iot
mitre:
  - T1557
  - T1200
  - T1040
cwe:
  - CWE-327
  - CWE-294
  - CWE-287
owasp:
  - "WSTG-CRYP-01"
tools:
  - bluetoothctl
  - hcitool
  - sdptool
  - ubertooth
  - internalblue
  - braktooth-poc
prerequisites:
  - godmode-rules-of-engagement
related:
  - godmode-bluetooth-ble
  - godmode-krack-fragattacks
authorization: required
sources:
  - title: "KNOB Attack — Key Negotiation of Bluetooth (CVE-2019-9506, official site)"
    url: "https://knobattack.com/"
    date: "2019-08"
    kind: research
  - title: "BIAS — Bluetooth Impersonation AttackS (CVE-2020-10135)"
    url: "https://francozappa.github.io/about-bias/"
    date: "2020-05"
    kind: research
  - title: "BlueBorne technical white paper (Armis)"
    url: "https://www.armis.com/research/blueborne/"
    date: "2017-09"
    kind: research
  - title: "BrakTooth: Causing Havoc on Bluetooth LMP (ASSET Group)"
    url: "https://asset-group.github.io/disclosures/braktooth/"
    date: "2021-09"
    kind: research
  - title: "InternalBlue — Bluetooth firmware experimentation framework"
    url: "https://github.com/seemoo-lab/internalblue"
    kind: tool
  - title: "NVD — CVE-2019-9506 (KNOB)"
    url: "https://nvd.nist.gov/vuln/detail/CVE-2019-9506"
    date: "2019-08"
    kind: cve
  - title: "NVD — CVE-2020-10135 (BIAS)"
    url: "https://nvd.nist.gov/vuln/detail/CVE-2020-10135"
    date: "2020-05"
    kind: cve
  - title: "Ubertooth One (Great Scott Gadgets)"
    url: "https://github.com/greatscottgadgets/ubertooth"
    kind: tool
  - title: "BLUFFS: Bluetooth Forward and Future Secrecy Attacks and Defenses (Antonioli, EURECOM)"
    url: "https://www.eurecom.fr/publication/7516/download/sec-publi-7516.3623066.pdf"
    date: "2023-11"
    kind: research
  - title: "NVD — CVE-2023-24023 (BLUFFS)"
    url: "https://nvd.nist.gov/vuln/detail/CVE-2023-24023"
    date: "2023-11"
    kind: cve
  - title: "NVD — CVE-2023-45866 (unauthenticated Bluetooth HID injection)"
    url: "https://nvd.nist.gov/vuln/detail/CVE-2023-45866"
    date: "2023-12"
    kind: cve
  - title: "SkySafe — Hi, My Name Is Keyboard (CVE-2023-45866 write-up, Marc Newlin)"
    url: "https://github.com/skysafe/reblog/tree/main/cve-2023-45866"
    date: "2023-12"
    kind: writeup
  - title: "marcnewlin/hi_my_name_is_keyboard (CVE-2023-45866 PoC scripts)"
    url: "https://github.com/marcnewlin/hi_my_name_is_keyboard"
    date: "2024-01"
    kind: tool
---

# Bluetooth Classic (BR/EDR) — Offensive Testing

Bluetooth Classic still carries high-value traffic: car infotainment and hands-free, headsets/speakers, wireless keyboards/mice (HID), point-of-sale, and legacy industrial peripherals. Its weaknesses are mostly in **pairing and authentication** — the spec permits entropy as low as 1 byte (KNOB), permits re-authentication without proving the link key (BIAS), and shipped a decade of stack bugs (BlueBorne, BrakTooth). Unlike BLE, BR/EDR uses fast adaptive frequency hopping, so passive sniffing is hard; most practical attacks are active and pairing-centric.

> **Authorization:** Pairing attacks, impersonation, HID injection, and fuzzing are active and can take over or crash real devices (cars, keyboards, PoS). Transmitting on 2.4 GHz is regulated and affects bystanders. Test only devices in a written, authorized scope, ideally RF-isolated, and never against safety-critical equipment outside a lab. See `godmode-rules-of-engagement`.

## Quick Workflow

1. **Discover & fingerprint**: inquiry scan for BD_ADDR, class-of-device, name; resolve the OUI/chipset (fixes which CVEs apply).
2. **SDP enumerate**: list services/protocols/channels (RFCOMM, OBEX, HFP, A2DP, HID, PBAP) — the exposed profiles are your attack surface.
3. **Assess pairing**: legacy vs Secure Simple Pairing (SSP), association model (Just Works/Numeric/Passkey/OOB), and whether **Secure Connections** is required.
4. **Pairing attacks**: KNOB (force low entropy → brute-force key), BIAS (impersonate a bonded device without the link key), legacy/SSP downgrade.
5. **Stack/profile attacks**: BlueBorne-class RCE/MitM on unpatched stacks, BrakTooth fuzzing (lab), HID spoofing/injection, OBEX/PBAP data pull.
6. **Prove impact safely** and report with the specific CVE + firmware.

---

## Reconnaissance & SDP Enumeration

```bash
# Bring up the adapter, discover devices (classic inquiry)
sudo hciconfig hci0 up
sudo hcitool inq                       # BD_ADDR + clock offset + class
sudo hcitool scan --flush              # BD_ADDR + name
sudo bluetoothctl                      # > scan on ; > devices ; > info <BD_ADDR>

# Class-of-device tells you the device type (phone/audio/peripheral/PoS)
# SDP: enumerate services, protocols, and RFCOMM channels
sudo sdptool browse AA:BB:CC:DD:EE:FF
sudo sdptool records AA:BB:CC:DD:EE:FF   # raw records

# Discover non-discoverable devices by BD_ADDR brute (OUI known) — e.g., redfang-style
# or sniff the lower address bits with Ubertooth:
ubertooth-rx -z                         # survey piconets / LAPs in range
```

- **Non-discoverable ≠ safe**: a device in non-discoverable mode still answers if you know its BD_ADDR; the upper 24 bits are the vendor OUI (guessable), lower 24 can be swept or captured via Ubertooth (`ubertooth-rx` reveals LAPs).
- Map every SDP service to a profile: **RFCOMM/SPP**, **OBEX** (file push/pull), **PBAP** (phonebook), **HFP/HSP** (audio/call), **A2DP**, **HID** (keyboard/mouse). Each is a distinct attack path.

---

## Pairing & Authentication Attacks

### KNOB — entropy downgrade (CVE-2019-9506)

The spec lets the two devices **negotiate the encryption key entropy (1–16 bytes)** with no integrity protection. A MitM forces **1 byte** of entropy → the key is brute-forceable → decrypt/inject on the (now trivially-keyed) link.

```text
# Concept (requires MitM at LMP, e.g., InternalBlue on a controllable adapter):
# 1. sit between paired devices during (re)connection/encryption setup
# 2. rewrite the LMP entropy-negotiation to min (1 byte)
# 3. both endpoints accept; brute-force the 1-byte key offline; decrypt traffic
```

KNOB affects the protocol itself — essentially all BR/EDR devices 1.0–5.1 before the SIG mandated **≥7 bytes**. Test by inspecting negotiated entropy (InternalBlue / patched firmware).

### BIAS — impersonation (CVE-2020-10135)

After an initial bond, BR/EDR re-authentication can be abused so an attacker **impersonates a previously-paired device without possessing the link key**: by choosing the master/slave role and exploiting legacy authentication (and the lack of mutual authentication in some flows), the attacker completes authentication and then negotiates a session (often combined with KNOB for a weak key).

```text
# BIAS pattern:
# 1. spoof the BD_ADDR of a device the victim has bonded with
# 2. during secure-connection establishment, force role/legacy auth path
# 3. complete authentication without the link key; chain KNOB for low-entropy key
```

Remediation is **Secure Connections Only** mode — test whether the device enforces it.

### BLUFFS — forward/future secrecy break (CVE-2023-24023)

Antonioli's **BLUFFS** (EURECOM, 2023) is a family of **six** attacks that break Bluetooth's forward and future secrecy by attacking **session-key derivation**. A MitM forces the session key to be **short and predictable**, so the **same key is derived across sessions**; the attacker brute-forces the weakened key and then impersonates/MitMs **past and future** sessions — crucially **without the pairing key and without triggering a new pairing event**.

```text
# BLUFFS pattern (LMP control via InternalBlue):
# 1. MitM during session establishment of a bonded pair
# 2. force the lowest session-key entropy / predictable diversifier
# 3. same key recurs across sessions -> brute the weakened key offline
# 4. impersonate either endpoint across sessions; decrypt/inject
```

- **Scope:** Bluetooth Core Spec **4.2–5.4** (CVSS 3.1 base 6.8). PoC: `github.com/francozappa/bluffs`.
- **Limits (defender's out):** the attacker must be in range during encryption setup, and if the key stays **>7 octets** real-time brute-forcing may be infeasible — so the SIG mitigation (reject service-level connections with key strength <7 octets, operate **Secure Connections Only**) is effective. Test both.

### Legacy / SSP downgrade & Just Works

- Advertise reduced IO capabilities (NoInputNoOutput) to coerce **Just Works** SSP (no MitM protection), or force **legacy pairing** (PIN) where supported → offline PIN crack from a captured pairing.
- Confirm whether the device will pair at a weaker level than it advertises support for.

---

## Stack & Profile Attacks

### BlueBorne class (2017, unpatched stacks)

A set of vulnerabilities allowing **RCE, MitM, and info-leak with no user interaction and no pairing** on devices that are merely Bluetooth-on. Still live on unpatched/legacy embedded gear.

| CVE | Platform | Effect |
|---|---|---|
| CVE-2017-1000251 | Linux kernel (L2CAP) | stack overflow → RCE |
| CVE-2017-1000250 | Linux BlueZ (SDP) | info leak |
| CVE-2017-0781 / 0782 | Android | RCE |
| CVE-2017-0783 | Android | MitM (PAN profile) |
| CVE-2017-0785 | Android | info leak (SDP) |
| CVE-2017-8628 | Windows | MitM |
| CVE-2017-14315 | iOS (LEAP) | RCE |

Test only against devices whose patch level predates the fix; Armis published PoCs/scanners — use in a lab.

### BrakTooth (2021, fuzzing)

A family of BR/EDR **LMP/baseband** flaws across many SoC vendors (Espressif, Intel, Qualcomm, Texas Instruments, Cypress, and others) causing **crashes, deadlocks, and in some cases code execution**. ASSET Group released a PoC fuzzer + firmware (ESP32-based). Fuzzing crashes devices — lab only.

### HID spoofing / injection

Impersonate or inject into a Bluetooth **keyboard/mouse (HID)** profile to type commands into a host (classic unauthenticated-HID issue; related to the 2023 "BlueDucky"/CVE-2023-45866 unauthenticated-HID-injection class affecting Android/Linux/macOS/iOS). A spoofed keyboard that pairs without authentication can inject keystrokes → full host control.

```bash
# conceptual: present an unauthenticated HID keyboard profile and inject keystrokes
# (hid2hci / custom HID service + injection; validate CVE-2023-45866 applicability)
```

### OBEX / PBAP / RFCOMM abuse

- **OBEX Push/FTP** with weak auth → pull/push files ("bluesnarf"-class on legacy devices).
- **PBAP** → phonebook/call-log exfiltration from vulnerable car kits/phones.
- Open **RFCOMM** channels → interact with vendor SPP services directly (`rfcomm connect`).

---

## Sniffing & Firmware-level Tooling

```bash
# Ubertooth: survey piconets, follow a connection (BR/EDR hopping is hard)
ubertooth-rx -z                        # discover LAPs
ubertooth-btle                         # (BLE side; BR/EDR follow is limited)

# InternalBlue: patch/inspect Broadcom/Cypress BT firmware to manipulate LMP
# (enables KNOB/BIAS research by controlling entropy negotiation + LMP from the host)
python3 -m internalblue.cli            # interactive; read/patch firmware, hook LMP
```

Passive BR/EDR sniffing is impractical for most engagements (fast AFH, proprietary); the leverage comes from **active** MitM via a controllable adapter (InternalBlue on supported Broadcom/Cypress chips) and from profile/stack attacks.

---

## Command Arsenal

Curated subset below. The **exhaustive set** — the hardware-requirements table, full BlueZ recon (hcitool/bluetoothctl/sdptool/l2ping/rfcomm), Ubertooth LAP survey, InternalBlue LMP control for KNOB/BIAS/BLUFFS with the PoC repos, BlueBorne triage, BrakTooth fuzzing, CVE-2023-45866 HID injection, and OBEX/PBAP pull — is in [`arsenal.md`](arsenal.md). Remember: BR/EDR passive sniffing is impractical; the real attacks are **active** at the LMP/profile layer.

```bash
# --- discover + fingerprint ---
sudo hcitool inq ; sudo hcitool info <BDA>     # BD_ADDR, class, LMP version, features
sudo bluetoothctl                               # scan on ; info <BDA>
ubertooth-rx                                    # survey piconets / LAPs (non-discoverable too)

# --- SDP: the attack surface ---
sudo sdptool browse <BDA>                       # services, protocols, RFCOMM channels

# --- pairing/auth attacks: need InternalBlue-supported Broadcom/Cypress chip ---
sudo python3 -m internalblue.cli                # hook LMP: rewrite entropy / session key
#   KNOB  (CVE-2019-9506)  -> force 1-byte entropy        github.com/francozappa/knob
#   BIAS  (CVE-2020-10135) -> impersonate bonded, no key  github.com/francozappa/bias
#   BLUFFS(CVE-2023-24023) -> force reusable session key   github.com/francozappa/bluffs

# --- unauthenticated HID injection (CVE-2023-45866) — authorized host only ---
./keystroke-injection-android-linux.py -i hci1 -t <BDA>   # marcnewlin/hi_my_name_is_keyboard; injects Tab keypresses only

# --- profile abuse ---
sudo rfcomm connect hci0 <BDA> <CH>             # open vendor SPP/serial
obexftp -b <BDA> -B <CH> -g telecom/pb.vcf      # pull phonebook (PBAP/OBEX, legacy/weak auth)
```

**Required hardware:** discovery/SDP/RFCOMM/OBEX/HID → any BlueZ dongle; piconet survey → Ubertooth One; KNOB/BIAS/BLUFFS → an **InternalBlue-supported Broadcom/Cypress** chip (Pi 3/4, Nexus 5, CYW920819) — a stock dongle cannot rewrite entropy; BrakTooth → ESP32 + ASSET firmware.

## Bypass Playbook & OPSEC

Secure Connections Only (+ reject key <7 octets) is the control that closes most of this; the **full mapping** — SC-Only vs KNOB/BIAS/BLUFFS, non-discoverable-is-not-protection, capability downgrade, CVE-2023-45866 past user-confirmation, passive-sniffing futility — is in [`bypasses.md`](bypasses.md). Headline:

| Control | Defeated? | Your move |
|---|---|---|
| **SC supported but not required** | **Yes** | fall back to legacy auth (BIAS) / negotiable entropy (KNOB/BLUFFS); test if it refuses non-SC |
| **Secure Connections Only + key ≥7 octets** | blocks BIAS, mitigates KNOB/BLUFFS | pivot to profiles (OBEX/PBAP/HID) and stack bugs |
| **Non-discoverable mode** | **Yes** | known/guessed BD_ADDR still answers; Ubertooth recovers LAPs |
| **User pairing-confirmation UI** | **Yes (CVE-2023-45866)** | unauthenticated HID peripheral drives the connection, no prompt |
| **Entropy negotiation (no integrity)** | **Yes** | MitM rewrites to 1 byte (KNOB) / short reusable key (BLUFFS) via InternalBlue |

**OPSEC:** impersonation/injection/jamming transmit on 2.4 GHz (regulated — get it in writing). **BrakTooth fuzzing bricks vehicles/PoS/IoT — lab only.** HID injection is host takeover — single harmless keystroke is the PoC ceiling. BT/IoT sensors log duplicate BD_ADDR, entropy anomalies, and new unprompted HID devices.

---

## Current Techniques & Recent CVEs

| Date | Technique / CVE | Applies to | Notes / Source |
|---|---|---|---|
| 2023-12 | **Unauthenticated HID injection (CVE-2023-45866, "Hi My Name Is Keyboard" / "BlueDucky")** | Android/Linux/macOS/iOS/BlueZ HID hosts | unauthenticated peripheral-role HID device → keystroke injection → host takeover; Marc Newlin/SkySafe. Root cause CWE-287. Mitigate `ClassicBondedOnly=true` (BlueZ); platform patches. CVSS ~6.3 |
| 2023-11 | **BLUFFS (CVE-2023-24023)** | BR/EDR Core Spec 4.2–5.4 | forward/future-secrecy break via reusable short session key; impersonate/MitM across sessions w/o pairing key. Antonioli/EURECOM. Mitigate: reject key <7 octets + SC-Only. CVSS 6.8 |
| 2022/ongoing | **BlueToolkit large-scale automotive BT testing** | car infotainment / head units | WOOT '25 toolkit; found PBAP extraction, Just-Works central downgrade, no-numeric-comparison, account takeover — a methodology to borrow for vehicle BR/EDR |
| 2021-09 | **BrakTooth** (20+ CVEs, many SoCs) | ESP32/Intel/Qualcomm/TI/Cypress BR/EDR | LMP/baseband fuzzing → crash/deadlock/RCE; lab only |
| 2020-05 | **BIAS (CVE-2020-10135)** | BR/EDR devices pre-fix | impersonate bonded device w/o link key; chain KNOB; remediate SC-Only (mutual auth) |
| 2019-08 | **KNOB (CVE-2019-9506)** | ~all BR/EDR 1.0–5.1 | 1-byte entropy → brute-force key; SIG mandated ≥7 bytes |
| 2017-09 | **BlueBorne** (7 CVEs: CVE-2017-0781/0782/0783/0785, -8628, -14315, -1000250/251) | unpatched Android/Linux/Win/iOS stacks | zero-click RCE/MitM/info-leak, no pairing; still live on legacy/IoT |

Verify each CVE's affected firmware/OS build on the vendor advisory before asserting exploitability. "BlueDucky" is a packaging of the CVE-2023-45866 technique, not a separate CVE.

## Proving Impact (Safe PoC)

- **SDP exposure**: screenshot the enumerated services/channels showing an unauthenticated high-risk profile (HID/OBEX/PBAP).
- **KNOB/BIAS**: demonstrate negotiated entropy dropping to the minimum, or successful authentication while impersonating a bonded BD_ADDR — on lab devices. Do not pivot into live user data.
- **HID injection**: on an authorized host, inject a single harmless keystroke sequence (e.g., open a benign dialog) to prove the channel; do not run destructive commands.
- Avoid BrakTooth fuzzing against anything you cannot afford to crash/brick.

## Detection / Defender View

- **RF/BT monitoring**: BT/IoT security sensors flag **duplicate BD_ADDR** (impersonation), unexpected **pairing/authentication attempts**, entropy-negotiation anomalies, and inquiry-scan storms.
- **On-device**: repeated failed authentications, new HID devices pairing without user action, unexpected SDP queries, and LMP malformed-packet resets (BrakTooth) in logs.
- **Host telemetry**: a new Bluetooth keyboard appearing + sudden input events = HID injection; audit `bluetoothd`/BlueZ logs for unauthenticated connections.
- **Hunt**: correlate a device "reconnecting" from a changed chipset/firmware fingerprint with role reversals or entropy drops.

## Remediation

- **Enforce Secure Connections Only** mode (defeats BIAS and legacy downgrade) and **require ≥7 bytes (ideally 16) encryption entropy** (defeats KNOB).
- **Disable or authenticate risky profiles**: no unauthenticated HID; require authentication + bonding before OBEX/PBAP/SPP; turn off profiles you don't use.
- **Keep BT stack/SoC firmware patched** (BlueBorne, BrakTooth, CVE-2023-45866 and successors); on hosts, update OS BlueZ/kernel.
- **Make devices non-connectable/non-discoverable** when idle; prompt for user confirmation on new pairings and on new HID devices.
- **Segment** Bluetooth-capable critical systems (PoS, vehicles) and monitor with a BT WIDS.

## Engagement Cheatsheet

```bash
# 1. discover + SDP
sudo hcitool inq; sudo sdptool browse AA:BB:CC:DD:EE:FF
# 2. survey piconets
ubertooth-rx -z
# 3. firmware/LMP control for KNOB/BIAS research
python3 -m internalblue.cli
# 4. profile attacks: rfcomm connect / obex pull / HID injection (authorized host)
sudo rfcomm connect hci0 AA:BB:CC:DD:EE:FF 3
# 5. map CVE + firmware, safe PoC, report (Secure Connections Only remediation)
```

## Pitfalls & OPSEC

- **Passive sniffing rarely works** on BR/EDR — don't burn time; the real attacks are active (MitM via InternalBlue, impersonation, profile abuse).
- **KNOB/BIAS need a controllable radio** at the LMP layer — garden-variety USB dongles can't rewrite entropy negotiation; use InternalBlue-supported Broadcom/Cypress hardware.
- **Fuzzing bricks devices**: BrakTooth can permanently hang vehicles/PoS/IoT — lab only, never production.
- **HID injection is host takeover** — treat the single-keystroke PoC as the ceiling unless explicitly authorized for more.
- **Non-discoverable is not protection**: known-BD_ADDR devices still respond.
- **Legality**: impersonation, injection, and jamming transmit on 2.4 GHz — regulated; confirm RF/legal scope first.

## Key References

- CWE-327 (broken/weak crypto), CWE-294 (capture-replay), CWE-287 (improper authentication); ATT&CK T1557 (AiTM), T1200 (Hardware Additions), T1040 (Network Sniffing).
- KNOB — https://knobattack.com/ (CVE-2019-9506); BIAS — https://francozappa.github.io/about-bias/ (CVE-2020-10135)
- BlueBorne — https://www.armis.com/research/blueborne/ ; BrakTooth — https://asset-group.github.io/disclosures/braktooth/
- BLUFFS — https://www.eurecom.fr/publication/7516/download/sec-publi-7516.3623066.pdf (CVE-2023-24023); PoC — https://github.com/francozappa/bluffs
- CVE-2023-45866 — https://nvd.nist.gov/vuln/detail/CVE-2023-45866 ; SkySafe write-up — https://github.com/skysafe/reblog/tree/main/cve-2023-45866
- InternalBlue — https://github.com/seemoo-lab/internalblue ; Ubertooth — https://github.com/greatscottgadgets/ubertooth
- KNOB/BIAS PoCs — https://github.com/francozappa/knob · https://github.com/francozappa/bias
- Verify CVE-2023-45866 / CVE-2023-24023 affected builds on the vendor advisory before asserting exploitability.
- Full command arsenal: [`arsenal.md`](arsenal.md) · Defense bypass & OPSEC: [`bypasses.md`](bypasses.md)
- marcnewlin/hi_my_name_is_keyboard (CVE-2023-45866 PoC scripts) — https://github.com/marcnewlin/hi_my_name_is_keyboard
