# Zigbee / Thread / Matter Defense Bypass & OPSEC Playbook

Each entry ties an 802.15.4-mesh security control to how it fares and the observable it leaves. Authorized/owned-lab only; Touchlink reset/hijack is destructive (factory-reset/steal), and transmitting on 2.4 GHz affects Wi-Fi/BLE and bystanders.

---

## 1. Which stack? (decides whether a protocol-level win exists)

| Stack | Commissioning | Protocol-level key theft? | Where to attack |
|---|---|---|---|
| **Zigbee** (ZCL/ZDO) | key transport under a link key | **Yes** — default/leaked link keys | join capture → `zbdsniff`; Touchlink |
| **Thread** (6LoWPAN/IPv6) | DTLS + EC-JPAKE (PSKc for Commissioner, PSKd for Joiner) | no (AES-CCM*, strong) | PSKc exposure, weak passphrase, border-router bugs |
| **Matter** (over Thread/Wi-Fi) | PASE SPAKE2+ → CASE X.509 | no (strong) | setup passcode/QR, open commissioning windows, bridges |

Knowing the stack is the first bypass decision: Zigbee gives protocol-level key recovery; Thread/Matter force you to credentials, downgrade, and implementation flaws.

## 2. Zigbee default / leaked link keys

- **`ZigBeeAlliance09`** (ASCII `5A:69:67:...:39`) — the default pre-install TC link key on countless HA devices; sniff the join → `zbdsniff` decrypts the key transport → network key.
- **ZLL global link key** — leaked 2015 and **unrotatable**; any ZLL/Touchlink key transport is decryptable.
- Remediation to test for: Zigbee 3.0 **install-code / device-unique** link keys instead of the default. A device still joining with `ZigBeeAlliance09` is the finding.

## 3. Touchlink proximity "control" bypass

Touchlink's only auth is **~0.2 m proximity** over **unencrypted inter-PAN** frames. Researchers extended the effective range to **30 m+** (≈130 m passive key capture), making it war-drivable through walls. With the leaked ZLL key, Touchlink `update` steals the network key; `reset` factory-resets a device off its network; hijack moves it onto your PAN. Bypass of the "you must be close" assumption is simply higher TX power / a better antenna. Remediation: **disable Touchlink** where unneeded.

## 4. Frame-counter / replay weakness

Zigbee APS carries a frame counter, but many implementations **don't reject replays robustly** → capture a command frame (On/Off, Door Lock) and replay with `zbreplay`; if it re-executes, that's the finding. Once the NWK key is recovered, produce fresh valid frames outright (freshness no longer matters).

## 5. Mixed secured/unsecured command classes

Devices that secure only a *subset* of clusters accept some ZCL commands **unencrypted** → enumerate which clusters the node accepts in the clear and inject those directly, no key needed. Remediation: secure every sensitive cluster; don't leave a mix.

## 6. Thread — credential, not crypto

AES-CCM* + J-PAKE are strong; the realistic bypasses:
- **weak/guessable commissioning passphrase** (EC-JPAKE is only as strong as the PSKc/PSKd secret),
- **exposed PSKc / network credentials** in companion-app traffic or backups,
- **impersonable out-of-band Commissioner** (e.g. a phone) if border-router auth is weak,
- **implementation bugs** — e.g. **CVE-2023-2626** OpenThread Border Router auth bypass let an unauthenticated node forge radio frames in a static-key mode and inject arbitrary IPv6 (Nest affected); **CVE-2024-3017** (Silicon Labs multiprotocol gateway: corrupt RCP buffer pointer crashes the OTBR task, DoS) and **CVE-2025-36939** (OpenThread MLE parsing: assertion failures and a stack buffer overflow, DoS by an attacker already **authenticated on the Thread network**; Google Nest Wifi Pro/Point/Router). Treat the Thread mesh as an IPv6 segment and pivot at the IP layer.

## 7. Matter — the setup code is the crown jewel

SPAKE2+/CASE resist online guessing, but:
- **read/sniff the setup passcode / QR / NFC onboarding payload** → commission or impersonate. The manual pairing code space is small; a leaked/observed code is game over.
- **open commissioning windows** → multi-admin/fabric abuse.
- **downgrade** to a bridged legacy Zigbee/BLE path with weaker security; the **Matter-over-BLE** commissioning transport is itself attackable (see `godmode-bluetooth-ble`).
- **implementation bugs** — e.g. **CVE-2025-56361** Matter SDK Level Control reachable assertion → DoS (SDK 1.3–1.4; MoveToLevel plus a conflicting Pump OperationMode write; CVE text says unauthenticated, CISA ADP scores PR:L). Mitigation: restrict fabric membership to trusted commissioners; disable open commissioning windows when idle; segment Matter/Thread from untrusted clients.

## 8. OPSEC checklist

- **Injection hardware matters** — many CC2531 firmwares sniff but inject poorly; use an **ApiMote** (or verified fw) for reliable TX/Touchlink.
- **You must catch the join** — the NWK-key transport only appears at (re)join; forcing a rejoin is disruptive and noisy.
- **Touchlink reset/hijack is destructive** — use `identify`/`scan` for PoC, never `reset`/`hijack` on production; it factory-resets or steals real devices.
- **Thread/Matter crypto is strong** — don't brute SPAKE2+/J-PAKE online; go after credentials and implementation flaws.
- **2.4 GHz contention** (Wi-Fi/BLE on overlapping channels) causes dropped captures → pick a quiet 802.15.4 channel, retry.
- Transmitting (Touchlink/injection/commissioning) is **regulated** and affects bystanders — get active techniques in writing; record channel/PAN/frames for the write-up.
- IoT sensors flag **inter-PAN Touchlink frames**, unexpected **rejoins/key-transport**, injected ZCL from unknown short addresses, and traffic decryptable under default/leaked keys.
