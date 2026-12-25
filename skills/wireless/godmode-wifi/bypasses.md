# Wi-Fi Cross-Cutting Bypass & OPSEC Playbook — `godmode-wifi`

Each entry ties a modern Wi-Fi defense to the technique that works around it and the observable it leaves. Authorized/owned-lab only. These are the controls you meet on every engagement, regardless of security mode; per-mode bypasses live in each sub-skill's `bypasses.md`.

---

## 1. PMF / 802.11w (Protected Management Frames)

**What it is:** cryptographically protects deauth/disassoc (and some action frames). Mandatory in WPA3 and on 6 GHz; optional/transitional in WPA2 (`MFPC`=capable, `MFPR`=required bits in the RSN IE).

| PMF state | Deauth-based attacks | Your move |
|---|---|---|
| Disabled | work normally | classic eviction OK (if in scope) |
| Capable (optional) | work against PMF-unaware clients | mixed results; prefer targeted |
| Required | **fail silently** — spoofed deauths dropped | go client-less **PMKID**, **passive** handshake wait, or evil-twin method negotiation; unprotected deauths now = *detection bait* |

Check before relying on deauth: `airodump-ng` `MFP` column, or in Wireshark `wlan.rsn.capabilities.mfpc` / `wlan.rsn.capabilities.mfpr`. PMF does **not** stop SAE commit floods (`godmode-wpa3-sae`) or WPS/PMKID solicitation.

## 2. Client isolation / "AP isolation"

Blocks station-to-station traffic on the same AP. Bypass via **CVE-2022-47522 (Framing Frames / MacStealer, USENIX Sec '23)**:
- Abuse the **unprotected power-save bit** to make the AP buffer a victim's frames, then spoof the victim's MAC to dequeue them to you.
- **Security-context override:** disconnect/reconnect under a controlled context so the AP encrypts queued frames with the group key / all-zero key / plaintext.
- Observable: anomalous reconnect + power-save toggling for a MAC you don't own; a MAC appearing on two radios. Full detail in `godmode-krack-fragattacks`.

## 3. WIPS / rogue-AP containment

Vendors: Cisco CleanAir, Aruba/Mist AI, Ekahau, Arista (Mojo), WatchGuard, TP-Link Omada. They baseline authorized BSSIDs and alert on same-SSID/different-BSSID, wrong OUI, abnormal RSN, management-frame floods.

Reduce your signature (do not expect to be invisible):
- Match the **OUI** of the real AP vendor when cloning a BSSID, and mirror its exact RSN/cipher so a downgrade doesn't stand out.
- Keep beacon airtime and TX power low; prefer **one-client, targeted** operations over broadcast.
- Randomize your source MAC each session; log your own timestamps for the report (the bypass working silently *is* the finding).
- A known SSID suddenly advertised with **weaker RSN** (WPA2 where the real one is SAE, or no PMF) is the downgrade signature WIPS hunts — minimize its window.

## 4. Regulatory domain & DFS

- Wrong `iw reg` domain **silently hides channels** (high 5 GHz, all 6 GHz) and caps TX power — the #1 cause of "incomplete scope." Set it to the test location: `sudo iw reg set <CC>`.
- **DFS channels** (radar-avoidance) — some drivers refuse to TX; you can monitor but not inject. Confirm with `iw list` (look for "no IR"/"radar detection").
- 6 GHz requires WPA3+PMF and modern silicon just to *see* targets; a 2.4/5-only card reports a false "all clear."
- Setting an off-location domain (e.g. BO/GY) to unlock channels/power is often **illegal** at the test site — stay within the lawful domain.

## 5. MAC randomization (modern clients)

iOS/Android/Windows rotate MACs in probe requests and per-SSID. To track/target a device:
- Correlate by **probe content** (requested SSID set / PNL), **sequence numbers**, **timing**, and **information-element fingerprint**, not MAC alone.
- A device associated to an AP usually reveals a stable MAC in data frames; randomization mainly affects pre-association probing.

## 6. Getting a payload/attack past the WAF-equivalent — band/SSID tricks

- **SSID Confusion (CVE-2023-52424):** 802.11 doesn't bind SSID into key derivation. Where credentials are reused across SSIDs/bands, lure a client onto a same-credential different-SSID twin (e.g. a 2.4 GHz twin of a 5 GHz SAE net) to downgrade security and auto-disable VPNs. Check for multi-band/multi-SSID credential reuse during recon.
- **Transition-mode downgrade:** where WPA3 and WPA2 share an SSID, a WPA2-only twin draws SAE-capable clients into a crackable handshake (`godmode-wpa3-sae`).

## 7. OPSEC checklist (every engagement)

- RF spillover is real: deauth/rogue APs reach neighbours and bystanders — keep TX power low, prefer passive/client-less, never TX outside the authorized window/location.
- Legal double-jeopardy: intentional RF interference/jamming/mass-deauth is often a **separate offence** from unauthorized access — get deauth/rogue-AP explicitly in writing.
- Crack **offline and off-site** — once captured, no further transmission is needed.
- Handle captured credentials/handshakes per ROE: store encrypted, destroy on schedule, redact in reports.
- Keep your adapter MAC randomized and record all timestamps/BSSIDs for the purple-team write-up.
