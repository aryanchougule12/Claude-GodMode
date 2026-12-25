# KRACK & FragAttacks — Defense Bypass & OPSEC Playbook

Each entry ties a modern Wi-Fi hardening control to how KRACK/FragAttacks fare against it and the observable it leaves. Authorized/owned-lab only — do not run the channel-based MitM, CSA, or injection against third-party or safety-critical networks. These are precise client-side attacks: you win by owning the RF path to one supplicant, not by brute force.

---

## 1. PMF / 802.11w (Protected Management Frames)

| Control | Effect on KRACK/FragAttacks | Your move |
|---|---|---|
| PMF **disabled** | both work; deauth available to force reconnects | classic eviction OK (in scope); simplest MitM setup |
| PMF **capable** (optional) | key-install + fragment bugs unaffected; spoofed deauth hits PMF-unaware clients only | prefer CSA-based channel MitM over deauth |
| PMF **required** (WPA3, 6 GHz) | **KRACK group-key & FragAttacks still work** — PMF protects management frames, not the 4-way key install or fragment reassembly; spoofed deauth is dropped | use **CSA (channel switch announcement)** to move the client, not deauth; FT/11r reassoc (CVE-2017-13082) needs no disconnect at all |

Key point for the report: operators often believe "PMF required" closes KRACK/FragAttacks. It does not. It only removes the spoofed-deauth primitive, forcing the attacker to CSA or FT paths.

## 2. WPA3-SAE / WPA3-Transition

- WPA3-SAE fixes PSK cracking but **still uses the 4-way handshake** for PTK/GTK install and leaves 802.11 fragmentation/aggregation unchanged → KRACK group-key and FragAttacks remain in scope. Do not skip these tests on WPA3.
- **WPA3-Transition** (WPA2+WPA3 same SSID) additionally exposes Dragonblood downgrade — pair with `godmode-wpa3-sae` as the lure to pull a client to a crackable WPA2 handshake, then run KRACK against it.

## 3. TKIP vs CCMP vs GCMP (cipher-dependent severity)

The cipher decides how bad a successful reinstall is — tune expectations and the report accordingly:

| Cipher | KRACK impact after reinstall |
|---|---|
| **TKIP** | keystream reuse **and** MIC-key leak → forge frames in both directions; worst case |
| **GCMP** (WPA3/high-throughput) | reinstall leaks the authentication key → forge **both** directions (GCMP reuse is catastrophic) |
| **CCMP** (most WPA2) | primarily **replay** + one-directional decryption of captured frames |
| **all-zero TK** (wpa_supplicant 2.4–2.6, Android 6) | trivial decrypt with a known zero key — the single highest-impact variant |

## 4. 802.11r (FT) as a feature, not a bug-fix

FT/Fast BSS Transition **enables** CVE-2017-13082 (reinstall PTK-TK on a retransmitted Reassoc Request) and is the most reliable KRACK variant because the client does not need to first disconnect. If recon shows a Mobility Domain element, prioritise `krack-ft-test.py`. Remediation is to patch, or disable FT if unused.

## 5. Disabled/unused handshakes shrink the surface — and your options

Hardened targets disable TDLS, WNM-Sleep, PeerKey, and FT. Each disabled feature removes a KRACK variant (CVE-2017-13084/13086/13087/13088). Confirm which are enabled during recon; don't waste cycles testing a handshake the target never negotiates.

## 6. Driver false-negatives (the self-inflicted "bypass")

The most common reason a vulnerable target reads as "not vulnerable":
- Wrong attacker chipset → injected frames reordered/dropped → suite reports a false negative. Validate with the `ping` sanity test first; re-run on an ath9k/mt76 card before concluding.
- Hardware crypto offload not disabled → run `disable-hwcrypto.sh`.
- Active PMF silently eating your spoofed deauth → switch to CSA.
- Wrong channel / client roamed away mid-test → lock channel, confirm association.

## 7. End-to-end encryption blunts the primitive (defender's real win)

If the victim's sensitive traffic is TLS/VPN/QUIC, an L2 decrypt or inject primitive yields little of value. This is both the strongest remediation and the thing to test for: after a successful KRACK/FragAttacks PoC, show what plaintext (if any) was actually exposed — often only DNS, mDNS, ARP, and unencrypted IoT chatter. Report the gap honestly.

## 8. OPSEC checklist (every engagement)

- The **channel-based MitM, CSA beacons, and forced reconnects are loud** to any WIDS — a duplicate BSSID on a second channel and EAPOL message-3 retransmit bursts are textbook signatures. Coordinate timing, keep the target set to the authorized device(s), log your own timestamps.
- **RF spillover + legal double-jeopardy:** running a rogue AP and injecting on licensed Wi-Fi channels is regulated independently of computer-access consent; get rogue-AP/injection explicitly in writing.
- **Disruption risk:** forcing reconnects and group-key rekeys can drop production clients; prefer an isolated lab or RF-shielded enclosure.
- **Safe PoC only:** prove with nonce/IV reuse or a received test ping; inject a single tagged packet to a host you control; never pivot into live client traffic.
- **Verify, don't assume, patch state** per device/firmware against the vendor advisory and the fix-landmark table in `arsenal.md`.
