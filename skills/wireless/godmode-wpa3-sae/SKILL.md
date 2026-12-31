---
name: godmode-wpa3-sae
description: "Attack WPA3-Personal (SAE / Dragonfly) in authorized assessments: understand the SAE commit/confirm handshake and why it resists offline dictionary attacks, then exploit the Dragonblood weaknesses — cache- and timing-based side-channels in hunting-and-pecking / Brainpool curves (CVE-2019-9494/13377, re-opened as CVE-2022-23303/23304), the SAE confirm-state DoS (CVE-2019-9496), security-group downgrade (no CVE), and the high-value WPA3/WPA2 transition-mode downgrade that forces a crackable WPA2 PSK handshake. Covers SAE commit-flood DoS (dragondrain), dragonslayer/dragonforce/dragontime tooling, SAE-PK and Transition Disable defenses, H2E, and detection via PMF/WIDS. Load when a target shows WPA3 CCMP SAE (or WPA2/WPA3 transition) and you need to assess SAE strength or downgrade it. See arsenal.md and bypasses.md."
version: "1.2.0"
last_verified: "2026-12-25"
category: wireless
surface: "WPA3-Personal (SAE) Wi-Fi"
severity: high
difficulty: advanced
triggers:
  - "wpa3 sae"
  - "dragonblood"
  - "dragonfly handshake"
  - "wpa3 downgrade"
  - "transition mode attack"
  - "sae side channel"
  - "wpa3 personal attack"
  - "crack wpa3"
tags:
  - wireless
  - wpa3
  - sae
  - dragonblood
  - downgrade
  - side-channel
mitre:
  - T1557
  - T1110.002
  - T1498.001
  - T1040
capec:
  - CAPEC-94
  - CAPEC-16
cwe:
  - CWE-208
  - CWE-327
  - CWE-385
  - CWE-757
tools:
  - dragonslayer
  - dragondrain
  - hostapd
  - hcxdumptool
  - hashcat
prerequisites:
  - godmode-rules-of-engagement
  - godmode-wifi-recon
related:
  - godmode-wifi
  - godmode-wpa2-psk
  - godmode-evil-twin
  - godmode-wpa-enterprise
authorization: required
sources:
  - title: "Vanhoef & Ronen — Dragonblood: Attacking the Dragonfly Handshake of WPA3 (disclosed April 2019; IEEE S&P 2020)"
    url: "https://papers.mathyvanhoef.com/dragonblood.pdf"
    date: "2019-04"
    kind: research
  - title: "Black Hat USA 2019 — Dragonblood white paper"
    url: "https://i.blackhat.com/USA-19/Wednesday/us-19-Vanhoef-Dragonblood-Attacking-The-Dragonfly-Handshake-Of-WPA3-wp.pdf"
    date: "2019-08"
    kind: talk
  - title: "NVD — CVE-2019-9494 (SAE cache-based side-channel)"
    url: "https://nvd.nist.gov/vuln/detail/CVE-2019-9494"
    date: "2019-04"
    kind: cve
  - title: "NVD — CVE-2019-13377 (SAE/EAP-pwd Brainpool timing side-channel)"
    url: "https://nvd.nist.gov/vuln/detail/CVE-2019-13377"
    date: "2019-08"
    kind: cve
  - title: "vanhoefm — dragonblood tooling (dragonslayer/dragondrain)"
    url: "https://github.com/vanhoefm/dragonblood"
    kind: tool
  - title: "NVD — CVE-2023-52424 (SSID Confusion)"
    url: "https://nvd.nist.gov/vuln/detail/CVE-2023-52424"
    date: "2024-05"
    kind: cve
  - title: "Wi-Fi Alliance — WPA3 Specification / Security"
    url: "https://www.wi-fi.org/discover-wi-fi/security"
    kind: standard
  - title: "NVD — CVE-2022-23303 (SAE cache side-channel; incomplete fix of CVE-2019-9494)"
    url: "https://nvd.nist.gov/vuln/detail/CVE-2022-23303"
    date: "2022-01"
    kind: cve
  - title: "NVD — CVE-2022-23304 (EAP-pwd cache side-channel; incomplete fix of CVE-2019-9495)"
    url: "https://nvd.nist.gov/vuln/detail/CVE-2022-23304"
    date: "2022-01"
    kind: cve
  - title: "w1.fi — hostapd/wpa_supplicant 2.10 security notes (SAE/EAP-pwd side-channel fixes)"
    url: "https://w1.fi/security/2022-1/"
    date: "2022-01"
    kind: advisory
  - title: "hostap — wpa_supplicant/hostapd v2.11 release announcement"
    url: "https://lists.infradead.org/pipermail/hostap/2024-July/042847.html"
    date: "2024-07"
    kind: docs
  - title: "Wi-Fi Alliance — WPA3 brings SAE-PK and Transition Disable (v3.0)"
    url: "https://www.wi-fi.org/beacon/the-beacon/wi-fi-certified-wpa3-december-2020-update-brings-new-protections-against"
    date: "2020-12"
    kind: standard
---

# WPA3-Personal (SAE / Dragonfly) — Downgrade & Side-Channel Testing

WPA3-Personal replaces the WPA2 PSK handshake with **SAE (Simultaneous Authentication of Equals)**, a PAKE based on the Dragonfly handshake. By design SAE is **resistant to offline dictionary attacks** — you cannot capture a handshake and grind it like WPA2 (`godmode-wpa2-psk`). So WPA3 testing is about (1) forcing a **downgrade** to something crackable, and (2) the **Dragonblood** implementation weaknesses. In practice, the transition-mode downgrade is the highest-value, most reliable path on real networks.

> **Authorization & RF:** SAE DoS (dragondrain) and downgrade-via-rogue-AP **transmit** and can deny service / affect bystanders — explicit written permission required, and gate DoS. Side-channel attacks need many on-air measurements near the target. See `godmode-rules-of-engagement` and `godmode-wifi`.

## Quick Workflow

1. **Confirm mode** (`godmode-wifi-recon`): `AUTH SAE`. Critically, check for **transition mode** (same SSID advertising both SAE *and* PSK) and **PMF** state.
2. **If transition mode → downgrade** to WPA2 and capture a PSK handshake → crack with `godmode-wpa2-psk`. This is the primary attack.
3. **If WPA3-only →** assess **Dragonblood**: security-group downgrade, cache/timing side-channels (needs vulnerable, unpatched hostapd/wpa_supplicant ≤2.8 and co-location).
4. **SAE DoS** (dragondrain) only if denial-of-service testing is explicitly in scope.
5. **Report** honestly: on patched WPA3-only with PMF, often the correct finding is "secure — no viable attack," which is itself valuable.

---

## How SAE Works (and why capture-and-crack fails)

SAE is a two-phase handshake:

- **Commit:** each side derives a password element (PWE) and sends a commit (scalar + element). Classic SAE uses **hunting-and-pecking** to map the password to a curve point.
- **Confirm:** each side proves knowledge of the shared secret.

Because SAE is a PAKE, a passive observer learns nothing that enables offline guessing — each online guess requires a fresh handshake with the AP (rate-limited, detectable). That's why `godmode-wpa2-psk`-style cracking doesn't apply, and why downgrade/side-channels matter.

---

## Attack 1 — Transition-Mode / Security Downgrade (primary)

WPA3 was deployed with a **transition mode** so legacy WPA2 clients still connect: the same SSID accepts **both** SAE and PSK. Dragonblood showed an attacker who knows only the SSID can stand up a **rogue AP advertising WPA2 only**, causing WPA3-capable clients to connect with the WPA2 4-way handshake — which **is** offline-crackable. No man-in-the-middle position is needed; even if the client ultimately rejects the downgrade, enough of the handshake can be captured to enable a dictionary attack.

```bash
# concept: clone the SSID as WPA2-PSK only, draw the client, capture the 4-way handshake
# 1. recon the real AP (SSID, channel, clients, confirm transition mode) -> godmode-wifi-recon
# 2. stand up a WPA2-only rogue AP on the same SSID/channel (hostapd); see godmode-evil-twin for rogue-AP setup
#    key point: advertise ONLY WPA2-PSK so SAE-capable clients fall back
# 3. capture the EAPOL handshake the downgraded client produces
sudo airodump-ng -c <CH> --bssid <ROGUE_BSSID> -w downgrade wlan0mon
# 4. crack offline exactly as WPA2-PSK
hcxpcapngtool -o hash.hc22000 downgrade-01.cap
hashcat -m 22000 hash.hc22000 rockyou.txt -r rules/best64.rule
```

Then hand off to **`godmode-wpa2-psk`** for the full capture/convert/crack workflow and **`godmode-evil-twin`** for rogue-AP construction. This is the attack that works on the widest set of real WPA3 deployments, because transition mode is extremely common.

**Related: SSID Confusion (CVE-2023-52424, WiSec '24)** — because 802.11 doesn't bind the SSID into key derivation, a victim can be lured onto a different-SSID network sharing credentials (e.g. a 2.4 GHz twin of a 5 GHz SAE network), which can downgrade security and auto-disable VPNs. Check for multi-band same-credential setups.

---

## Attack 2 — Dragonblood (implementation weaknesses)

Vanhoef & Ronen (2019) disclosed several SAE/EAP-pwd flaws. These require **vulnerable, unpatched** implementations (hostapd/wpa_supplicant ≤ 2.8) and, for side-channels, physical proximity and many measurements. Modern patched stacks (≥2.9, constant-time hash-to-curve "hash-to-element") largely close these.

### Security-group (curve) downgrade (Dragonblood; no CVE)

SAE negotiates which elliptic-curve/MODP group to use. A rogue AP can force a client to use a **weaker group**, or repeatedly cause group negotiation, to make side-channel/dictionary work easier. This is a protocol-level finding from the Dragonblood paper, not a CVE. (CVE-2019-9496 is a different bug: hostapd/wpa_supplicant ≤2.7 crash on an invalid SAE authentication sequence because the SAE confirm message is processed without the right state checks, a DoS.)

### Side-channel password partitioning (CVE-2019-9494 cache, CVE-2019-13377 timing)

- **CVE-2019-9494 — cache-based side-channel:** the hunting-and-pecking password encoding has password-dependent branches; a co-located attacker (malicious app / shared CPU, or careful on-air timing) leaks which "branch" a password took, partitioning the password space for a cheaper offline dictionary attack.
- **CVE-2019-13377 — timing side-channel with Brainpool curves:** observable timing differences when Brainpool curves are used (hostapd/wpa_supplicant 2.x–2.8) leak similar information; the follow-up round showed even "patched" stacks leaked with Brainpool.

The practical attack (research-grade): collect many timing/cache measurements → recover a password "signature" → run an offline partitioning dictionary attack with `dragonforce`.

```bash
# Vanhoef's PoC suite (research tooling; run only against your own lab AP)
git clone https://github.com/vanhoefm/dragonblood
# dragonslayer : EAP-pwd attacks
# dragondrain  : SAE/EAP-pwd clogging/DoS (resource exhaustion)
# dragonforce  : offline partitioning-attack solver using side-channel info
# dragontime   : analyze timing measurements
# follow the repo README; these are PoCs, best used in a controlled lab to demonstrate the class
```

Reality check: against a **patched, WPA3-only, PMF-required** AP with constant-time encoding, Dragonblood side-channels generally do **not** yield the password. Don't overclaim — demonstrate the class in a lab or report residual exposure only where the stack is genuinely vulnerable.

---

## Attack 3 — SAE DoS (dragondrain) — gate strictly

SAE's commit phase is computationally expensive on the AP. **dragondrain** floods commit frames to exhaust AP CPU, denying service. This is **destructive/availability-affecting** — only with explicit DoS authorization and a tight window.

```bash
# DoS: forces the AP to perform many expensive SAE computations (authorization + DoS scope required)
# ./dragondrain -i wlan0mon -d <AP_BSSID> ...   # see repo for current flags
```

Note: PMF does **not** prevent this (commit frames precede the protected session); it's a protocol-level resource issue partly mitigated by anti-clogging tokens.

---

## Command Arsenal

Curated set for the three WPA3 paths. The **exhaustive** version — full `hostapd` WPA2-only rogue config for transition downgrade, the complete dragonblood PoC suite invocation, SAE group/`sae_pwe` inspection, and the downgrade→crack handoff — is in [`arsenal.md`](arsenal.md). Remember: SAE itself is **not** offline-crackable; the wins are downgrade and version-gated side-channels. Attack only sanctioned SSIDs.

```bash
# --- 0. classify: is it SAE? transition (SAE+PSK same SSID)? PMF? H2E? ---
sudo airodump-ng -c <CH> --bssid <BSSID> -w sae wlan0mon        # AUTH shows SAE; watch for PSK too
# inspect RSN/AKM + PMF + group in a capture (AKM 8=SAE, 2=PSK; both = transition mode)
tshark -r sae-01.cap -Y "wlan.rsn.akms" -T fields -e wlan.rsn.akms.type -e wlan.rsn.capabilities.mfpr
tshark -r sae-01.cap -Y "wlan.fixed.group_id" -T fields -e wlan.fixed.group_id   # 19=P-256, 20=P-384, 28=BP-256 (side-channel-prone)

# --- 1. PRIMARY: transition-mode downgrade -> WPA2 handshake -> crack ---
# stand up a WPA2-PSK-ONLY rogue on the same SSID/channel (full hostapd.conf in arsenal.md),
# draw a SAE-capable client, capture the EAPOL 4-way, then crack exactly as WPA2-PSK:
sudo airodump-ng -c <CH> --bssid <ROGUE_BSSID> -w downgrade wlan0mon
hcxpcapngtool -o hash.hc22000 downgrade-01.cap
hashcat -m 22000 hash.hc22000 rockyou.txt -r rules/best66.rule   # -> godmode-wpa2-psk for full strategy

# --- 2. Dragonblood (lab / unpatched <=2.8 only) ---
git clone https://github.com/vanhoefm/dragonblood        # dragonslayer dragondrain dragonforce dragontime
#   dragontime  : collect+analyze timing (Brainpool, CVE-2019-13377)
#   dragonforce : offline partitioning solver using leaked side-channel signatures

# --- 3. SAE commit-flood DoS (STRICT scope only) ---
# ./dragondrain -i wlan0mon -d <AP_BSSID>    # exhausts AP CPU; PMF does NOT stop it; see repo for flags
```

---

## Current Techniques & Recent CVEs

| Date | Technique / CVE | Applies to | Notes |
|---|---|---|---|
| 2024-07 | **hostapd/wpa_supplicant 2.11** released | all SAE deployments | consolidates the H2E / side-channel hardening; "unpatched" increasingly means very old firmware. ([hostap list](https://lists.infradead.org/pipermail/hostap/2024-July/042847.html)) |
| 2024-05 | **SSID Confusion — CVE-2023-52424** | SAE + multi-SSID/credential-reuse | 802.11 doesn't bind SSID into key derivation; lure onto same-credential different-SSID net; downgrade + VPN auto-off. Gollier & Vanhoef, WiSec '24. |
| 2022-01 | **CVE-2022-23303 (SAE) / CVE-2022-23304 (EAP-pwd)** cache side-channels | hostapd/wpa_supplicant **< 2.10** | **incomplete fix** of 2019-9494/9495 — the cache-based partitioning attack survived; fixed in 2.10 (w1.fi/security/2022-1). NVD scores 23304 9.8 (network AV); Red Hat argues local AV / high complexity. |
| 2020-12 | **SAE-PK & Transition Disable** (WPA3 v3.0) | public WPA3-Personal / transition nets | SAE-PK blunts evil-twin on open-ish WPA3; Transition Disable lets a client refuse WPA2 fallback after first secure connect — kills the downgrade path once asserted. |
| 2019-08 | **CVE-2019-13377** timing side-channel (Brainpool curves) | hostapd/wpa_supplicant 2.x–2.8 | follow-up round; Brainpool needs extra constant-time defenses even on otherwise-patched builds. |
| 2019-04 | **CVE-2019-9494** SAE cache side-channel; **9496** hostapd/wpa_supplicant ≤2.7 SAE confirm missing state checks → process crash (DoS); **9495/9497–9499** EAP-pwd | unpatched SAE/EAP-pwd ≤2.7–2.8 | password partitioning; mitigated by constant-time H2E + ≥2.9 (completed in 2.10). |
| 2019 | **Transition-mode downgrade** to WPA2 PSK | any WPA3/WPA2 transition SSID | highest-value, still broadly applicable → `godmode-wpa2-psk`. Blocked only by Transition Disable or WPA3-only. |
| ongoing | **Hash-to-Element (H2E)** replaces hunting-and-pecking | WPA3-R3 / 6 GHz | **mandatory on 6 GHz**; closes the hunting-and-pecking side-channel class — confirm `sae_pwe` / target uses it. |

Verify CVE numbers/affected versions against NVD/vendor advisories before reporting.

## Proving Impact (Safe PoC)

- **Downgrade:** show a WPA3-capable client connecting via the WPA2 handshake on your rogue AP and the resulting crackable `hc22000` (then recovered PSK) — mirrors `godmode-wpa2-psk` PoC. Non-destructive; disconnect after.
- **Dragonblood side-channel:** demonstrate in a controlled lab against a known-vulnerable build; report the class + affected versions for production rather than running intrusive co-location attacks on live users.
- **DoS:** only with explicit scope; show a brief, bounded commit-flood effect, then stop.

## Bypass Playbook & OPSEC

Each WPA3 defense mapped to whether it actually closes a path. Full cross-cutting controls are in the umbrella `godmode-wifi/bypasses.md`; SAE-specific depth (group negotiation, H2E vs HnP detection, SAE-PK handling, downgrade construction) is in [`bypasses.md`](bypasses.md). Authorized/owned-lab only.

| Defense | What it blocks | Bypass / reality |
|---|---|---|
| **Transition mode (SAE+PSK)** | nothing — it's the weakness | stand up a **WPA2-only twin** → SAE-capable clients fall to a crackable 4-way handshake. The money path. |
| **Transition Disable asserted** (WPA3 v3.0) | the WPA2 downgrade | once a client has connected securely and cached the indication, it refuses WPA2 fallback — downgrade fails. Target first-connect / fresh profiles. |
| **WPA3-only, no transition** | the downgrade entirely | no WPA2 path; left with (version-gated) side-channels or "secure" finding. |
| **Patched ≥2.10 + H2E (`sae_pwe` 1/2)** | Dragonblood cache/timing side-channels | constant-time hash-to-element closes the partitioning class; side-channel attack does **not** recover the password. Report residual exposure only on genuinely old builds. |
| **Brainpool group forced** | — | CVE-2019-13377 timing leak persisted on Brainpool even post-patch on old stacks; check negotiated group (28/29/30) in capture. |
| **PMF required (mandatory in WPA3)** | spoofed deauth, management spoofing | does **not** stop SAE **commit-flood DoS** (dragondrain) — commit frames precede the protected session. Downgrade twin still works (separate BSSID). |
| **6 GHz / Wi-Fi 6E** | downgrade + HnP side-channels | WPA3 + PMF + H2E mandatory there — expect these paths closed; don't waste effort. |

## Detection / Defender View

- **Rogue-AP / downgrade:** WIDS flags a **second BSSID advertising the SSID with weaker RSN** (WPA2 where the real AP is SAE) — the signature of a transition/downgrade attack. Mist/Aruba/Cisco rogue-AP detection and RSN-capability baselining catch this.
- **SAE anomalies:** bursts of SAE **commit** frames (dragondrain) → AP CPU/airtime spikes and anti-clogging-token issuance; WIDS can alert on commit floods.
- **Side-channels** are passive/off-device and hard to detect on-air; defense is patching, not detection.
- **PMF-required** is both mitigation and signal (unprotected management anomalies stand out).

## Remediation

- **WPA3-only, no transition mode** for sensitive networks — eliminates the downgrade path (run a separate legacy SSID on an isolated VLAN if WPA2 clients truly need support).
- **Enable Transition Disable** (WPA3 v3.0+) where transition mode is unavoidable: after a client first connects securely it will refuse to downgrade to WPA2 on that SSID, closing the rogue-twin path for returning clients.
- **Consider SAE-PK** for public/semi-public WPA3-Personal — public-key-authenticated SAE resists evil-twin impersonation.
- **Patch** hostapd/wpa_supplicant and client stacks to **≥2.10** (2.11 in 2024) — 2.9 only partially fixed the side-channels (CVE-2022-23303/23304 re-opened them; completed in 2.10). Ensure **Hash-to-Element (H2E)** is used (`sae_pwe=1` or `2`; mandatory on 6 GHz) to close the hunting-and-pecking side-channels, and avoid Brainpool-only group config.
- **Enforce PMF (802.11w required)** (mandatory in WPA3 anyway).
- **Avoid credential reuse across SSIDs/bands** to blunt SSID Confusion (CVE-2023-52424); enable beacon protection where available.
- **Strong passphrases** still matter — SAE resists offline attacks, but a downgraded or side-channel-partitioned guess still relies on weak passwords.
- **Enterprise (802.1X)** for high-value networks instead of any PSK/SAE (`godmode-wpa-enterprise`).

## Engagement Cheatsheet

```bash
# 1. classify: AUTH SAE? transition mode (SAE+PSK same SSID)? PMF? -> godmode-wifi-recon
# 2. PRIMARY: transition-mode downgrade -> WPA2 handshake -> crack
#    (rogue WPA2-only AP on same SSID -> capture -> hashcat -m 22000)  [godmode-evil-twin + godmode-wpa2-psk]
# 3. WPA3-only + unpatched stack: Dragonblood (lab/PoC)
git clone https://github.com/vanhoefm/dragonblood   # dragonslayer/dragondrain/dragonforce/dragontime
# 4. DoS only if in scope: dragondrain commit flood (gate strictly)
# 5. report: if patched WPA3-only + PMF + H2E -> "secure, no viable attack" is the correct finding
```

## Pitfalls & OPSEC

- **Don't claim you can "crack WPA3" by capturing a handshake — you can't.** The real wins are downgrade and (version-gated) side-channels. Set expectations.
- **Side-channels are version-gated:** patched (≥2.9) + H2E defeats them. Confirm the target build before spending effort.
- **Transition mode is the money path** — always check whether WPA3 is deployed alongside WPA2 on the same SSID.
- **dragondrain is a DoS** — never run it outside explicit DoS scope; it affects all clients on the AP.
- **Downgrade rogue APs transmit** and are visible to WIPS — minimize airtime, same OPSEC as `godmode-evil-twin`.
- On **6 GHz / Wi-Fi 6E**, WPA3 + PMF + H2E are mandatory — expect the downgrade/side-channel paths to be closed there.

## Key References

- ATT&CK: T1557 (AiTM), T1110.002 (Password Cracking), T1498.001 (Direct Network Flood); CWE-208 (Observable Timing Discrepancy), CWE-327, CWE-385, CWE-757; CAPEC-94/16.
- Dragonblood (Vanhoef & Ronen, 2019) — https://papers.mathyvanhoef.com/dragonblood.pdf
- Black Hat USA 2019 white paper — https://i.blackhat.com/USA-19/Wednesday/us-19-Vanhoef-Dragonblood-Attacking-The-Dragonfly-Handshake-Of-WPA3-wp.pdf
- CVE-2019-9494 (SAE cache side-channel) — https://nvd.nist.gov/vuln/detail/CVE-2019-9494
- CVE-2019-13377 (Brainpool timing) — https://nvd.nist.gov/vuln/detail/CVE-2019-13377
- CVE-2022-23303 / 23304 (SAE / EAP-pwd cache side-channel, fixed 2.10) — https://nvd.nist.gov/vuln/detail/CVE-2022-23303 · https://w1.fi/security/2022-1/
- SSID Confusion — CVE-2023-52424 — https://nvd.nist.gov/vuln/detail/CVE-2023-52424
- hostapd/wpa_supplicant 2.11 (2024-07) — https://lists.infradead.org/pipermail/hostap/2024-July/042847.html
- Wi-Fi Alliance — SAE-PK & Transition Disable (WPA3 v3.0) — https://www.wi-fi.org/discover-wi-fi/security
- dragonblood tooling — https://github.com/vanhoefm/dragonblood
- Full command arsenal: [`arsenal.md`](arsenal.md) · SAE-specific bypass/OPSEC: [`bypasses.md`](bypasses.md)
