# WPA3-Personal (SAE) Bypass & OPSEC Playbook — `godmode-wpa3-sae`

Each WPA3 defense mapped to whether it actually closes an attack path, the technique that beats it where one exists, and the trace it leaves. Cross-cutting Wi-Fi controls live in the umbrella `godmode-wifi/bypasses.md` — read both. Authorized/owned-lab only. **Do not claim you can crack a captured SAE handshake — you cannot.**

---

## 1. The downgrade decision tree (do this first)

```
SAE target?
 ├─ Transition mode (SAE + PSK same SSID)?
 │    ├─ Transition Disable asserted on the client? ── yes ─► client refuses WPA2 fallback; target fresh/first-connect profiles only
 │    └─ no ─► WPA2-only rogue twin ─► capture EAPOL ─► crack as WPA2-PSK (THE money path)
 ├─ WPA3-only?
 │    ├─ stack <= 2.9 / Brainpool / HnP? ─► Dragonblood side-channel (lab-grade; version-gated)
 │    └─ patched >= 2.10 + H2E + PMF ─► no viable key-recovery; report "secure" (valid finding)
 └─ 6 GHz / Wi-Fi 6E ─► WPA3+PMF+H2E mandatory ─► expect all paths closed
```

## 2. Transition mode vs Transition Disable

- **Transition mode** (WPA3 + WPA2 on one SSID) exists for legacy-client compatibility and is the single biggest WPA3 weakness: a WPA2-only twin pulls SAE-capable clients into a crackable handshake with no MITM position needed.
- **Transition Disable** (WPA3 v3.0, Dec 2020): after a client first connects securely, the AP signals it to stop accepting WPA2 fallback for that SSID. A client that has cached this **refuses the downgrade**. So:
  - Target clients on **first connect** or with **fresh/reset profiles** (new device, wiped profile, guest).
  - WiFi Alliance later ruled (v3.1) an AP may not enable the Transition Disable indication *by default* — so many deployments still don't assert it. Check.

## 3. H2E vs hunting-and-pecking (side-channel gating)

- **Hunting-and-pecking (HnP)** has password-dependent branches → the Dragonblood cache (CVE-2019-9494 / 2022-23303) and timing (CVE-2019-13377, Brainpool) leaks.
- **Hash-to-Element (H2E)** is constant-time and closes the HnP side-channel class. H2E is **mandatory on 6 GHz** and standard on WPA3-R3+.
- Detect H2E: the SAE handshake negotiates `sae_pwe` (0=HnP, 1=H2E, 2=both); H2E uses status code 126 / the rejected-groups element. If you see pure HnP on an old stack, side-channels are in play; if H2E, they are not.
- **Patch level matters more than you think:** 2.9 was an *incomplete* fix — the cache variant (CVE-2022-23303/23304) survived until **2.10**. Confirm the build, not just "patched."

## 4. Security-group (curve) downgrade

SAE negotiates the finite-cyclic group. A rogue AP can force or repeatedly trigger negotiation toward a **weaker/Brainpool** group (Dragonblood group-downgrade finding, no CVE; CVE-2019-9496 is an unrelated SAE confirm-state crash) to make side-channel/dictionary work easier. Observe the negotiated `group_id` (19/20/21 ECP, 28/29/30 Brainpool) in the capture — Brainpool on an old stack is the timing-leak sweet spot.

## 5. What PMF does and does not stop

| Attack | PMF-required effect |
|---|---|
| Spoofed deauth / mgmt spoofing | **blocked** (mandatory in WPA3) |
| Transition-mode downgrade twin | **not** blocked (separate BSSID, pre-association) |
| SAE **commit-flood DoS** (dragondrain) | **not** blocked (commit precedes protected session) |
| Side-channels | irrelevant (off-air / co-located) |

## 6. OPSEC checklist (SAE engagements)

- The downgrade twin **transmits** and shows to WIPS as a same-SSID/weaker-RSN BSSID — the exact signature rogue-AP detection hunts. Match the real AP's OUI, minimize beacon airtime and TX power, prefer one targeted client.
- **dragondrain is a DoS** — never outside explicit DoS scope; it affects every client on the AP.
- Side-channel collection needs many on-air measurements near the target — physical proximity and time; plan the window.
- Don't overclaim: on patched WPA3-only + PMF + H2E, "secure — no viable attack" is the **correct, valuable** finding. State the build and method budget.
- Crack downgraded handshakes **offline and off-site**; handle captures per ROE (encrypt, destroy, redact).
