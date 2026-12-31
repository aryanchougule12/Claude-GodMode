# PMF / Patch-State Bypass & OPSEC Playbook — `godmode-deauth-disassoc`

Each entry ties a control to the pivot that defeats or sidesteps it, and to the observable it leaves. Authorized, scoped testing only. **Decide before you transmit** — spraying deauth at a PMF-required net achieves nothing but WIDS alerts.

---

## 1. The PMF decision gate (run this first)

```bash
sudo tshark -i wlan0mon -Y 'wlan.fc.type_subtype==0x08' \
  -T fields -e wlan.ssid -e wlan.rsn.capabilities.mfpr \
            -e wlan.rsn.capabilities.mfpc -e wlan.rsn.akms.type
```

| `mfpr` | `mfpc` | Meaning | Action |
|---|---|---|---|
| 1 | 1 | **PMF required** | classic deauth/disassoc **blocked** — pivot to §2/§3 |
| 0 | 1 | PMF capable/optional | legacy & non-PMF STAs still deauthable (§4) |
| 0 | 0 | No PMF | classic deauth works (WPA2/WEP/open) |

WPA3-SAE (AKM 8/9) mandates PMF. 6 GHz (Wi-Fi 6E/7) mandates WPA3 + PMF + often beacon protection.

---

## 2. Residual avenues when PMF is required

| Avenue | Why it still works under PMF | Tooling | Observable |
|---|---|---|---|
| **PMKID clientless capture** | Capturing M1 needs no mgmt-frame spoof at all | `hcxdumptool --disable_disassociation --bpf=scope.bpf` → `hcxpcapngtool` | association-less probe from unknown radio (quiet) |
| **Authentication DoS** (`mdk4 a`) | Auth frames are *pre-association* → not PMF-protected | `mdk4 wlan0mon a -a <AP>` | auth-frame flood, loud WIDS event |
| **Association/probe floods** | Pre-association mgmt not covered by 802.11w | `mdk4 p` / custom scapy | probe/assoc storm |
| **CSA (Channel Switch Announcement) beacon** abuse | Beacon CSA honoured by permissive clients unless beacon protection on | spoofed CSA beacon (scapy/mdk4) | anomalous CSA beacon; client follows to bogus channel |
| **SA-Query timing bugs** | Implementation flaws around SA-Query timeout on some stacks | per-device; cite the specific CVE if found | invalid/unanswered SA-Query exchanges |
| **Beacon flooding** (`mdk4 b`) | Confuses scanners/clients regardless of PMF | `mdk4 wlan0mon b` | many SSIDs from one radio |

Beacon protection (802.11 Management Frame Protection for beacons, Wi-Fi 6/6E+) closes the CSA-beacon path where implemented — test, don't assume it's present.

---

## 3. Do not deauth at all (best tradecraft)

The cleanest "bypass" of PMF and of the whole legality problem is to **not transmit deauth**:

```bash
# clientless PMKID — PMF-safe, needs no client, no deauth
# hcxdumptool 6.3+/7.x: plain interface, BPF scope, and no disassociation frames
hcxdumptool --bpfc="wlan addr1 aabbccddeeff or wlan addr2 aabbccddeeff or wlan addr3 aabbccddeeff or type mgt subtype probereq" > scope.bpf
sudo hcxdumptool -i wlan0 -c 6a --rds=1 --disable_disassociation --bpf=scope.bpf -w dump.pcapng
hcxpcapngtool -o hash.22000 dump.pcapng
```

If PMKID is empty (AP doesn't advertise it), wait for a **natural** client reconnect to capture the 4-way handshake passively, rather than forcing it. A stronger-signal evil twin (`godmode-evil-twin`) can draw clients via natural roaming without any deauth.

---

## 4. WPA3-Transition & mixed-PMF targeting

- **WPA3-Transition mode** advertises both SAE and PSK AKMs. Non-PMF legacy STAs on that SSID remain classically deauthable — scope your deauth to those MACs only (identify them by the AKM they negotiate in their assoc frames).
- **Downgrade path (2024 research, arXiv 2412.15381):** where PMF is not enforced on a transition network, a captive-portal + social-engineering flow can still recover the password; deauth remains the lever to kick the legacy leg onto the rogue AP.
- Report the mixed-mode exposure itself as a finding: a single non-PMF legacy client undermines the whole SSID's deauth resistance.

---

## 5. Detection avoidance / OPSEC (and why "quiet" is also "correct")

| Lever | Do | Avoid |
|---|---|---|
| Frame count | 3–5 **targeted** frames to one STA | broadcast floods (`--deauth 0`) outside a sanctioned DoS window |
| Source MAC | randomise per burst (`macchanger -r`) | reusing one obviously-spoofed MAC |
| Channel | lock one channel, one target | hopping (misses the handshake you triggered) |
| Blast radius | exclude your own + out-of-scope MACs (`wifi.deauth.skip`) | hitting bystanders on the shared channel |
| Timing | inside the agreed window, time-boxed | ad-hoc/continuous transmission |
| Technique choice | PMKID > handshake > targeted deauth > broadcast | deauth against a `mfpr=1` net (pure noise) |

**Legality note:** intentional RF denial (deauth/jamming) is illegal in many countries even "for testing" (e.g. FCC enforcement in the US). Confirm written authorization, a bounded window, and local RF law before any transmit. The targeted/PMKID path minimises both detection and legal exposure — it is the default, not a fallback.

---

## 6. What the defender sees (map your bypass to it)

- **reason-code 7** deauth from an unexpected source MAC = textbook spoofed deauth (most WIDS alert on this out of the box: Nzyme, Kismet, Cisco, Aruba/Mist, Arista).
- **Auth/assoc floods** (`mdk4 a`) are *more* anomalous on a PMF net, not less — they're the only mgmt frames that still work and they spike loudly.
- **PMKID probes** are the quietest but still visible as association-less activity from an unknown radio.
- Tie the chosen bypass to what the client's WIDS/WIPS did or didn't catch — a bypass that worked silently *is* the finding; one that only generated alerts is a negative result worth reporting as a control that held.
