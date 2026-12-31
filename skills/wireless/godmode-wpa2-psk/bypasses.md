# WPA/WPA2-PSK Bypass & OPSEC Playbook — `godmode-wpa2-psk`

PSK-specific defenses and the techniques that work around them. Cross-cutting Wi-Fi controls (regulatory domain, DFS, WIPS signature reduction, MAC randomization correlation) live in the umbrella `godmode-wifi/bypasses.md` — read both. Authorized/owned-lab only.

---

## 1. PMF / 802.11w — forced handshake no longer works

**What it blocks:** spoofed deauth/disassoc, so you cannot evict a client to force the 4-way handshake.

| PMF state (RSN `MFPC`/`MFPR`) | Effect | Your move |
|---|---|---|
| Disabled | deauth works | single targeted deauth (if in scope) to catch M1–M4 |
| Capable (optional) | works vs PMF-unaware clients only | mixed; prefer PMKID |
| Required | spoofed deauth **dropped silently** | **client-less PMKID** (`hcxdumptool --rds`) or **passive** wait; unprotected deauth = detection bait |

Check before relying on deauth: `airodump-ng` MFP column, or `wlan.rsn.capabilities.mfpr` in tshark. PMKID solicitation and passive capture are unaffected by PMF.

## 2. No PMKID exposed (PMKID caching off / vendor doesn't support it)

The client-less path needs the AP to put a PMKID in EAPOL M1 (requires PMKID caching / opportunistic key caching behavior). Many SOHO APs do; some do not. If `hcxpcapngtool` reports zero PMKIDs after a solid capture window:
- Fall back to the **passive 4-way handshake** (just wait for a natural client reconnect — morning login spikes, device roams).
- Or a **single targeted deauth** of one associated client (scope + no-PMF only).
- Report the absence honestly — it is not a defense, just a capture-method constraint.

## 3. Strong, random passphrase — the real defense

WPA2-PSK reduces entirely to passphrase entropy. A true-random 12+ char or multi-word passphrase is **not crackable** by dictionary/rule/mask in practice. When capture succeeds but cracking fails after a reasonable tiered run:
- This is a **positive finding** — report the passphrase strength as a working control, with the wordlist/rule tiers and GPU-hours attempted so the client sees the effort.
- Do not overstate: "did not crack within N GPU-hours against lists X/Y/Z" ≠ "uncrackable forever." State the method and budget.

## 4. Where the keyspace is actually small (attack these first)

- **Vendor default PSKs:** many ISPs/routers ship 8–12 char defaults with known structure (all-digit, all-hex, `UPPER+digits`, serial-derived). Run those masks before rockyou — they fall in seconds.
- **Phone numbers / dates / all-digit:** `?d?d?d?d?d?d?d?d` (8) and `?d?d?d?d?d?d?d?d?d?d` (10) cover a huge share of weak human PSKs cheaply.
- **Keyboard walks:** `kwprocessor` generates `qwerty`/`1qaz`-style patterns humans actually pick.
- **SSID-derived / company words:** `cewl` + `CUPP` from authorized OSINT. The SSID itself, +year, +`!` is a classic.

## 5. Capture-quality traps (self-inflicted "bypass" of your own success)

- **Partial handshake:** missing M2/M3 or the wrong MIC pair won't crack. Validate `MESSAGEPAIR` with `hcxpcapngtool`/`aircrack-ng` **on-site** before you leave.
- **Replay-counter / nonce mismatch:** `hcxpcapngtool --nonce-error-corrections=N` recovers some marginal EAPOL captures.
- **`-O` length cap:** optimized kernels cap candidate length (~27/31). If you meant to test long passphrases, drop `-O`.
- **Mixed BSSID capture:** filter to one target with `hcxhashtool --mac-ap`/`--essid` so you're not grinding the wrong AP.

## 6. OPSEC checklist (PSK engagements)

- Prefer **PMKID / passive** over deauth: quieter, PMF-proof, no bystander disruption.
- If you must deauth: **one targeted frame** at a time to a single in-scope client; never broadcast (`-c` always set); never on a PMF-required net (noise only).
- **Scope `hcxdumptool`** with a compiled BPF (`--bpfc=... > scope.bpf`, then `--bpf=scope.bpf`) so you don't solicit/attack out-of-scope APs — that is a legal and ethical line.
- Crack **offline and off-site** — once captured, no further transmission is needed; the RF phase ends at capture.
- Randomize adapter MAC per session (`macchanger -r`); log your BSSIDs/timestamps for the purple-team write-up.
- Handle captured handshakes/hashes per ROE: store encrypted, destroy on schedule, redact SSIDs/BSSIDs in the report as agreed.
