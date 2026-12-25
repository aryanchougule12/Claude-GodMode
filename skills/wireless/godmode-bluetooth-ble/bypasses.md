# BLE Defense Bypass & OPSEC Playbook — `godmode-bluetooth-ble`

Each entry ties a BLE security control to how it is defeated (or not) and the observable it leaves. Authorized/owned-lab only; attack only sanctioned devices; never jam/hijack a third-party or safety-critical link.

---

## 1. Pairing security level (the master decision)

The pairing method negotiated decides whether sniffing yields plaintext at all:

| Method | MitM protection | Sniff-to-decrypt | Bypass |
|---|---|---|---|
| **Just Works** (LE Legacy) | none | **Yes** — TK=0, `crackle` recovers LTK | capture pairing, `crackle` |
| **Passkey Entry** (LE Legacy) | yes-ish | weak — 6-digit TK brute-forceable offline | `crackle` brute |
| **Just Works** (LESC) | none (no MitM) | no (ECDH) | active MitM / clone; app-layer replay |
| **Passkey/Numeric/OOB** (LESC) | yes | no | downgrade attempt; app-layer; credential theft |
| **LE Secure Connections (ECDH)** | yes | **no** | don't attack the crypto — go active MitM or app layer |

## 2. Pairing/security-level downgrade

- A MitM clone advertises **reduced capabilities** — `IO=NoInputNoOutput`, no SC bit, no MitM flag — to coerce the central/peripheral into **Just Works** / **LE Legacy**, which is then sniffable or trivially cracked. Test whether the peripheral accepts a weaker pairing than it supports.
- **Android BLE downgrade (USENIX Sec '20, Zhang et al.):** flaws in the Android BLE programming framework let an attacker force a downgrade; all BLE apps on Android were shown subject to it. Confirm the app rejects downgraded security.
- **BLE re-pairing attacks (NDSS 2026 class):** unauthenticated re-pairing and security-level downgrade across sessions; the standard-compliant "hardened re-pairing" defense is the remediation to test for.
- Observable: a pairing method mismatch (SC→Legacy, higher IO→NoInputNoOutput) and an unexpected re-pairing event.

## 3. "App-layer encryption" over an open link

Many products ship **Just Works** + their own app-layer crypto. This fails when:
- the key is **hardcoded/derivable** (extract from the companion APK or device firmware — see mobile/firmware skills),
- there is **no nonce/counter/challenge**, so a sniffed command **replays** verbatim (the single most common BLE IoT flaw),
- the "encryption" is XOR/ECB or a fixed IV.
Defeat the scheme at the app layer rather than the link layer.

## 4. RPA / IRK tracking resistance

Resolvable Private Addresses rotate to stop tracking — but:
- if you obtain the **IRK** (from a prior bond, a companion-app backup, or extracted firmware), Sniffle auto-resolves the RPA and follows the device across rotations,
- a device **associated** in a connection usually reveals a stable address in data frames; RPA mainly protects pre-connection advertising,
- correlate by GATT fingerprint, adv interval, and manufacturer-data content when the IRK is unavailable.

## 5. Beating channel hopping & PHY to even capture

- Fast adaptive hopping loses single-radio sniffers — btlejack uses **3 micro:bits** to cover all data channels; Sniffle follows hops on supported hardware.
- BLE 5 **2M / Coded (long-range) PHY** is invisible to Ubertooth/nRF51/btlejack → use **Sniffle** (`-l` long-range, `-e` extended adv) or nRF52840.
- 2.4 GHz contention (Wi-Fi/Zigbee/other BLE) causes dropped captures and false negatives → isolate, retry.

## 6. BLESA — reconnection authentication bypass

Some stacks make reconnection authentication **optional or mishandled**, so a spoofed peripheral can feed a central forged data on reconnect without re-authenticating. Test whether the central validates the peer on every reconnection; if not, a clone + forced reconnect (jam) is the path.

## 7. Jam-to-recapture (forcing a fresh pairing)

If you missed the pairing and the link is LE Legacy, **jam** the connection (btlejack `-j`, Mirage) to force a reconnect/re-pair, then capture the fresh pairing and `crackle` it. This is disruptive and loud — scope only, never on safety-critical devices.

## 8. OPSEC checklist

- **MitM/jam/hijack/inject all transmit** on 2.4 GHz — regulated, and they can disrupt bystanders' BLE; get active techniques in writing.
- **Fuzzing bricks devices:** SweynTooth-class LL/ATT fuzzing can permanently hang safety/medical/worn devices — **lab only**, never production.
- **Safe PoC ceiling:** read one gated value, replay one benign command on a lab device, or show a `crackle`-decrypted PCAP. Never actuate a real lock/medical device beyond the minimal authorized demo.
- Enterprise BLE/IoT sensors flag **cloned advertisements** (two devices, same address/name), **hijacks** (access-address reuse, supervision-timeout resets), **jamming** (reconnect storms), and **malformed LL PDU bursts** — assume active work is logged; record your own timestamps/addresses for the purple-team write-up.
- Handle captured data/keys per ROE: store encrypted, redact in reports, destroy on schedule.
