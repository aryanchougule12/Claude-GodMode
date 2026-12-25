# Bluetooth Classic (BR/EDR) Defense Bypass & OPSEC Playbook

Each entry ties a BR/EDR hardening control to how it is defeated (or not) and the observable it leaves. Authorized/owned-lab only; impersonation, injection, and fuzzing are active and can take over or crash real devices (cars, keyboards, PoS) — never outside a written scope.

---

## 1. Secure Connections (Only) mode

The single most important control. It defeats **BIAS** and **legacy downgrade**, and (with the ≥7-octet rule) blunts **KNOB/BLUFFS**:

| State | KNOB | BIAS | BLUFFS | Legacy downgrade |
|---|---|---|---|---|
| Legacy / SSP, no SC | works | works | works | works |
| SC supported but **not required** | partial (entropy still negotiable) | works (fall back to legacy auth) | works (force short session key) | works |
| **Secure Connections Only** + reject key <7 octets | mitigated | **blocked** | mitigated | blocked |

Test: does the device **refuse** a connection when SC is not offered, and reject keys below 7 octets? Many devices *support* SC but don't *require* it — that gap is the finding.

## 2. KNOB — entropy negotiation has no integrity

The spec lets the two sides negotiate encryption key entropy (1–16 bytes) with **no integrity protection**, so a MitM rewrites it to 1 byte (`godmode` arsenal: InternalBlue LMP hook). Affects essentially all BR/EDR 1.0–5.1 before the SIG mandated ≥7 bytes. Bypass of the fix: if a device enforces ≥7 but the attacker can still brute a 7-octet key offline for a short-lived session, note it; the real remediation is SC-Only (AES-CCM, fixed 16-byte).

## 3. BIAS — re-authentication without the link key

After an initial bond, BR/EDR re-authentication can be driven so the attacker **completes authentication while impersonating a bonded BD_ADDR without the link key**, by choosing the master/slave role and forcing the legacy (unilateral) auth path. Chains with KNOB for a weak session key. Bypass of partial fixes: devices that still permit legacy authentication fallback remain exposed — require **mutual** SC authentication.

## 4. BLUFFS — forward/future secrecy break (CVE-2023-24023)

Antonioli's six attacks force the session-key derivation to produce a **predictable, reusable** key across sessions by MitM-forcing a short key length during session establishment. Result: impersonation and MitM across past/future sessions **without the pairing key and without triggering a new pairing event**. Affects Core Spec 4.2–5.4. Limits (from the Red Hat analysis): the attacker must be in range during encryption setup, and forcing a reduction may not allow real-time brute-forcing if the key stays >7 octets — so the ≥7-octet-reject + SC-Only mitigation is effective. Observable: repeated short-key negotiations and session re-establishments for a bonded address.

## 5. "Non-discoverable" is not protection

A device in non-discoverable mode still answers if you know its BD_ADDR. The upper 24 bits are the vendor OUI (guessable from device type); the lower 24 bits can be swept, or recovered passively with Ubertooth (`ubertooth-rx`/`ubertooth-scan` reveal LAPs). Treat non-discoverable as obscurity, not a control.

## 6. Capability / association-model downgrade

Advertise reduced IO capabilities (`NoInputNoOutput`) to coerce **Just Works** SSP (no MitM protection), or force **legacy PIN** pairing where supported → offline PIN crack from a captured pairing. Test whether the device pairs at a weaker level than it advertises support for; a device that accepts the downgrade is the finding.

## 7. Unauthenticated HID (CVE-2023-45866) past user-confirmation

BlueZ (and Android/macOS/iOS) HID hosts accepted an **unauthenticated peripheral-role HID device** that initiates and encrypts a connection, bypassing the pairing-confirmation UI → keystroke injection → host takeover. Bypass of the control: the host never prompts because the HID peripheral drives the connection. Remediation/mitigation to test: BlueZ `ClassicBondedOnly=true` in the input plugin, and the platform patch. Related to the earlier CVE-2020-0556 fix on some stacks.

## 8. Passive sniffing rarely works — don't burn time

Fast adaptive frequency hopping + proprietary baseband make passive BR/EDR capture impractical for most engagements. The leverage is **active**: InternalBlue LMP control (KNOB/BIAS/BLUFFS), impersonation, profile abuse (OBEX/PBAP/RFCOMM), and HID injection. Ubertooth gives survey/LAP recovery, not reliable payload capture.

## 9. OPSEC checklist

- Impersonation, injection, and jamming **transmit** on 2.4 GHz — regulated independently of computer-access consent; get active techniques in writing.
- **BrakTooth fuzzing permanently bricks** vehicles/PoS/IoT — lab only, never production.
- **HID injection is host takeover** — treat the single harmless-keystroke PoC as the ceiling unless explicitly authorized for more.
- BT/IoT sensors flag **duplicate BD_ADDR** (impersonation), **entropy-negotiation anomalies** (KNOB/BLUFFS), inquiry-scan storms, new HID devices pairing without user action, and **LMP malformed-packet resets** (BrakTooth) — assume active work is logged; record timestamps/addresses for the write-up.
- Handle pulled data (phonebooks/files) per ROE: store encrypted, redact, destroy on schedule.
