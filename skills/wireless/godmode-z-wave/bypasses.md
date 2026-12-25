# Z-Wave Defense Bypass & OPSEC Playbook — `godmode-z-wave`

Each entry ties a Z-Wave security control to how it fares and the observable it leaves. Authorized/owned-lab only; Z-Wave devices include door locks and alarms — **never unlock/disarm a production security device**, and transmitting in 868/908/916 MHz ISM is regulated.

---

## 1. Security class: none → S0 → S2 (the whole game)

| Class | Status | Bypass |
|---|---|---|
| **No security** | some command classes sent plaintext even on "secured" nodes | enumerate unsecured classes (`ezrecon --unsecure`), inject directly |
| **S0** | **broken** — net key sent under hard-coded all-zero temp key at inclusion | capture inclusion → derive temp key → recover network key → decrypt/forge |
| **S2** | strong (ECDH Curve25519 + AES-CCM + per-frame nonce/sequence) | don't attack the math — go after downgrade, DSK, inclusion windows, the hub |

## 2. S0 all-zero temp-key recovery

Legacy S0 derives its temporary key from a **hard-coded 0x00…00 key** (AES-ECB of a known constant), then sends the real network key encrypted under it. Anyone who **captures the inclusion** recovers the network key. The catch: you must be sniffing at the one moment the key is exchanged — if the mesh is stable you must force a re-include (disruptive, and it may re-key with S2).

## 3. Z-Shave — S2→S0 downgrade (the key bypass)

S2 is sound *unless* an attacker in RF range during inclusion coerces the pairing to fall back to **S0** — by presenting as a non-S2 controller or suppressing S2 bootstrapping. The resulting S0 key is then recovered as above. Demonstrated against a Yale Conexis L1 lock (Pen Test Partners). Silicon Labs' position is that controllers *should* warn on downgrade — but **many device UIs don't surface the warning**, so downgrade is often silent. Certified-after-April-2017 devices **must support** S2, but *supporting* S2 ≠ *refusing* S0 — that gap is the finding. Test: deny S2 during inclusion and see whether it completes over S0 without a hard failure/warning.

## 4. S2 provisioning weak points (when S2 is enforced)

The crypto is strong; the provisioning is not always:
- **DSK exposure:** the Device Specific Key (QR/label/5-digit PIN fragment) authenticates the ECDH exchange. Read the label/QR, or sniff it from the hub's companion app or a provisioning/SmartStart backup → authenticate a rogue inclusion.
- **Open inclusion windows:** a controller left in inclusion mode lets a rogue node join.
- **SmartStart lists:** pre-provisioned QR lists in a controller/cloud backup are high-value.
- **Implementation bugs:** Z/IP gateway + hub firmware, S2 nonce handling — fuzz and check advisories.

## 5. Legacy chip plaintext (CVE-2020-9057/9058/9059, CERT VU#142629)

Devices on Silicon Labs **100/200/300-series** chips lack encryption entirely (CVE-2020-9057) — capture and replay with no key recovery needed. **500-series** CRC-16 encapsulation lacks encryption + replay protection (CVE-2020-9058); 500-series S0 can be abused for **battery exhaustion** (CVE-2020-9059). These are spec/chip-level — **firmware updates cannot fix them**; the remediation is to move to 500/700/800-series with S2. If you find legacy chips in scope, that is the report headline.

## 6. Replay (S0 vs S2)

S0 had weak per-frame replay protection in some implementations → capture a command frame and replay it; if it re-executes, that's the finding. **S2 adds per-frame nonce + sequence** → replay should fail. Use the S2 replay-failure as a positive control that S2 is genuinely enforced.

## 7. The hub is usually the softer target

The controller/hub (SmartThings, Vera, Home Assistant + Z-Wave JS, Z/IP gateway) **stores the network key** and bridges to IP. Compromising it (web/API/firmware — see cloud/web/mobile skills) yields the keys and full mesh control with **no RF work**. Z-Wave JS caches S0/S2 keys and can log decrypted traffic. Always weigh the hub against the RF path.

## 8. OPSEC checklist

- **Region/frequency must match** (EU 868 vs US 908/916 vs LR) — a mismatch captures nothing; confirm the device's region first.
- **You must catch inclusion** for S0/Z-Shave — forcing a re-include is disruptive, noisy, and may re-key with S2.
- **Transmitting + forcing re-inclusion is regulated/disruptive** — get it in writing; prefer passive capture + hub pivot where possible.
- **Never operate production security devices** — unlocking a real door / disarming an alarm as "PoC" is dangerous and usually out of scope; toggle a benign lab device instead.
- **S2 is genuinely strong** — don't attack the ECDH/AES-CCM; go after downgrade, DSK, inclusion windows, and the hub.
- A Z-Wave-aware sensor/Zniffer flags **inclusion outside maintenance windows**, **S0-where-S2-expected** (downgrade signature), and **unencrypted command-class frames** — record your Home ID, nodes, frequency, and frames so the test is bounded.
