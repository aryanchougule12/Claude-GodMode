# Wi-Fi WPS Bypass & OPSEC Playbook — `godmode-wps`

Each WPS defense mapped to whether it actually closes the path, the technique that beats it where one exists, and the trace it leaves. Cross-cutting Wi-Fi controls live in the umbrella `godmode-wifi/bypasses.md` — read both. Authorized/owned-lab only. WPS hammering can crash fragile APs — unintended availability impact is a real risk.

---

## 1. Attack-order decision tree (cheapest/quietest first)

```
WPS enabled (wash)?
 ├─ Pixie Dust (offline, 1 exchange) ──── vulnerable chipset? ── yes ─► PIN in seconds-minutes (works even if Locked)
 │                                                           └ no ─┐
 ├─ Null-PIN (1 attempt) ─────────────────────────────────────────┤
 ├─ Predicted/vendor-default PIN (few attempts, instant if right) ─┤  all near-zero cost, dodge lockout
 └─ Online PIN brute (~11k, slow, noisy, lockout-prone) ───────────┘  LAST resort, only if Locked=No and AP tolerates it
```

## 2. WPS lockout / rate-limiting

The visible defense: APs count WPS failures and **lock** the registrar.
- **Pixie Dust bypasses it in practice** — a single normal-looking exchange, often succeeds even when `Locked=Yes`. Always try it first.
- For online brute: pace with `-d`/`-l`/`-r x:y`, and re-run reaver to resume (it offers to restore the saved `<BSSID>.wpc` session; `-s <file>` restores a specific one). Some APs auto-unlock after a timeout; others stay locked until **reboot** (don't expect to brute through a permanent lock).
- Lockout does **not** stop Pixie, null-PIN, or prediction — don't let a "Locked" flag make you skip those.

## 3. Patched CSPRNG nonces

Pixie Dust depends on weak/predictable E-S1/E-S2 from a bad PRNG (many Ralink/Broadcom/Realtek). Firmware that uses a proper CSPRNG makes E-S1/E-S2 unpredictable → **Pixie fails**. Fall back to null-PIN → prediction → online brute. Pixie "works quickly or not at all" — don't grind it.

## 4. Strong PSK is irrelevant to WPS

The whole point: the PIN recovers the PSK **regardless of passphrase strength**. A network with an uncrackable 30-char PSK but WPS enabled is still fully exposed via the PIN. This is exactly when WPS beats handshake cracking (`godmode-wpa2-psk`) — lead with WPS when `wash` shows it enabled.

## 5. PBC-only / registrar-PIN-off

If the AP offers only **push-button (PBC)** and the external-registrar PIN method is disabled, there is no always-on PIN to attack (PBC needs a physical button press and a short window). This is the correct hardening short of disabling WPS — report WPS-PIN as disabled. Only a live PBC window is attackable, and briefly.

## 6. Signal quality — your own false negatives

WPS exchanges are chatty and timing-sensitive. Weak RSSI causes timeouts and **false "not vulnerable"** results. Before concluding an AP is safe: get closer, use a better antenna, lock the exact channel (`godmode-wifi-recon`). A Pixie "fail" at -80 dBm proves nothing.

## 7. OPSEC checklist (WPS engagements)

- **Pixie first** — offline after one exchange, quiet, hard to catch in flight. Online brute is loud (floods of EAP-WSC / M1–M7, failure counters, lockout events in AP/WIDS logs).
- WPS hammering can **DoS cheap routers** — go gently; availability impact must be in scope.
- Enterprise WIPS may flag the mere presence of WPS as a policy violation — assume your activity is logged.
- Recovering the PIN means the fix is **disable WPS**, not rotate the PSK — make that the headline remediation.
- Authorized connect to prove impact, then disconnect; never reconfigure the AP. Record PIN/PSK/timestamps for the report, handle per ROE.
