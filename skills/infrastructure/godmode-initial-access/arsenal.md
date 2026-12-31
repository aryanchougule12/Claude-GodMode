# Initial Access — Delivery-Vector Catalog & Detection Matrix (`godmode-initial-access`)

**Concept + detection reference, not a payload factory.** Each entry names a delivery vector at the conceptual/named level, its ATT&CK ID, the defender observable it produces, the detection logic, and the control that closes it. This is the level a red team uses to *choose and report* a vector and a blue team uses to *detect* it — it deliberately contains no lures, builders, or working payloads. Authorized engagements only, against a named population under signed scope. Pair every planned vector with the detection it should trip, and report the gap.

Legend: **SEG** secure email gateway, **ADS** alternate data stream (Mark-of-the-Web), **ASR** Defender attack-surface-reduction rule, **CA** Conditional Access, **IdP** identity provider.

---

## 1. Email / document delivery (T1566)

| Vector | ATT&CK | Observable | Detection logic | Hardening |
|---|---|---|---|---|
| Spearphishing attachment (exe/script) | T1566.001 | Risky attachment type crosses gateway; Office/PDF detonation verdict | SEG attachment-type policy + sandbox detonation; Sysmon EID 1 Office→interpreter | Strip/detonate `.exe/.js/.vbs/.hta/.xll/.one`; ASR Office-child-process |
| Spearphishing link | T1566.002 | URL only; no payload in transit | URL reputation, click-time rewrite (Safe Links), newly-registered-domain scoring | Click-time rewrite; external-sender banner; user report button |
| HTML smuggling | T1027.006 | Browser assembles file client-side via `Blob`/`msSaveOrOpenBlob`/base64 data URI, then it executes | File-create-from-HTML-then-execute from a browser process (MITRE DET0313; Splunk) | ASR "block JS/VBS launching downloaded executable content"; browser download policy |
| Container file (ISO/IMG/VHD) | T1553.005 | Mounted image; inner files historically escaped MotW | Sysmon EID 11 for `*.iso/*.img/*.vhd` in `%TEMP%` + volume-mount event | MotW propagation to mounted images (2024+ builds); block container attachments |
| LNK dropper / icon smuggling | T1027.012 | `.lnk` in a mounted/temp path with doc-like icon launching `rundll32`/`regsvr32`/`mshta`/`powershell` | Sysmon EID 1 LNK-launched interpreter; `.iso.lnk`-in-temp analytic | WDAC on LNK-launched loaders; block LNK in mail |
| Office macro (VBA) | T1566.001 / T1204.002 / T1059.005 | Macro-enabled doc; Office spawns child | ASR macro rules; 4104 script-block; Office→child process | Block macros from the internet (default on); WDAC |
| Remote template injection | T1221 | Clean doc fetches remote `.dotm`/template on open | First-seen external URL contacted by Office on open | Block Office outbound; SEG strips remote-template refs |
| XLL / OneNote / CHM / HTA pivots | T1566.001 / T1218 | Non-macro Office/script payload; `onenote.exe`/`hh.exe`/`mshta.exe` spawning children | Behavioral parent-child; ASR; LOLBAS arg patterns | Block XLL add-ins; disable embedded OneNote files; WDAC |

## 2. Social-engineering execution (T1204)

| Vector | ATT&CK | Observable | Detection logic | Hardening |
|---|---|---|---|---|
| ClickFix / FakeCaptcha clipboard paste | T1204.004 | Lure copies command to clipboard; victim runs it via Win+R/terminal | `RunMRU` entries referencing interpreters; `explorer.exe`→`powershell`/`mshta` with `-w hidden`/`-enc` | Command-line + 4104 logging; disable Run dialog for standard users; training |
| Fake browser/Teams/update prompt | T1204.001/.002 | User clicks "update" and runs dropped/pasted stage | Browser→interpreter lineage; download-then-execute | SmartScreen; app control; training |
| Malicious copy from a "code"/"PowerShell fix" page | T1204.004 | Clipboard-sourced encoded command string | Clipboard-to-process-command correlation (EDR) | Clipboard monitoring; AMSI/4104 |

## 3. Credential & token theft (T1078 / T1528 / T1621)

| Vector | ATT&CK | Observable | Detection logic | Hardening |
|---|---|---|---|---|
| AiTM reverse-proxy phishing | T1566.002 → T1078 | Post-MFA session cookie relayed through attacker proxy | Token replay across IPs, new device/ASN, impossible travel (IdP risk analytics) | FIDO2/passkeys; token protection; CAE |
| OAuth device-code phishing | T1528 | Device-code-protocol sign-in; Auth Broker from unfamiliar ASN; new device registration burst | Baseline/alert rare device-code flow; Storm-2372 signals | CA policy blocking device-code flow where unused |
| MFA fatigue / push bombing | T1621 | Repeated MFA push prompts; eventual approval | Push-volume + approve-after-many-denials analytics | Number matching; limit push attempts; FIDO2 |
| Quishing (QR) | T1566 | QR in mail/PDF; URL resolved on unmanaged mobile | Gateway QR/image URL extraction + reputation | QR-aware filtering; MDM; mobile EDR |
| Password spray | T1078 | Many accounts, few attempts, one source window | Failed-then-success spray curve; legacy-auth endpoints | Lockout + smart lockout; disable legacy auth; MFA |

## 4. Non-phishing entry

| Vector | ATT&CK | Observable | Detection logic | Hardening |
|---|---|---|---|---|
| Exploit public-facing app | T1190 | Web 5xx/crash → new outbound; web-shell file write under web root | WAF anomaly; service-account unexpected child process; web-root write monitoring | Rapid edge patching; virtual patching; segment management interfaces |
| External remote services | T1133 | VPN/RDP/Citrix/SSH logon from new geo, off-hours, concurrent | Auth-log anomaly analytics; session geovelocity | MFA on all remote access; CA by device compliance |
| Drive-by compromise | T1189 | Browse triggers chain; proxy/browser telemetry | Web-proxy + browser telemetry; exploit-kit landing patterns | Browser isolation; patching; SmartScreen |
| Trusted relationship / supply chain | T1199 / T1195 | Access via MSP/contractor VPN, SaaS integration, CI/CD token | Third-party access-log review; anomalous partner session | Vendor access governance; token scoping; monitoring |
| Removable media | T1091 / T1200 | USB mass-storage LNK lure or HID "rubber ducky" injection | Sysmon device + PnP events; unexpected HID enumeration | Device control; block autorun; BadUSB mitigation |

---

## How to use this in an engagement
1. Profile the gate (SEG, EDR/ASR, WDAC/AppLocker, MFA coverage, exposed services) before choosing a vector.
2. Pick the **quietest** vector that proves the objective — favour payloadless (T1078/T1190/T1133) when the goal allows.
3. Before sending in an approved window, state the **expected detection** (the "Detection logic" cell).
4. After execution, record whether that detection fired. **A vector that landed where its detection should have fired is the finding** — report the telemetry/control gap (no ASR, no command-line logging, no MotW propagation, no device-code CA block), not a reusable lure.

## Key references
- MITRE ATT&CK: Initial Access (TA0001), Phishing (T1566), User Execution / Malicious Copy & Paste (T1204 / T1204.004), Steal Application Access Token (T1528), MFA Request Generation (T1621), HTML Smuggling (T1027.006), MotW Bypass (T1553.005).
- Group-IB / Splunk — ClickFix & FakeCaptcha campaign analysis and detections.
- Microsoft Security — Storm-2372 device-code phishing.
- Splunk Research / Menlo / Trustwave — HTML smuggling & container-chain analytics.
- Microsoft Learn — Attack surface reduction rules reference; LOLBAS project (binary-proxy args).
