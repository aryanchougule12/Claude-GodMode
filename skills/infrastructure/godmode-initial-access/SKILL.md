---
name: godmode-initial-access
description: "Initial-access tradecraft for authorized red-team engagements (ATT&CK TA0001): payload-delivery vectors and their tradeoffs — spearphishing attachments/links, HTML smuggling, container files (ISO/IMG/VHD/ZIP) carrying LNK/CHM/script droppers, ClickFix/FakeCaptcha clipboard-paste execution (T1204.004), Office macro and template-injection concepts, Mark-of-the-Web bypass, valid-account abuse, AiTM and OAuth device-code phishing, quishing, external-facing exploitation, drive-by compromise, trusted-relationship and removable-media vectors. For each vector: when to choose it, OPSEC footprint, user-execution dependency, and the defender telemetry that catches it. Load when planning or triaging how a foothold is established on an engagement, choosing a delivery vector, or building the detection story for a phishing/payload-delivery simulation."
version: "1.2.0"
last_verified: "2026-12-25"
category: infrastructure
surface: "Enterprise perimeter / email / endpoint (initial foothold)"
severity: critical
difficulty: advanced
triggers:
  - "initial access"
  - "phishing payload"
  - "html smuggling"
  - "iso lnk delivery"
  - "macro payload"
  - "mark of the web bypass"
  - "valid accounts"
  - "external facing exploitation"
  - "drive-by compromise"
  - "payload delivery vector"
  - "clickfix"
  - "fake captcha"
  - "device code phishing"
  - "quishing"
tags:
  - initial-access
  - phishing
  - delivery
  - windows
  - purple-team
mitre:
  - TA0001
  - T1566
  - T1566.001
  - T1566.002
  - T1190
  - T1189
  - T1078
  - T1078.004
  - T1133
  - T1199
  - T1195
  - T1091
  - T1200
  - T1204
  - T1204.001
  - T1204.002
  - T1204.004
  - T1528
  - T1621
  - T1027.006
  - T1027.012
  - T1553.005
  - T1221
  - T1059.005
cwe:
  - CWE-1021
  - CWE-434
owasp:
  - "A01:2021"
capec:
  - CAPEC-163
  - CAPEC-98
tools:
  - gophish
  - evilginx
  - o365-attack-toolkit
  - nmap
  - nuclei
  - msfvenom
prerequisites:
  - godmode-rules-of-engagement
related:
  - godmode-redteam-ops
  - godmode-payload-development
  - godmode-edr-evasion
  - godmode-windows-defense-evasion
authorization: required
sources:
  - title: "MITRE ATT&CK — Initial Access (TA0001)"
    url: "https://attack.mitre.org/tactics/TA0001/"
    kind: standard
  - title: "MITRE ATT&CK — Phishing (T1566)"
    url: "https://attack.mitre.org/techniques/T1566/"
    kind: standard
  - title: "MITRE ATT&CK — HTML Smuggling (T1027.006)"
    url: "https://attack.mitre.org/techniques/T1027/006/"
    kind: standard
  - title: "MITRE ATT&CK — LNK Icon Smuggling (T1027.012)"
    url: "https://attack.mitre.org/techniques/T1027/012/"
    kind: standard
  - title: "MITRE ATT&CK — Mark-of-the-Web Bypass (T1553.005)"
    url: "https://attack.mitre.org/techniques/T1553/005/"
    kind: standard
  - title: "Splunk Research — ISO/IMG mounted and LNK executed detection"
    url: "https://research.splunk.com/endpoint/d7c2c09b-9569-4a9e-a8b6-6a39a99c1d32/"
    kind: research
  - title: "Menlo Security — ISOMorph: HTML smuggling campaign analysis"
    url: "https://www.menlosecurity.com/blog/isomorph-infection-in-depth-analysis-of-a-new-html-smuggling-campaign"
    date: "2021"
    kind: research
  - title: "Trustwave SpiderLabs — HTML Smuggling: the hidden threat in your inbox"
    url: "https://www.trustwave.com/en-us/resources/blogs/spiderlabs-blog/html-smuggling-the-hidden-threat-in-your-inbox"
    kind: blog
  - title: "Microsoft Learn — Attack surface reduction rules reference"
    url: "https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-reference"
    kind: docs
  - title: "MITRE ATT&CK — User Execution: Malicious Copy and Paste (T1204.004) [ClickFix]"
    url: "https://attack.mitre.org/techniques/T1204/004/"
    date: "2025-03"
    kind: standard
  - title: "Group-IB — ClickFix: the social-engineering technique hackers use to manipulate victims"
    url: "https://www.group-ib.com/blog/clickfix-the-social-engineering-technique-hackers-use-to-manipulate-victims/"
    kind: research
  - title: "Splunk — Beyond the Click: Unveiling Fake CAPTCHA (ClickFix) campaigns and detections"
    url: "https://www.splunk.com/en_us/blog/security/unveiling-fake-captcha-clickfix-attacks.html"
    kind: research
  - title: "Microsoft Security — Storm-2372 device code phishing campaign"
    url: "https://www.microsoft.com/en-us/security/blog/2025/02/13/storm-2372-conducts-device-code-phishing-campaign/"
    date: "2025-02"
    kind: research
  - title: "MITRE ATT&CK — Phishing: Spearphishing Voice / QR-code (quishing) and Steal Application Access Token (T1528)"
    url: "https://attack.mitre.org/techniques/T1528/"
    kind: standard
---

# Initial Access — Authorized Foothold Methodology

Initial access is the hinge of an engagement: everything downstream depends on a foothold that lands quietly and survives first-contact telemetry. This skill is a **decision framework** for choosing a delivery vector, understanding its OPSEC cost, and — most importantly — mapping each vector to the blue-team signal that reveals it. It is methodology + detection, not a payload factory. Build, obfuscation, and loader internals live in `godmode-payload-development`, `godmode-edr-evasion`, and `godmode-windows-defense-evasion`.

> **Authorization:** Phishing real users, exploiting perimeter services, and dropping payloads are high-impact and legally sensitive. Operate only under a signed statement of work with named targets, approved sending domains, a deconfliction contact, and an agreed abort condition. Pre-clear any user-impacting simulation with the client's point of contact. See `godmode-rules-of-engagement`.

## Quick Workflow

1. **Scope the entry surface.** Enumerate email security stack (SEG, O365/Defender, Proofpoint), endpoint controls (EDR vendor, ASR, WDAC/AppLocker, SmartScreen), authenticated external services (VPN, Citrix, OWA, Jira), and whether MFA is enforced everywhere.
2. **Pick the vector that matches the control gap**, using the decision matrix below. Favor the quietest vector that still proves the objective.
3. **Pre-stage infrastructure** (categorized domains, redirectors, landing pages) — see `godmode-redteam-ops`.
4. **Pretext + lure** tuned to the target population; keep volume low and send windows business-hours-aligned.
5. **Deliver**, instrument callbacks, and confirm execution context (user, integrity level, EDR presence) before doing anything noisy.
6. **Record the detection story** as you go — what fired, what didn't — so the report is purple-team useful.

---

## Vector Selection Matrix

| Vector | ATT&CK | User exec needed? | Typical gate it beats | Primary footprint |
|---|---|---|---|---|
| Spearphishing attachment | T1566.001 | Yes (open file) | Weak SEG attachment policy | Mail gateway, Office child-process |
| Spearphishing link → HTML smuggling | T1566.002 + T1027.006 | Yes (open download) | Static attachment scanning | Browser file-drop, MotW |
| Credential phishing (AiTM) | T1566.002 | Yes (enter creds) | Password-only auth | Sign-in logs, impossible travel |
| Valid accounts | T1078 / T1078.004 | No | EDR entirely (no payload) | Auth/anomaly analytics only |
| Exploit public-facing app | T1190 | No | Email controls entirely | Web/WAF logs, service crash |
| External remote services | T1133 | No | Endpoint controls | VPN/RDP auth logs |
| Drive-by compromise | T1189 | Browse only | Attachment controls | Proxy/browser telemetry |
| Trusted relationship | T1199 | Varies | Direct-perimeter defenses | Partner/3rd-party access logs |
| Removable media | T1091 / T1200 | Yes (plug/open) | Network-based controls | USB device events |

**Rule of thumb:** payloadless vectors (T1078, T1190, T1133) are the quietest because there is no file for EDR to judge — they shift the entire detection burden onto authentication and application telemetry. When the objective allows, prefer them.

---

## Phishing Delivery Concepts (T1566)

### Attachment vs. link tradeoff

- **Attachment (T1566.001):** fastest, but the file transits the SEG where it is fully inspected, detonated in a sandbox, and judged. Modern SEGs block executable and script attachments outright and detonate Office/PDF. Suited only where the SEG is weak or the file is benign-looking and the payload is fetched later.
- **Link (T1566.002):** the email carries no payload, only a URL, so SEG content scanning sees nothing malicious. Detection moves to URL reputation and click-time analysis (Safe Links). This is why most modern chains are link-first.

### HTML smuggling (T1027.006) — concept and tradeoff

The lure page (delivered as a link, or as a benign-looking `.html` attachment) contains JavaScript that **assembles the payload client-side** from an embedded base64/byte array using the `Blob` API and a programmatic anchor click, so the file materializes in the browser rather than crossing the wire as a recognizable object. Benefits: defeats static gateway scanning because the "file" never traverses the gateway intact. Tradeoff: still requires the user to open the dropped file, the drop happens in the browser's download path (very visible to endpoint telemetry), and the dropped file carries Mark-of-the-Web. Microsoft documented this as "highly evasive" after NOBELIUM use; Menlo's ISOMorph and Trustwave's IcedID write-ups show the HTML→container→LNK chain in the wild.

### ClickFix / FakeCaptcha — clipboard-paste execution (T1204.004)

The dominant social-engineering delivery of 2024–2025. A lure page (fake CAPTCHA, fake Cloudflare/"verify you are human" check, fake document-viewer error, or fake browser/Teams update) instructs the user to "fix" the problem by pressing **Win+R**, **Ctrl+V**, **Enter** — or by pasting into a terminal. JavaScript on the page has silently copied an attacker command to the **clipboard**; the victim runs it themselves through a trusted OS dialog. MITRE added this as **T1204.004 "Malicious Copy and Paste"** under User Execution in March 2025. Microsoft's 2025 Digital Defense Report (vendor-reported) ranked ClickFix the most-observed initial-access technique over the prior year.

- **Why it beats controls:** there is no attachment or download for the SEG to scan, and the execution originates from the *user's* Run dialog or terminal, so attachment and file-reputation controls have nothing to judge. The pasted command typically launches `powershell`/`mshta`/`conhost` with a hidden window and fetches the next stage in memory (Lumma, RedLine, NetSupport RAT, AsyncRAT have all been delivered this way).
- **User-exec dependency:** total — the whole technique *is* user execution; it cannot fire without the victim running the command.
- **Tradeoff / OPSEC:** extremely effective against people, but the command line is fully visible to endpoint telemetry (`explorer.exe`→`powershell.exe` from the Run-dialog path, `RunMRU` registry writes, clipboard-sourced command strings). It is loud where command-line and parent-process logging exist; silent where they do not. Keep any simulation benign and scoped.
- **Detection (lead with this):** `HKCU\...\Explorer\RunMRU` entries containing `powershell`/`cmd`/`mshta`; Sysmon **EID 1** where `explorer.exe` spawns a scripting host with encoded/hidden-window args; EDR clipboard-to-process-command correlation; mark the Run-dialog→interpreter lineage as high-signal (Group-IB; Splunk).

### Container files + Mark-of-the-Web bypass (T1553.005)

A common 2022-era chain nests the real payload inside a container (`.iso`, `.img`, `.vhd(x)`, and historically `.zip`). Why: when Windows mounts an ISO/VHD or extracts certain archives, the files inside **historically did not inherit the `Zone.Identifier` (Mark-of-the-Web)** alternate data stream, so SmartScreen and "downloaded from the internet" prompts were bypassed and macro-blocking (which keys on MotW) did not engage. The container usually holds a small `.lnk` whose target quietly launches a bundled script/DLL (`rundll32`, `regsvr32`, `powershell`, `mshta`). LNK icon smuggling (T1027.012) makes the shortcut look like a document.

**Current reality (important):** Microsoft closed much of this. Office now **blocks macros in files from the internet** by default, and newer Windows builds **propagate MotW to files extracted from ISO/archives** and warn on mounted-image contents. So container+MotW chains are **less reliable against patched 2024+ estates** — treat them as something to test for and report on, not assume. The detection value remains high either way.

### Office macro / template injection concepts (T1566.001, T1204.002, T1059.005, T1221)

- **Macro (VBA):** a macro document is delivered as a spearphishing attachment (T1566.001), runs when the user opens it (T1204.002) and executes VBA (T1059.005); T1137 Office Application Startup is persistence, not delivery. Default-blocked from the internet since 2022; viable mainly for internal/sideways phishing or where the client has re-enabled macros. Report the policy gap rather than relying on it.
- **Remote template injection (T1221):** a benign-looking document references a remote `.dotm`/template over HTTP; the malicious logic lives in the fetched template, so the mailed document is clean. Detection: the document reaching out to an external URL on open.
- Non-macro Office vectors (XLL add-ins, OneNote `.one` embedded scripts, LNK/HTA) rose precisely because macros were locked down.

---

## Credential & Valid-Account Access (T1078)

- **AiTM / reverse-proxy phishing (evilginx-class):** proxies the real login page so the victim's session cookie — including a post-MFA token — is captured, defeating most MFA. Detection shifts entirely to sign-in telemetry (new device, anomalous ASN, token replay). Pair with `godmode-redteam-ops` for infra.
- **Valid accounts (T1078):** credentials from prior breach dumps, password spray against SSO/OWA/VPN, or provided "assumed-breach" creds. The quietest access of all — **no payload, no endpoint signal** — but caught by authentication analytics, impossible-travel, and spray-pattern detection. For cloud (T1078.004), watch for conditional-access gaps and legacy-auth endpoints.
- **OAuth device-code phishing (T1528):** abuses the OAuth 2.0 **device authorization grant** (meant for input-constrained devices). The operator starts a legitimate device-code request against the tenant and sends the victim the short user-code + the *real* Microsoft verification URL; the victim authenticates on the genuine page and approves, handing the operator access + refresh tokens — **no password captured, MFA satisfied by the victim**. Microsoft tracked Storm-2372 running this at scale in Feb 2025. Detection shifts entirely to sign-in telemetry: **device-code-protocol sign-ins are rare in most tenants** and should be baselined/alerted; watch Microsoft Authentication Broker sign-ins from unfamiliar ASNs/geos and bursts of new device registrations. Hardening: Conditional Access policy blocking the device-code flow where unused.
- **Quishing (QR-code phishing, T1566 family):** the lure embeds a QR code (in an email body, PDF, or image attachment) so the malicious URL is not machine-readable text the SEG can score, and the victim resolves it on a **personal phone** that is off the corporate security stack. Commonly fronts an AiTM page or a device-code approval. Detection: image/QR extraction + URL reputation at the gateway; the pivot to an unmanaged mobile device is the OPSEC draw and the detection blind spot.
- **Password spray OPSEC:** one or two attempts per account per lockout window, slow, from distributed source IPs; never account-enumerate loudly first.

---

## Non-Phishing Vectors

### Exploit public-facing application (T1190)

Enumerate the external estate (`nmap`, `nuclei`, subdomain discovery → see `godmode-asset-discovery`), fingerprint versions, and match to **verified** CVEs for internet-exposed products (VPN gateways, mail/collab servers, file-transfer appliances, dev tooling). Perimeter edge devices have been the dominant real-world initial-access vector in recent years. Validate a candidate CVE against the vendor advisory and affected-version list before firing — never from memory. Prefer a safe proof (version banner, authenticated-as check, benign canary) over a destructive one.

### External remote services (T1133)

Authenticated-but-exposed services — VPN, RDP/RD Gateway, Citrix, SSH, VDI — accessed with harvested or sprayed credentials. No malware; the only signal is the authentication log and session anomaly.

### Drive-by compromise (T1189)

Watering-hole or malicious-ad delivery where simply browsing triggers the chain. In a sanctioned test this is usually a controlled landing page the target population is steered to. Footprint is in web proxy and browser telemetry.

### Trusted relationship & supply chain (T1199, T1195)

Access via a third party that already has a trust path in (MSP, contractor VPN, SaaS integration, CI/CD token). High realism, high sensitivity — requires explicit multi-party authorization. See `godmode-redteam-ops` for deconfliction.

### Removable media (T1091, T1200)

Dropped USB (storage with autorun-style LNK lure, or HID "rubber ducky" injection). Physical, opportunistic, noisy on any estate with device-control logging. Scope and consent are essential.

---

## Technique Catalog & Detection

Consolidated view — each vector mapped to its ATT&CK ID, the primary defender observable, the detection logic, and the control that closes it. The exhaustive catalog (every delivery variant, the full telemetry/ASR-rule mapping, and the SEG/sign-in analytics per vector) is in [`arsenal.md`](arsenal.md); load it when you need the full matrix for a specific stack.

| Vector | ATT&CK | Primary observable | Detection logic | Hardening |
|---|---|---|---|---|
| Spearphishing attachment | T1566.001 | Executable/script/container attachment; Office→child process | SEG detonation + attachment-type policy; Sysmon EID 1 Office→interpreter | Strip/detonate risky types; ASR Office-child-process block |
| Link → HTML smuggling | T1566.002 + T1027.006 | Browser builds file from `Blob`/base64 then it executes | File-create-from-HTML then execute (MITRE DET0313; Splunk) | Click-time URL rewrite; ASR "block JS/VBS launching downloaded content" |
| Container + LNK (MotW bypass) | T1553.005 / T1027.012 | `.iso/.img/.vhd` mount + `.lnk` in temp → `rundll32`/`mshta` | Sysmon EID 11 for container+LNK in `%TEMP%`; volume-mount correlation | MotW propagation to mounted images; WDAC on LNK-launched loaders |
| ClickFix / FakeCaptcha | T1204.004 | Run-dialog/terminal paste → hidden-window interpreter | `RunMRU` writes of `powershell`/`mshta`; `explorer.exe`→scripting host | Disable Win+R where feasible; command-line logging; user training |
| Office macro | T1566.001 / T1204.002 / T1059.005 | VBA macro, Office→child process | ASR macro rules; 4104 script-block; macro-from-internet block | Block internet macros (default); WDAC |
| Remote template injection | T1221 | Document fetches remote `.dotm` on open | First-seen external URL contacted by Office on open | Block Office outbound; strip remote templates at SEG |
| AiTM reverse-proxy phishing | T1566.002 | Post-MFA session cookie captured via proxy | Token-replay, new device/ASN, impossible travel (Entra ID Protection) | FIDO2/passkeys; token protection; CAE |
| OAuth device-code phishing | T1528 | Device-code-protocol sign-in; Auth Broker from odd ASN | Rare device-code flow baselining; new-device-registration bursts | Conditional Access block of device-code flow |
| Quishing (QR) | T1566 | QR image in mail/PDF; URL resolved off-stack on mobile | QR/image extraction + URL reputation at gateway | QR-aware mail filtering; MDM on mobile browsing |
| Valid accounts | T1078 / T1078.004 | No payload — auth anomaly only | Spray curve, legacy-auth, impossible travel | Phishing-resistant MFA; disable legacy auth |
| Exploit public-facing app | T1190 | Web 5xx/crash → outbound; web-shell write | WAF anomaly; service-account child process; web-root writes | Rapid edge patching; virtual patching; segmentation |
| External remote services | T1133 | VPN/RDP/Citrix logon anomaly | New-geo/off-hours/concurrent-session analytics | MFA on all remote access; conditional access |
| Removable media | T1091 / T1200 | USB mass-storage LNK / HID "keyboard" | Sysmon device + PnP events; unexpected HID enumeration | Device control; block autorun; BadUSB mitigation |

## Current Techniques & Recent CVEs

Keep dated and sourced; verify every CVE against the vendor advisory before use.

| Date | Technique / trend | Applies to | Notes / Source |
|---|---|---|---|
| 2022→ | **HTML smuggling** as the dominant link-first delivery | Any browser; beats static SEG | Menlo ISOMorph, Trustwave SpiderLabs, MITRE T1027.006 |
| 2022→ | **ISO/IMG/LNK container chains** to bypass MotW/macro blocking | Pre-patch Windows; waning on 2024+ | Splunk ISO+LNK analytic; MS later propagated MotW |
| 2022→ | **Macro-block pivot**: XLL, OneNote, LNK, HTA replace VBA | Email delivery | Follows MS internet-macro block default |
| ongoing | **AiTM reverse-proxy phishing** to steal post-MFA session tokens | O365 / SSO with password+MFA | Detect via sign-in token-replay analytics |
| ongoing | **Edge/perimeter device exploitation (T1190)** as top real-world entry | VPN/firewall/file-transfer appliances | Match to *verified* vendor advisory only |
| 2024-25 | **ClickFix / FakeCaptcha (T1204.004)** — clipboard-paste self-execution; ranked #1 observed initial access (vendor-reported) | Any user with Run dialog / terminal | MITRE T1204.004 (added 2025-03); Group-IB; Splunk |
| 2025-02 | **OAuth device-code phishing** at scale (Storm-2372); EvilTokens PhaaS; QR-code lures | Entra ID / M365 tenants | Microsoft Security blog; detect rare device-code sign-ins |
| 2024-25 | **Quishing (QR phishing)** to move the click to an unmanaged mobile device | Mail/PDF-delivered QR → AiTM/device-code | SEG QR extraction + URL reputation |
| 2024-25 | **Macro-block pivot continues** — LNK, ClickFix, and container chains dominate over VBA | Email delivery | Follows Microsoft internet-macro block default |

Do not invent CVE numbers. When a specific CVE is in scope, cite the vendor advisory URL and the exact affected versions. For T1190, perimeter-appliance CVEs (VPN/firewall/file-transfer) remain the top non-phishing entry — see `godmode-redteam-ops` and privesc skills for the exploitation leg.

---

## WAF / Filter / Defense Bypass

- **SEG evasion (concept):** payloadless links, benign first-stage that fetches later, trusted-domain redirect chains, CAPTCHA/geofence gating so sandboxes see a blank page. Keep this at the methodology level and in scope.
- **URL reputation:** categorized aged domains, legitimate file-hosting/redirect services, and link cloaking so detonation sandboxes resolve to benign content. Details in `godmode-redteam-ops`.
- **SmartScreen / MotW:** understand which container and extraction paths still strip MotW on the client's build — test, don't assume.

Every bypass is validated against the specific stack you observe, not a generic list.

## Bypass Playbook

Defense-mapping only — delivery technique → the control it defeats → how defenders still catch it. No ready-to-run tooling; the fuller matrix is in [`arsenal.md`](arsenal.md).

| Technique | Defeats | Caught by |
|---|---|---|
| Link-only (no attachment) | SEG content/attachment scanning | URL reputation; click-time rewrite (Safe Links); first-seen-domain scoring |
| HTML smuggling | Static gateway file inspection | Browser file-create-from-HTML → execute sequence (MITRE DET0313; Splunk) |
| Container + LNK (MotW strip) | SmartScreen + macro-from-internet block | MotW propagation on 2024+ builds; Sysmon container+LNK-in-temp analytic |
| ClickFix clipboard paste | Attachment + file-reputation controls (no file) | `RunMRU` + `explorer.exe`→interpreter lineage; command-line/4104 logging |
| CAPTCHA/geo/time-gated landing | Automated sandbox detonation | Client-side analysis; retro-hunt once the gate is characterized |
| AiTM reverse proxy | Password + push MFA | Token-replay/new-device analytics; FIDO2 is phishing-resistant |
| Device-code phishing | MFA and password theft entirely | Rare device-code-flow sign-in; Conditional Access block |
| Quishing (QR) | SEG URL text extraction; corporate browser stack | Gateway QR/image URL extraction; MDM on the mobile device |
| Aged/categorized domains | Proxy/SEG category allowlists | Newly-observed-domain + low-prevalence-destination scoring |

The recurring lesson mirrors the rest of the library: **every delivery bypass trades one control for a louder signal elsewhere** (a browser file-drop, a Run-dialog lineage, a rare device-code sign-in). Report which of those the client's stack would have caught.

---

## Proving Impact (Safe PoC)

- The proof of initial access is a **controlled callback** (beacon check-in, authenticated session, or benign canary request) showing execution/authentication context: username, hostname, integrity level, EDR vendor present.
- For phishing simulations, metrics (click rate, submit rate, execution rate) plus one controlled payload detonation are usually sufficient — you rarely need to go loud from the foothold to prove the vector works.
- Never mass-mail beyond the agreed population, never exfiltrate real user data to prove a click, and keep any dropped artifact benign and inventoried for cleanup.

---

## Detection / Defender View

This is the strongest section — initial access is where defenders have the richest, earliest signal.

### Email / delivery telemetry
- **SEG / O365 (ATT&CK data source: Application Log, Network Traffic):** attachment type anomalies, newly-registered or low-reputation sender domains, lookalike/display-name spoofing, URL-reputation and Safe Links click-time verdicts, template-injection documents reaching external URLs on open.
- **HTML smuggling signal (T1027.006):** browser/mail-client **creating an executable or container file from an HTML page** that uses `Blob`/`msSaveOrOpenBlob`/base64 data URIs, followed by execution of the dropped file. MITRE detection strategy DET0313 and Splunk analytics key on exactly this file-create-then-execute sequence from a browser process.

### Endpoint telemetry (Sysmon / EDR)
- **Container mount + LNK (T1553.005 / T1027.012):** Sysmon **Event ID 11 (FileCreate)** for `*.iso`/`*.img`/`*.vhd` in `%TEMP%` and for `*.lnk` under the mounted/temp path; Splunk's analytic flags `.iso.lnk` creation in `AppData\Local\Temp\<rand>\`. Correlate with the volume-mount event.
- **Suspicious child processes:** Sysmon **Event ID 1 (ProcessCreate)** where `winword.exe`/`excel.exe`/`outlook.exe`/`mshta.exe`/browser spawns `powershell.exe`, `cmd.exe`, `rundll32.exe`, `regsvr32.exe`, `wscript.exe` — classic delivery-chain parentage. Microsoft **ASR rules** block several of these outright (Office child-process creation, executable content from email/webmail, obfuscated scripts) and emit `DeviceEvents | ActionType startswith 'Asr'` events.
- **Mark-of-the-Web:** presence/absence of the `Zone.Identifier` ADS on dropped files; SmartScreen prompts and their bypass.
- **ClickFix / clipboard-paste (T1204.004):** `HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\RunMRU` entries referencing `powershell`/`cmd`/`mshta`/`curl`; Sysmon **EID 1** where `explorer.exe` is the parent of a scripting host launched with `-w hidden`/`-enc`/`FromBase64String`; correlate a browser tab open immediately before the Run-dialog execution. Command-line and PowerShell **4104** logging are what make this visible — without them it is nearly blind.
- **Removable media (T1091/T1200):** Sysmon device events, PnP logs, HID enumeration from unexpected "keyboards."

### Authentication telemetry (for payloadless vectors)
- **Valid accounts / AiTM (T1078):** sign-ins from new device/ASN/geo, impossible travel, token reuse across IPs, legacy-auth endpoints, spray patterns (many accounts, few attempts, one source window). Azure AD/Entra risky-sign-in and Identity Protection analytics; failed-then-success spray curves.
- **OAuth device-code phishing (T1528):** alert on any **device-code-protocol sign-in** (rare and usually unexpected in enterprise tenants); Microsoft Authentication Broker sign-ins from unfamiliar ASNs/countries; spikes in new device registrations; post-access mailbox-rule creation and token reuse. Microsoft's Storm-2372 writeup lists these as the primary signals.
- **External services (T1133):** VPN/RDP/Citrix logons from new geographies, concurrent sessions, off-hours access.
- **Public-facing exploitation (T1190):** WAF anomalies, web-server 5xx/crash right before new outbound, web-shell file writes to web roots, unexpected child processes under the web/app service account.

### Hunting ideas
- Browser process writing `*.iso|*.img|*.vhd|*.lnk|*.hta` to a download/temp path, then that file executing.
- Office/Outlook/browser → scripting-host/`rundll32`/`regsvr32` parent-child pairs.
- First-seen external domain contacted by a document on open (template injection).
- Successful sign-in immediately preceded by many failures from the same ASN (spray/AiTM).

---

## Remediation

Defensive hardening that closes each vector — this is what goes in the report.

- **Email:** enforce DMARC/DKIM/SPF with reject; strip or detonate executable, script, and container attachments (`.iso/.img/.vhd/.lnk/.hta/.xll/.one`); enable click-time URL rewriting; external-sender banners; user reporting button with fast triage.
- **Endpoint (Defender ASR / equivalent):** enable in block mode — *Block executable content from email client and webmail*, *Block all Office apps from creating child processes*, *Block Win32 API calls from Office macros*, *Block execution of potentially obfuscated scripts*, *Block JS/VBS from launching downloaded executable content*. Run audit mode first, then enforce (per Microsoft guidance).
- **Macros & MotW:** keep *block macros from the internet* on; ensure the OS build **propagates Mark-of-the-Web** into mounted images and extracted archives; keep SmartScreen on.
- **Application control:** WDAC/App Control for Business as the primary allowlist, AppLocker to fine-tune — stops unsigned LNK-launched loaders. See `godmode-windows-defense-evasion`.
- **ClickFix (T1204.004):** enable PowerShell command-line + ScriptBlock (4104) logging so the Run-dialog→interpreter chain is visible; consider disabling the Win+R Run dialog / clipboard-paste-to-terminal for standard users via policy; user awareness that "paste this to verify" is an attack; ASR "block obfuscated scripts" and "block executable content from scripts."
- **Identity:** phishing-resistant MFA (FIDO2/passkeys) everywhere, including legacy endpoints; conditional access by device compliance; disable legacy auth; token-protection/continuous access evaluation to blunt AiTM; **Conditional Access policy blocking the OAuth device-code flow** wherever device-code sign-in is not a business need (closes device-code phishing).
- **Perimeter:** rapid patching of internet-facing appliances, minimize external attack surface, WAF + virtual patching, segment management interfaces off the internet.
- **People:** targeted phishing simulation + training, and an easy, fast path to report suspicious mail.

---

## Engagement Cheatsheet

```text
# 1. profile the gate before choosing a vector
SEG?  Defender/ASR?  WDAC/AppLocker?  MFA everywhere?  exposed services?

# 2. choose quietest vector that proves the objective
no-payload available?  -> T1078 (valid accts) / T1190 (exploit) / T1133 (remote svc)
payload required?       -> T1566.002 link -> HTML smuggling -> container/LNK (test MotW!)

# 3. pre-stage infra (see godmode-redteam-ops): categorized domain, redirector, landing

# 4. deliver low-and-slow, business hours, named population only

# 5. on callback, fingerprint context BEFORE going noisy
whoami /all   (user, integrity)     tasklist  (EDR vendor present?)

# 6. log the detection story: what fired (ASR? SmartScreen? sign-in alert?) vs. what didn't
```

## Pitfalls & OPSEC

- **MotW/macro chains are patched on modern estates** — verify the client's build behavior before building a plan around ISO/archive MotW stripping; otherwise you waste a send.
- **Sandbox detonation** burns payloads and domains — gate landing pages (CAPTCHA/geo/time) so automated detonation sees benign content, within scope.
- **Volume kills OPSEC** — spray and bulk phishing trip rate/pattern analytics instantly; stay low, slow, and population-scoped.
- **Office child-process ASR rules** will block the oldest, loudest chains — if your `winword→powershell` lure dies silently, that's the control, note it and pivot.
- **Payloadless ≠ invisible** — valid-account and AiTM access light up sign-in analytics; plan source IPs and timing.
- **Clean up** every dropped artifact, landing page, and sending domain; keep an inventory for the report and deconfliction.

## Key References

- ATT&CK: TA0001; T1566 (+.001/.002/.004); T1078 (+.004); T1190; T1189; T1133; T1199; T1195; T1091; T1200; T1204 (+.001/.002/.004); T1528; T1621; T1027.006; T1027.012; T1553.005; T1221; T1059.005. CWE-434, CWE-1021; CAPEC-163, CAPEC-98.
- MITRE ATT&CK — Initial Access & Phishing — https://attack.mitre.org/tactics/TA0001/
- MITRE ATT&CK — Malicious Copy and Paste / ClickFix (T1204.004) — https://attack.mitre.org/techniques/T1204/004/
- Group-IB — ClickFix social-engineering technique — https://www.group-ib.com/blog/clickfix-the-social-engineering-technique-hackers-use-to-manipulate-victims/
- Microsoft Security — Storm-2372 device code phishing — https://www.microsoft.com/en-us/security/blog/2025/02/13/storm-2372-conducts-device-code-phishing-campaign/
- Companion: [`arsenal.md`](arsenal.md) — full delivery-vector → telemetry/ASR matrix.
- MITRE ATT&CK — HTML Smuggling / LNK Icon Smuggling / MotW Bypass — https://attack.mitre.org/techniques/T1027/006/
- Menlo Security — ISOMorph HTML smuggling analysis — https://www.menlosecurity.com/blog/isomorph-infection-in-depth-analysis-of-a-new-html-smuggling-campaign
- Trustwave SpiderLabs — HTML Smuggling — https://www.trustwave.com/en-us/resources/blogs/spiderlabs-blog/html-smuggling-the-hidden-threat-in-your-inbox
- Splunk Research — ISO mounted + LNK executed — https://research.splunk.com/endpoint/d7c2c09b-9569-4a9e-a8b6-6a39a99c1d32/
- Microsoft Learn — ASR rules reference — https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-reference
