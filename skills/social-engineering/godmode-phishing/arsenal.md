# Phishing Simulation — Assessment Playbook & Detection Reference (`godmode-phishing`)

**Authorized, consented phishing-simulation methodology — not a phishing kit.** This is the companion to `SKILL.md` for sanctioned security-awareness and red-team engagements against an organization's **own** staff, with written authorization and HR/legal sign-off. It expands the campaign playbook, the technique-category → control-tested → detection map, and the defender view. It contains **no credential-harvesting page code, no AiTM/evilginx configuration, no device-code lure, and no brand-impersonation templates** by design — those are described at the capability level only, so the deliverable is a measured control-coverage result.

> Never target outside parties, the public, or individuals at other organizations. Never impersonate a real third-party brand, a real named person, or a bank/government. Use neutral or client-approved internal pretexts. Handle any captured credential/token as sensitive, store encrypted, never reuse beyond proving the finding, destroy per data-handling terms.

---

## 1. Objective → what it tests → what to measure

| Objective | Tests | Primary metric | Control under test |
|---|---|---|---|
| **Click-only** | Susceptibility + reporting | click rate, report rate | user awareness, "Report Phish" adoption |
| **Credential capture** | Will users submit creds to a lookalike | submit rate | awareness, URL/landing scrutiny |
| **AiTM / session-token** | Does MFA survive a relay proxy | token-capture success, reuse detection | **phishing-resistant MFA**, token binding, impossible-travel |
| **Device-code / OAuth flow** | Token theft without password or proxy | consent/grant success | Conditional Access device-code restriction |
| **Payload-delivery detection** | Does the mail/endpoint stack catch attachment/link classes | block/quarantine/alert rate | mail gateway, sandboxing, EDR |
| **Reporting-rate** | How many *report* vs click; SOC triage speed | report rate, SOC MTTR | human sensor + SOC process |

## 2. Campaign funnel & metrics

```text
Sent → Delivered → Opened → Clicked → Landed → Submitted/Granted → Reported
         |            |         |          |            |               |
     deliverability  pixel    link     landing    capture (in scope)  human sensor
     (SPF/DKIM pass) tracking  track    render     + teaching redirect  + SOC MTTR
```

- Report both **click rate** and **report rate** — report rate is usually the more actionable, morale-positive metric.
- Watch for **deliverability confounds**: if mail security silently quarantines the test, a low click rate is a false positive. Coordinate safe-harbor allowlisting, or measure the quarantine as a control win.
- Report **aggregate**, not individual shaming; coordinate individual-data handling with HR.

## 3. Pretext categories (approved internal themes only)

| Category | Example internal theme | Realism lever | Keep it safe by |
|---|---|---|---|
| IT / service | "mailbox storage review", "VPN re-enrollment" | matches real IT process | approved theme, controlled domain, no real-vendor logo |
| HR / benefits | "benefits enrollment window", "policy acknowledgement" | seasonal plausibility | no real named exec, no real third-party brand |
| Finance / ops | "expense portal update", "invoice approval" | role-targeted | internal-only framing, client-approved |
| Collaboration | "shared document", "meeting recording" | ubiquity of SaaS | generic/neutral branding, not a spoofed real tenant |

Personalize from the authorized target list (name, department) within the agreed cohort only. Use **credible but benign urgency** — never manipulative extremes, threats, or real emergencies.

## 4. Technique categories → control tested → detection (concept level, no kits)

| Technique category | What it does (concept) | Control it tests | Defender detection |
|---|---|---|---|
| **Credential landing page** | Lookalike login captures typed creds | user URL/landing scrutiny; MFA | mail URL rewrite + detonation; NRD/lookalike blocking; sign-in anomaly |
| **AiTM relay (Evilginx-class)** | Reverse-proxy relays real login, steals **post-MFA session cookie** | whether OTP/push MFA is defeated → **FIDO2/passkeys** stop it (origin-bound) | token reuse from new device/ASN; impossible-travel; CAE; short token lifetime |
| **Device-code / OAuth consent phishing** | Victim enters attacker-initiated code on the *real* IdP → tokens, **no password/proxy**; phishing-resistant MFA does **not** stop it | **Conditional Access device-code restriction** | device-code grants from unusual locations; anomalous OAuth consent; unfamiliar-app grants |
| **Quishing (QR)** | QR in email/attachment moves the lure off the mail-filter path onto mobile | mobile vigilance; link scrutiny | QR-aware mail scanning; split/nested-QR heuristics; mobile MDM URL filtering |
| **HTML / SVG / PDF attachment lures** | Attachment carries the link or renders a fake page client-side (HTML smuggling, SVG scripting) | mail attachment sandboxing; endpoint | attachment detonation; SVG/HTML-smuggling heuristics; EDR on write-then-execute |
| **ClickFix / "paste this to fix"** | Social-engineers the *user* into running a command (clipboard → Run/terminal) — bypasses mail payload scanning entirely | user "never paste unknown commands" training; endpoint | EDR on `mshta`/`powershell`/`cmd` from clipboard-paste lineage; browser-to-shell correlation |
| **Benign marker payload** | Inert tracked file / phone-home ping to prove delivery path | mail + endpoint telemetry | sandbox verdict, EDR alert, proxy callback — measure what fired |

> For AiTM, device-code, and payload categories, simulate **at the capability-test level** with benign markers: the question is "did phishing-resistant MFA / CA policy / the mail-endpoint stack catch it?", not "can I build the lure?". If a category can't be covered safely in scope, cover its **detection** and say so.

## 5. Infrastructure hygiene (your own domains only)

```text
- Register a sending/landing domain YOU control (never a real-org lookalike used against third parties)
- SPF / DKIM / DMARC on the sending domain so approved mail lands (deliverability)
- dnstwist YOUR approved domain to understand the lookalike space defensively; register what you'll use
- Separate click-tracking from capture; capture only what's in scope; redirect clickers to a teaching page
- Verify your own sender reputation (mail-tester) so deliverability doesn't confound metrics
```

Testing the **target's** spoof resistance is a *finding about their posture* (weak/absent DMARC = finding), never a license to spoof real third parties.

## 6. Defender view — the purple-team deliverable

| Layer | Controls to measure |
|---|---|
| **Mail** | SPF/DKIM/**DMARC alignment** (exact-domain spoof resistance), anti-spoofing/impersonation rules, NRD + lookalike-domain blocking, URL rewrite + detonation, attachment sandboxing, QR-aware scanning |
| **Identity** | **Phishing-resistant MFA (FIDO2/passkeys)** vs AiTM; **Conditional Access** device-code restriction + risky-sign-in; impossible-travel / new-device / token-anomaly; short token lifetime + Continuous Access Evaluation |
| **Endpoint** | EDR on attachment execution, HTML-smuggling write-then-run, ClickFix clipboard-to-shell lineage |
| **Human** | one-click **Report Phish** button, report rate, SOC triage MTTR |
| **SOC** | sign-ins from new ASN/geo post-campaign, session-token reuse from new device, anomalous OAuth device-code grants |

For each technique used: **did a control fire, and how fast?** Report detected / missed / slow per layer.

## 7. Engagement checklist

```text
[ ] Written authorization + HR/legal sign-off + target list + window agreed
[ ] Objective fixed (click | credential | AiTM | device-code | payload-detection | report-rate)
[ ] Sending domain + SPF/DKIM/DMARC; deliverability tested (mail-tester)
[ ] Approved internal pretext ONLY (no real brand / named person / third party)
[ ] Landing + just-in-time teaching redirect; capture only in-scope, stored encrypted
[ ] Recipients = authorized cohort ONLY; send throttled within window
[ ] Mail security deconflicted / safe-harbor allowlist coordinated
[ ] Metrics: sent/delivered/open/click/submit-or-grant/report + which controls fired + latency
[ ] Report AGGREGATE (not shaming) + remediation; destroy captures per terms
```

## Key references

- MITRE ATT&CK — Phishing **T1566** (.001/.002), Phishing for Information **T1598**, Adversary-in-the-Middle **T1557**, MFA Request Generation **T1621**, Impersonation **T1684.001**, Steal Application Access Token **T1528**.
- GoPhish docs — https://docs.getgophish.com/ ; DMARC.org — https://dmarc.org/overview/ ; FIDO Alliance passkeys — https://fidoalliance.org/passkeys/
- Proofpoint — device-code phishing evolution; Microsoft Security — Tycoon2FA AiTM kit analysis (2026).
- Barracuda Threat Spotlight — PhaaS scale and phishing-kit evolution (2025–2026); SOCRadar — top phishing kits.
- Group-IB — Tycoon2FA profile; Infosecurity — Sneaky2FA / Tycoon2FA / EvilProxy 2025 surge.
