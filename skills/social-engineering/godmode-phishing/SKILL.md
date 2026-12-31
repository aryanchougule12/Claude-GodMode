---
name: godmode-phishing
description: "Sanctioned phishing-simulation methodology for authorized security-awareness and red-team engagements: campaign design and infrastructure with GoPhish, adversary-in-the-middle (AiTM) concepts including Evilginx and the rise of device-code phishing, sender-authentication considerations (SPF/DKIM/DMARC) for deliverability and spoof resistance, pretext and landing-page design, payload-delivery concepts, and metrics/reporting — paired with strong detection and defense (DMARC enforcement, mail security, phishing-resistant MFA, user reporting). Load when scoping or running an AUTHORIZED, consented phishing simulation. No lures impersonating real brands or targeting real individuals."
version: "1.2.0"
last_verified: "2026-12-25"
category: social-engineering
surface: "Email / credential phishing simulation"
severity: high
difficulty: intermediate
triggers:
  - "phishing simulation"
  - "gophish campaign"
  - "phishing engagement"
  - "aitm phishing"
  - "evilginx"
  - "mfa bypass phishing"
  - "device code phishing"
  - "credential harvesting test"
  - "security awareness test"
tags:
  - phishing
  - social-engineering
  - aitm
  - awareness
  - email-security
  - purple-team
mitre:
  - T1566
  - T1566.001
  - T1566.002
  - T1598
  - T1557
  - T1621
  - T1684.001
  - T1528
tools:
  - gophish
  - evilginx
  - dnstwist
  - mail-tester
prerequisites:
  - godmode-rules-of-engagement
related:
  - godmode-social-engineering
  - godmode-osint
  - godmode-reporting
authorization: required
sources:
  - title: "GoPhish — open-source phishing framework documentation"
    url: "https://docs.getgophish.com/"
    kind: docs
  - title: "Evilginx — official documentation"
    url: "https://help.evilginx.com/"
    kind: docs
  - title: "MITRE ATT&CK — Phishing (T1566)"
    url: "https://attack.mitre.org/techniques/T1566/"
    kind: standard
  - title: "MITRE ATT&CK — Adversary-in-the-Middle (T1557)"
    url: "https://attack.mitre.org/techniques/T1557/"
    kind: standard
  - title: "Proofpoint — Device code phishing evolution and identity takeover"
    url: "https://www.proofpoint.com/us/blog/threat-insight/device-code-phishing-evolution-identity-takeover"
    kind: research
  - title: "DMARC.org — SPF/DKIM/DMARC overview"
    url: "https://dmarc.org/overview/"
    kind: standard
  - title: "FIDO Alliance — Phishing-resistant authentication (passkeys/FIDO2)"
    url: "https://fidoalliance.org/passkeys/"
    kind: standard
  - title: "Barracuda — Threat Spotlight: how phishing kits evolved in 2025"
    url: "https://blog.barracuda.com/2026/01/07/threat-spotlight-phishing-kits-evolved-2025"
    date: "2026-01"
    kind: research
  - title: "Microsoft Security — Inside Tycoon2FA: how a leading AiTM phishing kit operated at scale"
    url: "https://www.microsoft.com/en-us/security/blog/2026/03/04/inside-tycoon2fa-how-a-leading-aitm-phishing-kit-operated-at-scale"
    date: "2026-03"
    kind: research
  - title: "Infosecurity Magazine — Sneaky 2FA joins Tycoon 2FA and EvilProxy in 2025 phishing surge"
    url: "https://www.infosecurity-magazine.com/news/sneaky-2fa-joins-tycoon-2fa/"
    date: "2025"
    kind: blog
---

# Phishing Simulation — Authorized Engagement Methodology

Phishing simulations measure the human and technical layers of an organization's email defenses: will a user click, will they enter credentials, will MFA save them, and will the mail stack and SOC catch it? This skill covers designing and running a **sanctioned** simulation, modern techniques (AiTM, device-code phishing) at a conceptual level, and the defensive controls each one tests — so the engagement improves both people and infrastructure.

> **AUTHORIZATION & CONSENT — READ FIRST.** Phishing simulations are only legitimate under **written authorization from someone empowered to approve testing of their own organization's staff**, within an agreed scope and window, and in line with the organization's internal policy and local law (employment, privacy, and electronic-communications law vary by jurisdiction). Simulations target **the client's own employees by prior organizational agreement** — never outside parties, the public, or individuals at other organizations. Do **not** impersonate a real third-party brand, a real named person, or a government/bank in a lure; use neutral or client-approved internal pretexts. Handle any captured credentials as sensitive: store encrypted, never reuse them beyond proving the finding, and destroy them per the engagement's data-handling terms. Coordinate with HR/legal/IT as the client requires. See `godmode-rules-of-engagement`.

## Quick Workflow

1. **Confirm authorization, scope, target list, window, and data-handling** with the client (and that HR/legal signed off).
2. **Choose the objective:** click-rate only, credential capture, MFA/AiTM resistance, or payload-delivery (macro/link) detection — each tests different controls.
3. **Stand up infrastructure:** sending domain, mail auth (SPF/DKIM/DMARC), GoPhish server, landing page, tracking — all on infrastructure you control.
4. **Design the pretext and landing** to be plausible but **non-deceptive about third parties** (approved internal theme).
5. **Send to the agreed cohort**, throttled, with safe-harbor/allowlisting coordinated so mail security doesn't false-incident.
6. **Measure, educate, and report:** click/submit/report rates, which controls fired, and a just-in-time teaching page for users who click (`godmode-reporting`).

---

## Campaign Design (GoPhish)

GoPhish orchestrates the simulation: sending profiles, email templates, landing pages, groups, and per-recipient tracking.

```text
# GoPhish building blocks (concept-level config):
Sending Profile  -> SMTP relay / domain you control, From header, headers
Email Template   -> approved internal pretext, {{.Tracker}} pixel, {{.URL}} link,
                    {{.FirstName}} personalization from the authorized target list
Landing Page     -> hosted on your domain; capture submitted data if in scope;
                    "Redirect to" a teaching/awareness page after submit
Groups           -> ONLY the client-authorized recipients (no scope creep)
Campaign         -> schedule, throttle (send rate), launch window
```

Design choices map to what you're measuring:
- **Click-only** (no capture): safest, measures susceptibility and reporting.
- **Credential capture:** add a login-style landing page; capture then immediately redirect to awareness content. Store captures encrypted.
- **Reporting-rate:** pair with the client's "Report Phish" button to measure how many users *report* vs click — often the more actionable metric.

---

## Pretext & Landing Design

- **Plausible, not brand-impersonating.** Use approved internal themes (e.g., "IT: mailbox storage review," "HR: benefits enrollment") rather than spoofing a real external brand or named executive. Impersonating a real person/brand raises legal and ethical problems and distorts the lesson.
- **Personalization** from the authorized list (name, department) increases realism — keep it within the agreed cohort.
- **A credible but benign urgency** tests the "act fast" instinct without manipulative extremes.
- **Landing page** should mirror a generic login or form, capture only what's in scope, then redirect to a **just-in-time teaching page** that explains the red flags they missed.

## Email Authentication (SPF / DKIM / DMARC)

Two reasons this matters in a simulation: **deliverability** (your approved mail needs to arrive) and **measuring the target's anti-spoofing posture**.

```text
# Your sending domain (so the simulation lands):
SPF    TXT  "v=spf1 ip4:<your-sender-ip> -all"
DKIM        selector._domainkey -> public key; sign outbound with private key
DMARC  TXT  "v=DMARC1; p=none; rua=mailto:..."   (reporting while you tune)

# Testing the TARGET's spoof resistance (concept): if the client's own domain has
# p=none or no DMARC, lookalike/exact-domain spoofing may be possible -> that is a
# FINDING about their posture, not a reason to spoof real third parties.
dnstwist example-approved-domain.com     # enumerate lookalike domains (register one you own)
```

A client whose domain publishes **DMARC p=reject with aligned SPF/DKIM** resists exact-domain spoofing — report that as a strength. Weak/absent DMARC is a finding. Verify your own sending reputation (e.g., mail-tester) so deliverability doesn't confound your click metrics.

## Modern Techniques (conceptual)

### Adversary-in-the-Middle (AiTM) — T1557

AiTM proxies the real login page: the user authenticates to the genuine site *through* the attacker's reverse proxy, which relays traffic and captures the **session cookie / token** after MFA completes — defeating traditional (non-phishing-resistant) MFA. **Evilginx** is the canonical open-source AiTM framework; forks and web-UI wrappers (e.g., EvilPanel-style) have lowered the skill bar. Treat AiTM as a **capability test for phishing-resistant MFA**, not a goal in itself; if the client has FIDO2/passkeys, AiTM relay should fail because the credential is bound to the real origin.

```text
# AiTM concept (NO turnkey lure here): reverse proxy sits between user and real IdP,
# relays auth, harvests the post-MFA session token. Simulating it tests whether:
#   - the org enforces phishing-resistant MFA (FIDO2/passkeys) -> relay fails
#   - conditional access / token-binding / impossible-travel catches token reuse
#   - the SOC detects the new-device/location sign-in from the captured session
```

### Device-code phishing — T1621-adjacent

A fast-rising 2025–2026 trend: abuse a legitimate OAuth **device authorization flow** so the victim enters an attacker-initiated code on the *real* provider, yielding access/refresh tokens **without a password and without an AiTM proxy**. Phishing-resistant MFA does **not** stop it; the defense is **Conditional Access policies that restrict/disable the device-code flow**. Include a device-code scenario when the objective is to test token-theft resilience, and report the CA posture.

### Payload-delivery concepts

Where in scope and approved, test whether the mail stack and endpoint catch malicious-attachment patterns (macro-enabled docs, ISO/LNK, HTML smuggling, SVG scripting, PDF-embedded links) at a **detection** level — measure what gets blocked/quarantined/alerted, not weaponization. Prefer benign marker payloads (a tracked, inert file) over live code.

### Quishing (QR) and ClickFix (concept)

- **Quishing:** a QR code in the email body or an attachment moves the lure off the mail-URL-scanning path and onto the user's (often less-protected) mobile device. 2025–2026 kits split or nest QR codes to evade image/URL extraction. Test mobile vigilance and whether mail scanning renders/decodes QR codes. (Barracuda saw malicious QR in ~19% of kit-based attacks.)
- **ClickFix:** instead of delivering a payload, the lure socially-engineers the *user* into copying a command and running it (fake "verify you're human" / "fix this error" → paste into Run or a terminal) — bypassing mail payload scanning entirely. Microsoft reported ClickFix as a leading initial-access vector in 2025. Test the human instinct and whether EDR catches a clipboard-paste → `mshta`/`powershell`/`cmd` lineage. Use a benign marker command only.

### Assessment playbook & detection matrix

The full objective→control→metric mapping, pretext categories, technique-category → detection matrix, infrastructure-hygiene checklist, and defender view are in [`arsenal.md`](arsenal.md) — the authorized assessment playbook. Load it when scoping a campaign or writing the coverage section of the report. It stays concept-level: no kits, no harvesting-page code, no AiTM/device-code lure configuration.

---

## Current Techniques & Recent CVEs

Phishing tradecraft shifts fast; track what bypasses current controls and what now stops it.

| Date | Technique / trend | Bypasses | Defense that stops it / Source |
|---|---|---|---|
| 2025 | **Tycoon2FA dominates AiTM PhaaS** — Group-IB estimated ~89% of the AiTM PhaaS market / ~44% of credential-theft attacks in 2025 (vendor estimate); core infra disrupted ~early 2026 but activity persists | Legacy (OTP/push) MFA | FIDO2/passkeys; DMARC; CAE — Group-IB / Microsoft / SOCRadar |
| 2025 | **Sneaky2FA + EvilProxy** round out the PhaaS surge; Sneaky2FA added Browser-in-the-Browser late 2025 | Legacy MFA, URL reputation | Phishing-resistant MFA; anti-BitB user training — Infosecurity / SOCRadar |
| 2025 | **ClickFix "paste-to-fix"** — social-engineers the user to run a command; no mail payload to scan (Microsoft: a top initial-access vector in 2025) | Mail payload scanning entirely | EDR on clipboard→`mshta`/`powershell` lineage; user training — BleepingComputer |
| 2025–2026 | **Quishing (QR) with split/nested codes** moves lure to mobile, evades URL extraction (~19% of kit attacks) | Mail URL scanning | QR-aware scanning; mobile MDM URL filtering — Barracuda |
| 2025–2026 | **Device-code phishing surge** — token theft via OAuth device flow, no password/proxy; Tycoon2FA affiliates adopting it | Phishing-resistant MFA | Conditional Access restricting device-code flow — Proofpoint / Dark Reading |
| 2025 | **PhaaS scale** — ~1M PhaaS attacks in Jan–Feb 2025; known kits doubled in 2025; ~90% of high-volume campaigns used a kit | — | DMARC enforcement, phishing-resistant MFA, CA policies — Barracuda |
| ongoing | **AiTM via Evilginx + web-UI wrappers** relays MFA, steals session token | Traditional (OTP/push) MFA | FIDO2/passkeys (origin-bound); token-binding; impossible-travel — MITRE T1557 |
| ongoing | **Lookalike/newly-registered domains** for landing pages | URL reputation lag | NRD blocking, DMARC, link rewriting/detonation |

Cite the vendor/advisory for any specific kit or CVE; do not invent CVE numbers or kit versions. Vendor market-share figures are estimates — attribute them as such.

---

## Proving Impact (Safe PoC)

- Report **aggregate rates** (sent / opened / clicked / submitted / reported) — the metric, not individual shaming. Coordinate with HR on how individual data is handled.
- For credential/AiTM/device-code tests, prove with a **single benign sign-in** to a non-sensitive resource or simply show the captured token's validity window — never pivot into the user's real data beyond what proves the finding.
- Immediately redirect clickers to a **teaching page**; the simulation is also the training.
- Destroy captured credentials/tokens per the data-handling terms once the finding is documented.

## Detection / Defender View

What the client's defenses should catch (and what you measure):

- **Mail layer:** SPF/DKIM/**DMARC alignment** (exact-domain spoof resistance), anti-spoofing/anti-impersonation rules, newly-registered-domain and lookalike-domain blocking, link rewriting + URL detonation, attachment sandboxing.
- **Identity layer:** **phishing-resistant MFA (FIDO2/passkeys)** defeats AiTM relay; **Conditional Access** restricting device-code flow and risky sign-ins; impossible-travel / new-device / token-anomaly detection; short token lifetimes and continuous access evaluation.
- **Human layer:** a one-click **"Report Phish" button** and the resulting report rate; how fast the SOC triages reports.
- **SOC detection:** sign-ins from new ASNs/geo right after a campaign, session-token reuse from a new device, OAuth device-code grants from unusual locations.
- **The purple-team question:** for each technique, did a control fire, and how fast? Report detected / missed / slow per layer.

## Remediation

- **Enforce DMARC `p=reject`** with aligned SPF/DKIM to block exact-domain spoofing; monitor aggregate reports.
- **Deploy phishing-resistant MFA (FIDO2/passkeys)** for all users — the single strongest control against AiTM credential theft.
- **Harden Conditional Access:** restrict/disable OAuth **device-code flow**, enforce compliant-device and location policies, and shorten token lifetimes with continuous access evaluation.
- **Mail security:** URL rewriting + detonation, attachment sandboxing, anti-impersonation, NRD/lookalike blocking; register your own lookalike domains defensively.
- **Empower users:** a prominent **Report Phish** button, recurring training, and a non-punitive culture so reporting is high.
- **Monitor identity:** alert on token reuse from new devices/locations and anomalous OAuth grants.

## Engagement Cheatsheet

```text
[ ] Written authorization + HR/legal sign-off + target list agreed
[ ] Objective fixed (click | credential | AiTM | device-code | payload-detection)
[ ] Sending domain + SPF/DKIM/DMARC configured; deliverability tested
[ ] GoPhish: profile, approved pretext template, landing + teaching redirect
[ ] Recipients = authorized cohort ONLY; send throttled within window
[ ] Mail security deconflicted / safe-harbor allowlist coordinated
[ ] Captures stored encrypted; teaching page serves clickers
[ ] Metrics: sent/open/click/submit/report + which controls fired
[ ] Report aggregate (not shaming) + remediation + destroy captures
```

## Pitfalls & OPSEC

- **Consent is the whole game.** No authorization, target list, and HR/legal sign-off = do not send. One email to a non-consented recipient can be unlawful.
- **Never impersonate real brands or named individuals** — legal risk, reputational harm, and it teaches the wrong lesson. Use approved internal pretexts.
- **Deliverability skews metrics:** if mail security silently quarantines your test, low click-rate may be a false positive — coordinate allowlisting or measure the quarantine as a control win.
- **Protect captured data** as production-sensitive; encrypt, minimize, destroy.
- **Measure reporting, not just clicking** — report-rate is often the more actionable, morale-positive metric.
- **Phishing-resistant MFA changes the result:** if passkeys are enforced, AiTM should fail — frame that as the target of the test, not a letdown.

## Key References

- MITRE ATT&CK — Phishing **T1566** (.001/.002), Phishing for Information **T1598**, Adversary-in-the-Middle **T1557**, MFA Request Generation **T1621**, Impersonation **T1684.001** — https://attack.mitre.org/techniques/T1566/
- GoPhish docs — https://docs.getgophish.com/ · Evilginx docs — https://help.evilginx.com/
- Proofpoint — device-code phishing evolution — https://www.proofpoint.com/us/blog/threat-insight/device-code-phishing-evolution-identity-takeover
- DMARC.org — SPF/DKIM/DMARC — https://dmarc.org/overview/
- FIDO Alliance — phishing-resistant authentication / passkeys — https://fidoalliance.org/passkeys/
