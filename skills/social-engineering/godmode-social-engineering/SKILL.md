---
name: godmode-social-engineering
description: "Human-layer attack methodology for AUTHORIZED red-team engagements: OSINT-driven pretexting, vishing (phone), smishing (SMS), help-desk / MFA-reset social engineering, voice-cloning considerations, and physical intrusion (tailgating, badge cloning concepts, USB drops) — with explicit legal/ethical guardrails and a strong detection/awareness defense section. Load when scoping or running a sanctioned social-engineering assessment of a client's own people and premises. Not phishing-email specifics (see godmode-phishing). No targeting of real individuals or orgs outside an authorized, consented scope."
version: "1.2.0"
last_verified: "2026-12-25"
category: social-engineering
surface: "Human and physical attack surface"
severity: high
difficulty: advanced
triggers:
  - "social engineering engagement"
  - "pretexting"
  - "vishing"
  - "smishing"
  - "help desk social engineering"
  - "mfa reset attack"
  - "physical security assessment"
  - "tailgating"
  - "usb drop"
  - "badge cloning"
tags:
  - social-engineering
  - pretexting
  - vishing
  - physical
  - red-team
  - awareness
mitre:
  - T1566
  - T1598
  - T1684.001
  - T1621
  - T1200
  - T1091
  - T1078
  - T1204
tools:
  - set-toolkit
  - osint-tooling
  - proxmark3
prerequisites:
  - godmode-rules-of-engagement
related:
  - godmode-phishing
  - godmode-osint
  - godmode-reporting
authorization: required
sources:
  - title: "MITRE ATT&CK — Phishing (T1566) and Impersonation (T1684.001; replaces revoked T1656)"
    url: "https://attack.mitre.org/techniques/T1684/001/"
    kind: standard
  - title: "Mandiant (Google Cloud) — Technical analysis of vishing threats"
    url: "https://cloud.google.com/blog/topics/threat-intelligence/technical-analysis-vishing-threats/"
    date: "2025-06"
    kind: research
  - title: "Unit 42 — 2025 Global Incident Response Report: Social Engineering Edition"
    url: "https://unit42.paloaltonetworks.com/2025-unit-42-global-incident-response-report-social-engineering-edition/"
    date: "2025"
    kind: research
  - title: "TrustedSec — Social-Engineer Toolkit (SET)"
    url: "https://github.com/trustedsec/social-engineer-toolkit"
    kind: tool
  - title: "PTES — Pre-engagement & Intelligence Gathering"
    url: "http://www.pentest-standard.org/index.php/Main_Page"
    kind: standard
  - title: "MITRE ATT&CK — Hardware Additions (T1200)"
    url: "https://attack.mitre.org/techniques/T1200/"
    kind: standard
  - title: "CISA/FBI — Scattered Spider (help-desk social engineering) advisory"
    url: "https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-320a"
    date: "2025"
    kind: advisory
  - title: "Yubico — Closing the door to help-desk social engineering with YubiKey and identity proofing"
    url: "https://www.yubico.com/blog/closing-the-door-to-scattered-spider-threats-with-the-yubikey-and-identity-proofing/"
    kind: blog
---

# Social Engineering — Authorized Human-Layer Methodology

Social engineering tests the organization's people and physical controls: can an operator talk their way past the help desk, convince an employee to approve an MFA prompt, tailgate into a secure area, or get a dropped USB plugged in? Humans are consistently the top initial-access vector in real breaches, which is exactly why clients pay to have it tested — and why it must be done with unusual care. This skill is OSINT-driven pretexting plus vishing/smishing and physical tradecraft, each paired with the awareness/detection controls that stop it.

> **AUTHORIZATION, CONSENT & LAW — READ FIRST.** Social engineering targets real people and real premises, so the legal and ethical bar is the highest in this library. Run these techniques **only** under written authorization from an executive empowered to approve testing of their **own** organization's staff and facilities, within a defined scope, window, and set of permitted techniques, and in compliance with local law (recording-consent, impersonation, trespass, and labor/privacy law vary by jurisdiction and are easy to break accidentally). **Never** target individuals or organizations outside the authorized scope, impersonate real government/law-enforcement/third-party individuals in a way the law prohibits, record calls where two-party consent is required without meeting it, or coerce, threaten, or cause real distress. Carry a signed **authorization letter ("get-out-of-jail" letter)** on any physical engagement and have a live deconfliction contact. Minimize and protect any personal data gathered. See `godmode-rules-of-engagement`.

## Quick Workflow

1. **Scope the human/physical test:** which techniques are permitted (vishing? physical? MFA-reset?), which sites/teams, the window, recording rules, and the escalation/stop contact.
2. **OSINT the pretext** (via `godmode-osint`): org chart, vendors, lingo, tooling, physical layout, employee footprint — enough to be *credible*, nothing more than needed.
3. **Build a believable, non-harmful pretext** and the supporting props (caller-ID display, email from a controlled domain, a visitor story, lanyard).
4. **Execute within guardrails**, logging each attempt with timestamps for deconfliction.
5. **Prove access safely** (a benign marker, a photo of the reached area, a logged MFA-approval) — no real harm, no real data beyond the proof.
6. **Debrief and report** aggregate results plus awareness remediation (`godmode-reporting`), non-punitively.

---

## OSINT-Driven Pretext Development

A pretext is only as good as the research behind it. Pull just enough to be convincing:

```text
# From godmode-osint, targeted at the pretext (authorized scope only):
- Org structure & names  -> who reports to whom, who IT/HR/help desk are
- Vendors & tooling       -> "calling from <approved vendor theme>" plausibility
- Internal lingo/process  -> ticketing system names, how resets are normally done
- Physical recon          -> entrances, badge type, smoking areas, delivery docks,
                            visitor process, tenant list (public/approved sources)
- Employee footprint      -> roles/emails/phone patterns to shape a believable call
```

Pretext design principles: **plausible authority** (IT, a known vendor theme, facilities), **a reason to act now** that isn't manipulative-extreme, **consistency** with how the org actually works, and an **exit** that doesn't burn the engagement if challenged. Keep the pretext within approved themes — do not impersonate a specific real third-party company or a named real person where that is unlawful or out of scope.

---

## Vishing (Voice) — T1684.001 / T1598

Phone-based pretexting is the dominant real-world MFA-bypass today: adversaries and red teams call the **help desk** impersonating an employee to get a **password or MFA reset**. Mandiant reports operators frequently convince service desks to reset credentials and alter MFA; Unit 42 found social engineering was the **top initial-access vector (36%)** in its 2024–2025 IR caseload, with MFA resets a recurring pattern.

```text
# Vishing scenarios to test (authorized):
1. Help-desk impersonation -> "locked out, traveling, need password/MFA reset"
     tests: identity-verification rigor, call-back policy, out-of-band checks
2. MFA push/number-match coercion -> trigger a real push, call target as "IT"
     and talk them through approving / entering the number shown
     tests: user training on never-approve-unprompted, number-matching discipline
3. Vendor/exec impersonation -> pressure a junior staffer via authority
     tests: verification culture, willingness to push back
# Voice cloning: AI-cloned "IT" or exec voices make #2/#3 far more convincing.
# Test only within scope; disclose use of synthetic voice in the readout.
```

- **Record only where lawful** and the scope permits; note two-party-consent jurisdictions.
- The finding is usually **process**, not the individual: e.g., "help desk reset MFA after only name + employee-ID, both OSINT-derivable."

## Smishing (SMS) — T1566

SMS pretexts (delivery notices, MFA-code requests, "IT security alert") test mobile vigilance and often carry a link to a controlled landing page (see `godmode-phishing`). Smishing frequently precedes a vishing call ("we texted you a code, now read it to me"). Keep sending numbers and content within approved infrastructure and themes.

## Physical Intrusion

### Tailgating / pretext entry

```text
# Tailgating & impersonation (with authorization letter on person):
- Follow an authorized employee through a badge door (hands full, friendly)
- Visitor/contractor/delivery pretext at reception
- "Fire inspector / IT maintenance" facilities pretext (within scope)
# tests: badge-door discipline, challenge culture, visitor verification, escorting
```

### Badge & access concepts

Low-frequency (125 kHz) prox badges are clonable with tools like a **Proxmark3** given proximity; modern 13.56 MHz smartcards with mutual authentication resist naive cloning. Treat badge cloning as a **capability test of the access-control technology** — report whether the client's badges are the weak legacy type. Do not retain cloned credentials beyond proving the finding.

### USB drops — T1200 / T1091

Drop **benign, tracked** USB devices (or BadUSB-style HID in scope) in common areas; measure how many are plugged in and whether endpoint controls block autorun/HID. Vendor data suggests a large fraction of dropped drives get opened — the finding is the **device-control gap** plus user behavior.

```text
# USB drop payload = inert beacon only (phone-home ping / opened-doc tracker).
# NEVER a real implant or destructive payload. Measure: plug-in rate, EDR block,
# USB device-control policy, user reporting.
```

### Scenario catalog, pretext design & detection matrix

The full scenario catalog (each human/physical technique → control tested → detection signal), OSINT pretext-design table, vishing call structure, physical safety rails, and the defender-view control matrix are in [`arsenal.md`](arsenal.md) — the authorized assessment playbook. Load it when scoping or writing up a sanctioned engagement. It stays methodology-level: no scripts to defraud real third parties.

---

## Current Techniques & Recent CVEs

The human layer evolves with tooling and AI; track what works now.

| Date | Technique / trend | Tests / exploits | Defense & Source |
|---|---|---|---|
| 2025 | **Help-desk vishing for MFA/password reset** remains a top initial-access pattern (Scattered Spider-class, now used across the wider cybercrime ecosystem) | Weak identity verification at service desk | Out-of-band callback, supervisor sign-off, **MFA reset as a privileged action** — CISA/FBI, Mandiant, Unit 42 |
| 2023-09 | **Caesars / MGM help-desk compromise** (Scattered Spider) — social engineering of IT support (Caesars: an outsourced IT support vendor) to reset credentials, followed by ransom demands; still the reference case for help-desk reset abuse | Outsourced/third-party help-desk verification gaps | Treat MFA reset as privileged; identity-proofing for high-risk resets — BleepingComputer |
| 2025 | **VoIP/Google Voice vishing numbers** (>70% of one group's 2025 numbers) make caller-ID untrustworthy | Trust in inbound caller-ID | Never trust caller-ID; call back the number on record — Wells Fargo / reporting |
| 2025 | **AI voice-cloning** makes exec/IT impersonation highly convincing | Trust in a familiar voice | Code words, out-of-band confirmation — Mandiant / case studies |
| 2025 | **ClickFix-style caller-assisted "run this to fix"** reaches endpoint via the user | User instinct to follow helpful instructions | "Never run commands a caller gives you"; EDR on paste→shell lineage — Microsoft (ClickFix) |
| ongoing | **Number-matching push coercion** (talk user into entering the shown number) | Number-matching MFA misunderstood as safe | Train "never enter a number you didn't initiate"; **FIDO2/passkeys** remove the step |
| ongoing | **USB/HID drops** still achieve high plug-in rates | Device-control gaps + curiosity | USB device control, HID allowlisting, awareness |

Attribute any statistic to its source and treat vendor figures as estimates; do not invent figures or incidents. Help-desk vishing alone is not proof of a specific actor — it is used broadly.

---

## Proving Impact (Safe PoC)

- **Non-destructive proof only:** a photo of the reached restricted area holding the authorization letter, a logged help-desk reset you then immediately report, an MFA approval captured in the IdP log, a USB beacon's single phone-home.
- **No real harm or real data:** do not actually exfiltrate employee data, damage property, or distress people. If a target becomes upset, de-escalate and reveal per the deconfliction plan.
- **Attribute to process, not persons.** Report "the control that failed," not "the employee who failed," to keep the engagement constructive and fair.

## Detection / Defender View

Awareness and process controls the engagement measures:

- **Help desk / identity:** strong, scripted **identity verification** (out-of-band callback to a number on record, manager confirmation, knowledge beyond OSINT-derivable facts); MFA resets requiring supervisor approval; logging + alerting on reset spikes.
- **MFA discipline:** **number-matching** correctly understood (never enter an unprompted number), push-fatigue limits, and **phishing-resistant MFA (FIDO2/passkeys)** that removes the human-approval step entirely.
- **Human sensors:** a culture that **challenges unescorted strangers**, verifies visitors, and reports suspicious calls/texts/USB finds; a clear, fast reporting channel.
- **Physical:** anti-tailgating (mantraps, turnstiles), modern mutual-auth badges (not legacy 125 kHz prox), visitor management with escorting, and reception verification.
- **Endpoint:** **USB device control / HID allowlisting**, autorun disabled, EDR alerting on unknown HID enumeration.
- **SOC correlation:** vishing often precedes a sign-in anomaly — correlate help-desk resets with new-device/geo logins.

## Remediation

- **Rework help-desk verification:** mandatory out-of-band callback, info beyond OSINT (not name/employee-ID), supervisor sign-off for MFA/password resets, and reset-rate alerting.
- **Deploy phishing-resistant MFA (FIDO2/passkeys)** so there is no push to coerce and no code to read out.
- **Train on current pretexts:** AI voice-cloning, number-matching coercion, vendor/exec impersonation; use **code words** for sensitive voice requests and normalize verifying/pushing back.
- **Physical controls:** anti-tailgating hardware, modern badges, strict visitor/escort policy, and recurring "challenge strangers" training.
- **USB device control** and autorun disabling across the fleet.
- **Easy reporting + non-punitive culture** so people flag attempts fast; measure report rate as a KPI.

## Engagement Cheatsheet

```text
[ ] Exec authorization + permitted techniques + sites/teams + window agreed
[ ] Recording-consent and local-law constraints confirmed
[ ] Signed authorization ("get-out-of-jail") letter on person for physical
[ ] Live deconfliction contact + stop signal set
[ ] OSINT pretext built (credible, minimal); props ready
[ ] Each attempt logged with timestamp for deconfliction
[ ] Proof = benign marker / photo-with-letter / logged event (no real data/harm)
[ ] Debrief: attribute to process, report aggregate + awareness remediation
```

## Pitfalls & OPSEC

- **Law varies and bites.** Recording consent, impersonation limits, and trespass are jurisdiction-specific — confirm with the client's legal before acting.
- **Carry the authorization letter** physically; without it, a successful physical test can become a real arrest.
- **De-escalate distress.** If a person is frightened or a situation turns confrontational, break character safely and invoke deconfliction — a traumatized employee is a failed engagement.
- **Blame the process, not the person.** Naming/shaming individuals destroys trust and the security culture you're trying to improve.
- **Scope creep is unlawful.** Staying within the authorized people, sites, and techniques is not optional.
- **Protect gathered PII** and destroy it per the data-handling terms.

## Key References

- MITRE ATT&CK — Impersonation **T1684.001**, Phishing **T1566**, Phishing for Information **T1598**, MFA Request Generation **T1621**, Hardware Additions **T1200**, Replication Through Removable Media **T1091** — https://attack.mitre.org/techniques/T1684/001/
- Mandiant — technical analysis of vishing threats — https://cloud.google.com/blog/topics/threat-intelligence/technical-analysis-vishing-threats/
- Unit 42 — 2025 Global IR Report: Social Engineering Edition — https://unit42.paloaltonetworks.com/2025-unit-42-global-incident-response-report-social-engineering-edition/
- TrustedSec — Social-Engineer Toolkit (SET) — https://github.com/trustedsec/social-engineer-toolkit
- PTES — Pre-engagement & Intelligence Gathering — http://www.pentest-standard.org/index.php/Main_Page
