# Social Engineering — Authorized Assessment Playbook & Detection (`godmode-social-engineering`)

**Methodology for sanctioned human-layer engagements against a client's own people and premises — not scripts to defraud real third parties.** Companion to `SKILL.md`. It expands pretext design, the vishing/smishing/physical scenario catalog, and the awareness/detection controls each scenario tests. Highest authorization bar in the library: written exec authorization, defined scope/window/techniques, local-law compliance (recording consent, impersonation, trespass, labor/privacy law), a signed "get-out-of-jail" letter on person for physical work, and a live deconfliction contact. **No targeting of anyone outside the authorized, consented scope; no real harm, coercion, or real data exfiltration; attribute findings to process, not persons.**

---

## 1. Scenario catalog → control tested → detection

| Scenario | ATT&CK | What it tests | Awareness / process control that stops it | Detection signal |
|---|---|---|---|---|
| **Help-desk impersonation → password/MFA reset** | T1684.001 / T1598 | Identity-verification rigor at the service desk | Out-of-band callback to number on record; manager confirmation; knowledge beyond OSINT; MFA reset as a *privileged* action needing supervisor sign-off | reset-rate spikes; reset followed by new-device/geo sign-in; help-desk ticket vs HR-record mismatch |
| **MFA push / number-match coercion** | T1621 | User discipline on unprompted prompts | "Never approve/enter a number you didn't initiate"; push-fatigue limits; **phishing-resistant MFA removes the approval step** | burst of push requests; approval from new device/geo; IdP risk event |
| **Vendor / exec authority pressure** | T1684.001 | Willingness to verify & push back under authority | Verification culture, code words for sensitive voice requests, no-exceptions callback policy | finance/IT action outside normal workflow; after-hours urgency pattern |
| **Smishing (SMS) → link or callback** | T1566 | Mobile vigilance; often precedes a vishing call | Report channel for suspicious texts; MDM URL filtering; "we never text codes to read back" | inbound to controlled landing; SMS-then-call sequence reports |
| **AI voice-cloned IT/exec** | T1684.001 | Trust in a familiar voice | Out-of-band confirmation + **code words**; treat voice as unverified | voice request that skips normal process; impossible presence/location |
| **Tailgating / pretext entry** | T1200 | Badge-door discipline, challenge culture, visitor verification | Anti-tailgating hardware (mantrap/turnstile), escort policy, "challenge strangers" training | badge-door anti-passback events; visitor-log gaps; CCTV review |
| **Impersonation at reception (contractor/delivery/inspector)** | T1684.001 | Visitor verification & escorting | Scripted visitor verification, appointment confirmation, escort-at-all-times | unescorted-visitor alerts; reception-log anomalies |
| **Badge cloning (legacy 125 kHz prox)** | T1200 | Access-control *technology* strength | Modern 13.56 MHz mutual-auth smartcards; not legacy prox | cloned-badge use at implausible time/location; anti-passback |
| **USB / HID drop** | T1200 / T1091 | Device-control gap + user curiosity | USB device control, HID allowlisting, autorun disabled, report-found-device culture | EDR on unknown HID enumeration; USB-insert telemetry; beacon phone-home |
| **ClickFix-style "run this to fix"** (voice/in-person assist) | T1204 | User instinct to follow helpful instructions | "Never run commands given by a caller"; endpoint controls | EDR clipboard/console → `mshta`/`powershell`/`cmd` lineage |

> Simulate with **benign markers only**: a logged MFA approval, an IdP reset event, a photo of a reached area holding the authorization letter, a USB beacon's single phone-home. Never exfiltrate real data, damage property, or distress people. If a target becomes upset, de-escalate and reveal per the deconfliction plan.

## 2. OSINT-driven pretext design (minimal, from `godmode-osint`)

Pull **just enough** to be credible, within authorized scope:

| Input | Use in the pretext | Caution |
|---|---|---|
| Org chart / names | who IT/HR/help-desk are; who reports to whom | don't name a real third-party person unlawfully |
| Vendors / tooling | "calling about <approved vendor theme>" plausibility | approved themes only, not a specific real brand where out of scope |
| Internal lingo / process | ticketing names, how resets normally happen | realism that passes a knowledgeable listener |
| Physical recon | entrances, badge type, delivery docks, visitor process | public/approved sources only |
| Employee footprint | role/email/phone patterns | minimize; protect PII; destroy per terms |

Pretext principles: **plausible authority**, **a non-extreme reason to act now**, **consistency** with how the org truly works, and **a graceful exit** if challenged.

## 3. Vishing call structure (authorized, logged)

```text
1. Open  : establish the pretext identity + a reason the normal channel isn't used
2. Build : use one OSINT detail to pass the "do they really know us?" check
3. Ask   : the single objective (reset / approval / info) framed as routine
4. Handle: if challenged -> graceful fallback, do not escalate pressure into distress
5. Exit  : close without burning the engagement; log timestamp + outcome
```

- **Record only where lawful** and scope permits; two-party-consent jurisdictions need explicit handling.
- The finding is almost always **process** ("help desk reset MFA after only name + employee-ID, both OSINT-derivable"), not the individual.

## 4. Physical engagement safety rails

```text
[ ] Signed authorization ("get-out-of-jail") letter ON PERSON at all times
[ ] Live deconfliction contact reachable; agreed stop signal
[ ] Scope = exact sites/areas/techniques permitted; no scope creep (trespass is unlawful)
[ ] No forcing locks/doors, no real property damage, no distressing staff
[ ] Benign proof only (photo-with-letter, benign marker); clean up any dropped devices
[ ] If confronted by real security/police -> present letter, invoke deconfliction, comply
```

## 5. Defender view — awareness & process controls to measure

| Layer | Controls |
|---|---|
| **Help desk / identity** | scripted out-of-band verification, info beyond OSINT, supervisor sign-off for MFA/password resets, reset-rate alerting, treat MFA reset as a privileged action |
| **MFA discipline** | number-matching correctly understood, push-fatigue limits, **FIDO2/passkeys** (no push to coerce, no code to read) |
| **Human sensors** | challenge-strangers culture, visitor verification + escorting, fast non-punitive reporting channel for calls/texts/USB finds |
| **Physical** | anti-tailgating hardware, modern mutual-auth badges (not 125 kHz prox), visitor management, reception verification |
| **Endpoint** | USB device control / HID allowlisting, autorun off, EDR on unknown-HID and caller-instructed command lineage |
| **SOC correlation** | vishing/help-desk reset → correlate with new-device/geo sign-in; identity-proofing for high-risk resets |

## 6. Reporting

- Report **aggregate** results; attribute to **process, not persons** — naming/shaming destroys the security culture the engagement exists to improve.
- For each scenario: **did a control fire, and how fast?** Detected / missed / slow.
- Positive results (the client caught it) are strong findings — state them plainly.

## Key references

- MITRE ATT&CK — Impersonation **T1684.001**, Phishing **T1566**, Phishing for Information **T1598**, MFA Request Generation **T1621**, Hardware Additions **T1200**, Replication Through Removable Media **T1091**, User Execution **T1204**.
- Mandiant — technical analysis of vishing threats; Unit 42 — 2025 Global IR Report: Social Engineering Edition (social engineering top initial-access vector).
- CISA/FBI advisory on help-desk-targeting intrusion sets (Scattered Spider-class); Yubico — closing the door to help-desk social engineering with hardware keys + identity proofing.
- PTES — Pre-engagement & Intelligence Gathering; TrustedSec — Social-Engineer Toolkit (SET).
