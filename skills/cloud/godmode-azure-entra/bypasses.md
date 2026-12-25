# Entra ID Conditional Access & Evasion Playbook — `godmode-azure-entra`

Conditional Access (CA) bypass surfaces and sign-in/audit-log-aware operation. Each technique is paired with the control it addresses and the observable it leaves. Authorized testing only — in Entra the defender's main lens is the sign-in logs; the quiet, in-pattern sign-in that CA *should* have blocked and didn't is the finding.

---

## 1. Conditional Access bypass surfaces

| CA control / assumption | Bypass surface |
|---|---|
| CA gates **interactive web** sign-in with MFA | **Device-code flow** can be allowed where the policy only models interactive browser auth — phish the code and poll for tokens (block device-code flow explicitly to close this). |
| CA requires MFA for a resource | A **FOCI refresh token** already satisfying MFA can be redeemed for other family clients' tokens without re-prompting; **RT/PRT replay** carries the original auth context. |
| CA scoped per client app | **Client-ID swap** — request tokens as a first-party app with weaker/no CA (e.g. a client not covered by the policy); many first-party apps are implicitly trusted. |
| CA requires compliant/hybrid-joined **device** | A **rogue registered device** + PRT can satisfy "compliant/joined device" controls depending on config; this is why device-code → device-reg → PRT is the money chain. |
| CA on the modern auth stack | **Legacy auth / ROPC** endpoints (where not disabled) skip modern CA; basic-auth protocols bypass MFA. Disable legacy auth. |
| CA by **named location / trusted IP** | Source from a trusted IP (VPN into scope, cloud egress in an allowed range); trusted-location exclusions are a common gap. |
| CA by **platform** (device OS) | Spoof the user-agent/platform the policy keys on. |
| App-to-app CA | **Nested App Authentication (NAA)** — NetSPI showed CA policies can be bypassed via nested app auth flows; brokered token acquisition inherits a broader context. |

> **Token binding note:** Microsoft is rolling out **token protection / device-bound tokens** and **Continuous Access Evaluation (CAE)**. Where enforced, a replayed PRT/RT from an unusual device/IP can be rejected or revoked near-real-time — don't assume a stolen token is durable. Elastic ships a detection for device-bound PRT replay from an unusual IP via a first-party app.

---

## 2. Device-code phishing hygiene (why it works, what it leaves)

- The victim sees a **genuine `microsoft.com/devicelogin` page** — that's the social-engineering strength. The attacker's poller receives the tokens (incl. a refresh token, often enabling a PRT via device registration).
- **Storm-2372** (since Feb 2025) abuses the **Microsoft Authentication Broker** client ID (`29d9ed98-...`) specifically because the resulting RT can register a device and mint a PRT.
- Commodity PaaS (**EvilTokens**, Telegram, Feb 2026) drove a reported ~37x surge in device-code phishing pages (Push Security / CSA). **GhostCode** campaigns and the Huntress-tracked operation (400+ rogue devices, 305 tenants) are the same pattern at scale.
- **Observable:** sign-in log `authenticationProtocol: deviceCode` and `originalTransferMethod: deviceCodeFlow`; a device-code sign-in from an odd IP shortly before a new device registration is a high-fidelity chain.

---

## 3. Sign-in & audit log awareness

| Action you take | What it writes |
|---|---|
| Device-code auth | `SigninLogs`: `authenticationProtocol = deviceCode`, `originalTransferMethod = deviceCodeFlow`, client app ID |
| New device registration | `AuditLogs`: `Add device` / `Register device`; device OS build (ROADtools default `10.0.19041.928`) |
| OAuth consent | `AuditLogs`: `Consent to application`, `Add app role assignment to service principal`; multi-tenant app + broad Graph scopes |
| App credential add | `AuditLogs`: `Update application – Certificates and secrets management` |
| Role grant | `AuditLogs`: `Add member to role` (+ PIM activation if used) |
| Spray | `SigninLogs`: bursts of failures, Identity Protection risk events, lockouts |
| Managed-identity use | ARM activity log entries for the MI's object ID; off-baseline = signal |

Quieter operation: resemble a normal sign-in — plausible geo/IP, no impossible travel, a first-party client ID the tenant sees daily, spaced actions. Assume **non-interactive** sign-ins are logged too (they are). High-value writes (role grant, app secret, device reg) are individually alertable regardless of pacing.

---

## 4. Identity Protection & detection stack awareness

- **Entra ID Protection** scores sign-ins (anonymous IP, impossible travel, token-replay, unfamiliar sign-in, leaked creds) and can trigger risk-based CA (block / require MFA / force password change).
- **Defender for Cloud Apps (MCAS)** flags anomalous OAuth apps, mass download, and risky consent.
- **Defender XDR / Sentinel KQL** hunts over `SigninLogs`/`AuditLogs` — e.g. device-code sign-ins, new federated credentials, consent to risky apps, `AZUREADSSOACC$` anomalies.
- **CAE** re-evaluates access on risk events (disabled user, password change, admin revocation) within minutes — your token can die mid-engagement.

Takeaway: slow, single-password, in-region, in-pattern actions evade scoring better than bursts, but **persistent artifacts (rogue device, app secret) are durable evidence** — they're caught on review even if the live sign-in scored clean.

---

## 5. Spray-specific evasion

```text
# One well-chosen password, slow, beats a dictionary:
#  - respect smart-lockout (don't trip the 10-fail threshold per account)
#  - spread across a long window; randomize order
#  - target a single seasonal/common password across many users (low per-account failure count)
#  - prefer validated accounts (enum first) to avoid invalid-user noise
# ROPC/legacy endpoints (if enabled) may avoid some modern risk detections — but are themselves a finding.
```

---

## 6. Remediation note (for the report)
Tie each bypass to the control that failed: Was device-code flow left unblocked by CA? Did MFA-satisfied FOCI RTs let you reach ARM without re-auth? Did a rogue device satisfy a compliant-device policy? Did CAE/token-protection reject the replay (good) or not (gap)? Recommend: block device-code flow, restrict user consent to verified publishers, require phishing-resistant MFA (FIDO2) + compliant device for privileged roles, disable legacy auth, enable token protection + CAE, and restrict device registration. On incident: remove rogue devices **before** resetting passwords (PRT survives reset) and call `revokeSignInSessions`.
