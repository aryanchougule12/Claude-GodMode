# Multi-Cloud CSPM / CNAPP Evasion & Scope Playbook — `godmode-cloud-privesc`

Operating across clouds with awareness of posture/graph tooling (Wiz, Orca, Prisma Cloud, Defender for Cloud, SCC) and the native detections of each provider. Each item ties to the control and the observable. Authorized testing only — the trust change a graph tool *should* have flagged and didn't is the finding. For provider-specific evasion see each provider skill's `bypasses.md`; this is the cross-cutting layer.

---

## 1. How CNAPP/CSPM sees you (and where the gaps are)

| Property | Implication for the operator |
|---|---|
| **Graph-based, periodic** (not real-time per-call) | Scans run on an interval / on config change — a pivot can precede the next scan; but the created artifact persists in the graph once scanned. |
| **Toxic-combination detection** | Flags *public + privileged*, *PassRole + admin role*, *SSRF-exposed + metadata-reachable*, lateral paths. Minimizing the combination (don't leave a public door next to a privileged identity) lowers the score. |
| **Identity+resource correlation** | A new trust edge (external principal, OIDC provider, federated credential) is exactly what these tools hunt. High-value trust changes are the most-alerted events. |
| **Agentless + runtime** | Agentless snapshots see config/secrets at rest; runtime sensors (AWS GuardDuty Runtime Monitoring, Defender for Servers, GCP KSPM) see process/network — on-host behavior is visible where agents are deployed. |

Takeaway: **slow, in-pattern, minimal** actions from expected identities evade scoring better than bursts, but assume any *trust/policy/federation change* and any *new persistent principal* is alertable regardless of pacing. Prefer proving the edge and documenting over persisting.

---

## 2. Native detection you cross per provider

- **AWS:** CloudTrail (every management write), GuardDuty `InstanceCredentialExfiltration` / `AssumeRoleWithWebIdentity` anomalies / `PenTest:*` user-agent fingerprint, Config, Access Analyzer. See `godmode-aws/bypasses.md`.
- **Azure/Entra:** `SigninLogs`/`AuditLogs` (device-code field, consent, federated-credential add, role grant), Identity Protection scoring, CAE near-real-time revocation. See `godmode-azure-entra/bypasses.md`.
- **GCP:** Admin Activity (always-on writes), Data Access (off by default → quiet recon), SCC / Event Threat Detection, VPC Service Controls perimeter denials. See `godmode-gcp/bypasses.md`.

---

## 3. The SSRF→metadata reach, cross-provider

Header requirements decide which SSRF wins:
- **AWS IMDSv1** — no header, bare GET (easiest; a finding on its own).
- **AWS IMDSv2 / Azure MI / GCP** — custom header required (`X-aws-ec2-metadata-token` / `Metadata: true` / `Metadata-Flavor: Google`) + XFF-reject; bare GET-only SSRF blocked, but header-forwarding/full-request SSRF/on-host code still work.
- Don't declare SSRF "safe" because IMDSv1 is off — test the v2/Azure/GCP header paths and the alternate IP encodings (see each provider `bypasses.md` and `godmode-ssrf`).

---

## 4. OIDC/federation abuse — staying within intent while proving the flaw

```text
# Prove the trust ACCEPTS an unintended subject, then stop:
#  - from a controlled repo/workflow, request an OIDC token and exchange it (section 3 of arsenal.md)
#  - decode the JWT and show which claim the policy failed to bind (missing/loose `sub`, wrong `aud`)
#  - make ONE benign identity call as the assumed role; do NOT pivot further than needed to prove it
# Residual-backdoor note: fixing the trust policy does NOT remove a role/SA/app the attacker already created
#   -> enumerate and report attacker-creatable successors explicitly.
```

Observable: `sts:AssumeRoleWithWebIdentity` / Azure federated-credential token exchange / GCP WIF `sts.googleapis.com` exchange with an unexpected subject — all high-fidelity when the `sub` doesn't match the expected repo/ref/environment.

---

## 5. Credential-replay & perimeter walls (don't waste time off-box)

- **AWS:** `aws:EC2InstanceSourceVPC`/`PrivateIPv4` conditions deny instance creds used off-box even after theft — operate on-instance.
- **Azure:** token protection / device-bound tokens + CAE can reject a replayed PRT/RT from an unusual device/IP.
- **GCP:** VPC Service Controls deny a valid token used from outside the perimeter.
- If a call fails with a *condition/perimeter* `AccessDenied` (not a plain IAM one), the control is present — note it and move the operation inside the trusted boundary.

---

## 6. Tooling & egress hygiene

```text
# User-agent / distro fingerprint: AWS GuardDuty flags Kali/Parrot via botocore UA (export AWS_EXECUTION_ENV="").
# Egress: call from a plausible, clean IP matching the identity's norm; avoid Tor/known-scanner ranges and
#   impossible-travel across providers (an AWS call from region A and an Entra sign-in from region B minutes apart).
# Tool signatures: Pacu/CloudFox/ScoutSuite/roadrecon make characteristic call bursts — pace them.
```

---

## Scope discipline (the hard wall)
Trust pivots can silently leave the authorized account/tenant/project — and cross-cloud and cloud→on-prem pivots can reach source code and internal networks. Before chaining, know every boundary; stop there; describe the reachable surface rather than crossing it to "prove" reachability.

## Detection note (for the report)
For each hop, state the control that should have caught it and whether it did: Did the CNAPP flag the new trust edge? Did GuardDuty/`AssumeRoleWithWebIdentity`, Entra federated-credential logging, or GCP WIF exchange logging record the OIDC abuse? Did IMDS hardening / VPC-SC / credential-replay conditions stop the off-box use? The silent success across a trust boundary is the headline finding.
