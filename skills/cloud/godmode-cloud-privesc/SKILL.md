---
name: godmode-cloud-privesc
description: "Cross-provider cloud privilege-escalation and pivoting methodology for authorized red-team and pentest engagements: the universal chain SSRF → instance/metadata service → role/SA credentials → IAM escalation → lateral pivot, across AWS, Azure/Entra, and GCP. Covers OIDC trust abuse (GitHub Actions / CI → cloud via missing sub/aud conditions), cross-account AssumeRole and cross-project/SA impersonation, confused-deputy and federation (SAML/OIDC) trust flaws, keyless-auth misconfig, multi-cloud and cloud-to-on-prem pivots, blast-radius mapping, and CSPM/GuardDuty/Defender/SCC evasion awareness. Load when escalating privileges or pivoting in any cloud, when an SSRF reaches a metadata endpoint, or when CI/OIDC federation trust is in scope."
version: "1.2.0"
last_verified: "2026-12-25"
category: cloud
surface: "Multi-cloud (AWS / Azure / GCP) IAM & federation"
severity: critical
difficulty: expert
triggers:
  - "cloud privilege escalation"
  - "ssrf to metadata credentials"
  - "oidc trust abuse"
  - "github actions cloud takeover"
  - "assume role chaining"
  - "cross account pivot"
  - "confused deputy cloud"
  - "federation saml oidc abuse"
  - "multi cloud pivot"
  - "cloud to on-prem pivot"
tags:
  - cloud
  - privilege-escalation
  - ssrf
  - oidc
  - federation
  - pivoting
  - multi-cloud
mitre:
  - T1552.005
  - T1078.004
  - T1098.001
  - T1550.001
  - T1199
  - T1606.002
cwe:
  - CWE-269
  - CWE-918
  - CWE-668
  - CWE-441
owasp:
  - "A10:2021"
  - "A01:2021"
  - "A05:2021"
capec:
  - CAPEC-664
  - CAPEC-233
  - CAPEC-122
tools:
  - pacu
  - roadtools
  - gcloud
  - cloudfox
  - scoutsuite
  - trufflehog
prerequisites:
  - godmode-rules-of-engagement
related:
  - godmode-aws
  - godmode-azure-entra
  - godmode-gcp
authorization: required
sources:
  - title: "Wiz — Avoiding mistakes with AWS OIDC integration conditions"
    url: "https://www.wiz.io/blog/avoiding-mistakes-with-aws-oidc-integration-conditions"
    kind: research
  - title: "Datadog Security Labs — Exploring GitHub to AWS keyless authentication flaws"
    url: "https://securitylabs.datadoghq.com/articles/exploring-github-to-aws-keyless-authentication-flaws/"
    kind: research
  - title: "AWS Security Blog — Defense in depth: IMDS, SSRF, open proxies"
    url: "https://aws.amazon.com/blogs/security/defense-in-depth-open-firewalls-reverse-proxies-ssrf-vulnerabilities-ec2-instance-metadata-service/"
    kind: docs
  - title: "Mandiant (Google Cloud) — Cloud metadata abuse (UNC2903)"
    url: "https://cloud.google.com/blog/topics/threat-intelligence/cloud-metadata-abuse-unc2903"
    date: "2021-09"
    kind: research
  - title: "HackTricks Cloud"
    url: "https://cloud.hacktricks.xyz/"
    kind: research
  - title: "MITRE ATT&CK — Trusted Relationship (T1199)"
    url: "https://attack.mitre.org/techniques/T1199/"
    kind: standard
  - title: "RhinoSecurityLabs/pacu"
    url: "https://github.com/RhinoSecurityLabs/pacu"
    kind: tool
  - title: "Unit 42 — GitHub Actions supply-chain attack (tj-actions/changed-files)"
    url: "https://unit42.paloaltonetworks.com/github-actions-supply-chain-attack/"
    date: "2025-03"
    kind: research
  - title: "CISA — Supply chain compromise of third-party GitHub Action (CVE-2025-30066)"
    url: "https://www.cisa.gov/news-events/alerts/2025/03/18/supply-chain-compromise-third-party-github-action-cve-2025-30066"
    date: "2025-03"
    kind: advisory
  - title: "trufflesecurity/trufflehog — secret scanner"
    url: "https://github.com/trufflesecurity/trufflehog"
    kind: tool
---

# Cloud Privilege Escalation & Pivoting — Cross-Provider Methodology

Every cloud provider wraps the same idea in different names: an identity (IAM user, Entra principal, Google account), a non-human identity attached to compute (EC2 role, Azure managed identity, GCP service account), and a **trust relationship** that lets one identity become another (AssumeRole, impersonation, token exchange, OIDC/SAML federation). Escalation is the art of walking that trust graph. This skill is the *connective tissue* across `godmode-aws`, `godmode-azure-entra`, and `godmode-gcp`: the provider-agnostic patterns — SSRF→metadata→creds, trust/federation abuse, confused-deputy, and multi-cloud/cloud-to-on-prem pivots — plus how to map blast radius and stay under the CSPM/CNAPP radar. Use the provider skills for syntax; use this one to choose the next move.

> **Authorization:** Cross-account and cross-cloud pivots can leave the originally-scoped account and reach systems you may not be authorized for. Confirm the written scope covers *every* account/subscription/project/tenant you could reach via trust, stop at scope boundaries, prefer read-only proofs, and remove anything created. Federation and CI pivots can reach source-code and on-prem systems — treat scope boundaries as hard walls. See `godmode-rules-of-engagement`.

## Quick Workflow

1. **Inventory identities & trusts** in the current context (who am I, what can I become, what trusts me).
2. **Harvest credentials** from the highest-yield source available — metadata via SSRF, CI/OIDC tokens, leaked keys/secrets.
3. **Find the escalation edge** — IAM privesc (provider skill), a mis-scoped trust policy, a confused-deputy, an over-permissive federation.
4. **Pivot** — cross-account/role, cross-project/SA, cross-cloud, or cloud→on-prem. Re-inventory at each hop.
5. **Map blast radius** — what the top identity you reached can touch, and whether it crosses scope.
6. **Prove impact safely**, revert, and report trust-hardening fixes.

---

## The Universal Chain: SSRF → Metadata → Creds → Escalation

Server-side request forgery is the cross-cloud skeleton key: an app that fetches an attacker-controlled URL can be aimed at the link-local metadata endpoint, which hands back the compute identity's credentials.

```bash
# AWS (IMDSv1 — plain GET; IMDSv2 needs PUT + X-aws-ec2-metadata-token header, see godmode-aws)
http://169.254.169.254/latest/meta-data/iam/security-credentials/<ROLE>
# Azure (managed identity — requires "Metadata: true" header, see godmode-azure-entra)
http://169.254.169.254/metadata/identity/oauth2/token?api-version=2018-02-01&resource=https://management.azure.com/
# GCP (SA token — requires "Metadata-Flavor: Google" header, see godmode-gcp)
http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token
```

Header-requirement realities (why some SSRF succeeds and some doesn't):
- **AWS IMDSv2 / Azure / GCP** all require a custom header, so a bare GET-only SSRF is blocked; but SSRF that forwards/sets headers, full-request SSRF, or on-host code execution all still work.
- **AWS IMDSv1** (if still enabled) needs no header — the easy win, and a finding on its own.
- Once you hold the compute identity's token, you've converted a *web* flaw into a *cloud IAM* position — switch to the provider skill and escalate. Mandiant's UNC2903 is the canonical real-world example of this exact chain.

Decision after you hold credentials: **always re-run "who am I"** in the new identity's context, then enumerate its permissions/trusts afresh.

---

## OIDC & Federation Trust Abuse (keyless CI → cloud)

Modern CI/CD authenticates to clouds **without stored keys** via OIDC: GitHub Actions (or GitLab, etc.) presents a signed token, and the cloud role's trust policy decides whether to accept it. The classic flaw is a trust policy that checks the OIDC *issuer* and *audience* but **omits the `sub` (subject) condition** — so *any* repository's workflow can assume the role.

```json
// VULNERABLE AWS role trust policy — no sub condition => any GitHub repo can AssumeRole
{
  "Effect": "Allow",
  "Principal": { "Federated": "arn:aws:iam::<acct>:oidc-provider/token.actions.githubusercontent.com" },
  "Action": "sts:AssumeRoleWithWebIdentity",
  "Condition": {
    "StringEquals": { "token.actions.githubusercontent.com:aud": "sts.amazonaws.com" }
    // MISSING: "token.actions.githubusercontent.com:sub": "repo:org/repo:ref:refs/heads/main"
  }
}
```

Exploitation (authorized): from a workflow you control (or any repo, if `sub` is absent), request a GitHub OIDC token and exchange it:
```bash
# inside a GitHub Actions job you control
TOKEN=$(curl -s -H "Authorization: bearer $ACTIONS_ID_TOKEN_REQUEST_TOKEN" \
  "$ACTIONS_ID_TOKEN_REQUEST_URL&audience=sts.amazonaws.com" | jq -r .value)
aws sts assume-role-with-web-identity --role-arn <victim_role_arn> \
  --role-session-name x --web-identity-token "$TOKEN"
```

Also watch for **over-broad wildcard `sub`** (`repo:org/*`), wrong **audience**, and the equivalents on Azure (federated credentials on an app registration) and GCP (Workload Identity Federation with a loose attribute mapping). Datadog found large numbers of exposed role ARNs tied to this; Wiz drove AWS to block *new* trust policies lacking the condition (2023) and a later guardrail (2025) — but **existing** mis-scoped roles remain exploitable, and fixing the trust policy does **not** remove any backdoor role the attacker already created.

---

## Trust-Graph Pivots

### Cross-account / cross-role (AWS)
Read every role's trust policy; chain `AssumeRole` where trust is over-broad (external account, missing `ExternalId`, wildcard principal). A low-priv role that can create another role (e.g. via CloudFormation capabilities) can mint a successor it controls — a documented real-world escalation.

### Cross-project / cross-SA (GCP)
SA impersonation (`getAccessToken`/`signJwt`) and `actAs` chain across projects; org/folder-level bindings let one SA reach many projects. Re-check hierarchy at each hop (see `godmode-gcp`).

### Cross-tenant / hybrid (Azure/Entra)
Multi-tenant app consents, guest (B2B) access, and hybrid bridges (Entra Connect, PTA, Seamless SSO) pivot between tenants and between cloud and on-prem (see `godmode-azure-entra`).

### Confused-deputy
A service that acts *on your behalf* with *its* privileges (third-party SaaS with a cross-account role, a cloud service assuming a role) can be tricked into using its higher privilege for you — especially when an `ExternalId`/condition is missing. Enumerate third-party integrations and their granted roles.

### Multi-cloud & cloud → on-prem
Secrets found in one cloud often unlock another (a GCP key in an AWS Secrets Manager entry, an Azure SP cred in a GitHub secret). Hybrid identity and site-to-site connectivity turn a cloud foothold into an on-prem one. Mine secrets stores and CI variables at every hop (`trufflehog`, provider secret managers).

---

## Blast-Radius Mapping

After each escalation, answer: *what can this identity touch, and does it cross my scope?* Map the blast radius with each provider's own tooling and skill rather than repeating their syntax here:

- **AWS** — `cloudfox aws ... all-checks`, PMapper, Pacu `iam__enum_permissions`. See `godmode-aws`.
- **Azure/Entra** — `roadrecon gather`/gui, `az role assignment list --all`. See `godmode-azure-entra`.
- **GCP** — `testIamPermissions` for what you actually hold (not `list-testable-permissions`), `gcloud projects get-ancestors`. See `godmode-gcp`.
- **Secrets** everywhere (fuel for the next hop) — Secrets Manager/SSM, Key Vault, Secret Manager, CI secrets; cross-cloud keys are the real prize.

Stop and document the moment a pivot would cross an account/tenant/project not in scope.

---

## Command Arsenal

The one-liners above cover the skeleton. The **full cross-provider arsenal** — "who am I" in each cloud, the complete SSRF→metadata set (AWS IMDSv1/v2 + ECS/EKS, Azure MI incl. App Service `IDENTITY_HEADER`, GCP), OIDC token-exchange for **all three targets** (GitHub Actions → AWS `assume-role-with-web-identity`, → Azure `--federated-token`, → GCP Workload Identity Federation), trust-graph pivots (cross-account/project/tenant + confused-deputy enumeration), secret harvest with the CI supply-chain angle, and blast-radius mapping — is in [`arsenal.md`](arsenal.md). Use the provider skills for deep syntax; use the arsenal for the moves that span clouds.

## Bypass Playbook

CSPM/CNAPP (Wiz/Orca/Prisma/Defender/SCC) and native-detection-aware operation across clouds — graph/periodic-scan realities, toxic-combination minimization, the cross-provider SSRF-header matrix, OIDC-abuse-within-intent, and the credential-replay/perimeter walls (`aws:EC2InstanceSourceVPC`, Azure token-protection/CAE, GCP VPC-SC) that make off-box creds useless — is in [`bypasses.md`](bypasses.md).

```text
# Cross-provider rule of thumb:
#  reads are often quiet (esp. GCP Data Access off); WRITES + TRUST CHANGES + NEW PRINCIPALS are the alerted events.
#  A condition/perimeter AccessDenied (not a plain IAM one) = the control is present -> move inside the boundary.
#  Fixing a trust policy does NOT delete an attacker-created successor role/SA/app -> report as residual backdoor.
```

---

## Current Techniques & Recent CVEs

| Date | Technique | Applies to | Notes / Source |
|---|---|---|---|
| 2025-03 | **tj-actions/changed-files supply-chain compromise (CVE-2025-30066)** — poisoned Action printed CI/CD secrets (cloud keys, PATs, npm tokens, RSA keys) to build logs across 23k+ repos; chained from a `reviewdog` action compromise | GitHub Actions pipelines reaching any cloud | Public-repo logs exposed secrets to everyone; pin Actions to commit SHAs + rotate keys (Unit 42; CISA) |
| ongoing | **OIDC trust missing/loose `sub`** (GitHub→AWS/Azure/GCP) | Keyless CI roles | Any-repo AssumeRole / federated-cred / WIF exchange; AWS guardrails (2023/2025) cover only *new* roles; existing + attacker-created roles persist (Wiz; Datadog) |
| ongoing | **SSRF → metadata → creds** across all three clouds | Web apps on cloud compute | AWS IMDSv1 easiest; v2/Azure/GCP need headers; ECS/EKS/App-Service have their own cred endpoints; real intrusions (Mandiant UNC2903; AWS) |
| 2026 | **Supply-chain → OIDC → cloud admin** (poisoned build tool → over-permissive GitHub→cloud trust → successor role) | CI pipelines + mis-scoped trust | Fixing trust policy doesn't remove attacker-created roles; verify specific advisory before citing |
| ongoing | **Confused-deputy via third-party cross-account roles** | SaaS integrations without ExternalId | Enumerate external trusts; demand condition keys (Wiz) |
| ongoing | **Secret-to-secret multi-cloud pivots** | Orgs using multiple clouds/CI | A GCP key in AWS Secrets Manager, an Azure SP cred in a GH secret; mine at every hop with trufflehog (HackTricks Cloud) |

Verify every CVE against the vendor advisory; most cross-cloud escalation is trust/misconfiguration, not a CVE. Do not invent CVE numbers.

---

## Proving Impact (Safe PoC)

- Show the *edge*, not the devastation: demonstrate you can assume the role / mint the token / exchange the OIDC token, then make one benign identity call (`get-caller-identity`, `/me`, `getIamPolicy`).
- For OIDC abuse, obtain credentials from a controlled workflow and prove the trust accepts an unintended `sub`; don't pivot further than needed to prove it.
- For any created artifact (role, key, binding, consent), label it clearly, record its ID, and **remove it** at teardown.
- Never cross a scope boundary to "prove" reachability — describe the reachable surface instead.
- Screenshot identity before/after each hop with timestamps; include a trust-graph diagram in the report.

---

## Detection / Defender View

- **AWS:** GuardDuty `InstanceCredentialExfiltration` (role creds off-instance), anomalous `AssumeRole`/`AssumeRoleWithWebIdentity`, new roles/trust-policy edits adding external principals, CloudTrail from new geos.
- **Azure:** sign-in logs for token exchange / federated-credential use, new app federated credentials, cross-tenant consent, managed-identity ARM activity off-baseline.
- **GCP:** `GenerateAccessToken`/`SignJwt`, Workload Identity Federation token exchanges, new SA keys, org/folder IAM changes; SCC suspicious-token findings.
- **Cross-cutting (CSPM/CNAPP):** Wiz/Orca/Prisma/Defender for Cloud flag public metadata exposure, over-broad trust policies, toxic combinations (public + privileged), and lateral-movement paths. Evasion awareness: these are graph-based and periodic, so *slow, in-pattern* actions from expected identities evade better than bursts — but assume high-value trust changes and new persistent principals are alertable regardless of pacing.
- **CI supply-chain:** a compromised/typosquatted GitHub Action dumping secrets (CVE-2025-30066 class) shows up as secrets in public workflow logs and anomalous egress from runners — monitor Action pins, build-log content, and rotate on any compromise.
- **Hunt:** OIDC assumptions with unexpected `sub` (`AssumeRoleWithWebIdentity` / Azure federated-cred exchange / GCP WIF `sts.googleapis.com` exchange); identities used from new IPs/clouds; impossible travel across providers; secret access spikes; newly-created roles/SAs/apps/federated-credentials without change tickets.

## Remediation

- **Scope every federation trust:** require exact `sub` (repo + ref/environment), correct `aud`, provider thumbprint; no wildcard `sub`. Audit existing OIDC roles — guardrails don't retrofit them.
- **Harden metadata:** enforce AWS IMDSv2 + hop-limit, require headers (default on Azure/GCP), restrict GCP instance scopes; fix SSRF at the app.
- **Condition cross-account trust:** `ExternalId` for third parties, exact principals, least-privilege on assumed roles; review confused-deputy exposure.
- **Least privilege + boundaries:** permission boundaries/SCPs (AWS), PIM + least RBAC (Azure), org policies + minimal token-creator/actAs (GCP).
- **Secret hygiene:** no cross-cloud keys in repos/CI vars/secret stores without rotation and tight access; scan continuously (trufflehog/secret scanners); pin GitHub Actions to commit SHAs (not tags), use minimal-scope `GITHUB_TOKEN`, and rotate any secret exposed by a compromised Action.
- **Replay/perimeter controls:** pin instance creds (AWS `EC2InstanceSourceVPC`/`PrivateIPv4`), enable Azure token-protection + CAE, and VPC-SC perimeters (GCP) so stolen tokens die off-box.
- **Detection:** deploy a CNAPP/CSPM, enable all cloud audit logs with validation, and alert on trust-policy and federation changes and off-baseline token exchanges.

## Engagement Cheatsheet

```bash
# 1. who am I / what trusts me (per provider)
aws sts get-caller-identity ; az account show ; gcloud auth list
# 2. harvest creds (highest yield)
#    SSRF->metadata (see chain above) | OIDC token exchange | leaked secrets (trufflehog)
# 3. find the edge
pacu iam__privesc_scan | gcloud projects test-iam-permissions | roadrecon gui | read trust policies
# 4. pivot (re-inventory each hop): AssumeRole / impersonate / actAs / consent / federation
# 5. map blast radius with cloudfox/scoutsuite; STOP at scope boundaries
# 6. prove the edge with a benign call; delete created roles/keys/bindings; report trust fixes
```

## Pitfalls & OPSEC

- Trust pivots can silently leave your authorized scope — know the account/tenant/project boundaries *before* you chain, and stop there.
- Fixing a trust policy post-incident does **not** remove roles/SAs/apps the attacker already created — report those explicitly as residual backdoors.
- Metadata header requirements vary; don't declare SSRF "safe" because IMDSv1 is off — test v2/Azure/GCP header paths.
- Instance-credential exfiltration (using compute creds off the instance) is a strong, cross-cloud detection signal — operate on-host where stealth matters.
- OIDC tokens and STS/impersonation creds are short-lived — plan the chain so sessions don't expire mid-pivot.
- CNAPP tools model lateral paths; high-value trust changes are likely alerted — prefer in-pattern, minimal actions and document rather than persist.
- Always revert created artifacts and provide a teardown inventory.

## Key References

- MITRE ATT&CK T1552.005 (cloud metadata), T1078.004 (cloud accounts), T1098.001 (additional cloud creds), T1550.001 (app access token), T1199 (trusted relationship), T1606.002 (forge SAML); CWE-269/918/668/441; OWASP A10/A01/A05:2021; CAPEC-664/233/122.
- Wiz — AWS OIDC integration conditions — https://www.wiz.io/blog/avoiding-mistakes-with-aws-oidc-integration-conditions
- Datadog — GitHub to AWS keyless auth flaws — https://securitylabs.datadoghq.com/articles/exploring-github-to-aws-keyless-authentication-flaws/
- AWS Security Blog — IMDS/SSRF defense in depth — https://aws.amazon.com/blogs/security/defense-in-depth-open-firewalls-reverse-proxies-ssrf-vulnerabilities-ec2-instance-metadata-service/
- Mandiant — Cloud metadata abuse (UNC2903) — https://cloud.google.com/blog/topics/threat-intelligence/cloud-metadata-abuse-unc2903
- Unit 42 — GitHub Actions supply-chain attack (CVE-2025-30066) — https://unit42.paloaltonetworks.com/github-actions-supply-chain-attack/ ; CISA advisory — https://www.cisa.gov/news-events/alerts/2025/03/18/supply-chain-compromise-third-party-github-action-cve-2025-30066
- HackTricks Cloud — https://cloud.hacktricks.xyz/ ; see also `godmode-aws`, `godmode-azure-entra`, `godmode-gcp`.
- Companion files in this skill: [`arsenal.md`](arsenal.md) (cross-provider command/OIDC set), [`bypasses.md`](bypasses.md) (multi-cloud CSPM/CNAPP evasion + scope discipline).
