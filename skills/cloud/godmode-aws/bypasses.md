# AWS Evasion & Bypass Playbook — `godmode-aws`

How to reach credentials past IMDS hardening, and how to operate with awareness of CloudTrail / GuardDuty / Config / CSPM. Each technique is paired with the control it addresses and the observable it leaves. Authorized testing only — detection is a *finding*, not a failure; the quiet path working silently is what you report.

---

## 1. IMDS reach past IMDSv2 / SSRF restrictions

| Control | Reality / bypass |
|---|---|
| IMDSv2 requires `PUT /latest/api/token` then `X-aws-ec2-metadata-token` on GET | Bare GET-only SSRF fails. Full-request SSRF (can set method + headers), server-side gadgets that forward headers, or on-host code all still mint a token. |
| IMDS rejects tokens for requests carrying `X-Forwarded-For` | Defeats open reverse-proxy / CDN abuse. Hit the endpoint without an XFF chain (direct SSRF from the app process). |
| Hop-limit (`HttpPutResponseHopLimit=1`) | A container one hop away from the host can't reach IMDS. Escalate to host, or use the container's own task-role endpoint (`169.254.170.2`). |
| IMDSv1 still enabled | No token needed — plain GET. Standalone top finding; the usual "bypass" is that v2 was never enforced. |

SSRF primitives that reach IMDS even when "GET-only":
```text
# gopher:// to craft a raw PUT (where the fetcher supports gopher)
gopher://169.254.169.254:80/_PUT%20/latest/api/token%20HTTP/1.1...
# redirect-based: your server 302s the fetcher to 169.254.169.254 (if headers/method survive)
# DNS rebinding: a name that first resolves to your IP (passes allowlist), then to 169.254.169.254
# alternate encodings of 169.254.169.254: 0xA9FEA9FE, 2852039166, [::ffff:169.254.169.254], 169.254.169.254.nip.io
# IMDS endpoint via the instance's own hostname trick / metadata.* resolver abuse
```
Cross-reference `godmode-ssrf` for the full SSRF encoding/redirect arsenal; this file is the AWS-specific target set.

---

## 2. Stolen-credential replay restrictions (2023+)

AWS now stamps instance credentials with their origin and lets policies pin usage:
- **`aws:EC2InstanceSourceVPC`** and **`aws:EC2InstanceSourcePrivateIPv4`** (global condition keys, launched Mar 2023) — a deny policy that compares these against `aws:SourceVpc` / request source IP blocks instance creds used off-box, even when IMDSv2 did not stop the theft (AWS Security Blog; the one key that denied an off-box replay).
- **Operator takeaway:** if these conditions are enforced, exfiltrated instance creds are useless from your box — you must operate *on* the instance (SSM, on-host code) or from inside the same VPC. Check for `AccessDenied` that cites a VPC/IP condition; that tells you the control is present.

---

## 3. CloudTrail-aware enumeration

| Signal you create | Quieter alternative |
|---|---|
| Bursts of `AccessDenied` from `enumerate-iam`/Pacu brute scans | Enumerate from known context: read only the policies attached to your principal (`get-account-authorization-details` is one call vs. thousands of probes). |
| `GetCallerIdentity` spam | Call once, cache the identity. |
| Cross-region sweeps spike per-region trails | Hit only in-scope regions; space calls. |
| Management-event flood | `Describe`/`List`/`Get` **are management (control-plane) events and ARE logged by default** — a trail records both read and write management events unless it was narrowed to write-only. What is off by default is **data events** (S3 object GET/PUT, Lambda `Invoke`, DynamoDB item ops): those don't appear unless data-event logging is explicitly enabled, so object reads may not hit the trail. Confirm the trail's event selectors rather than assuming reads are invisible. |

CloudTrail is **account-wide and near-unavoidable** for management events — assume every write is logged. Do not plan around disabling it (that itself is the loudest possible event: `StopLogging`, `DeleteTrail`, `PutEventSelectors`).

---

## 4. GuardDuty-aware operation

GuardDuty findings you most risk tripping, and how to avoid or accept them:

| Finding | Trigger | Avoid |
|---|---|---|
| `UnauthorizedAccess:IAMUser/InstanceCredentialExfiltration` | Instance-role creds used from an IP that isn't the instance's ENI | Operate **on** the instance (SSM/on-host), don't exfil the trio to your box |
| `Recon:IAMUser/*` | Burst of enumeration / denied calls | Narrow, in-context reads spaced over time |
| `UnauthorizedAccess:IAMUser/MaliciousIPCaller` / `TorIPCaller` | Calls from flagged IPs / Tor / known scanner ranges | Call from a plausible, clean egress matching the principal's norm |
| `PenTest:IAMUser/KaliLinux` (and ParrotLinux) | GuardDuty fingerprints the **botocore CLI user-agent** of pentest distros | Expect this finding when operating from Kali/Parrot — treat it as a detection test: report whether the client's GuardDuty raised it. It is a useful blue-team signal, so verify it fires rather than engineering around it |
| `Policy:IAMUser/*`, `CredentialAccess:*` | Privilege changes, S3 BPA disabled | Expected to alert — gate, authorize, revert, and document |
| `Exfiltration:S3/*` | Anomalous S3 object volume/geo | Read a canary/sample, not a bulk dump |

GuardDuty is **anomaly + signature + threat-intel** based. It learns per-principal baselines, so *slow, in-pattern* actions from the expected identity/IP evade better than bursts — but assume high-value writes (new keys, trust edits, policy attach) are alertable regardless.

Agentless/runtime add-ons raise the bar: **GuardDuty Malware Protection**, **Runtime Monitoring** (eBPF agent on EC2/EKS/ECS) sees process/network behavior, and **Extended Threat Detection** correlates multi-step sequences (e.g. enum → privesc → exfil) into a single critical finding — a chain that each-step-alone might not flag.

---

## 5. Config / Access Analyzer / CSPM awareness

- **AWS Config** records resource-state changes (new keys, policy versions, trust edits) independent of GuardDuty — your created artifacts persist in the config timeline until deleted.
- **IAM Access Analyzer** continuously flags externally-shared resources and (newer) unused access — a backdoor trust pointing at an external account surfaces here.
- **CSPM/CNAPP (Wiz/Orca/Prisma/Defender for Cloud)** build an identity+resource graph and flag *toxic combinations* (public + privileged, PassRole + admin role) and lateral paths. They are graph-based and periodic, not real-time per-call — but trust/policy changes get picked up on the next scan.

---

## 6. Region & service edges that lower noise

- **S3/Lambda/DynamoDB data events are OFF by default** — object reads and function invokes may not appear in the default trail (only management events do). Confirm whether data-event logging is enabled before assuming reads are seen.
- **Global vs regional services:** IAM/STS/CloudFront/Route53 are global — their events land in `us-east-1` (and `aws-global`); a single-region trail can miss them.
- **Organizations trail vs account trail:** an org trail logged to a separate security account is out of your reach; assume central logging.

---

## 7. User-agent & tooling signatures (detection note)

GuardDuty raises `PenTest:IAMUser/KaliLinux`/`ParrotLinux` by fingerprinting the **botocore user-agent**, which appends the host OS/distro. Pacu, CloudFox and ScoutSuite also generate characteristic API call patterns. Rather than defeating these, use them as detection checks: record whether the client's GuardDuty and CloudTrail analytics flagged your tooling. A pentest run from Kali that produced **no** PenTest finding is a monitoring gap worth reporting; one that fired confirms the control works.

---

## Detection note (for the report)
Tie each evasion to what the client's stack did or didn't catch: Did IMDSv2 + hop-limit block the SSRF path? Did the VPC/IP condition keys deny off-box replay? Did GuardDuty raise `InstanceCredentialExfiltration` when you used creds off-instance, or stay silent (gap)? Did Config/Access Analyzer surface the backdoor trust? The control that *should* have fired and didn't is the highest-value line in the report.
