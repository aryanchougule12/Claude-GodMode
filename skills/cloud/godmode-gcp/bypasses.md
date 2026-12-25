# GCP Evasion & Bypass Playbook — `godmode-gcp`

Reaching the metadata server past header requirements, and operating with awareness of Cloud Audit Logs / Security Command Center / VPC Service Controls / org policy. Each technique is paired with the control it addresses and the observable it leaves. Authorized testing only — a control that should have fired and didn't is the highest-value finding.

---

## 1. Metadata-server reach past the `Metadata-Flavor` requirement

The GCE metadata server requires the header `Metadata-Flavor: Google` and rejects requests with `X-Forwarded-For` (similar in spirit to AWS IMDSv2). So a bare GET-only SSRF fails — but many SSRF primitives do set/forward headers.

| Control | Reality / bypass |
|---|---|
| `Metadata-Flavor: Google` required | Full-request SSRF, header-injection gadgets, or on-host code set the header. Some libraries/proxies forward arbitrary request headers. |
| `X-Forwarded-For` → rejected | Hit metadata directly from the app process (no XFF chain), not via an open proxy. |
| Legacy `v1beta1` endpoint (no header) | Older metadata API versions didn't require the header; disabled on modern instances, but check `/computeMetadata/v1beta1/...` on legacy images. |
| Allowlist on the fetch target | Alternate names/encodings for `169.254.169.254` / `metadata.google.internal`: |

```text
http://metadata.google.internal/computeMetadata/v1/...        # canonical
http://169.254.169.254/computeMetadata/v1/...                 # link-local IP
http://metadata/computeMetadata/v1/...                        # short name (resolves on-instance)
http://[0:0:0:0:0:ffff:169.254.169.254]/computeMetadata/v1/   # IPv6-mapped
http://0xA9FEA9FE/ , http://2852039166/                       # hex / decimal IP
http://metadata.google.internal.<attacker-domain>/            # (only if a naive suffix match is used)
```

See `godmode-ssrf` for the full redirect/DNS-rebind/encoding arsenal; this is the GCP target set.

---

## 2. Scope cap is not a safety net

A metadata token's power = **SA IAM roles ∩ instance OAuth scopes**. A powerful SA on a narrow-scope instance (e.g. `devstorage.read_only`) is partly limited — but:
- `cloud-platform` scope (a common default) removes the cap entirely.
- `signJwt`/`signBlob` on *another* SA can mint a fresh token **without** the instance's scope limitation.
- Workload Identity on GKE bypasses node-SA scopes with pod-level SAs.

Check `.../default/scopes` before concluding a token is weak.

---

## 3. Cloud Audit Logs awareness

Three log streams, very different default visibility:

| Stream | Default | What it catches |
|---|---|---|
| **Admin Activity** | Always on, can't disable | `SetIamPolicy`, key creation, resource create/delete, `roles.update` — all your writes |
| **Data Access** | **OFF by default** (except BigQuery) | `get`/`list`/`read` on resource *data*, object reads — often NOT logged |
| **System Event** | Always on | GCP-initiated actions |

Operator takeaway: **read-heavy enumeration (`list`/`get`/`testIamPermissions`) is frequently unlogged** because Data Access logging is off — recon is quiet by default. **Writes are always logged** (Admin Activity can't be turned off), so gate and document every write. Impersonation (`GenerateAccessToken`/`SignJwt`/`SignBlob`) lands in Admin Activity — it is visible.

---

## 4. Security Command Center (SCC) awareness

- **SCC** (Standard/Premium/Enterprise) surfaces: anomalous IAM grants, suspicious token generation, implicit delegation to a more-privileged account, public buckets (`allUsers`/`allAuthenticatedUsers`), over-privileged SAs, and (Premium) **Event Threat Detection** correlating audit-log patterns.
- **Event Threat Detection** flags: service-account self-investigation, anomalous impersonation, added/leaked SA keys, and privilege-grant anomalies — graph/behavior-based, so slow in-pattern impersonation from an expected principal evades better than bursts.
- Assume high-value writes (org/folder IAM change, new SA key, owner grant) are alertable regardless of pacing.

---

## 5. VPC Service Controls (the data-exfil wall)

- **VPC-SC** draws a perimeter around services (Storage, BigQuery, Secret Manager, etc.): even with a valid token and IAM rights, API calls from **outside the perimeter** are denied with a `VPC_SERVICE_CONTROLS` violation.
- Operator takeaway: a stolen token may work on-instance (inside the perimeter) but fail from your box. Operate from inside the perimeter (on the compromised GCE/GKE workload) or via an access level the perimeter trusts. A `RESOURCE_NOT_FOUND`/`PERMISSION_DENIED` that cites VPC-SC tells you the wall is present.
- VPC-SC violations are logged — repeated violations from one identity are a strong signal.

---

## 6. Org policy constraints you'll meet

- `iam.disableServiceAccountKeyCreation` — blocks `keys create`; forces you to use impersonation tokens instead (quieter anyway).
- `iam.allowedPolicyMemberDomains` (domain-restricted sharing) — blocks adding external principals to IAM; limits cross-org backdoors.
- `compute.vmExternalIpAccess`, `constraints/compute.requireOsLogin` — shape host-level footholds.
- These are *preventive*; hitting one tells you the control exists — note it as a positive finding.

---

## 7. Impersonation-chain hygiene

```text
# Impersonation and key creation are logged (Admin Activity). To stay in-pattern:
#  - chain deliberately SA->SA via signJwt/implicit delegation rather than spraying getAccessToken probes
#  - use short-lived tokens (default 1h); re-mint rather than create downloadable keys
#  - prefer principals that normally impersonate the target (Event Threat Detection baselines this)
#  - don't create SA keys unless required; a new key is a rare, high-signal event in healthy ops
```

---

## Detection note (for the report)
Tie each technique to the control: Did the `Metadata-Flavor` requirement + XFF-reject stop the SSRF, or did a header-forwarding gadget get through? Was the instance scoped to `cloud-platform` (no cap)? Did Data Access logging being off make your recon invisible (a logging-coverage gap)? Did VPC-SC deny off-perimeter token use (good) or not (gap)? Did SCC/Event Threat Detection flag the impersonation or the new SA key? The silent success where a control should have fired is the finding.
