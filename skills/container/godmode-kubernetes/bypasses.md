# Kubernetes Bypass Playbook — `godmode-kubernetes`

Authz/policy evasion for authorized cluster assessment. Each lever ties to the control it defeats and the observable it leaves. Admission/policy bypass is concept-level: pick the path the posture allows, and report detection gaps rather than relying on them.

---

## 1. API-server RBAC & audit bypass via the kubelet

- **Control:** RBAC on the API server, plus API audit logging.
- **Bypass:** the kubelet's own exec endpoints (`:10250/run`, `:10250/exec`) and the `nodes/proxy` subresource execute commands in pods **without re-evaluating API-server RBAC** and are only partially covered by the API audit log (the kubelet keeps its own logs). A token with just `nodes/proxy` **get** — frequently granted to metrics/monitoring SAs — becomes node-wide pod RCE via the kubelet **`/exec`** endpoint, which runs over a **WebSocket upgraded from a GET** (Horizon3, "When Read-Only Isn't"). Note `/run` is a **POST** endpoint, so proxying to it needs `nodes/proxy` **create** — the get-only path is `/exec`, not `/run`. Direct `:10250` access (if reachable and anonymous or with a node cert) bypasses the API server entirely.
- **Observable:** kubelet access logs showing exec/run requests **not** sourced from the API server IP; `:10255` traffic at all; a monitoring SA suddenly exec-ing.
- **Honest note:** this is a real detection gap — document it as a finding, don't treat it as cover.

## 2. Pod Security Admission `restricted`

- **Control:** PSA blocks `privileged`, `hostPath`, `hostPID/IPC/Network`, added caps, `allowPrivilegeEscalation`, non-root at admission (namespace-labelled).
- **Bypass (concept):** (a) exploit a workload **already** exempt — CNI (Calico/Cilium), CSI drivers, node-exporter, and logging agents routinely run privileged or with hostPath; `kubectl get pods -A -o json | jq '.items[]|select(.spec.containers[].securityContext.privileged==true)'`; (b) target a namespace at `baseline`/`privileged` or missing the PSA label; (c) use `serviceaccounts/token:create` or `impersonate` to become an identity allowed to schedule such pods; (d) a mutating webhook or defaulting that re-adds privilege after validation.
- **Observable:** `admission webhook "..." denied the request` in the API audit log; creation of privileged/hostPath pods; exec into a privileged system pod from an unusual identity.

## 3. OPA Gatekeeper / Kyverno policy engines

- **Control:** custom ConstraintTemplates / ClusterPolicies (block `latest` images, require signatures, restrict registries, deny hostPath, etc.).
- **Bypass (concept):** find gaps in the constraint's `match` (namespaces/kinds it doesn't cover), resources created *before* the policy, or `enforcementAction: dryrun`/`audit` (logs but allows). Check `kubectl get constraints -A` / `kubectl get cpol -A` and read their match blocks; a policy in `warn`/`audit` mode is not enforcing.
- **Observable:** Gatekeeper/Kyverno admission denials; `audit`-mode violations in their status.

## 4. Admission webhooks as a target (not just a control)

- **Control:** validating/mutating webhooks enforce policy — but they are HTTP services reachable on the pod network.
- **Bypass:** IngressNightmare (CVE-2025-1974) and similar reach a webhook endpoint directly and get RCE from unauthenticated pod-network traffic. Also: a webhook with `failurePolicy: Ignore` can be *bypassed by making it fail* (overwhelm/kill it) so admission proceeds unchecked.
- **Observable:** unexpected `AdmissionReview`/HTTPS traffic to webhook ports (ingress-nginx :8443); webhook pods crashing or spawning shells.

## 5. Anonymous auth & legacy ports

- **Control:** authentication.
- **Bypass:** `--anonymous-auth=true` (API server or kubelet) and the legacy read-only kubelet port `:10255` require no credentials; anonymous `system:anonymous` sometimes has stray bindings. Always test anonymous first (`curl -sk $APISERVER/api/v1/.../pods`, `:10255/pods`).
- **Observable:** `system:anonymous` in audit logs; any `:10255` traffic.

## 6. IMDS hop-limit (pod → cloud)

- **Control:** IMDSv2 with `HttpPutResponseHopLimit=1` stops a pod (one network hop past the node) from reaching `169.254.169.254`.
- **Bypass:** none from the pod if enforced — pivot to **node** access first (privileged pod / kubelet RCE), then query IMDS on the node where the hop limit is satisfied. GKE Workload Identity / Azure pod-managed-identity firewalls behave similarly. Test the route before assuming it works.
- **Observable:** egress to the metadata IP from a pod; `InstanceCredentialExfiltration`-style cloud findings if node creds are used off-box.

## 7. Projected-token audience/expiry

- **Control:** bound projected tokens are short-lived and audience-scoped.
- **Bypass:** none directly — a copied projected token may be rejected against a different audience/endpoint and expires in minutes. Prefer minting a fresh token (`serviceaccounts/token:create`) or stealing a **legacy** secret-based token (pre-1.24 default), which never expires and has no audience binding. Check `kubectl get secrets -A --field-selector type=kubernetes.io/service-account-token`.
- **Observable:** use of a legacy token from outside the cluster; token requests for unexpected audiences.

---

## Selection matrix (what you hold → best path)

| You have | Best next step | Note |
|---|---|---|
| pod SA token, `secrets:get` | harvest tokens → reuse most privileged | quiet, read-only |
| token w/ `nodes/proxy get` | kubelet exec → node-pod RCE | bypasses API RBAC/audit |
| `serviceaccounts/token:create` | mint privileged SA token | no binding created |
| `pods:create` + weak PSA namespace | privileged/hostPath pod → node root | loud; gate + revert |
| network reach to ingress-nginx :8443, vuln version | IngressNightmare → controller RCE | lab only; cluster takeover |
| exposed etcd :2379 | dump all secrets | plaintext unless encryption-at-rest |
| pod → reachable IMDS | cloud node creds | fails if hop-limit 1 |
