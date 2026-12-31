# CI/CD Secrets Bypass Playbook — `godmode-cicd-secrets`

Evasion of the controls that are *supposed* to protect CI secrets and cloud identity. Each lever ties to the control it defeats and the observable it leaves. The highest-value finding is almost always a **loose cloud trust policy**, not a stolen string.

---

## 1. Log masking

- **Control:** registered secret literals are replaced with `***` in logs.
- **Bypass:** literal match only — transform before printing (`base64`, `rev`, split `${S:0:10}`+`${S:10}`, `sha256sum`, hex, JSON-wrap, one char per line), or dump process memory (tj-actions base64'd `/proc` memory so the masker never saw a literal). `$GITHUB_OUTPUT`/`$GITHUB_ENV` values written by one step are readable by later steps and sometimes logged.
- **Observable:** high-entropy/base64 blobs in logs; steps reading `/proc/*/mem`; secrets in `$GITHUB_OUTPUT`.
- **OPSEC:** prove with a fingerprint, don't actually dump real secrets.

## 2. OIDC trust-policy scoping (the core finding)

OIDC is meant to replace long-lived keys — but a token is only as safe as the cloud-side trust condition. The gap taxonomy per cloud:

| Cloud | Where the condition lives | Loose = exploitable |
|---|---|---|
| **AWS** | IAM role trust policy `Condition` on `token.actions.githubusercontent.com:sub` / `:aud` | trusts provider with only `aud`, or `sub` wildcarded (`repo:org/*`), or no `sub` at all |
| **GCP WIF** | pool provider `attribute-condition` + attribute mapping | no `attribute.repository`/`sub` condition → any repo's token maps in |
| **Azure** | app registration federated credential `subject` + `issuer` + `audience` | missing/loose `subject` → any matching workflow gets an AAD token |

- **Bypass:** from *any* context that can mint a token for the trusted provider — including a **PPE'd fork run** (`godmode-cicd-pipeline`) — exchange it for the role. The attacker doesn't need the real repo's secrets, just the ability to mint a provider token the policy accepts.
- **Observable:** `AssumeRoleWithWebIdentity` / GCP STS exchange / Azure federated sign-in whose `sub` doesn't match an expected repo/branch/environment, from an unexpected repo or at an odd time.
- **Report:** the role ARN / WIF pool / app reg, the claims present in your token, and the exact missing `sub`/attribute condition — that one diff is the remediation.

## 3. Token audience binding

- **Control:** OIDC tokens are audience-bound; a token for one cloud won't work against another.
- **Bypass:** request the token with the correct `audience` parameter for the target (`sts.amazonaws.com`, the WIF provider URI, `api://AzureADTokenExchange`). Mint one per cloud. Tokens are also short-lived (minutes) — exchange promptly.
- **Observable:** OIDC token requests for unexpected audiences; multiple audiences requested in one run.

## 4. `GITHUB_TOKEN` least privilege

- **Control:** `permissions:` scopes the token (default `contents: read`); `id-token: write` must be explicit.
- **Bypass:** many workflows set `permissions: write-all` or omit it (broad legacy defaults). Note the GITHUB_TOKEN `permissions:` block has **no `administration` key** — runner-registration-token minting and repo-config/admin writes need a **PAT or GitHub App token** with repo `administration`, not the GITHUB_TOKEN. `id-token: write` on a PR-triggered job is the OIDC foothold. Check the effective scope before claiming write/registration abuse — execution ≠ a writable token.
- **Observable:** runner-management API calls using an admin PAT/App token; new runner registrations; OIDC requests from PR-triggered runs.

## 5. Vault JWT `bound_claims`

- **Control:** Vault JWT/OIDC auth roles restrict which CI identities can authenticate via `bound_claims` + `bound_audiences`.
- **Bypass:** wildcard or missing `bound_claims` (e.g. `bound_claims: {}` or `repository: "*"`) means any CI token for the trusted issuer authenticates and inherits the role's policy — the same loose-trust pattern as cloud OIDC. A committed AppRole `secret_id` is an even simpler path.
- **Observable:** Vault JWT logins from unexpected repos/branches; a CI role with policies far broader than the job needs.

## 6. Artifact/log visibility

- **Control:** secrets aren't supposed to leave the runner.
- **Bypass:** public-repo **artifacts** and **build logs** are downloadable by anyone — ArtiPACKED showed whole `.git` dirs, env dumps, and `ACTIONS_RUNTIME_TOKEN` shipped in artifacts; tj-actions dumped secrets into public logs. No execution needed — just read what was published.
- **Observable:** artifacts containing `.git`/`*.env`/tokens; historical logs that were public; artifact downloads of sensitive artifacts.

---

## Selection matrix (control observed → path)

| Control | Go around it via | Finding is |
|---|---|---|
| log masking | transform/memory-dump; fingerprint to prove | incomplete masking |
| OIDC (no long-lived keys) | loose `sub`/WIF/subject → assume role | the trust policy |
| audience binding | mint per-cloud token with right `audience` | n/a (expected) |
| scoped `GITHUB_TOKEN` | find `write-all` workflows / admin PAT or App tokens (GITHUB_TOKEN has no `administration` scope) | over-broad token |
| Vault auth | wildcard `bound_claims` / committed `secret_id` | the auth-role config |
| "secrets stay on runner" | public artifacts/logs (ArtiPACKED/tj-actions) | secrets in artifacts/logs |
