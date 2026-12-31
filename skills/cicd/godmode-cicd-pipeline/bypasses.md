# CI/CD Pipeline Bypass Playbook — `godmode-cicd-pipeline`

Guard-evasion for authorized CI/CD testing. Each lever ties to the control it defeats and the observable it leaves. CI is loud and fully logged — coordinate noisy tests; prove with callbacks/fingerprints, not real theft.

---

## 1. Trigger/secret boundary (`pull_request` vs `pull_request_target`)

- **Control:** fork `pull_request` runs get a read-only token and **no secrets**, so fork code can't steal them.
- **Bypass:** move to a trigger that *does* carry secrets — `pull_request_target`, `workflow_run`, `issue_comment`, `issues`, `deployment` — when it checks out/runs untrusted input. Or chain: a low-priv `pull_request` run poisons a **cache or artifact** that a privileged `workflow_run`/release job later restores and executes.
- **Observable:** privileged workflow runs triggered by fork activity; a privileged job consuming an artifact/cache produced by a fork run.

## 2. GitHub's 2026 fork-`pull_request_target` default block

- **Control:** GitHub now blocks `pull_request_target` from fork PRs in public repos unless opted in (rolling out ~Dec 2026).
- **Bypass:** check the repo's actual policy — GHES, self-hosted, and opted-in repos remain exploitable; private repos and `workflow_run`/`issue_comment` paths are unaffected. Don't assume the default applies.
- **Observable:** repo/org actions policy settings; fork `pull_request_target` runs still occurring.

## 3. Secret masking in logs

- **Control:** GitHub/GitLab replace registered secret **literals** with `***` in log output.
- **Bypass:** the masker is a literal string match — transform the secret so the literal never appears: `base64`, `rev`, split (`${S:0:10}` + `${S:10}`), `sha256sum`, JSON-wrap, hex, or print it one char per line. The tj-actions attack dumped the runner **process memory** (base64) so masking never saw the secrets at all.
- **Observable:** high-entropy/base64 blobs in logs; steps reading `/proc/*/maps` or `/proc/*/mem`; secrets surfacing in `$GITHUB_OUTPUT`/`$GITHUB_ENV`.
- **OPSEC:** don't actually exfil real secrets to prove the point — a fingerprint or OAST callback is sufficient and in-scope.

## 4. Environment protection / required reviewers / branch protection

- **Control:** `environment:` gates deploy jobs behind required reviewers; branch protection + CODEOWNERS gate merges.
- **Bypass:** don't fight the gate — target a job that touches secrets **before** it, a `workflow_run` that inherits an already-approved context, a bot/auto-approver in the reviewer set, or a workflow file edit that a fork PR can influence pre-merge. CODEOWNERS only covers listed paths; a workflow not under a CODEOWNERS path may merge without the right review.
- **Observable:** secret use in un-gated jobs; approvals from bot accounts; `.github/workflows` edits in fork PRs.

## 5. Commit-SHA pinning (supply-chain)

- **Control:** pinning `uses:` to a full commit SHA stops mutable-tag re-tag attacks. In the tj-actions incident the attacker re-pointed the version tags to a malicious commit, so tag/`@v46`/`@v35` consumers ran it while **SHA-pinned consumers were not affected** (StepSecurity/GitHub). See `godmode-cicd-pipeline` for the canonical write-up.
- **Bypass (defender-relevant):** (a) a pinned SHA that is *itself* malicious still runs — pinning ≠ vetting; (b) a **nested/transitive** action may be tag-pinned even when the top-level `uses:` is SHA-pinned, so a re-tag of that nested action still executes (the reviewdog→tj-actions link was PAT theft, not a nested-action chain in consumers); (c) a `Dockerfile`-based action can pull a mutable base image. Audit the whole tree, not just the top `uses:`.
- **Observable:** an action resolving to an unexpected commit; nested `uses:` on mutable tags; action image pulls from mutable tags.

## 6. Least-privilege `GITHUB_TOKEN`

- **Control:** `permissions:` scopes the token (default `contents: read`).
- **Bypass:** many workflows still set `permissions: write-all` or omit `permissions:` (inheriting broad defaults on older repos); `id-token: write` enables OIDC cloud federation (→ `godmode-cicd-secrets`). Check the effective token scope before claiming write/registration abuse — execution ≠ a writable token.
- **Observable:** `GITHUB_TOKEN` performing writes/`administration` actions; OIDC token requests from PR-triggered runs.

## 7. Static analysis (zizmor / poutine / CodeQL Actions) blind spots

- **Control:** CI scanners flag injection, excessive perms, unpinned actions.
- **Bypass (defender-relevant):** scanners miss dynamically-constructed sinks (value assembled across steps/files), injection via a *composite/nested* action's internals, and runtime-only behaviour (a legitimate-looking action that is backdoored upstream). Treat a clean scan as necessary-not-sufficient; verify referenced actions against advisories.
- **Observable:** findings suppressed/ignored; new nested actions added without review.

---

## Selection matrix (guard observed → path)

| Guard in place | Go around it via | Note |
|---|---|---|
| only `pull_request` (no secrets) | cache/artifact poison → privileged consumer | indirect PPE |
| fork `pull_request_target` blocked (2026) | `workflow_run`, `issue_comment`, private repos, GHES | verify policy |
| secret masking | transform/fingerprint before print; memory dump | don't exfil real |
| environment required-reviewers | pre-gate secret job; inherited approval | don't fight gate |
| top-level SHA pins | nested/transitive tag pins; malicious-but-pinned SHA | audit whole tree |
| scoped `GITHUB_TOKEN` | find `write-all` workflows; OIDC (`id-token`) | check effective scope |
