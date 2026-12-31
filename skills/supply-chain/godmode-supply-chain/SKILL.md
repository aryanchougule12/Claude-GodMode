---
name: godmode-supply-chain
description: "Software supply-chain attack classes for AUTHORIZED red-team assessment and threat modeling: typosquatting and starjacking, malicious-maintainer / account-takeover and social-engineering of OSS projects (XZ Utils CVE-2024-3094), build-system compromise and injected build steps, update/release hijack and compromised publishing credentials, install-script (preinstall/postinstall) abuse, self-replicating worms (Shai-Hulud), compromised build/CI actions (tj-actions CVE-2025-30066), and SBOM / provenance gaps. Detection- and defense-heavy: SLSA levels, provenance/signing (Sigstore), lockfiles, and SBOM verification. Load when threat-modeling a build/release pipeline or dependency tree, assessing OSS ingestion risk, or hunting for supply-chain compromise. For namespace attacks see godmode-dependency-confusion."
version: "1.2.0"
last_verified: "2026-12-25"
category: supply-chain
surface: "Software supply chain (build, release, dependencies)"
severity: critical
difficulty: advanced
triggers:
  - "supply chain attack"
  - "typosquatting"
  - "malicious package"
  - "build system compromise"
  - "update hijack"
  - "xz backdoor"
  - "sbom"
  - "slsa provenance"
  - "software supply chain security"
  - "poisoned dependency"
tags:
  - supply-chain
  - dependencies
  - slsa
  - sbom
  - threat-modeling
mitre:
  - T1195.001
  - T1195.002
  - T1199
  - T1554
cwe:
  - CWE-1357
  - CWE-829
  - CWE-494
owasp:
  - "A08:2021"
  - "CICD-SEC-3"
capec:
  - CAPEC-538
tools:
  - syft
  - grype
  - trivy
  - osv-scanner
  - cosign
prerequisites:
  - godmode-rules-of-engagement
related:
  - godmode-dependency-confusion
  - godmode-cicd-pipeline
  - godmode-cicd-secrets
authorization: required
sources:
  - title: "Snyk — The XZ backdoor (CVE-2024-3094): What you need to know"
    url: "https://snyk.io/blog/the-xz-backdoor-cve-2024-3094/"
    date: "2024-04"
    kind: research
  - title: "Wikipedia — XZ Utils backdoor (CVE-2024-3094)"
    url: "https://en.wikipedia.org/wiki/XZ_Utils_backdoor"
    date: "2024"
    kind: writeup
  - title: "SLSA — Supply-chain Levels for Software Artifacts (v1.0 specification)"
    url: "https://slsa.dev/spec/v1.0/levels"
    kind: standard
  - title: "CISA / NSA — Securing the Software Supply Chain (SBOM / provenance guidance)"
    url: "https://www.cisa.gov/resources-tools/resources/securing-software-supply-chain-recommended-practices"
    kind: standard
  - title: "OWASP Top 10 CI/CD Security Risks (CICD-SEC-3 Dependency Chain Abuse)"
    url: "https://owasp.org/www-project-top-10-ci-cd-security-risks/"
    kind: standard
  - title: "Sigstore / cosign — keyless signing & verification"
    url: "https://docs.sigstore.dev/"
    kind: docs
  - title: "OpenSSF — npm best practices & malicious-package research"
    url: "https://openssf.org/"
    kind: research
  - title: "OSV-Scanner — vulnerability & malicious-package scanning"
    url: "https://github.com/google/osv-scanner"
    kind: tool
  - title: "Unit 42 — Shai-Hulud npm supply-chain worm (self-replicating; 2.0 destructive fallback)"
    url: "https://unit42.paloaltonetworks.com/npm-supply-chain-attack/"
    date: "2025-11"
    kind: research
  - title: "Trend Micro — Shai-Hulud npm supply-chain attack analysis"
    url: "https://www.trendmicro.com/en/research/25/i/npm-supply-chain-attack.html"
    date: "2025-09"
    kind: research
  - title: "CISA — Supply-chain compromise of tj-actions/changed-files (CVE-2025-30066)"
    url: "https://www.cisa.gov/news-events/alerts/2025/03/18/supply-chain-compromise-third-party-github-action-cve-2025-30066"
    date: "2025-03"
    kind: advisory
  - title: "slsa-verifier — verify SLSA provenance on consume"
    url: "https://github.com/slsa-framework/slsa-verifier"
    kind: tool
---

# Software Supply Chain — Attack Classes, Detection & Defense

Supply-chain attacks compromise software *before* it reaches the target — through a dependency, a build system, or a release channel — so the victim installs the attacker's code with full trust. XZ Utils (CVE-2024-3094) showed the extreme: a patient malicious maintainer nearly backdoored sshd across most Linux distros. For a red team this is primarily a **threat-modeling and detection** discipline: you map how code enters the org and where trust is misplaced, then demonstrate the risk with *safe, coordinated* PoCs — never by shipping real malware.

> **Authorization:** Supply-chain testing can affect downstream users far beyond your client. Publishing a malicious or even "harmless" package to a public registry, or tampering with a real build, can cause real harm and legal exposure. Only perform active PoCs that are explicitly authorized, benign, scoped to the client's own systems, and coordinated with the registry/maintainers. For most engagements the deliverable is a risk map + remediation, not a live exploit. See `godmode-rules-of-engagement`.

## Quick Workflow

1. **Map ingestion.** How does code enter: public registries (npm/PyPI/etc.), vendored deps, base images, build-time downloads, internal registries?
2. **Enumerate trust boundaries.** Who can publish? What signs/verifies artifacts? Are lockfiles pinned? Is provenance (SLSA) produced and checked?
3. **Classify exposure** against the attack classes below; generate an SBOM and scan for known-malicious/vulnerable components.
4. **Demonstrate risk safely** — benign canary only, coordinated, authorized.
5. **Report with a maturity model** (SLSA level, signing, SBOM, pinning gaps) and concrete fixes.

---

## Attack Classes (map each to the target)

### 1. Typosquatting & starjacking

Publishing a malicious package whose name resembles a popular one (`reqeusts`, `python-dateutil` vs `dateutil`), or inflating trust by pointing a package's repo link at a popular project's GitHub ("starjacking"). Victims `pip install`/`npm i` the wrong name. Detection: name-distance checks, download-count anomalies, repo-link verification.

### 2. Dependency confusion (namespace)

Public package shadows an internal one by name + higher version. Covered in depth in `godmode-dependency-confusion` — flag it here as part of the ingestion map.

### 3. Malicious maintainer / account takeover / social engineering

The XZ model: gain commit/release rights (long-con contributor, hijacked npm account via credential stuffing or expired-domain email, or a bribed/pressured maintainer), then slip a backdoor into a trusted package. XZ's "Jia Tan" built trust from 2021, became co-maintainer, and in Feb 2024 landed a backdoor hidden in **test fixtures** that the build's `m4` macros assembled only during distro packaging — evading code review of the source tree.

### 4. Build-system compromise & injected build steps

Attack the build rather than the source: a poisoned CI step, a compromised build container/base image, a malicious `Makefile`/`build.rs`/`setup.py`/Gradle plugin, or a build-time network fetch of a tampered artifact. The injected code runs with build privileges and taints every downstream artifact (ties to `godmode-cicd-pipeline`).

### 5. Update / release hijack

Compromise the publishing path: stolen npm/PyPI token, a hijacked signing key, a CDN/mirror poisoning, or an unprotected "latest" tag. The next auto-update ships the attacker's version to all consumers.

### 6. Install-script abuse

`preinstall`/`postinstall` (npm), `setup.py`/`pyproject` build hooks (PyPI), and RubyGems `extensions` run arbitrary code **at install time** — a favorite for credential theft and reverse shells in malicious packages.

### 7. SBOM / provenance gaps

No SBOM, no build provenance, or provenance that isn't verified means a swapped component or rebuilt artifact goes unnoticed. A poisoned build cache can even produce *signed* SLSA provenance for malicious output (see `godmode-cicd-secrets`).

### 8. Self-replicating worms & CI-action compromise (2025 class)

Modern campaigns combine several classes above into automated, propagating compromise:

- **Shai-Hulud** (npm, Sep & Nov 2025) — a worm that, on `postinstall`, uses stolen npm tokens to inject itself into the victim's other packages, runs **TruffleHog** to harvest secrets, exfiltrates them by committing to an attacker-created public GitHub repo, and plants a malicious GitHub Actions workflow for persistence. Shai-Hulud **2.0** escalated to ~25k malicious repos across ~350 users and added a **destructive fallback** that wipes the home directory if exfil fails. This is install-script abuse (#6) + account/token takeover (#3) + release hijack (#5) fused into a worm.
- **tj-actions/changed-files (CVE-2025-30066)** — a build-system compromise (#4): a trusted third-party Action's **version tags were re-pointed** (via a PAT leaked in the chained reviewdog compromise, CVE-2025-30154) to a malicious commit that dumped runner secrets into public logs across 23k+ repos; SHA-pinned consumers were not affected. Canonical write-up: `godmode-cicd-pipeline`. The lesson for threat modeling: every `uses:`/plugin/base-image on a **mutable tag** is an un-vetted trust edge.

Threat-model takeaway: treat install scripts and CI actions/plugins as **executable trust edges**, pin them by digest/SHA, and assume any secret exposed to a compromised one is burned.

---

## Reconnaissance & Surface Mapping (safe, read-only)

```bash
# Generate an SBOM and scan for known-malicious / vulnerable components
syft dir:. -o cyclonedx-json > sbom.json
grype sbom:sbom.json                       # CVEs in the dependency set
osv-scanner --lockfile package-lock.json   # OSV incl. malicious-package advisories (GHSA/MAL)
trivy fs --scanners vuln,misconfig,secret . 

# Enumerate ingestion & trust
cat package.json .npmrc pip.conf requirements*.txt poetry.lock Gemfile.lock go.sum   # pins & registries
grep -rEn 'preinstall|postinstall|prepare' package.json                               # install hooks
grep -rEn 'curl|wget|Invoke-WebRequest' Dockerfile Makefile *.sh                      # build-time fetches

# Provenance / signing present? ('.*' accepts ANY signer — recon only; it is NOT verification)
cosign verify <image> --certificate-identity-regexp '.*' --certificate-oidc-issuer-regexp '.*' 2>&1 | head
# Real check: pin the identity + issuer to the expected signer:
cosign verify <image> --certificate-identity '<expected-workflow-identity>' \
  --certificate-oidc-issuer 'https://token.actions.githubusercontent.com' 2>&1 | head
slsa-verifier verify-artifact <artifact> --provenance-path <att> --source-uri github.com/<org>/<repo>
```

**Trust-boundary checklist (the real deliverable):**

| Question | Weak answer → finding |
|---|---|
| Are deps pinned by hash in a committed lockfile? | floating ranges / no lockfile |
| Who can publish to the registry? MFA/scoped tokens? | shared/long-lived tokens, no MFA |
| Are base images pinned by digest and from a trusted registry? | `:latest`, public unverified |
| Is build provenance (SLSA) produced **and verified** on consume? | none, or produced-not-verified |
| Are install scripts allowed to run in CI/build? | `npm ci` without `--ignore-scripts` |
| Is there an SBOM, and is it diffed over time? | no SBOM |

---

## SLSA — the maturity yardstick (use in the report)

SLSA v1.0 Build track levels (what you're grading the target against):

- **Build L1** — provenance exists (how the artifact was built is documented/automated).
- **Build L2** — provenance is **signed** and generated by a hosted build service (resists tampering after the fact).
- **Build L3** — hardened, isolated build platform producing **non-falsifiable** provenance (resists a compromised build process forging provenance for a different source).

Grade the target, then recommend the next level. Note the ceiling: provenance signs the *build*, so a poisoned *input* (cache, dependency) can still yield validly-signed malicious output — provenance is necessary, not sufficient.

---

## Command Arsenal

The recon above covers the common path. The **full, copy-paste arsenal** — SBOM generation and malicious-package scanning across ecosystems, ingestion/trust-boundary enumeration, install-script and build-time-fetch discovery, provenance/signature verification on consume (`slsa-verifier`, `cosign`), base-image digest-pinning checks, release-tarball-vs-git-tree diffing (the XZ tell), and per-attack-class detection signatures — is in [`arsenal.md`](arsenal.md). **It is safe/read-only and detection-oriented**: no malicious-package publishing; active PoCs stay on the client's own systems with a benign canary, coordinated. Load it when auditing how code enters an org.

Minimum high-signal set:
```bash
syft dir:. -o cyclonedx-json > sbom.json; grype sbom:sbom.json; osv-scanner --lockfile package-lock.json
grep -rEn 'preinstall|postinstall|prepare|install' package.json                      # executable trust edges
grep -rEn 'uses: *[^@]+@(v[0-9]+|main|latest)|FROM [^@]+:(latest|[0-9.]+)[^@]' .github/ Dockerfile  # mutable pins
slsa-verifier verify-artifact <artifact> --provenance-path <att> --source-uri github.com/<org>/<repo>
cosign verify-attestation <image> 2>&1 | head                                        # provenance signed+verified?
```

## Proving Impact (Safe PoC — mandatory framing)

Supply-chain PoCs are uniquely dangerous because the "target" includes unknown downstream users. Keep every demonstration benign and contained:

- **Internal-only canary.** If demonstrating install-script execution or build injection, do it in the **client's own** private registry/build with a package that only phones home a benign, program-authorized beacon (hostname + timestamp) to a collaborator **you** control. No data theft, no persistence, no spread.
- **Never publish to a public registry.** Do not upload a malicious/typosquat package to npm/PyPI/etc. — that harms third parties and is out of scope even if "harmless."
- **Coordinate.** Loop in the client (and, for real OSS findings, the maintainer/registry security team via coordinated disclosure). Many registries have report channels; use them instead of live exploitation.
- **Prefer the risk map.** For most engagements, the SBOM + trust-boundary gaps + SLSA grade is the finding. Reserve active PoCs for explicitly authorized, scoped cases.

## Current Techniques & Recent CVEs

Keep this table dated and sourced; refresh on every `last_verified` bump. Verify every CVE and affected-version against the vendor advisory — do not cite from memory.

| Date | Technique / CVE | Applies to | Notes / Source |
|---|---|---|---|
| 2025-09/11 | **Shai-Hulud npm worm** — self-replicating via `postinstall`; steals npm tokens, runs TruffleHog, exfiltrates secrets to attacker-created public repos, plants CI persistence; 2.0 adds a home-dir-wiping destructive fallback (~25k repos / ~350 users) | npm ecosystem + reachable CI/cloud | Rotate npm/PAT/SSH/cloud keys; enforce MFA; Unit 42 / Trend Micro |
| 2025-03 | **tj-actions/changed-files — CVE-2025-30066** (chained reviewdog **CVE-2025-30154**) build-system compromise re-tagged a trusted Action to dump runner secrets to public logs in 23k+ repos | repos referencing the Action by mutable tag | Both in CISA KEV; pin to SHA + rotate; Unit 42 / CISA |
| 2024-04 | **XZ Utils backdoor — CVE-2024-3094** patient malicious maintainer hid a backdoor in release-tarball-only test fixtures assembled by `m4` during distro packaging; targeted sshd | liblzma/xz 5.6.0–5.6.1 (distro builds) | Caught by chance (sshd latency); review *published artifact* not just git; Snyk |
| ongoing | **Install-script & CI-action trust edges** — `preinstall`/`postinstall`, build hooks, Actions/plugins/base images on mutable tags run arbitrary code with build/install privilege | any build consuming unpinned executable deps | Pin by digest/SHA; `--ignore-scripts` in CI; OWASP CICD-SEC-3 |
| ongoing | **Signed-but-poisoned provenance** — a poisoned input (cache/dependency) yields validly-signed SLSA output | SLSA L1–L3 pipelines | Provenance is necessary, not sufficient; verify *source* + inputs (slsa.dev) |

## Detection / Defender View

- **At ingestion:** OSV/GHSA "MAL" advisories and malicious-package feeds (OSV, Socket, OpenSSF) on every install; block install scripts in CI (`--ignore-scripts`) and review them; name-distance/typosquat checks; new-maintainer and sudden-version-bump alerts.
- **In the build:** reproducible builds (diff two independent builds), provenance generation (SLSA generators) and **verification on consume** (`slsa-verifier`, `cosign verify-attestation`); alert on build-time network egress to unexpected hosts; pin & verify base images by digest.
- **At rest / over time:** continuous SBOM diffing — a component that changes hash without a version bump, or an artifact whose provenance source-URI doesn't match the expected repo.
- **XZ-style signals:** build behavior that differs between `git` tree and release tarball (payload hidden in tarball-only files / test fixtures); obfuscated data in test assets; `ifunc`/linker tricks resolving at load time; long-dormant maintainer suddenly shipping release-manager changes.
- **Hunt:** registry tokens used from new IPs; `postinstall` scripts making outbound connections; dependencies pulling from unexpected registries via `.npmrc`/`pip.conf`; **worm indicators (Shai-Hulud):** TruffleHog executing on build/dev hosts, an attacker-created public repo holding dumped secrets, a `postinstall` republishing the victim's own packages, a new `.github/workflows/*.yml` from an automated commit; **compromised-action indicators (tj-actions):** base64/memory-dump blobs in build logs, an action resolving to an unexpected commit, nested `uses:` on mutable tags.

## Remediation

- **Pin everything by hash.** Commit lockfiles with integrity hashes; pin base images and GitHub Actions by digest/SHA; disable install scripts in CI by default.
- **Verify provenance on consume**, not just produce. Adopt SLSA (target L3 for critical builds), generate attestations, and **fail the build if verification fails**.
- **Sign and verify artifacts** (Sigstore/cosign keyless); require signatures on internal artifacts and critical third-party ones. When verifying, **pin `--certificate-identity`/`-regexp` and `--certificate-oidc-issuer`** to the expected signer — a `.*` identity regexp accepts any signer and verifies nothing.
- **Control ingestion.** Pull public deps through a vetting proxy/internal mirror (Artifactory/Nexus) with malicious-package scanning; allowlist registries; scoped private namespaces.
- **Protect the publishing path.** MFA + short-lived scoped tokens for registry publish; protected release branches/tags; separate build identity from publish identity.
- **Produce & monitor SBOMs** (CycloneDX/SPDX) for every build; diff them; feed OSV/GHSA continuously.
- **Reduce maintainer-takeover risk** (for OSS you own): require MFA, review release-manager changes, and scrutinize binary/test fixtures in diffs.
- **Contain worm/CI-action compromise:** enforce MFA on npm/GitHub/PyPI accounts; use trusted-publishing/OIDC instead of long-lived publish tokens; pin Actions and plugins by commit SHA (audit nested/transitive edges); after any worm or compromised-action advisory, **rotate every token/secret the affected packages or runners could have touched** — a secret exposed to a worm or backdoored action is burned.

## Engagement Cheatsheet

```bash
# 1. Inventory
syft dir:. -o cyclonedx-json > sbom.json; osv-scanner --lockfile package-lock.json; grype sbom:sbom.json
# 2. Trust gaps
grep -rEn 'preinstall|postinstall' package.json; cat .npmrc pip.conf; grep -rEn 'curl|wget' Dockerfile Makefile
# 3. Provenance / signing
slsa-verifier verify-artifact ... ; cosign verify-attestation ...
# 4. Grade against SLSA L1/L2/L3; list classes exposed (typosquat, maintainer, build, update, install-script)
# 5. Safe PoC only if authorized: internal registry + benign canary, coordinated, never public
# 6. Report: SBOM + trust-boundary gaps + SLSA grade + fixes
```

## Pitfalls & OPSEC

- The biggest risk is *you* causing harm: publishing a "harmless" typosquat still poisons the public ecosystem — never do it.
- Signed provenance ≠ safe artifact — a poisoned input yields validly-signed malicious output; always check the *source* and inputs, not just the signature.
- Release tarballs can differ from the git tree (autotools-generated files, test fixtures) — review the *published artifact*, not only the repo, to catch XZ-style payloads.
- OSV/malicious-package feeds lag real-time — absence of an advisory isn't proof of safety.
- Dependency *names are not secrets*; don't treat internal package names as confidential, but do register/scope them (see `godmode-dependency-confusion`).
- For real OSS findings, use coordinated disclosure to maintainers/registries — do not weaponize or publicize before a fix.

## Key References

- CWE-1357 (reliance on insufficiently trustworthy component), CWE-829, CWE-494 (download of code without integrity check); OWASP A08:2021; OWASP CI/CD Top 10 CICD-SEC-3; CAPEC-538; ATT&CK T1195.001/.002, T1199, T1554.
- Snyk — XZ backdoor CVE-2024-3094 — https://snyk.io/blog/the-xz-backdoor-cve-2024-3094/
- XZ Utils backdoor (overview) — https://en.wikipedia.org/wiki/XZ_Utils_backdoor
- SLSA v1.0 levels — https://slsa.dev/spec/v1.0/levels
- CISA/NSA — Securing the Software Supply Chain — https://www.cisa.gov/resources-tools/resources/securing-software-supply-chain-recommended-practices
- OWASP Top 10 CI/CD Security Risks — https://owasp.org/www-project-top-10-ci-cd-security-risks/
- Sigstore/cosign — https://docs.sigstore.dev/
- Unit 42 — Shai-Hulud npm worm — https://unit42.paloaltonetworks.com/npm-supply-chain-attack/ ; Trend Micro — https://www.trendmicro.com/en/research/25/i/npm-supply-chain-attack.html
- CISA — tj-actions/changed-files CVE-2025-30066 — https://www.cisa.gov/news-events/alerts/2025/03/18/supply-chain-compromise-third-party-github-action-cve-2025-30066
- Tools: syft/grype https://github.com/anchore/syft · OSV-Scanner https://github.com/google/osv-scanner · Trivy https://github.com/aquasecurity/trivy · slsa-verifier https://github.com/slsa-framework/slsa-verifier
- Companion file in this skill: [`arsenal.md`](arsenal.md) (safe/read-only SBOM, ingestion-audit, provenance-verification, and per-attack-class detection set).
