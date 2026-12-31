# Software Supply-Chain Arsenal — `godmode-supply-chain`

**Safe, read-only, detection-oriented.** This file is the full set for mapping how code enters an org and where trust is misplaced: SBOM + malicious-package scanning, ingestion/trust enumeration, provenance/signature verification, and per-attack-class detection signatures. It contains **no malicious-package publishing**. For most engagements the deliverable is a risk map + SLSA grade; any active PoC stays on the client's own systems with a benign canary, coordinated. For namespace/dependency-confusion detection see `godmode-dependency-confusion`'s `arsenal.md`.

---

## 1. SBOM + malicious/vulnerable component scanning

```bash
syft dir:. -o cyclonedx-json > sbom.json           # also: -o spdx-json
syft packages <image> -o cyclonedx-json            # scan a container image
grype sbom:sbom.json                               # CVEs in the dependency set
grype <image>
osv-scanner --lockfile package-lock.json           # OSV incl. malicious-package (GHSA/MAL) advisories
osv-scanner -r .                                    # recurse all lockfiles
trivy fs --scanners vuln,misconfig,secret .
trivy image <image>
```

## 2. Ingestion & trust-boundary enumeration

```bash
# Pins & registries per ecosystem
cat package.json package-lock.json .npmrc pip.conf requirements*.txt poetry.lock Pipfile.lock \
    Gemfile.lock go.sum Cargo.lock composer.lock nuget.config 2>/dev/null
# Executable trust edges — install scripts
grep -rEn 'preinstall|postinstall|prepare|"install"' package.json
grep -rEn 'cmdclass|build_ext|setup\(' setup.py 2>/dev/null; grep -rn 'build-backend' pyproject.toml 2>/dev/null
grep -rn 'extensions' *.gemspec 2>/dev/null
# Build-time network fetches (taint everything downstream)
grep -rEn 'curl|wget|Invoke-WebRequest|ADD http|go install|pip install .*http' Dockerfile Makefile *.sh *.rs 2>/dev/null
# Mutable pins = un-vetted trust edges (CI actions, plugins, base images)
grep -rEn 'uses: *[^@]+@(v[0-9]+|main|master|latest)' .github/workflows/ 2>/dev/null
grep -rEn 'FROM [^ ]+:(latest|[0-9][0-9.]*)([^@]|$)' Dockerfile* 2>/dev/null     # tag, not digest
grep -rEn 'plugins \{|id .* version' build.gradle* settings.gradle* 2>/dev/null
```

Trust-boundary checklist (the deliverable): deps hash-pinned in a committed lockfile? who can publish (MFA/scoped tokens)? base images pinned by digest from a trusted registry? SLSA provenance produced **and verified on consume**? install scripts allowed in CI? SBOM produced and diffed over time?

## 3. Provenance & signature verification (on consume)

```bash
# SLSA provenance
slsa-verifier verify-artifact <artifact> --provenance-path <attestation> \
  --source-uri github.com/<org>/<repo> --source-tag <tag>
# Sigstore / cosign. WARNING: a '.*' identity/issuer regexp accepts ANY signer — it proves only that
# *some* valid Sigstore cert exists, NOT that the expected party signed. Use '.*' once only to READ the
# signer, then PIN the real --certificate-identity (or a tight regexp) and --certificate-oidc-issuer.
cosign verify <image> --certificate-identity-regexp '.*' --certificate-oidc-issuer-regexp '.*'   # recon only: read the signer
# Real verification (pin to the expected GitHub Actions workflow identity + issuer):
cosign verify <image> \
  --certificate-identity 'https://github.com/<org>/<repo>/.github/workflows/release.yml@refs/tags/<tag>' \
  --certificate-oidc-issuer 'https://token.actions.githubusercontent.com'
cosign verify-attestation <image> --type slsaprovenance \
  --certificate-identity-regexp '^https://github.com/<org>/<repo>/' \
  --certificate-oidc-issuer 'https://token.actions.githubusercontent.com' | jq '.payload|@base64d|fromjson'
# npm provenance (trusted publishing)
npm audit signatures
# A missing/failed verification, or provenance whose source-URI ≠ expected repo, is the finding.
```

## 4. Base-image & digest-pinning checks

```bash
docker image inspect <image> --format '{{.RepoDigests}}'      # is it referenced by digest anywhere?
crane digest <registry>/<image>:<tag>                         # pin this digest in manifests
grep -rn '@sha256:' Dockerfile* k8s/ *.yaml 2>/dev/null       # digests present = good
```

## 5. Release-tarball vs git-tree diff (the XZ tell)

```bash
# XZ hid payload in release-tarball-only files (autotools/test fixtures) absent from the git tree.
git clone <repo> src-git && cd src-git && git checkout <tag>
curl -sL <release-tarball-url> -o rel.tar.gz && mkdir rel && tar xzf rel.tar.gz -C rel --strip-components=1
diff -rq ../src-git ./rel | grep -vE '\.git|autom4te|configure$'   # files present ONLY in the tarball
# Scrutinize binary/obfuscated test assets and m4/build macros that assemble code at package time.
find ./rel -name '*.xz' -o -name '*test*' | xargs file 2>/dev/null | grep -i data
```

## 6. Per-attack-class detection signatures

```bash
# Typosquatting: name-distance to popular packages + download-count/repo-link anomalies
# (compare dep names to top-N lists; verify each package's repository link resolves to a matching project)

# Malicious maintainer / release hijack: sudden new maintainer, version bump with no source change,
#   release-manager/CI changes from a long-dormant account (review the diff, not just the version).

# Worm (Shai-Hulud): TruffleHog running on a build/dev host; an attacker-created PUBLIC repo holding
#   secrets; a postinstall that republishes the victim's own packages; a new .github/workflows/*.yml
#   added by an automated commit.
grep -rn 'trufflehog' / 2>/dev/null | head        # on a host under review (authorized)

# Compromised action (tj-actions): base64/memory-dump blob in build logs; action resolving to an
#   unexpected commit; nested `uses:` on mutable tags.
gh run view <id> -R <org>/<repo> --log 2>/dev/null | grep -iE 'eyJ|[A-Za-z0-9+/]{200,}={0,2}'
```

## 7. SLSA grading (report yardstick)

| Level | Requirement | Weak answer = finding |
|---|---|---|
| Build L1 | provenance exists / build is scripted | manual/undocumented build |
| Build L2 | provenance **signed**, hosted build service | self-generated, unsigned |
| Build L3 | hardened, isolated builder, **non-falsifiable** provenance | build process can forge provenance |

Grade the target, recommend the next level, and note the ceiling: a poisoned *input* (cache/dependency) yields validly-signed malicious output — verify source + inputs, not just the signature.

## 8. Evidence chain (no live malware)

A complete finding is: the ingestion map + the trust-boundary gaps (unpinned deps, un-vetted install scripts/actions, no provenance verification, no SBOM diffing) + the SLSA grade + concrete fixes. Reserve active PoCs for explicitly authorized, scoped cases on the client's own systems with a benign hostname/timestamp canary and coordinated disclosure.
