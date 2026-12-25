# Dependency-Confusion Arsenal — `godmode-dependency-confusion`

**Detection-only.** This file is the exhaustive per-ecosystem set for (1) harvesting internal/private package names, (2) proving they are claimable on the public registry, and (3) proving the resolver would fall back to public. It contains **no live malicious-publishing recipes** — the only acceptable active test is the benign, authorized, short-lived canary described in `SKILL.md`, on a name the client confirms is theirs. Internal names are not secrets; the fix is scoping + single-source resolution + hashes.

Legend: `<name>` = a candidate internal package name; `<scope>` = an org npm scope like `@acme`.

---

## 1. npm / Yarn / pnpm

```bash
# Harvest candidate names
grep -rhoE '"@?[a-z0-9._-]+/?[a-z0-9._-]+":' package.json 2>/dev/null | tr -d '":'
jq -r '.dependencies,.devDependencies,.peerDependencies,.optionalDependencies|keys[]?' package.json 2>/dev/null
jq -r '.packages|keys[]' package-lock.json 2>/dev/null | sed 's#node_modules/##' | sort -u
grep -oE '"[^"]+@[^"]+"' yarn.lock | sort -u
# Unscoped names are the risk; scoped (@org/pkg) bound to a private registry are generally safe.

# Source maps on the public site often list internal modules
curl -s https://<target>/static/app.js.map | jq -r '.sources[]' | grep -i node_modules | sed 's#.*node_modules/##' | sort -u

# Claimability (404 on the public registry = claimable)
npm view <name> 2>&1 | head -1                 # 'npm error code E404' = not on npmjs.org
npm view <scope>/ 2>&1 | head -1               # is the whole scope unclaimed?
curl -s -o /dev/null -w '%{http_code}\n' https://registry.npmjs.org/<name>

# Resolver fallback proof (the exploitability condition)
cat .npmrc ~/.npmrc 2>/dev/null               # a scope NOT bound to a private registry => public fallback
grep -E 'registry=|@[a-z0-9-]+:registry=' .npmrc 2>/dev/null
```

## 2. PyPI (pip / Poetry / Pipenv)

```bash
grep -rhoE '^[A-Za-z0-9._-]+' requirements*.txt | sort -u
python3 -I -c "import tomllib,sys; d=tomllib.load(open('pyproject.toml','rb')); print('\n'.join((d.get('project',{}).get('dependencies') or [])))" 2>/dev/null
grep -E '^\s*[a-zA-Z0-9._-]+ *=' Pipfile poetry.lock 2>/dev/null

# Claimability (404 = claimable)
curl -s -o /dev/null -w '%{http_code}\n' https://pypi.org/pypi/<name>/json
pip index versions <name> 2>&1 | head -1        # 'ERROR: No matching distribution' hints unclaimed

# Resolver fallback proof — the classic footgun is --extra-index-url (searches ALL indexes, highest wins)
cat pip.conf ~/.pip/pip.conf ~/.config/pip/pip.conf 2>/dev/null
grep -rE 'extra-index-url|index-url|--extra-index-url' . 2>/dev/null
# --index-url alone (single source) is safe; --extra-index-url is not.
```

## 3. NuGet (.NET)

```bash
grep -rhoE 'PackageReference Include="[^"]+"' *.csproj **/*.csproj 2>/dev/null | sed 's/.*Include="//;s/"//'
grep -oE '<id>[^<]+</id>' packages.config 2>/dev/null
# Claimability
curl -s -o /dev/null -w '%{http_code}\n' https://api.nuget.org/v3-flatcontainer/<name-lowercase>/index.json
# Resolver: nuget.config feeds searched together unless package source mapping pins name patterns
cat nuget.config NuGet.Config 2>/dev/null; grep -i 'packageSourceMapping' nuget.config 2>/dev/null
```

## 4. Maven / Gradle (JVM)

```bash
grep -oE '<(groupId|artifactId)>[^<]+' pom.xml 2>/dev/null
grep -rhoE "(implementation|api|compile)[ (]['\"][^'\"]+" build.gradle* 2>/dev/null
grep -rE 'repositories|maven \{|url ' build.gradle* settings.gradle* 2>/dev/null   # extra public repos for internal groupIds?
# Claimability — check Maven Central for the groupId/artifactId coordinates
curl -s "https://search.maven.org/solrsearch/select?q=g:<groupId>+AND+a:<artifactId>&rows=1&wt=json" | jq '.response.numFound'
# numFound 0 => not on Central; combined with a public repo in the build = confusable
```

## 5. RubyGems

```bash
grep -E "gem ['\"]" Gemfile 2>/dev/null; grep -oE '^    [a-z0-9_-]+ ' Gemfile.lock 2>/dev/null | sort -u
grep -nE "source ['\"]" Gemfile                 # multiple source blocks without per-gem source: = risk
# Claimability
curl -s -o /dev/null -w '%{http_code}\n' https://rubygems.org/api/v1/gems/<name>.json
```

## 6. Go, Cargo, Composer

```bash
# Go — module paths; GOPRIVATE/GONOSUMDB config decides proxy/sum behaviour
grep -E '^\t[a-z0-9./_-]+ v' go.mod 2>/dev/null; go env GOPRIVATE GONOSUMCHECK GOPROXY
# Cargo — crates.io registry; [dependencies] + alternative registries
grep -A50 '\[dependencies\]' Cargo.toml 2>/dev/null; grep -E 'registry =|\[registries' Cargo.toml .cargo/config* 2>/dev/null
curl -s -o /dev/null -w '%{http_code}\n' https://crates.io/api/v1/crates/<name>
# Composer (PHP) — packagist; repositories{} overriding packagist
jq -r '.require,."require-dev"|keys[]?' composer.json 2>/dev/null; jq '.repositories' composer.json 2>/dev/null
```

## 7. Automated detection

```bash
confused -l npm package.json        # visma-prodsec: flags names not found on the public registry
confused -l pip requirements.txt    # also: -l mvn / -l composer / -l rubygems
snync                               # Snyk's confusable-dep detector
osv-scanner --lockfile package-lock.json   # OSV incl. malicious-package (GHSA/MAL) advisories
```

## 8. Evidence chain (no publishing)

A complete, publish-free finding is:
1. the **internal name** and **where it leaked** (file / source map / CI log 404 / public repo),
2. the public-registry **404** (claimable), and
3. the **resolver config** that shows public fallback (`.npmrc` scope not bound to private, `--extra-index-url`, un-mapped NuGet feeds, public Maven repo for an internal groupId).

That chain proves exploitability without touching the public ecosystem. Only add a live canary when the program explicitly authorizes it, on a confirmed-internal name, as a benign hostname/timestamp beacon that you deprecate+unpublish immediately after the callback.
