# pkguard

pkguard walks a folder of repos, finds each package-manager root, and audits it. `scan` is read-only unless you pass `--fix`.

Docs and the product page live at [pkguard.dev](https://pkguard.dev).

As of 1.0.0 pkguard is a Rust binary (workspace in `crates/`).

## How a scan runs

Each project reads settings first. `--fix` writes the safe ones and re-reads. Live audits run after that, unless `--no-audit` or `audit = false` skips them. Settings never call the package manager. The live audit does.

```mermaid
flowchart TD
  discover[Discover PM roots]
  settings[Read settings files]
  fix{"--fix?"}
  apply[Write settings and re-read]
  audits{Audits on?}
  skip[Skip live audit]
  preflight[Check binary on PATH]
  live[Run native audit]
  discover --> settings
  settings --> fix
  fix -->|yes| apply
  apply --> audits
  fix -->|no| audits
  audits -->|no| skip
  audits -->|yes| preflight
  preflight -->|missing| skip
  preflight -->|found| live
```

Discovery streams results as it walks: projects are audited concurrently while the walk is still running. It detects npm, pnpm, yarn Berry, bun, uv, cargo, bundler, composer, maven, Gradle, SwiftPM, and CocoaPods roots (a Maven reactor's modules belong to the root `pom.xml`, a Gradle build's subprojects belong to its root, and Cargo and uv workspace members belong to the workspace root, whose lockfile and config cover them); Yarn v1 and Poetry, pip, or Pipenv projects get flagged rather than a live audit.

A missing binary does not skip settings. You still get the file findings plus a `pm.missing-binary` warning. Only that manager's live audit command is skipped.

**Port status:** settings checks and native advisory audits are live for **npm**, **pnpm**, **yarn Berry**, **bun**, **uv**, **cargo**, **composer**, and **bundler**. **maven**, **gradle**, and **SwiftPM** get settings checks and an advisory audit through `osv-scanner`. **CocoaPods** gets settings checks only: no advisory database covers pods. Yarn v1 is `pm.unsupported`. Poetry, pip, and Pipenv report `python.not-uv` instead of a live audit.

## Scanning repos you do not trust

A scan should be safe on a repo nobody has reviewed. Settings checks only read files. The live audit starts real package managers, and those take orders from the directory they run in: scripts, plugins, hooks, `.env` files, proxies.

So npm, pnpm, yarn, bun and `cargo-audit` never run in the repo. pkguard makes an empty temporary directory, writes only this into it, and removes it afterwards:

| Manager | What the audit gets from the repo |
|---|---|
| all five | the lockfile |
| npm, yarn, bun | from `package.json`: name, version, workspaces, dependencies, and overrides. Never scripts |
| npm, pnpm, bun | the registry, if it is a plain URL |
| yarn | the registry, catalog versions, the ignored advisories, and a pinned yarn 2 or later |
| pnpm, cargo | the ignored advisories |

uv, composer, bundler and osv-scanner run in the repo. Composer runs with `--no-plugins --no-scripts`. Before `--fix` writes, `git status` runs with the repo's hooks, filters, and fetch commands switched off.

**Your credentials.** An audit does not get your environment, only a short list of harmless variables such as `PATH`, `HOME`, and certificate paths.

- **npm, pnpm, bun:** your own `~/.npmrc` works as usual, including variables it refers to such as `${NPM_TOKEN}`. It is withheld when the repo's registry is plain `http://`. Tokens in a committed `.npmrc` are not used, so put the token in `~/.npmrc`.
- **yarn:** set `YARN_NPM_AUTH_TOKEN`. It is passed on when the repo names no registry, or when you name one with `YARN_NPM_REGISTRY_SERVER`, which beats the repo's. `~/.yarnrc.yml` is not read.

When a registry turns down an audit that lacks a credential, or the repo's registry is not a plain URL, the run exits `2` rather than reporting a clean project.

**Yarn 1 cannot audit a Berry project.** If `yarn` on your `PATH` is 1.x and the project relied on a committed `yarnPath`, use Corepack or install yarn 2 or later. The run exits `2` until then.

**Limits.** A repo chooses its own registry, exceptions, and `.pkguard.toml`, so a hostile repo can make its own result look clean. It cannot change anyone else's: cached results belong to one project and what its audit saw, and a nested repo cannot take itself out of a scan. Use `--no-audit` to run no package manager at all.

## Install

```bash
brew install jackmcpickle/pkguard/pkguard
```

Or build from source (requires a Rust toolchain):

```bash
cargo install --path crates/pkguard
```

### Audit tools

Settings checks only read files. The live advisory audit shells out to one tool per manager, and that tool must be on `PATH`. Without it the manager gets a `pm.missing-binary` note and is reported as not audited, which does not fail the run. The exception is cargo: with `cargo` present but `cargo-audit` missing, the run is incomplete and exits `2`.

| Manager | Binary on `PATH` | Audit command | Install |
|---|---|---|---|
| npm | `npm` | `npm audit --json` | ships with npm |
| pnpm | `pnpm` | `pnpm audit --json` | ships with pnpm |
| yarn Berry | `yarn` | `yarn npm audit --json` | ships with yarn 2+ |
| bun | `bun` | `bun audit --json` | ships with bun |
| uv | `uv` | `uv audit --output-format json --frozen` | ships with uv |
| cargo | `cargo` | `cargo-audit audit --json` | `cargo install cargo-audit --locked` |
| composer | `composer` | `composer audit --format json --locked --no-plugins --no-scripts` | ships with Composer 2.4+ |
| bundler | `bundle-audit` | `bundle-audit check --format json` | `gem install bundler-audit` |
| maven | `osv-scanner` | `osv-scanner scan source --format json -L pom.xml` | `brew install osv-scanner` |
| gradle | `osv-scanner` | `osv-scanner scan source --format json --recursive .` | `brew install osv-scanner` |
| swiftpm | `osv-scanner` | `osv-scanner scan source --format json --lockfile <Package.resolved>` | `brew install osv-scanner` (2.4+) |
| cocoapods | none | no audit: OSV has no CocoaPods data | |

osv-scanner sends package names and versions to [osv.dev](https://osv.dev), and for Maven also resolves transitive dependencies through deps.dev, so these three audits need network access.

## Usage

```bash
pkguard init                       # write the user config (refuses to overwrite)
pkguard init --local               # write .pkguard.toml in the current directory
pkguard init --force               # overwrite an existing file
pkguard scan [path]                # read-only audit, defaults to the current directory
pkguard audit [path]               # alias for scan
pkguard scan . --preset strict     # relaxed | standard | strict
pkguard scan . --format json       # one JSON document (schemaVersion 2)
pkguard scan . --jobs 4            # max concurrent audits (default: min(cpus*2, 16))
pkguard scan . --refresh           # ignore cached advisory results, re-fetch
pkguard scan . --no-cache          # disable the advisory cache entirely
pkguard scan . -q                  # suppress the progress spinner
pkguard scan . --no-audit          # skip live package-manager audits
pkguard scan . --fix               # write the safe settings
pkguard scan . --fix --dry-run     # show the writes, change nothing
pkguard scan . --fix --force       # write even if git is dirty
```

### Output

The default is tables: every project and its result, then advice, then the findings that block the run, then what `--fix` changed. On a terminal they wrap to its width (`COLUMNS` overrides it). Piped, each finding stays on one line, so it can be searched with `grep`.

`--format json` prints the same facts as one document, compact when piped. `summary` has the counts. Each finding has `blocking`, which says whether it fails the run under the project's preset, and `changes`, which lists what `--fix` would set. `applied.dryRun` says whether a fix run wrote anything.

`--force` and `--dry-run` require `--fix`. `--fix` does not change exit-code rules: leftover findings still exit `1`.

Exit code `0` means every project passed. `1` means a policy failure, either settings drift or an advisory at or above the preset's gate. `2` means the run was incomplete: an audit failed, a config file could not be used, or no projects were found.

Advisory results are cached per project in the platform cache dir, keyed on its path and everything from the repo the audit saw (override with `PKGUARD_CACHE_DIR`).

## What `--fix` writes

`--fix` edits settings files only. One write per manager:

| Manager | File |
|---|---|
| npm | `.npmrc` |
| pnpm | `pnpm-workspace.yaml` |
| yarn | `.yarnrc.yml` |
| bun | `bunfig.toml` |
| uv | `uv.toml` if that file exists, otherwise `[tool.uv]` in `pyproject.toml` |
| cargo | `.cargo/config.toml` |
| composer | `composer.json` |
| bundler | `.bundle/config` |
| maven | `.mvn/maven.config` |

Gradle findings are never fixable: build scripts are code, so `--fix` does not touch them.

SwiftPM and CocoaPods have nothing to write: `Package.swift` and `Podfile` are code, so their findings are never fixable.

It will not generate a lockfile, bump package versions, run a package manager, write outside the project root, or write to a dirty git tree without `--force`.

## Configuration

Config is TOML, layered field by field. Later layers win, and flags win over files:

1. user config: `config.toml` in the platform config dir (`~/.config/pkguard/` on Linux, `~/Library/Application Support/dev.pkguard.pkguard/` on macOS). `pkguard init` writes this; `PKGUARD_CONFIG_DIR` overrides the directory.
2. `.pkguard.toml` at the scan root (`pkguard init --local`)
3. `.pkguard.toml` in an individual repo

```toml
preset = "standard"          # relaxed | standard | strict
managers = ["npm", "cargo"]  # limit which managers are audited
jobs = 8
audit = true                 # set false to skip live package-manager audits
exclude = ["tests/fixtures/"]  # projects to leave out, as .gitignore patterns

[policy]                     # overrides the preset's defaults
ignore_scripts = true
min_release_age_days = 3
require_lockfile = true
require_pm_pin = true
audit_level = "high"         # advisory gate: info | low | moderate | high | critical
registry = "https://npm.corp.example/"

[agentic]
enabled = true               # report agentic-hygiene findings (default: true)
apply = false                # let a future fix command write them (default: false)

[manager.npm]                # per-manager override, beats [policy]
audit_level = "critical"
```

Unknown keys are rejected, so typos fail loudly instead of being ignored. A mistake in the user or scan-root config stops the scan with exit `2`. A mistake in one repo's config is a `config.invalid` finding there: that repo is still checked, `--fix` leaves it alone, and the run exits `2`.

`managers` limits the scan to the ones it names; a project with none of them is left out, and a name pkguard does not know is a config error. `--jobs` beats `jobs`.

`managers`, `exclude` and `jobs` are read from the user and scan-root config only. A nested repo cannot take itself out of a scan.

Set `registry` when installs should go through a company proxy; a committed pin that does not match emits `registry.mismatch`. Leave it unset and any pinned registry still passes.

When `--fix` repairs `registry.unpinned` it picks a URL in this order: the configured `registry`, then any registry this project already pins under another manager (so an internal mirror in `.npmrc` is what gets written into `bunfig.toml`, not the public registry), then `https://registry.npmjs.org` for the node managers. `registry.mismatch` is still only raised against an explicitly configured `registry`, so the public fallback never causes a false mismatch.

### Presets

| | relaxed | standard (default) | strict |
|---|---|---|---|
| advisory gate | critical | high | moderate |
| install scripts restricted | no | yes | yes |
| release-age gate | off | 1 day | 14 days |
| lockfile required | yes | yes | yes |
| packageManager pin required | no | yes | yes |

### Which managers each policy field applies to

A field only affects managers that have the setting it gates. For the rest it is ignored, with no finding.

| Field | Applies to |
|---|---|
| `min_release_age_days` | npm, pnpm, yarn, bun, uv, cargo, composer, bundler |
| `ignore_scripts` | npm, pnpm, yarn, bun, composer |
| `require_pm_pin` | npm, pnpm, yarn, bun (`packageManager`); maven, gradle (the wrapper) |
| `require_lockfile` | every manager except maven, which has no lockfile |
| `registry` | npm, pnpm, yarn, bun, uv, maven (the catch-all `settings.xml` mirror). Gradle, SwiftPM and CocoaPods have their own repository checks, but they never compare against `registry` |
| `audit_level` | every manager with an audit tool (see [Audit tools](#audit-tools)); not cocoapods |

## What it checks

Checks are organized by **check family**, not by manager: one deep module per question (install scripts, release-age gate, lockfile, registry pin, audit gate, source restrictions, manager pin, integrity, versions, provenance), with per-manager variation passed in as data.

For npm today that means, read from `.npmrc` and `package.json`:

| Family | Settings |
|---|---|
| install scripts | `ignore-scripts`, or `allowScripts` + `strict-allow-scripts`; `dangerously-allow-all-scripts` must not be `true` |
| source restrictions | `allow-git` / `allow-remote` / `allow-file` / `allow-directory` must not be `all`; before npm 12, `allow-git` and `allow-remote` must be set, because the default allows both (moderate) |
| release-age gate | `min-release-age` (days); `min-release-age-exclude` must not be `*` |
| TLS | `strict-ssl` must not be false |
| audit gate | `audit-level` must meet the preset's gate |
| lockfile | `package-lock.json` must be present |
| registry pin | `registry` in `.npmrc` |
| manager pin | `packageManager` in `package.json` must start with `npm@` |

For pnpm, the same families are read from `pnpm-workspace.yaml` (not `.npmrc`):

| Family | Settings |
|---|---|
| install scripts | `dangerouslyAllowAllBuilds` must not be true; prefer an explicit `allowBuilds` map; `strictDepBuilds` must not be false |
| source restrictions | `blockExoticSubdeps` must not be false |
| release-age gate | `minimumReleaseAge` in minutes (pnpm 11 defaults to 1440); `minimumReleaseAgeStrict` must not be false; under strict, `minimumReleaseAgeIgnoreMissingTime` must be false |
| audit gate | `audit.level` (or `auditLevel`) must meet the preset's gate |
| lockfile | `pnpm-lock.yaml` must be present; `trustLockfile` must not be true; `verifyDepsBeforeRun` must be `error` |
| provenance | `trustPolicy` must be `no-downgrade`; `trustPolicyIgnoreAfter`, if set, at least 90 days (unset checks every version); `trustPolicyExclude` must not be `*` |
| TLS | `strictSsl` must not be false |
| registry pin | `registry` or `registries.default` |
| manager pin | `packageManager` in `package.json` must start with `pnpm@` |

For yarn Berry, the same families are read from `.yarnrc.yml`:

| Family | Settings |
|---|---|
| install scripts | `enableScripts` must be false (Yarn ≥4.14 defaults off) |
| source restrictions | `approvedGitRepositories` must be an empty allowlist (Yarn ≥4.14) |
| integrity | `checksumBehavior` must be `throw` if set; `enableStrictSsl` / `enableHardenedMode` must not be false; `enforceUnsafeHttp` must not be true; `unsafeHttpWhitelist` must not be `*` |
| release-age gate | `npmMinimalAgeGate` (Yarn ≥4.15 defaults to 1 day; before that the default is none); `npmPreapprovedPackages` must not be `*` |
| audit gate | `audit` / `npmAudit` / `enableNpmAudit` must not be false; yarn knows none of them, so `--fix` removes them |
| lockfile | `yarn.lock` must be present |
| registry pin | `npmRegistryServer` |
| manager pin | `packageManager` must be `yarn@` major ≥ 2 |

For bun, from `bunfig.toml`:

| Family | Settings |
|---|---|
| install scripts | bun runs scripts only for a built-in trusted list; set `trustedDependencies` in `package.json` or `install.ignoreScripts` to replace it; `install.auto` must not install on the fly |
| release-age gate | `install.minimumReleaseAge` in seconds |
| lockfile | `bun.lock` or `bun.lockb` |
| registry pin | `install.registry` or `install.registry.url` |
| packageManager pin | `packageManager` in `package.json` must start with `bun@` |

For uv, from `[tool.uv]` / `uv.toml`:

| Family | Settings |
|---|---|
| release-age gate | `exclude-newer` must meet the preset: a duration with a unit (`"7 days"`, `P7D`) or a date; uv rejects a bare number; `exclude-newer-package` must not be `*` |
| extra indexes | `index-strategy` must not be `unsafe-*`; under strict, set it to `first-index` when there is more than one index |
| TLS | `allow-insecure-host` must only name this machine |
| malware | `audit.malware-check` must be true on uv ≥ 0.11.31 |
| lockfile | `uv.lock` must be present |

Poetry, pip, and Pipenv emit a single high `python.not-uv` finding. A leftover `poetry.lock` beside uv is `lockfile.leftover`.

For cargo, from `.cargo/config.toml`:

| Family | Settings |
|---|---|
| lockfile | `Cargo.lock` must be present |
| release-age gate | `registry.global-min-publish-age` (`"1 day"`; cargo 1.100 or later, older versions ignore it), or `registries.crates-io.min-publish-age` where set; `resolver.incompatible-publish-age` must not be `allow` |

For composer, from `composer.json`:

| Family | Settings |
|---|---|
| lockfile | `composer.lock` must be present |
| install scripts | `config.allow-plugins` must not be `true` |
| TLS / registry | `secure-http` on, `disable-tls` off; repository URLs must be https |
| release-age gate | `config.policy.cooldown.period`, with `block` not false (Composer 2.11 or later; older versions ignore it without saying so) |
| audit policy | advisories must not be `ignore`; `policy.advisories.block` and `policy.malware.block` default on |
| source | `source-fallback` must not be true |

For bundler, from `.bundle/config`:

| Family | Settings |
|---|---|
| lockfile | `Gemfile.lock` must be present |
| release-age gate | `BUNDLE_COOLDOWN` in days, or `cooldown:` on every `source` in the Gemfile (Bundler 4.0.13 or later) |

For maven, from the reactor's `pom.xml` files, `.mvn/maven.config`, `.mvn/wrapper/maven-wrapper.properties`, and a `settings.xml` in the project (the one `.mvn/maven.config` names with `-s`, else `settings.xml` or `.mvn/settings.xml`). `~/.m2/settings.xml` is never read, and nothing in `<servers>` is read. Maven has no lockfile, so there is no `lockfile.missing` and the manifest's versions are checked instead:

| Family | Settings |
|---|---|
| integrity | `--strict-checksums` in `.mvn/maven.config` (Maven's default only warns); `--lax-checksums` or a repository `checksumPolicy` other than `fail` is high |
| registry pin | every repository, plugin repository, and mirror URL must be https; a project `settings.xml` mirror of `*` or `external:*` pins the registry |
| manager pin | the wrapper's `distributionUrl` pins the Maven version (`pm.unpinned`); each wrapper URL needs its `distributionSha256Sum` / `wrapperSha256Sum` (`pm.wrapper-unverified`, info, high under strict) and https (`pm.wrapper-insecure`, high) |
| versions | ranges, `LATEST`, and `RELEASE` are `version.range`; `-SNAPSHOT` dependencies of a release are `version.snapshot`; plugins without a version are `version.plugin-unpinned` (skipped when the POM has an external `<parent>`, which pkguard cannot see) |

For Gradle, from the settings and build scripts (Groovy or Kotlin DSL), `gradle/libs.versions.toml`, and the wrapper:

| Family | Settings |
|---|---|
| lockfile | `gradle.lockfile` or `gradle/verification-metadata.xml` must be present (`lockfile.missing`) |
| versions | `1.+`, `latest.release`, and ranges are `version.range` (moderate, info once locked); `-SNAPSHOT` dependencies are `version.snapshot` (moderate: locking does not pin a snapshot) |
| integrity | `gradle/verification-metadata.xml` present (`integrity.verification-missing`), `verify-metadata` not false and `verify-signatures` true (`integrity.verification-relaxed`) |
| manager pin | `gradle-wrapper.properties` present (`pm.unpinned`), with `distributionSha256Sum` (`pm.wrapper-unverified`) and an https `distributionUrl` (`pm.wrapper-insecure`) |
| registry | `repositoriesMode` set to `FAIL_ON_PROJECT_REPOS` and repositories over https with no `allowInsecureProtocol` (`registry.unpinned`); no `jcenter()` (`registry.deprecated`) |
| source | no `mavenLocal()` |

A Gradle build with neither lockfile nor verification metadata is not audited, because osv-scanner has nothing to read; `lockfile.missing` reports the gap.

For SwiftPM, from `Package.swift` and `Package.resolved`. An Xcode app with no `Package.swift` is found by its `*.xcodeproj`: the packages it adds are read from `project.pbxproj`, and its lockfile is `*.xcworkspace/xcshareddata/swiftpm/Package.resolved` or `*.xcodeproj/project.xcworkspace/xcshareddata/swiftpm/Package.resolved`, the workspace's first. `.build`, `.swiftpm`, `DerivedData`, `Pods`, and `Carthage` are never walked.

| Family | Settings |
|---|---|
| lockfile | `Package.resolved` must be present when any remote package is declared (`lockfile.missing`) |
| source | no dependency may follow a `branch:` (`source.branch-ref`, moderate, high under strict) |
| source | every resolved pin should carry a version (`source.unversioned`, info, moderate under strict): advisory databases cannot match a bare revision |
| integrity | no committed command may pass `--resolver-fingerprint-checking warn` or `--resolver-signing-entity-checking warn` (`integrity.fingerprint-relaxed`, high); looks in `.github/workflows`, `ci_scripts`, `scripts`, `Makefile`, and `fastlane/Fastfile` |
| TLS / registry | package URLs must not be `http://` or `git://` (`registry.unpinned`, high) |

For CocoaPods, from `Podfile` and `Podfile.lock`:

| Family | Settings |
|---|---|
| lockfile | `Podfile.lock` must be present; every `pod` in the Podfile must appear under its `DEPENDENCIES` (`lockfile.out-of-sync`, moderate) |
| source | a `:git` pod must pin `:tag` or `:commit` (`source.branch-ref`) |
| registry | pods from trunk get a note that it has been read-only since December 2026 (`registry.deprecated`, info) |
| registry | the Podfile must name its spec repos with `source` lines (`registry.unpinned`, info, high under strict); sources, `:git` and `:podspec` URLs must not be `http://` or `git://` (`registry.unpinned`, high) |

Both manifests are read as text, not run, so a dependency built in Swift or Ruby logic is not seen.

Lists of ignored advisories (pnpm `audit.ignore` and `auditConfig`, yarn `npmAuditIgnoreAdvisories` and `npmAuditExcludePackages`, uv `audit.ignore`, composer `policy.advisories`) are shown as `audit.exceptions` (info). A `*` there is `audit.disabled`, high.

Relying on a safe default instead of pinning it is reported as `info` (`moderate` under strict) rather than a failure. Finding codes are stable across releases: new codes get added, but a released code is never renamed or removed, so anything keying off codes keeps working.

## Advisory audits

When the manager's audit tool is present (see [Audit tools](#audit-tools)), pkguard runs it and reports advisories at or above the preset's gate. Results are cached per project for 24 hours; pass `--refresh` or `--no-cache` to bypass. Maven has no lockfile, and a Gradle audit reads the whole build, so neither is cached.

**uv counts differ from `uv audit`.** uv queries several advisory databases and does not merge them, so one vulnerability is listed twice — as its GHSA record, and as the PYSEC record naming that GHSA an alias. pkguard collapses the pair, so its count is the number of vulnerabilities where uv's is the number of database rows. uv also publishes no severity, so every uv advisory reports as `info` and none of them meet a preset gate on severity alone.

**cargo warnings are reported too.** `cargo audit` lists yanked, unsound, and unmaintained crates without failing. pkguard shows yanked (`advisory.yanked`) and unsound as moderate and the rest as info, so they fail only the strict gate or none.

**Maven and Gradle advisories come from osv-scanner.** Neither has an audit of its own. osv-scanner groups a GHSA and its CVE twin, and pkguard reports the group once under its GHSA id. For Gradle it reads `gradle.lockfile` and `gradle/verification-metadata.xml`, not the build scripts.

**SwiftPM audits need osv-scanner 2.4 or later**, the first release to read `Package.resolved` by default. osv-scanner lists the GHSA and CVE records for one vulnerability separately and groups them; pkguard reports one finding per group, coded by its GHSA. A package with no `Package.resolved` is not scanned. CocoaPods has no advisory audit: osv-scanner can read `Podfile.lock`, but OSV has no CocoaPods ecosystem to match pods against, so it would only ever report clean.

## Development

Requires a stable Rust toolchain.

```bash
cargo test --workspace  # run the test suite
cargo clippy --workspace --all-targets --all-features --locked  # lint (same as CI)
cargo fmt               # format
cargo run -p pkguard -- scan .
node --test scripts/*.test.mjs scripts/*.test.cjs  # release scripts + README/llms drift checks
pnpm --dir site install --frozen-lockfile && pnpm --dir site run check && pnpm --dir site run build  # docs site
```

The workspace is two crates: `pkguard-core` (discovery, config, checks, advisory pipeline) and `pkguard` (the CLI: clap, rendering, progress).

The docs site (`site/`, Astro) builds from a checked-in catalog dumped from the binary (`pkguard dump-catalog`); CI fails if it goes stale.

## Releasing

Pushes to `main` that change the crates (or **Publish** → *Run workflow*) run `.github/workflows/publish.yml`. That job bumps `[workspace.package]` from conventional commits, writes `CHANGELOG.md`, tags, and pushes. Commits whose message contains `[skip publish]` or `[skip ci]` are skipped; the release commit itself is `chore(release): vX.Y.Z [skip publish]`.

Publish then calls `.github/workflows/release.yml`: tests, a GitHub release whose notes come from the matching `CHANGELOG.md` section (or generated notes if that section is empty), and per-platform binaries. A `v*` tag that is not from that auto-release commit, or **Release** → *Run workflow*, does the same.

The release tool is locked in `scripts/release`, because that job can push to `main`. A ruleset blocks force-pushes to `main` and deleting it. Requiring pull requests as well would need a `DEPLOY_KEY` secret with a bypass, so that the release commit can still land; without that secret the job pushes with `GITHUB_TOKEN`. There is no npm publish. crates.io publishing uses [Trusted Publishing](https://crates.io/docs/trusted-publishing): both crates trust `publish.yml` and `release.yml` in this repo, and the job exchanges its GitHub OIDC token for a short-lived publish token, so there is no registry secret to rotate. After binaries upload, release rewrites [jackmcpickle/homebrew-pkguard](https://github.com/jackmcpickle/homebrew-pkguard) and pushes with `HOMEBREW_TAP_DEPLOY_KEY`.

## License

MIT
