# Package manager security settings: December 2026 refresh

Follow-up to [`research-2026-08-package-manager-settings.md`](./research-2026-08-package-manager-settings.md),
checked on 2026-12-30. "Tested" means run against the real tool: yarn 4.19.0,
uv 0.14.0, cargo 1.100.1. Everything else comes from the linked docs, which is not
always enough: see "Not added".

## Fixed alongside this note

| Manager | Problem | Now |
|---|---|---|
| cargo | pkguard checked and wrote `install.minimum-release-age`, which cargo ignores. Tested with a 520-week gate: cargo still locked a 21-day-old release. | Checks `registry.global-min-publish-age` (cargo 1.100), the crates.io override, and `resolver.incompatible-publish-age`. `--fix` removes the old key. |
| uv | `--fix` wrote `exclude-newer = 1`. Tested: uv fails to parse the project. The check also passed that value. | Writes `"1 day"`. Bare numbers fail the check. ISO durations (`P7D`) pass. |

Cargo accepts only `"N days"`-style strings: `"1d"` and integers are errors.

Also fixed, each from a wrong assumption in the August note or the port:

- **pnpm `trustPolicyIgnoreAfter`**: unset is the strictest value, and `--fix`
  used to weaken it. Only a value that is too low is a finding now.
- **bun `trustedDependencies`**: read from `package.json`, where bun reads it.
  Having no list is reliance on a default, not high.
- **yarn audit keys**: tested, yarn refuses to run with any of `audit`,
  `npmAudit`, or `enableNpmAudit`. `--fix` removes them instead of writing one.
- **yarn age default**: read out of the published bundles. The setting arrived
  in 4.10 defaulting to 0, and 4.15 made it one day. pkguard had assumed one
  week from 4.12, so 4.12 to 4.14 passed with no gate at all.
- **uv `index-strategy`**: `unsafe-*` is high under every preset.
- **cargo audit warnings**: yanked, unsound, and unmaintained are reported.
  That showed RUSTSEC-2024-0449 here, fixed by moving to `serde_norway`.

- **composer advisories**: composer's report was sent to the npm parser, which
  read each package as one unknown advisory. Tested on twig 2.0.0: 1 finding
  before, 26 after.

## Added

- composer: `config.policy.cooldown` (stable in 2.11)
- TLS switched off, under every preset: npm, pnpm, yarn, uv
- `*` in an exclusion list: npm `min-release-age-exclude`, pnpm
  `trustPolicyExclude`, composer cooldown `ignore`
- npm before 12: `allow-git` and `allow-remote` unset (moderate)
- audit ignore lists as `audit.exceptions`
- bundler: per-source `cooldown:` in the Gemfile
- swiftpm: resolver checks set to `warn` in committed commands
- cocoapods: a note that trunk is read-only
- `exclude` in `.pkguard.toml`

## Not added

- **yarn `npmTrustPolicy` and `approvedSources`.** The yarn docs describe both,
  but no release up to 4.19.0 has them. Tested: 4.19.0 rejects each as unknown.
  Writing either would stop yarn from running. Revisit when a release ships them.
- **Maven and Gradle age gates.** Neither has the setting. The trackers below
  say Maven declined it and Gradle has it in the backlog.
- **A longer standard gate.** Considered 3 days, kept at 1.

## Sources

- [cargo configuration](https://doc.rust-lang.org/cargo/reference/config.html)
- [uv settings](https://docs.astral.sh/uv/reference/settings/)
- [npm 12 config](https://docs.npmjs.com/cli/v12/using-npm/config)
- [pnpm dependency resolution](https://pnpm.io/settings/dependency-resolution)
- [yarn settings](https://yarnpkg.com/configuration/yarnrc)
- [bunfig](https://bun.com/docs/runtime/bunfig) and [bun lifecycle scripts](https://bun.com/docs/pm/lifecycle)
- [composer config](https://github.com/composer/composer/blob/main/doc/06-config.md) and its [changelog](https://github.com/composer/composer/blob/main/CHANGELOG.md)
- [bundle config](https://guides.rubygems.org/command-reference/bundle-config/)
- [SwiftPM registry usage](https://github.com/swiftlang/swift-package-manager/blob/main/Documentation/PackageRegistry/PackageRegistryUsage.md)
- [CocoaPods Specs repo read-only plan](https://blog.cocoapods.org/CocoaPods-Specs-Repo/)
- [cooldowns.dev](https://cooldowns.dev/), and third-party trackers for [Gradle](https://github.com/dehrenschwender/set-minimum-package-release-age/issues/13) and [Maven](https://github.com/dehrenschwender/set-minimum-package-release-age/issues/12)
