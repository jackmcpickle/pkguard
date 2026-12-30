use crate::fix::ConfigFormat;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

/// The single registry of package-manager knowledge.
///
/// Every capability is an exhaustive `match`, so adding a manager without
/// wiring a consumer is a compile error (the TS version kept three hand-synced
/// registries).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Manager {
    Npm,
    Pnpm,
    Yarn,
    Bun,
    Uv,
    Cargo,
    Composer,
    Poetry,
    Pip,
    Pipenv,
    Bundler,
    Maven,
    Gradle,
    SwiftPm,
    Cocoapods,
}

/// Parsed `package.json#packageManager` pin, e.g. `pnpm@9.0.0`. This is the
/// single parser of that field — discovery, settings, and doctor all use it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackageManagerPin {
    pub name: String,
    pub major: i64,
    pub minor: i64,
    pub patch: i64,
}

fn int_prefix(part: &str) -> Option<i64> {
    let digits: String = part.chars().take_while(char::is_ascii_digit).collect();
    if digits.is_empty() {
        None
    } else {
        digits.parse().ok()
    }
}

/// A file name nobody can create ahead of time, for "read no config".
pub(crate) fn unguessable_name() -> String {
    use std::hash::{BuildHasher, Hasher};
    let nonce = std::collections::hash_map::RandomState::new()
        .build_hasher()
        .finish();
    format!(".pkguard-no-config-{nonce:016x}")
}

impl PackageManagerPin {
    pub fn parse(field: &str) -> Option<Self> {
        let at = field.find('@')?;
        if at == 0 {
            return None;
        }
        let mut parts = field[at + 1..].split('.');
        let major = int_prefix(parts.next()?)?;
        Some(Self {
            name: field[..at].to_string(),
            major,
            minor: parts.next().and_then(int_prefix).unwrap_or(0),
            patch: parts.next().and_then(int_prefix).unwrap_or(0),
        })
    }

    /// True when this pin is at least `major.minor`.
    #[must_use]
    pub const fn at_least(&self, major: i64, minor: i64) -> bool {
        self.major > major || (self.major == major && self.minor >= minor)
    }

    /// Unpinned (or a pin for a different manager) is treated as a current
    /// release — `pm.unpinned` already covers the missing pin itself.
    #[must_use]
    pub fn at_least_or_unknown(pin: Option<&Self>, major: i64, minor: i64) -> bool {
        pin.is_none_or(|p| p.at_least(major, minor))
    }

    #[must_use]
    pub const fn at_least_patch(&self, major: i64, minor: i64, patch: i64) -> bool {
        if self.major != major {
            return self.major > major;
        }
        if self.minor != minor {
            return self.minor > minor;
        }
        self.patch >= patch
    }

    #[must_use]
    pub fn at_least_patch_or_unknown(
        pin: Option<&Self>,
        major: i64,
        minor: i64,
        patch: i64,
    ) -> bool {
        pin.is_none_or(|p| p.at_least_patch(major, minor, patch))
    }

    pub fn from_manifest(dir: &std::path::Path) -> Option<Self> {
        let raw = std::fs::read_to_string(dir.join("package.json")).ok()?;
        let parsed: serde_json::Value = serde_json::from_str(&raw).ok()?;
        parsed
            .get("packageManager")
            .and_then(|v| v.as_str())
            .and_then(Self::parse)
    }

    #[must_use]
    pub fn manager(&self) -> Option<Manager> {
        Manager::from_name(&self.name)
    }
}

impl Manager {
    pub const ALL: [Self; 15] = [
        Self::Npm,
        Self::Pnpm,
        Self::Yarn,
        Self::Bun,
        Self::Uv,
        Self::Cargo,
        Self::Composer,
        Self::Poetry,
        Self::Pip,
        Self::Pipenv,
        Self::Bundler,
        Self::Maven,
        Self::Gradle,
        Self::SwiftPm,
        Self::Cocoapods,
    ];

    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Npm => "npm",
            Self::Pnpm => "pnpm",
            Self::Yarn => "yarn",
            Self::Bun => "bun",
            Self::Uv => "uv",
            Self::Cargo => "cargo",
            Self::Composer => "composer",
            Self::Poetry => "poetry",
            Self::Pip => "pip",
            Self::Pipenv => "pipenv",
            Self::Bundler => "bundler",
            Self::Maven => "maven",
            Self::Gradle => "gradle",
            Self::SwiftPm => "swiftpm",
            Self::Cocoapods => "cocoapods",
        }
    }

    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|m| m.name() == name)
    }

    /// poetry / pip / pipenv only ever produce a `python.not-uv` finding.
    #[must_use]
    pub const fn is_legacy_python(self) -> bool {
        matches!(self, Self::Poetry | Self::Pip | Self::Pipenv)
    }

    /// Binary checked at preflight; for bundler and the osv-scanner managers
    /// (maven, gradle, swiftpm) this is the audit tool itself. `None` means
    /// there is no live audit to run.
    #[must_use]
    pub const fn binary(self) -> Option<&'static str> {
        match self {
            Self::Npm => Some("npm"),
            Self::Pnpm => Some("pnpm"),
            Self::Yarn => Some("yarn"),
            Self::Bun => Some("bun"),
            Self::Uv => Some("uv"),
            Self::Cargo => Some("cargo"),
            Self::Composer => Some("composer"),
            Self::Bundler => Some("bundle-audit"),
            // No audit of their own; osv-scanner reads their manifests and
            // lockfiles.
            Self::Maven | Self::Gradle | Self::SwiftPm => Some("osv-scanner"),
            // osv-scanner reads Podfile.lock, but OSV has no CocoaPods
            // ecosystem to match it against, so every pod would come back
            // clean. No audit beats a false clean bill of health.
            Self::Poetry | Self::Pip | Self::Pipenv | Self::Cocoapods => None,
        }
    }

    #[must_use]
    pub fn audit_argv(self) -> Option<Vec<&'static str>> {
        match self {
            Self::Npm => Some(vec!["npm", "audit", "--json"]),
            // The repo's `pnpm-workspace.yaml` beats the environment on pnpm
            // 10, but nothing beats the command line. `--ignore-pnpmfile` as a
            // flag of its own is rejected by `pnpm audit` there.
            Self::Pnpm => Some(vec![
                "pnpm",
                "--config.ignore-pnpmfile=true",
                "--config.manage-package-manager-versions=false",
                "--config.pm-on-fail=ignore",
                "audit",
                "--json",
            ]),
            Self::Yarn => Some(vec!["yarn", "npm", "audit", "--json"]),
            Self::Bun => Some(vec!["bun", "audit", "--json"]),
            Self::Uv => Some(vec!["uv", "audit", "--output-format", "json", "--frozen"]),
            // Not `cargo audit`: a repo's `.cargo/config.toml` can alias
            // `audit` to `run`, and its `rust-toolchain.toml` can point the
            // rustup `cargo` proxy at a toolchain inside the repo.
            Self::Cargo => Some(vec!["cargo-audit", "audit", "--json"]),
            Self::Bundler => Some(vec!["bundle-audit", "check", "--format", "json"]),
            // Plugins are code from the repo's own `vendor/` directory.
            Self::Composer => Some(vec![
                "composer",
                "audit",
                "--format",
                "json",
                "--locked",
                "--no-plugins",
                "--no-scripts",
            ]),
            // Maven has no audit command. osv-scanner v2 reads `pom.xml`
            // directly and resolves the transitive graph itself; `-L` scans
            // exactly that manifest, where `-r .` would also pick up every
            // other ecosystem's lockfile and nested project under the root.
            Self::Maven => Some(vec![
                "osv-scanner",
                "scan",
                "source",
                "--format",
                "json",
                "-L",
                "pom.xml",
            ]),
            // Recursive because a multi-project build keeps one gradle.lockfile
            // per subproject and verification metadata under `gradle/`. The
            // parser keeps only Gradle sources, so other ecosystems' lockfiles
            // in the tree are not reported twice.
            Self::Gradle => Some(vec![
                "osv-scanner",
                "scan",
                "source",
                "--format",
                "json",
                "--recursive",
                ".",
            ]),
            // The lockfile path is appended at run time; see
            // `audit_appends_lockfile`.
            Self::SwiftPm => Some(vec![
                "osv-scanner",
                "scan",
                "source",
                "--format",
                "json",
                "--lockfile",
            ]),
            Self::Poetry | Self::Pip | Self::Pipenv | Self::Cocoapods => None,
        }
    }

    /// Environment that stops this manager running code the scanned repo
    /// supplies. A scan has to be safe on a repo nobody has reviewed yet.
    ///
    /// - pnpm loads `.pnpmfile.cjs` for every command, and downloads and runs
    ///   whichever pnpm `packageManager` names from the registry the repo's
    ///   `.npmrc` names. `audit_argv` turns both off for the audit; these cover
    ///   the version probe.
    /// - yarn runs `yarnPath` and `plugins` from `.yarnrc.yml`. Pointing it at
    ///   a config name that does not exist is the one switch that covers both.
    ///   The name is random so that a repo cannot supply that file.
    /// - yarn and pnpm are often Corepack shims, and Corepack reads
    ///   `.corepack.env` from the repo, which can let `packageManager` name a
    ///   script to download and run.
    #[must_use]
    pub fn isolation_env(self) -> Vec<(String, String)> {
        let fixed = |pairs: &[(&str, &str)]| {
            pairs
                .iter()
                .map(|(key, value)| ((*key).to_string(), (*value).to_string()))
                .collect()
        };
        match self {
            Self::Pnpm => fixed(&[
                ("pnpm_config_ignore_pnpmfile", "true"),
                ("npm_config_ignore_pnpmfile", "true"),
                ("pnpm_config_pm_on_fail", "ignore"),
                ("npm_config_manage_package_manager_versions", "false"),
                ("COREPACK_ENV_FILE", "0"),
            ]),
            Self::Yarn => vec![
                ("YARN_RC_FILENAME".to_string(), unguessable_name()),
                ("COREPACK_ENV_FILE".to_string(), "0".to_string()),
            ],
            _ => Vec::new(),
        }
    }

    /// Files besides the lockfile that change what the audit reports: which
    /// registry it asks and which advisories it leaves out. They are part of
    /// the advisory cache key, along with `config_names`.
    #[must_use]
    pub const fn audit_input_names(self) -> &'static [&'static str] {
        match self {
            Self::Npm | Self::Pnpm | Self::Bun => &[".npmrc", "package.json"],
            Self::Yarn => &["package.json"],
            Self::Cargo => &[".cargo/audit.toml"],
            Self::Bundler => &[".bundler-audit.yml"],
            Self::Maven | Self::Gradle | Self::SwiftPm => &["osv-scanner.toml"],
            Self::Uv
            | Self::Composer
            | Self::Cocoapods
            | Self::Poetry
            | Self::Pip
            | Self::Pipenv => &[],
        }
    }

    /// False when one lockfile does not stand for everything the audit reads.
    /// The Gradle audit walks the whole build, where each subproject can have a
    /// lockfile and scanner config of its own.
    #[must_use]
    pub const fn audit_is_cacheable(self) -> bool {
        !matches!(self, Self::Gradle)
    }

    /// True when `audit_argv` ends in a flag that takes the detected lockfile
    /// path. osv-scanner audits a file, not a directory, and an Xcode
    /// project's `Package.resolved` sits several levels below the project
    /// root, so no static argv can name it.
    #[must_use]
    pub const fn audit_appends_lockfile(self) -> bool {
        matches!(self, Self::SwiftPm)
    }

    #[must_use]
    pub const fn lockfile_names(self) -> &'static [&'static str] {
        match self {
            Self::Npm => &["package-lock.json"],
            Self::Pnpm => &["pnpm-lock.yaml"],
            Self::Yarn => &["yarn.lock"],
            Self::Bun => &["bun.lock", "bun.lockb"],
            Self::Uv => &["uv.lock"],
            Self::Cargo => &["Cargo.lock"],
            Self::Composer => &["composer.lock"],
            Self::Bundler => &["Gemfile.lock"],
            // Maven resolves from pom.xml on every build; it has no lockfile
            // format, so the lockfile family does not apply to it.
            Self::Maven | Self::Poetry | Self::Pip | Self::Pipenv => &[],
            // Verification metadata lists every resolved component with its
            // checksum and fails the build on anything else, so it pins the
            // resolved set as firmly as a lockfile does.
            Self::Gradle => &["gradle.lockfile", "gradle/verification-metadata.xml"],
            Self::SwiftPm => &["Package.resolved"],
            Self::Cocoapods => &["Podfile.lock"],
        }
    }

    #[must_use]
    pub const fn config_names(self) -> &'static [&'static str] {
        match self {
            Self::Npm => &[".npmrc"],
            Self::Pnpm => &["pnpm-workspace.yaml"],
            Self::Yarn => &[".yarnrc.yml"],
            Self::Bun => &["bunfig.toml"],
            Self::Uv => &["uv.toml", "pyproject.toml"],
            Self::Cargo => &[".cargo/config.toml", ".cargo/config"],
            Self::Composer => &["composer.json"],
            Self::Bundler => &[".bundle/config"],
            Self::Maven => &[
                "pom.xml",
                ".mvn/maven.config",
                ".mvn/wrapper/maven-wrapper.properties",
                "settings.xml",
                ".mvn/settings.xml",
            ],
            Self::Gradle => &[
                "settings.gradle.kts",
                "settings.gradle",
                "build.gradle.kts",
                "build.gradle",
                "gradle.properties",
                "gradle/wrapper/gradle-wrapper.properties",
                "gradle/libs.versions.toml",
            ],
            // An Xcode project with no Package.swift declares its packages in
            // `*.xcodeproj/project.pbxproj`; discovery records that path.
            Self::SwiftPm => &["Package.swift"],
            Self::Cocoapods => &["Podfile"],
            Self::Poetry | Self::Pip | Self::Pipenv => &[],
        }
    }

    /// True when the live audit has nothing to read without a lockfile, so a
    /// project lacking one is left unaudited rather than reported incomplete.
    /// `lockfile.missing` already says what is wrong. osv-scanner exits 128
    /// ("no packages found") on a Gradle build with neither a lockfile nor
    /// verification metadata, which would otherwise turn every unlocked
    /// Gradle project into an exit-2 run; a Swift package with only local
    /// dependencies never gets a `Package.resolved` at all.
    ///
    /// `cargo-audit` without a `Cargo.lock` asks `cargo` to generate one, which
    /// writes to the repo and brings back the toolchain override that running
    /// `cargo-audit` directly avoids.
    ///
    /// Every manager that `audit_appends_lockfile` is one of these: there is
    /// no path to append without a lockfile. Maven is not: osv-scanner reads
    /// its `pom.xml` directly.
    #[must_use]
    pub const fn audit_requires_lockfile(self) -> bool {
        matches!(self, Self::Gradle | Self::SwiftPm | Self::Cargo)
    }

    /// True when the audit is osv-scanner, whose exit status 128 means "no
    /// packages found". The audit only runs once its input exists (see
    /// `audit_requires_lockfile`), so 128 then means a lockfile or manifest
    /// that declares no dependencies: a clean scan, not a failed one.
    #[must_use]
    pub const fn audit_is_osv_scanner(self) -> bool {
        matches!(self, Self::Maven | Self::Gradle | Self::SwiftPm)
    }

    /// True once this manager's settings checks and advisory parser are ported
    /// from the TS build. Must track the matches in
    /// `settings::audit_manager_settings` and `advisories::parse_output`;
    /// `dump-catalog` reads it so the docs site cannot claim support the
    /// binary does not have.
    /// The registry `--fix` pins when nothing else names one.
    ///
    /// Only the node managers get a default: they all share one well-known
    /// public registry, so pinning it is a safe no-op that turns off
    /// `registry.unpinned`. The others have no comparable single answer, so
    /// their registry stays unfixable until it is configured.
    #[must_use]
    pub const fn default_registry(self) -> Option<&'static str> {
        match self {
            Self::Npm | Self::Pnpm | Self::Yarn | Self::Bun => Some("https://registry.npmjs.org"),
            _ => None,
        }
    }

    #[must_use]
    pub const fn ported(self) -> bool {
        matches!(
            self,
            Self::Npm
                | Self::Pnpm
                | Self::Yarn
                | Self::Bun
                | Self::Uv
                | Self::Cargo
                | Self::Composer
                | Self::Bundler
                | Self::Maven
                | Self::Gradle
                | Self::SwiftPm
                | Self::Cocoapods
        )
    }

    /// The config format `--fix` writes for this manager. Exactly one format
    /// per manager, stated here and nowhere else, so no check module has to
    /// decide (or re-decide) that e.g. yarn is YAML.
    #[must_use]
    pub const fn config_format(self) -> Option<ConfigFormat> {
        match self {
            Self::Npm => Some(ConfigFormat::Npmrc),
            Self::Pnpm | Self::Yarn => Some(ConfigFormat::Yaml),
            Self::Bun | Self::Uv | Self::Cargo => Some(ConfigFormat::Toml),
            Self::Composer => Some(ConfigFormat::Json),
            Self::Bundler => Some(ConfigFormat::BundleConfig),
            // pom.xml is too structured to rewrite safely; `.mvn/maven.config`
            // is one CLI argument per line and is the only file `--fix` touches.
            Self::Maven => Some(ConfigFormat::MavenConfig),
            // Gradle build scripts, Package.swift and a Podfile are programs
            // (Groovy/Kotlin, Swift, Ruby); `--fix` does not rewrite code, so
            // every finding about them is advice.
            Self::Gradle
            | Self::SwiftPm
            | Self::Cocoapods
            | Self::Poetry
            | Self::Pip
            | Self::Pipenv => None,
        }
    }

    /// Where this manager's config sits when discovery found none.
    #[must_use]
    pub fn default_config_path(self, project_root: &Path) -> Option<PathBuf> {
        self.write_config_name().map(|name| project_root.join(name))
    }

    /// Where this manager's lockfile sits when discovery found none: the first
    /// accepted name.
    #[must_use]
    pub fn default_lockfile_path(self, project_root: &Path) -> Option<PathBuf> {
        self.lockfile_names()
            .first()
            .map(|name| project_root.join(name))
    }

    /// Names every lockfile this manager accepts, so the message cannot drift
    /// from `lockfile_names`.
    #[must_use]
    pub fn lockfile_required_message(self) -> Option<String> {
        let names = self.lockfile_names();
        if names.is_empty() {
            return None;
        }
        Some(format!("{} is required", names.join(" or ")))
    }

    #[must_use]
    #[expect(
        clippy::match_same_arms,
        reason = "uv is None for a different reason than the legacy Python three; \
                  merging the arms would lose that distinction"
    )]
    pub const fn write_config_name(self) -> Option<&'static str> {
        match self {
            Self::Npm => Some(".npmrc"),
            Self::Pnpm => Some("pnpm-workspace.yaml"),
            Self::Yarn => Some(".yarnrc.yml"),
            Self::Bun => Some("bunfig.toml"),
            Self::Cargo => Some(".cargo/config.toml"),
            Self::Composer => Some("composer.json"),
            Self::Bundler => Some(".bundle/config"),
            Self::Maven => Some(".mvn/maven.config"),
            // uv's write target depends on which config exists; see write_target
            Self::Uv => None,
            // build scripts and manifests are code; see config_format
            Self::Gradle | Self::SwiftPm | Self::Cocoapods => None,
            Self::Poetry | Self::Pip | Self::Pipenv => None,
        }
    }

    /// File `--fix` writes for this manager. uv prefers `uv.toml` when that
    /// file is already present; otherwise it writes `[tool.uv]` in
    /// `pyproject.toml`. Every other manager writes its `write_config_name`.
    ///
    /// The format half always comes from `config_format`, so the path and the
    /// format cannot disagree.
    #[must_use]
    pub fn write_target(self, project_root: &Path) -> Option<(PathBuf, ConfigFormat)> {
        let format = self.config_format()?;
        let path = match self {
            Self::Uv => {
                let uv_toml = project_root.join("uv.toml");
                if uv_toml.is_file() {
                    uv_toml
                } else {
                    project_root.join("pyproject.toml")
                }
            }
            other => other.default_config_path(project_root)?,
        };
        Some((path, format))
    }

    /// Dotted-key prefix for uv settings. `pyproject.toml` stores them under
    /// `[tool.uv]`; `uv.toml` is a bare uv config.
    #[must_use]
    pub fn uv_key_prefix(write_file: &Path) -> &'static str {
        if write_file
            .file_name()
            .is_some_and(|name| name == "pyproject.toml")
        {
            "tool.uv."
        } else {
            ""
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn package_manager_pin_parses_name_and_major() {
        let pin = PackageManagerPin::parse("pnpm@9.12.1").unwrap();
        assert_eq!(pin.name, "pnpm");
        assert_eq!(pin.major, 9);
        assert_eq!(pin.minor, 12);
        assert_eq!(pin.patch, 1);
        assert!(pin.at_least(9, 12));
        assert!(!pin.at_least(9, 13));
        assert_eq!(pin.manager(), Some(Manager::Pnpm));
        assert_eq!(PackageManagerPin::parse("@9.0.0"), None);
        assert_eq!(PackageManagerPin::parse("pnpm"), None);
        assert_eq!(PackageManagerPin::parse("pnpm@x"), None);
    }

    #[test]
    fn all_managers_roundtrip_by_name() {
        for m in Manager::ALL {
            assert_eq!(Manager::from_name(m.name()), Some(m));
        }
        assert_eq!(Manager::from_name("ant"), None);
        assert_eq!(Manager::from_name("gradle"), Some(Manager::Gradle));
        assert_eq!(Manager::from_name("gradlew"), None);
    }

    #[test]
    fn npm_capabilities() {
        assert_eq!(Manager::Npm.binary(), Some("npm"));
        assert_eq!(
            Manager::Npm.audit_argv(),
            Some(vec!["npm", "audit", "--json"])
        );
        assert_eq!(Manager::Npm.lockfile_names(), &["package-lock.json"]);
        assert_eq!(Manager::Npm.write_config_name(), Some(".npmrc"));
        let (file, format) = Manager::Npm
            .write_target(std::path::Path::new("/p"))
            .unwrap();
        assert_eq!(file, std::path::PathBuf::from("/p/.npmrc"));
        assert_eq!(format, crate::fix::ConfigFormat::Npmrc);
    }

    #[test]
    fn write_target_format_always_matches_config_format() {
        for m in Manager::ALL {
            match (
                m.write_target(std::path::Path::new("/p")),
                m.config_format(),
            ) {
                (Some((_, target_format)), Some(format)) => assert_eq!(
                    target_format,
                    format,
                    "{} write_target disagrees with config_format",
                    m.name()
                ),
                (None, None) => {}
                (target, format) => panic!(
                    "{} has write_target {target:?} but config_format {format:?}",
                    m.name()
                ),
            }
        }
    }

    /// Managers with a lockfile format must be able to name it and report it
    /// missing. Maven is the one writable manager with no lockfile format at
    /// all, so `lockfile.missing` can never fire for it rather than firing
    /// with an invented filename.
    #[test]
    fn every_writable_manager_has_a_default_config_and_lockfile() {
        assert_eq!(Manager::Maven.lockfile_names(), &[] as &[&str]);
        assert_eq!(Manager::Maven.lockfile_required_message(), None);
        for m in Manager::ALL
            .into_iter()
            .filter(|m| m.config_format().is_some() && *m != Manager::Maven)
        {
            assert!(
                m.default_lockfile_path(std::path::Path::new("/p"))
                    .is_some(),
                "{} has no default lockfile path",
                m.name()
            );
            assert!(
                m.lockfile_required_message().is_some(),
                "{} has no lockfile message",
                m.name()
            );
        }
        // uv is the one manager whose write target depends on what exists on
        // disk, so it deliberately has no static `write_config_name`.
        assert_eq!(
            Manager::Uv.default_config_path(std::path::Path::new("/p")),
            None
        );
    }

    #[test]
    fn lockfile_messages_name_every_accepted_lockfile() {
        assert_eq!(
            Manager::Npm.lockfile_required_message().unwrap(),
            "package-lock.json is required"
        );
        assert_eq!(
            Manager::Bun.lockfile_required_message().unwrap(),
            "bun.lock or bun.lockb is required"
        );
        assert_eq!(Manager::Pip.lockfile_required_message(), None);
    }

    #[test]
    fn appending_a_lockfile_implies_requiring_one() {
        for m in Manager::ALL {
            if m.audit_appends_lockfile() {
                assert!(m.audit_requires_lockfile(), "{}", m.name());
            }
        }
        assert!(Manager::SwiftPm.audit_requires_lockfile());
        assert!(!Manager::Maven.audit_requires_lockfile());
    }

    #[test]
    fn osv_scanner_managers_are_exactly_those_whose_binary_is_osv_scanner() {
        for m in Manager::ALL {
            assert_eq!(
                m.audit_is_osv_scanner(),
                m.binary() == Some("osv-scanner"),
                "{}",
                m.name()
            );
        }
    }

    #[test]
    fn bundler_audits_via_bundle_audit_binary() {
        assert_eq!(Manager::Bundler.binary(), Some("bundle-audit"));
    }

    #[test]
    fn gradle_audits_via_osv_scanner_and_is_never_written() {
        assert_eq!(Manager::Gradle.binary(), Some("osv-scanner"));
        assert_eq!(
            Manager::Gradle.audit_argv(),
            Some(vec![
                "osv-scanner",
                "scan",
                "source",
                "--format",
                "json",
                "--recursive",
                "."
            ])
        );
        assert_eq!(Manager::Gradle.config_format(), None);
        assert_eq!(Manager::Gradle.write_target(Path::new("/p")), None);
        assert!(Manager::Gradle.audit_requires_lockfile());
        assert!(!Manager::Gradle.audit_appends_lockfile());
        assert!(!Manager::Npm.audit_requires_lockfile());
        assert!(Manager::Gradle.ported());
        assert_eq!(
            Manager::Gradle.lockfile_required_message().unwrap(),
            "gradle.lockfile or gradle/verification-metadata.xml is required"
        );
        assert_eq!(
            Manager::Gradle.default_lockfile_path(Path::new("/p")),
            Some(PathBuf::from("/p/gradle.lockfile"))
        );
    }

    #[test]
    fn swift_managers_are_unwritable_and_only_swiftpm_audits() {
        for m in [Manager::SwiftPm, Manager::Cocoapods] {
            assert_eq!(m.config_format(), None);
            assert_eq!(m.write_target(std::path::Path::new("/p")), None);
            assert!(m.ported());
        }
        assert_eq!(Manager::SwiftPm.binary(), Some("osv-scanner"));
        assert!(Manager::SwiftPm.audit_appends_lockfile());
        assert_eq!(Manager::Cocoapods.binary(), None);
        assert_eq!(Manager::Cocoapods.audit_argv(), None);
        assert!(!Manager::Npm.audit_appends_lockfile());
        assert_eq!(
            Manager::SwiftPm.lockfile_required_message().unwrap(),
            "Package.resolved is required"
        );
        assert_eq!(Manager::from_name("swiftpm"), Some(Manager::SwiftPm));
        assert_eq!(Manager::from_name("cocoapods"), Some(Manager::Cocoapods));
    }

    #[test]
    fn bun_has_two_lockfile_names() {
        assert_eq!(Manager::Bun.lockfile_names(), &["bun.lock", "bun.lockb"]);
    }

    #[test]
    fn legacy_python_managers_have_no_audit() {
        for m in [Manager::Poetry, Manager::Pip, Manager::Pipenv] {
            assert_eq!(m.binary(), None);
            assert_eq!(m.audit_argv(), None);
            assert!(m.is_legacy_python());
        }
        assert!(!Manager::Uv.is_legacy_python());
    }

    #[test]
    fn audit_argvs_match_ts_contract() {
        let expect = [
            (
                Manager::Pnpm,
                vec![
                    "pnpm",
                    "--config.ignore-pnpmfile=true",
                    "--config.manage-package-manager-versions=false",
                    "--config.pm-on-fail=ignore",
                    "audit",
                    "--json",
                ],
            ),
            (Manager::Yarn, vec!["yarn", "npm", "audit", "--json"]),
            (Manager::Bun, vec!["bun", "audit", "--json"]),
            (
                Manager::Uv,
                vec!["uv", "audit", "--output-format", "json", "--frozen"],
            ),
            (Manager::Cargo, vec!["cargo-audit", "audit", "--json"]),
            (
                Manager::Bundler,
                vec!["bundle-audit", "check", "--format", "json"],
            ),
            (
                Manager::Composer,
                vec![
                    "composer",
                    "audit",
                    "--format",
                    "json",
                    "--locked",
                    "--no-plugins",
                    "--no-scripts",
                ],
            ),
            (
                Manager::Maven,
                vec![
                    "osv-scanner",
                    "scan",
                    "source",
                    "--format",
                    "json",
                    "-L",
                    "pom.xml",
                ],
            ),
            (
                Manager::SwiftPm,
                vec![
                    "osv-scanner",
                    "scan",
                    "source",
                    "--format",
                    "json",
                    "--lockfile",
                ],
            ),
        ];
        for (m, argv) in expect {
            assert_eq!(m.audit_argv(), Some(argv));
        }
    }
}
