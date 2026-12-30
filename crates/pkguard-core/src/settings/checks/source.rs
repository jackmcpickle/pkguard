use super::{fix_for, fixable_finding, setting_finding};
use crate::config::ResolvedSettings;
use crate::findings::{Finding, Severity};
use crate::fix::{ConfigEdit, ConfigValue};
use crate::format::yaml::{self, Yaml};
use crate::manager::{Manager, PackageManagerPin};
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::Path;

const NON_REGISTRY_KEYS: [&str; 4] = ["allow-git", "allow-remote", "allow-file", "allow-directory"];

#[must_use]
pub fn npm_check(
    settings: &ResolvedSettings,
    npmrc: &BTreeMap<String, String>,
    npmrc_path: &Path,
    pin: Option<&PackageManagerPin>,
) -> Vec<Finding> {
    let allows_non_registry = NON_REGISTRY_KEYS
        .iter()
        .any(|key| npmrc.get(*key).map(String::as_str) == Some("all"));
    if settings.ignore_scripts && allows_non_registry {
        vec![fixable_finding(
            "source.non-registry",
            "allow-git, allow-remote, allow-file, and allow-directory must not be set to all",
            Severity::High,
            npmrc_path,
            Manager::Npm,
            fix_for(
                Manager::Npm,
                npmrc_path,
                vec![
                    ConfigEdit::set("allow-directory", "none"),
                    ConfigEdit::set("allow-file", "none"),
                    ConfigEdit::set("allow-git", "none"),
                    ConfigEdit::set("allow-remote", "none"),
                ],
            ),
        )]
    } else if settings.ignore_scripts {
        npm_open_by_default(npmrc, npmrc_path, pin)
    } else {
        Vec::new()
    }
}

/// npm 12 blocks git and tarball-URL dependencies unless told otherwise; npm
/// 11 allows them. Moderate, not high: nobody opened this up, and it only
/// matters once a dependency uses such a source. The fix writes `root`, which
/// keeps the project's own git dependencies working and blocks everyone else's.
fn npm_open_by_default(
    npmrc: &BTreeMap<String, String>,
    npmrc_path: &Path,
    pin: Option<&PackageManagerPin>,
) -> Vec<Finding> {
    if PackageManagerPin::at_least_or_unknown(pin, 12, 0) {
        return Vec::new();
    }
    let unset: Vec<&str> = ["allow-git", "allow-remote"]
        .into_iter()
        .filter(|key| !npmrc.contains_key(*key))
        .collect();
    if unset.is_empty() {
        return Vec::new();
    }
    vec![fixable_finding(
        "source.non-registry",
        format!(
            "npm before 12 allows git and URL dependencies by default; set {}",
            unset.join(" and ")
        ),
        Severity::Moderate,
        npmrc_path,
        Manager::Npm,
        fix_for(
            Manager::Npm,
            npmrc_path,
            unset
                .iter()
                .map(|key| ConfigEdit::set(*key, "root"))
                .collect(),
        ),
    )]
}

#[must_use]
pub fn pnpm_check(yaml: &Yaml, yaml_path: &Path) -> Vec<Finding> {
    if yaml::is_false(yaml::get(yaml, "blockExoticSubdeps")) {
        vec![fixable_finding(
            "source.non-registry",
            "pnpm blockExoticSubdeps must not be false",
            Severity::High,
            yaml_path,
            Manager::Pnpm,
            fix_for(
                Manager::Pnpm,
                yaml_path,
                vec![ConfigEdit::set("blockExoticSubdeps", true)],
            ),
        )]
    } else {
        Vec::new()
    }
}

fn yarn_git_blocked(yarnrc: &Yaml) -> bool {
    let Some(raw) = yaml::get(yarnrc, "approvedGitRepositories") else {
        return false;
    };
    let Some(items) = raw.as_sequence() else {
        return false;
    };
    items.is_empty() || !items.iter().any(yaml::is_star)
}

#[must_use]
pub fn yarn_git_check(
    settings: &ResolvedSettings,
    yarnrc: &Yaml,
    yarnrc_path: &Path,
    pin: Option<&PackageManagerPin>,
) -> Vec<Finding> {
    if !settings.ignore_scripts {
        return Vec::new();
    }
    let git_blocking = PackageManagerPin::at_least_or_unknown(pin, 4, 14);
    if git_blocking && yarn_git_blocked(yarnrc) {
        return Vec::new();
    }
    let message = if yaml::get(yarnrc, "approvedGitRepositories").is_none() {
        "yarn approvedGitRepositories must block git-sourced dependencies"
    } else {
        "yarn approvedGitRepositories must not allow every git repository"
    };
    vec![fixable_finding(
        "source.git-unrestricted",
        message,
        Severity::High,
        yarnrc_path,
        Manager::Yarn,
        fix_for(
            Manager::Yarn,
            yarnrc_path,
            vec![ConfigEdit::set(
                "approvedGitRepositories",
                ConfigValue::List(Vec::new()),
            )],
        ),
    )]
}

/// `mavenLocal()` is a non-registry source.
///
/// It resolves from `~/.m2`, a directory anything run on the machine can
/// publish into, and Gradle's own docs advise against it. High under
/// `strict`, moderate otherwise, because it is common in builds that only use
/// it for local development.
#[must_use]
pub fn gradle_maven_local(
    scripts: &[super::GradleScript],
    preset: crate::policy::Preset,
) -> Vec<Finding> {
    let severity = if preset == crate::policy::Preset::Strict {
        Severity::High
    } else {
        Severity::Moderate
    };
    scripts
        .iter()
        .filter(|script| crate::format::gradle::has_word(&script.code, "mavenLocal"))
        .map(|script| {
            setting_finding(
                "source.non-registry",
                "gradle repositories must not include mavenLocal()",
                severity,
                &script.path,
                Manager::Gradle,
            )
        })
        .collect()
}

#[must_use]
pub fn composer_source_fallback(
    source_fallback: bool,
    preset: crate::policy::Preset,
    config_path: &Path,
) -> Vec<Finding> {
    if source_fallback {
        vec![setting_finding(
            "source-fallback.enabled",
            "composer source-fallback must not be true",
            super::pin_severity(preset),
            config_path,
            Manager::Composer,
        )]
    } else {
        Vec::new()
    }
}

#[cfg(test)]
mod gradle_tests {
    use super::*;
    use crate::format::gradle::Script;
    use crate::policy::Preset;

    fn script(src: &str) -> super::super::GradleScript {
        super::super::GradleScript::new(
            std::path::PathBuf::from("/p/build.gradle"),
            Script::parse(src),
        )
    }

    #[test]
    fn maven_local_is_a_non_registry_source() {
        let findings = gradle_maven_local(
            &[script("repositories { mavenLocal()\n mavenCentral() }")],
            Preset::Standard,
        );
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].code, "source.non-registry");
        assert_eq!(findings[0].severity, Severity::Moderate);
        assert_eq!(findings[0].path, "/p/build.gradle");
        let strict = gradle_maven_local(&[script("mavenLocal()")], Preset::Strict);
        assert_eq!(strict[0].severity, Severity::High);
    }

    #[test]
    fn commented_out_maven_local_is_ignored() {
        assert_eq!(
            gradle_maven_local(
                &[script(
                    "repositories {\n  // mavenLocal()\n  mavenCentral()\n}"
                )],
                Preset::Strict,
            ),
            Vec::<Finding>::new()
        );
    }
}

/// Names for a message: the first few, then a count of the rest, so one
/// finding stays one line however many dependencies it covers.
fn name_list(names: &[String]) -> String {
    const SHOWN: usize = 5;
    let mut out = names
        .iter()
        .take(SHOWN)
        .map(String::as_str)
        .collect::<Vec<_>>()
        .join(", ");
    if names.len() > SHOWN {
        let _ = write!(out, " and {} more", names.len() - SHOWN);
    }
    out
}

/// `source.branch-ref`: the manifest declares dependencies that follow a git
/// branch. Whatever lands on that branch arrives at the next resolve, with no
/// release, version, or advisory to gate it.
///
/// Unfixable: the manifests that can say this (`Package.swift`, an Xcode
/// project, a `Podfile`) are code, and choosing a version is a human call.
#[must_use]
pub fn branch_ref(
    names: &[String],
    preset: crate::policy::Preset,
    manifest_path: &Path,
    manager: Manager,
) -> Vec<Finding> {
    if names.is_empty() {
        return Vec::new();
    }
    let severity = if preset == crate::policy::Preset::Strict {
        Severity::High
    } else {
        Severity::Moderate
    };
    vec![setting_finding(
        "source.branch-ref",
        format!(
            "{} dependencies must pin a version, tag, or commit, not follow a branch: {}",
            manager.name(),
            name_list(names)
        ),
        severity,
        manifest_path,
        manager,
    )]
}

/// `source.unversioned`: lockfile pins with no released version.
///
/// They are locked to a branch head or a bare commit. The lock still pins
/// them, but advisory databases match on versions, so no audit can ever
/// report against them.
#[must_use]
pub fn unversioned(
    names: &[String],
    preset: crate::policy::Preset,
    lockfile_path: &Path,
    manager: Manager,
) -> Vec<Finding> {
    if names.is_empty() {
        return Vec::new();
    }
    vec![setting_finding(
        "source.unversioned",
        format!(
            "{} pins without a released version cannot be matched against advisories: {}",
            manager.name(),
            name_list(names)
        ),
        super::default_reliance_severity(preset),
        lockfile_path,
        manager,
    )]
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::Preset;

    fn names(n: usize) -> Vec<String> {
        (1..=n).map(|i| format!("dep{i}")).collect()
    }

    #[test]
    fn branch_ref_is_moderate_and_high_under_strict() {
        let path = Path::new("/p/Package.swift");
        assert_eq!(
            branch_ref(&[], Preset::Strict, path, Manager::SwiftPm),
            Vec::<Finding>::new()
        );
        let standard = branch_ref(&names(1), Preset::Standard, path, Manager::SwiftPm);
        assert_eq!(standard[0].code, "source.branch-ref");
        assert_eq!(standard[0].severity, Severity::Moderate);
        assert!(!standard[0].fixable);
        let strict = branch_ref(&names(1), Preset::Strict, path, Manager::SwiftPm);
        assert_eq!(strict[0].severity, Severity::High);
    }

    #[test]
    fn long_name_lists_are_truncated() {
        let path = Path::new("/p/Package.resolved");
        let found = unversioned(&names(7), Preset::Standard, path, Manager::SwiftPm);
        assert_eq!(found[0].severity, Severity::Info);
        assert!(
            found[0]
                .message
                .ends_with("dep1, dep2, dep3, dep4, dep5 and 2 more"),
            "{}",
            found[0].message
        );
    }
}
