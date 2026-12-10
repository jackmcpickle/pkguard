use super::{fix_for, fixable_finding, setting_finding};
use crate::config::ResolvedSettings;
use crate::findings::{Finding, Severity};
use crate::fix::{ConfigEdit, ConfigValue};
use crate::format::yaml::{self, Yaml};
use crate::manager::{Manager, PackageManagerPin};
use std::collections::BTreeMap;
use std::path::Path;

const NON_REGISTRY_KEYS: [&str; 4] = ["allow-git", "allow-remote", "allow-file", "allow-directory"];

#[must_use]
pub fn npm_check(
    settings: &ResolvedSettings,
    npmrc: &BTreeMap<String, String>,
    npmrc_path: &Path,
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
    } else {
        Vec::new()
    }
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
