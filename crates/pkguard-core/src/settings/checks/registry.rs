use super::{
    default_reliance_severity, fix_for, fixable_finding, pin_severity, setting_finding,
    GradleScript,
};
use crate::config::ResolvedSettings;
use crate::findings::{Finding, Severity};
use crate::fix::{ConfigEdit, SettingsFix};
use crate::format::gradle::{ends_with_word, has_word, word_positions};
use crate::manager::Manager;
use crate::policy::Preset;
use std::path::Path;

fn normalize(url: &str) -> &str {
    url.trim().trim_end_matches('/')
}

#[must_use]
pub fn same_registry(actual: &str, expected: &str) -> bool {
    normalize(actual) == normalize(expected)
}

/// `registry.unpinned` when no registry is configured, `registry.mismatch`
/// when the configured one is not the required one.
///
/// The severity comes from `settings.preset`; callers used to pass it
/// separately, which meant supplying two values that could never legally
/// disagree.
pub fn check(
    current_url: Option<&str>,
    settings: &ResolvedSettings,
    unpinned_message: &str,
    path: &Path,
    manager: Manager,
    fix: Option<SettingsFix>,
) -> Vec<Finding> {
    let preset = settings.preset;
    let current = current_url.map(str::trim).filter(|s| !s.is_empty());
    let Some(current) = current else {
        return vec![match fix {
            Some(fix) => fixable_finding(
                "registry.unpinned",
                unpinned_message,
                pin_severity(preset),
                path,
                manager,
                fix,
            ),
            None => setting_finding(
                "registry.unpinned",
                unpinned_message,
                pin_severity(preset),
                path,
                manager,
            ),
        }];
    };
    match settings.registry.as_deref() {
        Some(expected) if !same_registry(current, expected) => vec![setting_finding(
            "registry.mismatch",
            format!("registry must be {expected}"),
            pin_severity(preset),
            path,
            manager,
        )],
        _ => Vec::new(),
    }
}

/// uv's defence against dependency confusion is `first-index`, its default.
///
/// The `unsafe-*` strategies let a public package with the same name as a
/// private one win, so they are high under every preset. Leaving the default
/// unwritten only matters, under `strict`, once there is a second index.
#[must_use]
pub fn uv_index_strategy(
    strategy: Option<&str>,
    has_extra_indexes: bool,
    preset: Preset,
    config_path: &Path,
    key_prefix: &str,
) -> Vec<Finding> {
    let (message, severity) = match strategy {
        Some(value) if value.starts_with("unsafe-") => (
            format!("uv index-strategy must be \"first-index\", not \"{value}\""),
            Severity::High,
        ),
        None if has_extra_indexes && preset == Preset::Strict => (
            "extra indexes should set index-strategy = \"first-index\"".to_string(),
            default_reliance_severity(preset),
        ),
        _ => return Vec::new(),
    };
    vec![fixable_finding(
        "registry.unpinned",
        message,
        severity,
        config_path,
        Manager::Uv,
        fix_for(
            Manager::Uv,
            config_path,
            vec![ConfigEdit::set(
                format!("{key_prefix}index-strategy"),
                "first-index",
            )],
        ),
    )]
}

fn is_cocoapods_trunk(source: &str) -> bool {
    let source = source.to_ascii_lowercase();
    source.contains("cdn.cocoapods.org") || source.contains("github.com/cocoapods/specs")
}

/// `CocoaPods` trunk stopped taking new versions on 2 December 2026. Builds
/// keep working, so this is only ever advice, but a pod resolved from trunk
/// will not get a security fix there.
#[must_use]
pub fn cocoapods_trunk(
    sources: &[String],
    has_registry_pods: bool,
    podfile_path: &Path,
) -> Vec<Finding> {
    let uses_trunk = sources.is_empty() || sources.iter().any(|s| is_cocoapods_trunk(s));
    if !(has_registry_pods && uses_trunk) {
        return Vec::new();
    }
    vec![setting_finding(
        "registry.deprecated",
        "CocoaPods trunk is read-only: pods from it get no further updates, security fixes included",
        Severity::Info,
        podfile_path,
        Manager::Cocoapods,
    )]
}

/// Gradle's registry pin: central repository declaration in the settings
/// script.
///
/// `dependencyResolutionManagement { repositoriesMode = FAIL_ON_PROJECT_REPOS }`
/// means no subproject or plugin can add a repository of its own;
/// `PREFER_SETTINGS` still lets one through with a warning. Both DSL spellings (`= RepositoriesMode.X` and `.set(RepositoriesMode.X)`)
/// reduce to the token, which is what this looks for outside comments.
#[must_use]
pub fn gradle_repositories_mode(
    settings_script: Option<&GradleScript>,
    settings_path: &Path,
    preset: Preset,
) -> Vec<Finding> {
    if settings_script.is_some_and(|s| has_word(&s.code, "FAIL_ON_PROJECT_REPOS")) {
        return Vec::new();
    }
    vec![setting_finding(
        "registry.unpinned",
        "gradle settings must set dependencyResolutionManagement repositoriesMode to \
         FAIL_ON_PROJECT_REPOS",
        pin_severity(preset),
        settings_path,
        Manager::Gradle,
    )]
}

/// The code before a literal declares a repository URL: `url = "…"`,
/// `url "…"`, `url = uri("…")`, `setUrl("…")`, or Kotlin's `maven("…")`.
fn is_repository_url(before: &str) -> bool {
    const SEPARATORS: [char; 6] = ['(', '=', ' ', '\t', '\n', '\r'];
    let mut rest = before.trim_end_matches(SEPARATORS);
    if ends_with_word(rest, "uri") {
        rest = rest[..rest.len() - "uri".len()].trim_end_matches(SEPARATORS);
    }
    ["url", "setUrl", "maven", "ivy"]
        .iter()
        .any(|word| ends_with_word(rest, word))
}

fn is_plain_http(url: &str) -> bool {
    url.get(..7)
        .is_some_and(|scheme| scheme.eq_ignore_ascii_case("http://"))
}

/// True when `allowInsecureProtocol` (Groovy), `isAllowInsecureProtocol`
/// (Kotlin) or `setAllowInsecureProtocol(…)` is set to true.
fn allows_insecure_protocol(code: &str) -> bool {
    [
        "allowInsecureProtocol",
        "isAllowInsecureProtocol",
        "setAllowInsecureProtocol",
    ]
    .iter()
    .any(|word| {
        word_positions(code, word).any(|at| {
            code[at + word.len()..]
                .trim_start_matches(['(', '=', ' ', '\t'])
                .starts_with("true")
        })
    })
}

/// A repository reached over plain http, or with Gradle's own refusal to do
/// so switched off.
///
/// Either one lets whoever is on the network path choose the artifacts the
/// build runs, so both are high under every preset. The code is
/// `registry.unpinned`, as for composer's `secure-http = false`.
#[must_use]
pub fn gradle_insecure_repositories(scripts: &[GradleScript]) -> Vec<Finding> {
    let mut findings = Vec::new();
    for script in scripts {
        if let Some(url) = script
            .script
            .literals()
            .find(|(before, lit)| is_plain_http(lit) && is_repository_url(before))
            .map(|(_, lit)| lit)
        {
            findings.push(setting_finding(
                "registry.unpinned",
                format!("gradle repositories must use https ({url})"),
                Severity::High,
                &script.path,
                Manager::Gradle,
            ));
        }
        if allows_insecure_protocol(&script.code) {
            findings.push(setting_finding(
                "registry.unpinned",
                "gradle repositories must not set allowInsecureProtocol = true",
                Severity::High,
                &script.path,
                Manager::Gradle,
            ));
        }
    }
    findings
}

/// `jcenter()` names a repository that stopped taking releases in 2021 and is
/// now a read-only redirect. Nothing breaks today, so it is advice that only
/// becomes a gate under `strict`.
#[must_use]
pub fn gradle_deprecated_repositories(scripts: &[GradleScript], preset: Preset) -> Vec<Finding> {
    scripts
        .iter()
        .filter(|script| has_word(&script.code, "jcenter"))
        .map(|script| {
            setting_finding(
                "registry.deprecated",
                "gradle jcenter() is a sunset repository; use mavenCentral()",
                default_reliance_severity(preset),
                &script.path,
                Manager::Gradle,
            )
        })
        .collect()
}

#[cfg(test)]
mod gradle_tests {
    use super::*;
    use crate::format::gradle::Script;
    use std::path::PathBuf;

    fn script(src: &str) -> GradleScript {
        GradleScript::new(PathBuf::from("/p/build.gradle"), Script::parse(src))
    }

    fn insecure(src: &str) -> Vec<String> {
        gradle_insecure_repositories(&[script(src)])
            .into_iter()
            .map(|f| f.message)
            .collect()
    }

    #[test]
    fn plain_http_repositories_are_found_in_either_dsl() {
        for src in [
            "repositories { maven { url 'http://repo.example/m2' } }",
            "repositories { maven { url = \"http://repo.example/m2\" } }",
            "repositories { maven { url = uri(\"http://repo.example/m2\") } }",
            "repositories { maven { setUrl(\"http://repo.example/m2\") } }",
            "repositories { maven(\"http://repo.example/m2\") }",
            "repositories { maven ( \"http://repo.example/m2\" ) }",
            "repositories { maven(url = \"HTTP://repo.example/m2\") }",
        ] {
            assert_eq!(insecure(src).len(), 1, "{src}");
        }
    }

    #[test]
    fn https_and_non_repository_http_are_not_flagged() {
        for src in [
            "repositories { maven { url = \"https://repo.example/m2\" } }",
            "openApi { apiDocsUrl.set(\"http://localhost:8080/api-docs\") }",
            "def docs = \"http://example.test\"",
            "// maven { url 'http://repo.example/m2' }",
            "/* maven(\"http://repo.example/m2\") */",
        ] {
            assert!(insecure(src).is_empty(), "{src}");
        }
    }

    #[test]
    fn allow_insecure_protocol_true_is_flagged() {
        for src in [
            "maven { url 'https://x'; allowInsecureProtocol = true }",
            "maven { url 'https://x'; allowInsecureProtocol true }",
            "maven { setUrl(\"https://x\"); isAllowInsecureProtocol = true }",
            "maven { setAllowInsecureProtocol(true) }",
        ] {
            assert_eq!(insecure(src).len(), 1, "{src}");
        }
        assert_eq!(
            insecure("maven { allowInsecureProtocol = false }"),
            Vec::<String>::new()
        );
        assert_eq!(
            insecure("// allowInsecureProtocol = true"),
            Vec::<String>::new()
        );
    }

    #[test]
    fn insecure_repository_findings_are_high_whatever_the_preset() {
        let findings = gradle_insecure_repositories(&[script("maven { url 'http://x' }")]);
        assert_eq!(findings[0].code, "registry.unpinned");
        assert_eq!(findings[0].severity, Severity::High);
        assert!(!findings[0].fixable);
    }

    #[test]
    fn repositories_mode_must_fail_on_project_repos() {
        let path = Path::new("/p/settings.gradle.kts");
        let pinned = script(
            "dependencyResolutionManagement {\n  repositoriesMode.set(RepositoriesMode.FAIL_ON_PROJECT_REPOS)\n}",
        );
        assert_eq!(
            gradle_repositories_mode(Some(&pinned), path, Preset::Strict),
            Vec::<Finding>::new()
        );
        let groovy = script(
            "dependencyResolutionManagement { repositoriesMode = RepositoriesMode.FAIL_ON_PROJECT_REPOS }",
        );
        assert_eq!(
            gradle_repositories_mode(Some(&groovy), path, Preset::Strict),
            Vec::<Finding>::new()
        );

        let prefer = script("dependencyResolutionManagement { repositoriesMode = RepositoriesMode.PREFER_SETTINGS }");
        let commented = script("// repositoriesMode = RepositoriesMode.FAIL_ON_PROJECT_REPOS");
        for unpinned in [Some(&prefer), Some(&commented), None] {
            let findings = gradle_repositories_mode(unpinned, path, Preset::Standard);
            assert_eq!(findings.len(), 1);
            assert_eq!(findings[0].code, "registry.unpinned");
            assert_eq!(findings[0].severity, Severity::Info);
        }
        assert_eq!(
            gradle_repositories_mode(None, path, Preset::Strict)[0].severity,
            Severity::High
        );
    }

    #[test]
    fn jcenter_is_deprecated_advice() {
        let findings = gradle_deprecated_repositories(
            &[script("repositories { jcenter() }")],
            Preset::Standard,
        );
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].code, "registry.deprecated");
        assert_eq!(findings[0].severity, Severity::Info);
        assert_eq!(
            gradle_deprecated_repositories(
                &[script("repositories { mavenCentral() } // jcenter()")],
                Preset::Strict
            ),
            Vec::<Finding>::new()
        );
    }
}

/// Package sources fetched over plain HTTP or `git://`.
///
/// Anyone on the path can swap the code. Reported as `registry.unpinned`, the
/// code composer already uses for transport security switched off, and at the
/// same high severity.
#[must_use]
pub fn plaintext_sources(urls: &[String], path: &Path, manager: Manager) -> Vec<Finding> {
    let Some(first) = urls.first() else {
        return Vec::new();
    };
    let more = if urls.len() > 1 {
        format!(" and {} more", urls.len() - 1)
    } else {
        String::new()
    };
    vec![setting_finding(
        "registry.unpinned",
        format!(
            "{} package sources must use https ({first}{more})",
            manager.name()
        ),
        Severity::High,
        path,
        manager,
    )]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plaintext_sources_are_one_high_unfixable_finding() {
        let path = Path::new("/p/Podfile");
        assert_eq!(
            plaintext_sources(&[], path, Manager::Cocoapods),
            Vec::<Finding>::new()
        );
        let found = plaintext_sources(
            &["http://a".into(), "git://b".into()],
            path,
            Manager::Cocoapods,
        );
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].code, "registry.unpinned");
        assert_eq!(found[0].severity, Severity::High);
        assert!(!found[0].fixable);
        assert!(found[0].message.contains("http://a and 1 more"));
    }
}
