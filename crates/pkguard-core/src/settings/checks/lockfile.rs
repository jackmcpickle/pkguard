use super::{fix_for, fixable_finding, setting_finding};
use crate::findings::{Finding, FindingKind, Severity};
use crate::fix::ConfigEdit;
use crate::format::yaml::{self, Yaml};
use crate::manager::{Manager, PackageManagerPin};
use std::path::Path;

/// The message names every lockfile the manager accepts, derived from
/// `Manager::lockfile_required_message` rather than restated per caller.
#[must_use]
pub fn check(required: bool, present: bool, path: &Path, manager: Manager) -> Vec<Finding> {
    if !required || present {
        return Vec::new();
    }
    let Some(message) = manager.lockfile_required_message() else {
        return Vec::new();
    };
    vec![setting_finding(
        "lockfile.missing",
        message,
        Severity::High,
        path,
        manager,
    )]
}

/// `lockfile.out-of-sync`: the manifest declares dependencies the lockfile
/// has never recorded, so the next install resolves them fresh rather than
/// from the lock.
#[must_use]
pub fn out_of_sync(missing: &[String], lockfile_path: &Path, manager: Manager) -> Vec<Finding> {
    if missing.is_empty() {
        return Vec::new();
    }
    let names = missing.join(", ");
    vec![setting_finding(
        "lockfile.out-of-sync",
        format!(
            "{} lockfile does not record dependencies the manifest declares: {names}",
            manager.name()
        ),
        Severity::Moderate,
        lockfile_path,
        manager,
    )]
}

#[must_use]
pub fn leftover(path: &Path, manager: Manager) -> Finding {
    Finding {
        kind: FindingKind::LeftoverLockfile,
        code: "lockfile.leftover".into(),
        message: format!(
            "Leftover {} lockfile is not an apply target",
            manager.name()
        ),
        detail: None,
        severity: Severity::High,
        path: path.to_string_lossy().into_owned(),
        fixable: false,
        manager: Some(manager),
        package: None,
        current_version: None,
        fix_version: None,
        fix: None,
    }
}

#[must_use]
pub fn unsupported(path: &Path, manager: Manager) -> Finding {
    Finding {
        kind: FindingKind::UnsupportedPm,
        code: "pm.unsupported".into(),
        message: format!("{} is unsupported", manager.name()),
        detail: None,
        severity: Severity::High,
        path: path.to_string_lossy().into_owned(),
        fixable: false,
        manager: Some(manager),
        package: None,
        current_version: None,
        fix_version: None,
        fix: None,
    }
}

#[must_use]
pub fn pnpm_trust_bypass(yaml: &Yaml, yaml_path: &Path) -> Vec<Finding> {
    if yaml::is_true(yaml::first(yaml, &["trustLockfile", "trust-lockfile"])) {
        vec![fixable_finding(
            "lockfile.trust-bypass",
            "pnpm trustLockfile must not be true",
            Severity::High,
            yaml_path,
            Manager::Pnpm,
            fix_for(
                Manager::Pnpm,
                yaml_path,
                vec![ConfigEdit::set("trustLockfile", false)],
            ),
        )]
    } else {
        Vec::new()
    }
}

pub fn pnpm_run_verify(
    yaml: &Yaml,
    yaml_path: &Path,
    pin: Option<&PackageManagerPin>,
) -> Vec<Finding> {
    if !PackageManagerPin::at_least_or_unknown(pin, 10, 12) {
        return Vec::new();
    }
    let verify = yaml::first(yaml, &["verifyDepsBeforeRun", "verify-deps-before-run"])
        .and_then(yaml::as_str);
    if verify.is_some_and(|value| value.eq_ignore_ascii_case("error")) {
        Vec::new()
    } else {
        vec![fixable_finding(
            "lockfile.run-verify",
            "pnpm verifyDepsBeforeRun must be error",
            Severity::High,
            yaml_path,
            Manager::Pnpm,
            fix_for(
                Manager::Pnpm,
                yaml_path,
                vec![ConfigEdit::set("verifyDepsBeforeRun", "error")],
            ),
        )]
    }
}

/// Is `version` chosen at resolve time rather than written down? Covers
/// Gradle's `1.+` prefixes, `latest.release`/`latest.integration`, and Maven
/// ranges such as `[1.0,2.0)` (an exact `[1.0]` is not a range).
/// `snapshot_counts` adds `-SNAPSHOT`, a changing module; it is off where a
/// `version` assignment may be the project's own version.
fn is_dynamic_version(version: &str, snapshot_counts: bool) -> bool {
    let v = version.trim();
    if v.is_empty() || v.contains('$') {
        return false;
    }
    v.ends_with('+')
        || v.starts_with("latest.")
        || (v.starts_with(['[', '(', ']']) && v.contains(','))
        || (snapshot_counts && v.ends_with("-SNAPSHOT"))
}

/// The version part of a `group:name:version[:classifier][@ext]` literal.
fn coordinate_version(literal: &str) -> Option<&str> {
    let literal = literal.split('@').next().unwrap_or(literal);
    let parts: Vec<&str> = literal.split(':').collect();
    if !(3..=4).contains(&parts.len()) {
        return None;
    }
    let plain = |part: &&str| {
        !part.is_empty()
            && part
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
    };
    if !parts[..2].iter().all(plain) {
        return None;
    }
    Some(parts[2])
}

/// Dynamic versions in one build script: coordinate literals, and literals
/// handed to `version`, `require` or `strictly`.
fn script_dynamic_versions(script: &super::GradleScript) -> Vec<String> {
    let mut found = Vec::new();
    for (before, literal) in script.script.literals() {
        if let Some(version) = coordinate_version(literal) {
            if is_dynamic_version(version, true) {
                found.push(literal.to_string());
            }
            continue;
        }
        let context = before.trim_end_matches(['(', '=', ':', ' ', '\t']);
        let keyword = ["version", "require", "strictly"]
            .iter()
            .any(|word| crate::format::gradle::ends_with_word(context, word));
        if keyword && is_dynamic_version(literal, false) {
            found.push(literal.to_string());
        }
    }
    found
}

/// A rich-version table (`{ require = "…", strictly = "…" }`) or a plain
/// string.
fn catalog_version_dynamic(value: &toml::Value) -> Option<String> {
    match value {
        toml::Value::String(s) => is_dynamic_version(s, true).then(|| s.clone()),
        toml::Value::Table(table) => ["strictly", "require", "prefer"]
            .iter()
            .filter_map(|key| table.get(*key).and_then(toml::Value::as_str))
            .find(|s| is_dynamic_version(s, true))
            .map(ToOwned::to_owned),
        _ => None,
    }
}

/// Dynamic versions in a version catalog (`gradle/libs.versions.toml`).
fn catalog_dynamic_versions(catalog: &toml::Value) -> Vec<String> {
    let mut found = Vec::new();
    let section = |name: &str| catalog.get(name).and_then(toml::Value::as_table).cloned();
    for (alias, value) in section("versions").unwrap_or_default() {
        if let Some(v) = catalog_version_dynamic(&value) {
            found.push(format!("{alias} = {v}"));
        }
    }
    for (alias, value) in section("libraries").unwrap_or_default() {
        let dynamic = match &value {
            toml::Value::String(s) => coordinate_version(s)
                .filter(|v| is_dynamic_version(v, true))
                .map(ToOwned::to_owned),
            other => other.get("version").and_then(catalog_version_dynamic),
        };
        if let Some(v) = dynamic {
            found.push(format!("{alias} = {v}"));
        }
    }
    for (alias, value) in section("plugins").unwrap_or_default() {
        let dynamic = match &value {
            toml::Value::String(s) => s
                .split_once(':')
                .map(|(_, v)| v)
                .filter(|v| is_dynamic_version(v, true))
                .map(ToOwned::to_owned),
            other => other.get("version").and_then(catalog_version_dynamic),
        };
        if let Some(v) = dynamic {
            found.push(format!("{alias} = {v}"));
        }
    }
    found
}

fn dynamic_finding(found: &[String], path: &Path, severity: Severity) -> Finding {
    const SHOWN: usize = 3;
    let mut shown: Vec<String> = found.iter().take(SHOWN).cloned().collect();
    if found.len() > SHOWN {
        shown.push(format!("+{} more", found.len() - SHOWN));
    }
    let listed = shown.join(", ");
    setting_finding(
        "lockfile.dynamic-version",
        format!("gradle dependencies must not use dynamic versions ({listed})"),
        severity,
        path,
        Manager::Gradle,
    )
}

/// `lockfile.dynamic-version`: one finding per file that asks Gradle to pick
/// a version at resolve time.
///
/// Without dependency locking (`locked` false) the next build can silently
/// pull a new release, so it is moderate; with a lockfile or verification
/// metadata the drift is caught, and it is advice.
#[must_use]
pub fn gradle_dynamic_versions(
    scripts: &[super::GradleScript],
    catalogs: &[(std::path::PathBuf, toml::Value)],
    locked: bool,
) -> Vec<Finding> {
    let severity = if locked {
        Severity::Info
    } else {
        Severity::Moderate
    };
    let from_scripts = scripts
        .iter()
        .map(|script| (script.path.as_path(), script_dynamic_versions(script)));
    let from_catalogs = catalogs
        .iter()
        .map(|(path, catalog)| (path.as_path(), catalog_dynamic_versions(catalog)));
    from_scripts
        .chain(from_catalogs)
        .filter(|(_, found)| !found.is_empty())
        .map(|(path, found)| dynamic_finding(&found, path, severity))
        .collect()
}

#[cfg(test)]
mod gradle_tests {
    use super::*;
    use crate::format::gradle::Script;
    use std::path::PathBuf;

    fn script(src: &str) -> super::super::GradleScript {
        super::super::GradleScript::new(PathBuf::from("/p/build.gradle.kts"), Script::parse(src))
    }

    fn found(src: &str) -> Vec<String> {
        script_dynamic_versions(&script(src))
    }

    #[test]
    fn dynamic_version_shapes() {
        for v in [
            "1.+",
            "+",
            "latest.release",
            "latest.integration",
            "[1.0,2.0)",
            "(,1.5]",
            "]1,2[",
        ] {
            assert!(is_dynamic_version(v, false), "{v}");
        }
        for v in [
            "1.2.3",
            "[1.0]",
            "1.0-SNAPSHOT",
            "${springVersion}",
            "",
            "2.7.1",
        ] {
            assert!(!is_dynamic_version(v, false), "{v}");
        }
        assert!(is_dynamic_version("1.0-SNAPSHOT", true));
    }

    #[test]
    fn dynamic_coordinates_are_found_in_either_dsl() {
        assert_eq!(
            found(r#"dependencies { implementation("com.acme:lib:1.+") }"#),
            vec!["com.acme:lib:1.+"]
        );
        assert_eq!(
            found("dependencies { implementation 'com.acme:lib:latest.release' }"),
            vec!["com.acme:lib:latest.release"]
        );
        assert_eq!(
            found("dependencies { testImplementation 'junit:junit:[4.0,5.0)@jar' }"),
            vec!["junit:junit:[4.0,5.0)@jar"]
        );
        assert_eq!(
            found("implementation group: 'com.acme', name: 'lib', version: '2.+'"),
            vec!["2.+"]
        );
        assert_eq!(
            found(r#"implementation("com.acme:lib") { version { strictly("[1.0,2.0)") } }"#),
            vec!["[1.0,2.0)"]
        );
    }

    #[test]
    fn fixed_and_commented_versions_are_not_dynamic() {
        let src = r#"
            plugins { id("org.springframework.boot") version "2.7.1" }
            version = "0.0.1-SNAPSHOT"
            dependencies {
                implementation("com.acme:lib:1.2.3")
                implementation("com.acme:other:${otherVersion}")
                // implementation("com.acme:lib:1.+")
                /* implementation 'com.acme:lib:+' */
            }
            apiDocsUrl.set("http://localhost:8080/api:docs:1+")
            "#;
        assert_eq!(found(src), Vec::<String>::new());
    }

    #[test]
    fn snapshot_dependencies_are_dynamic_but_the_project_version_is_not() {
        assert_eq!(
            found(
                r#"version = "1.0-SNAPSHOT"; dependencies { implementation("com.acme:lib:2.0-SNAPSHOT") }"#
            ),
            vec!["com.acme:lib:2.0-SNAPSHOT"]
        );
    }

    #[test]
    fn catalog_entries_are_checked() {
        let catalog: toml::Value = toml::from_str(
            r#"
[versions]
kotlin = "2.0.0"
spring = "3.+"
guava = { strictly = "[32.0,33.0)" }

[libraries]
fixed = "com.acme:fixed:1.0.0"
loose = "com.acme:loose:latest.release"
table = { module = "com.acme:table", version = "1.+" }
ref = { module = "com.acme:ref", version.ref = "kotlin" }

[plugins]
detekt = "io.gitlab.arturbosch.detekt:1.+"
boot = { id = "org.springframework.boot", version = "3.3.0" }
"#,
        )
        .unwrap();
        assert_eq!(
            catalog_dynamic_versions(&catalog),
            vec![
                "guava = [32.0,33.0)",
                "spring = 3.+",
                "loose = latest.release",
                "table = 1.+",
                "detekt = 1.+",
            ]
        );
    }

    #[test]
    fn severity_depends_on_locking_and_one_finding_per_file() {
        let scripts = [script(
            r#"implementation("a.b:c:1.+"); implementation("a.b:d:2.+")"#,
        )];
        let unlocked = gradle_dynamic_versions(&scripts, &[], false);
        assert_eq!(unlocked.len(), 1);
        assert_eq!(unlocked[0].code, "lockfile.dynamic-version");
        assert_eq!(unlocked[0].severity, Severity::Moderate);
        assert!(unlocked[0].message.contains("a.b:c:1.+, a.b:d:2.+"));
        let locked = gradle_dynamic_versions(&scripts, &[], true);
        assert_eq!(locked[0].severity, Severity::Info);
    }

    #[test]
    fn long_lists_are_truncated() {
        let found: Vec<String> = (0..5).map(|i| format!("a:b{i}:1.+")).collect();
        let finding = dynamic_finding(&found, Path::new("/p/build.gradle"), Severity::Info);
        assert!(finding.message.ends_with("a:b2:1.+, +2 more)"));
    }
}
