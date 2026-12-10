//! Version pinning in the manifest itself.
//!
//! This is for managers with no lockfile to fall back on. Maven resolves `pom.xml` afresh on every build, so a version
//! range there is the whole story: there is no lockfile holding the last
//! version that was actually reviewed.

use super::setting_finding;
use crate::findings::{Finding, Severity};
use crate::manager::Manager;
use crate::maven::{classify, Coordinate, MavenProject, Pom, VersionKind, PLUGIN_GROUP};
use std::collections::BTreeSet;
use std::path::Path;

/// At most this many coordinates are named in one message; the rest are
/// counted. One finding per POM keeps a large reactor readable.
const NAMED_IN_MESSAGE: usize = 3;

fn summarize(items: &[String]) -> String {
    let shown = items
        .iter()
        .take(NAMED_IN_MESSAGE)
        .cloned()
        .collect::<Vec<_>>()
        .join(", ");
    match items.len().saturating_sub(NAMED_IN_MESSAGE) {
        0 => shown,
        more => format!("{shown} and {more} more"),
    }
}

fn label(coordinate: &Coordinate, default_group: &str, version: &str) -> String {
    format!("{}:{version}", coordinate.key(default_group))
}

/// Coordinates in `pom` whose resolved version is of `kind`.
fn matching(
    pom: &Pom,
    coordinates: &[Coordinate],
    default_group: &str,
    kind: VersionKind,
) -> Vec<String> {
    coordinates
        .iter()
        .filter_map(|c| {
            let raw = c.version.as_deref()?;
            let resolved = pom.interpolate(raw);
            (classify(&resolved) == kind).then(|| label(c, default_group, &resolved))
        })
        .collect()
}

fn dynamic_versions(pom: &Pom) -> Vec<String> {
    let mut found = Vec::new();
    for kind in [VersionKind::Range, VersionKind::Dynamic] {
        found.extend(matching(pom, &pom.dependencies, "", kind));
        found.extend(matching(pom, &pom.plugins, PLUGIN_GROUP, kind));
        found.extend(matching(pom, &pom.managed_plugins, PLUGIN_GROUP, kind));
    }
    found
}

/// `-SNAPSHOT` dependencies only matter in a release: a SNAPSHOT project
/// depending on SNAPSHOTs is ordinary development. A reactor sibling at
/// `${project.version}` is built in the same run, so it never counts.
fn snapshot_versions(pom: &Pom) -> Vec<String> {
    let release = pom
        .project_version()
        .is_some_and(|v| classify(&v) == VersionKind::Pinned);
    if !release {
        return Vec::new();
    }
    let external: Vec<Coordinate> = pom
        .dependencies
        .iter()
        .filter(|c| {
            !matches!(
                c.version.as_deref(),
                Some("${project.version}" | "${pom.version}" | "${version}")
            )
        })
        .cloned()
        .collect();
    let mut found = matching(pom, &external, "", VersionKind::Snapshot);
    found.extend(matching(
        pom,
        &pom.plugins,
        PLUGIN_GROUP,
        VersionKind::Snapshot,
    ));
    found
}

/// Build plugins with no version anywhere pkguard can see. A POM with a
/// parent outside the reactor may inherit one, so only reactors with no
/// external parent are judged; within the reactor, a version on any POM's
/// `<plugins>` or `<pluginManagement>` counts.
fn unversioned_plugins(reactor: &[Pom]) -> Vec<(usize, Vec<String>)> {
    if reactor.first().is_none_or(|root| root.has_parent) {
        return Vec::new();
    }
    let versioned: BTreeSet<String> = reactor
        .iter()
        .flat_map(|pom| pom.plugins.iter().chain(&pom.managed_plugins))
        .filter(|c| c.version.is_some())
        .map(|c| c.key(PLUGIN_GROUP))
        .collect();
    reactor
        .iter()
        .enumerate()
        .map(|(index, pom)| {
            let mut missing: Vec<String> = pom
                .plugins
                .iter()
                .filter(|c| c.version.is_none())
                .map(|c| c.key(PLUGIN_GROUP))
                .filter(|key| !versioned.contains(key))
                .collect();
            missing.dedup();
            (index, missing)
        })
        .filter(|(_, missing)| !missing.is_empty())
        .collect()
}

/// `version.range`, `version.snapshot`, and `version.plugin-unpinned` for
/// every POM in the reactor. Not fixable: pkguard does not rewrite `pom.xml`,
/// and choosing the version to pin is a decision, not a setting.
#[must_use]
pub fn maven_checks(project: &MavenProject) -> Vec<Finding> {
    let mut findings = Vec::new();
    for pom in &project.reactor {
        let dynamic = dynamic_versions(pom);
        if !dynamic.is_empty() {
            findings.push(setting_finding(
                "version.range",
                format!(
                    "Maven versions must be pinned, not ranges or LATEST/RELEASE: {}",
                    summarize(&dynamic)
                ),
                Severity::High,
                &pom.path,
                Manager::Maven,
            ));
        }
        let snapshots = snapshot_versions(pom);
        if !snapshots.is_empty() {
            findings.push(setting_finding(
                "version.snapshot",
                format!(
                    "a release build must not depend on -SNAPSHOT versions: {}",
                    summarize(&snapshots)
                ),
                Severity::Moderate,
                &pom.path,
                Manager::Maven,
            ));
        }
    }
    for (index, missing) in unversioned_plugins(&project.reactor) {
        findings.push(setting_finding(
            "version.plugin-unpinned",
            format!(
                "Maven build plugins must declare a version: {}",
                summarize(&missing)
            ),
            Severity::Moderate,
            &project.reactor[index].path,
            Manager::Maven,
        ));
    }
    findings
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::{Path, PathBuf};

    fn pom(xml: &str, path: &str) -> Pom {
        Pom::parse(xml, Path::new(path)).unwrap()
    }

    fn project(poms: Vec<Pom>) -> MavenProject {
        MavenProject {
            reactor: poms,
            ..MavenProject::default()
        }
    }

    fn codes(findings: &[Finding]) -> Vec<&str> {
        findings.iter().map(|f| f.code.as_str()).collect()
    }

    #[test]
    fn ranges_and_latest_are_flagged_through_properties() {
        let p = pom(
            "<project><version>1.0</version>\
             <properties><x.version>[1.0,2.0)</x.version></properties>\
             <dependencies>\
               <dependency><groupId>g</groupId><artifactId>a</artifactId><version>${x.version}</version></dependency>\
               <dependency><groupId>g</groupId><artifactId>b</artifactId><version>LATEST</version></dependency>\
               <dependency><groupId>g</groupId><artifactId>c</artifactId><version>[3.0]</version></dependency>\
               <dependency><groupId>g</groupId><artifactId>d</artifactId><version>${from.parent}</version></dependency>\
             </dependencies></project>",
            "/p/pom.xml",
        );
        let findings = maven_checks(&project(vec![p]));
        assert_eq!(codes(&findings), vec!["version.range"]);
        assert_eq!(findings[0].severity, Severity::High);
        assert!(!findings[0].fixable);
        assert_eq!(
            findings[0].message,
            "Maven versions must be pinned, not ranges or LATEST/RELEASE: g:a:[1.0,2.0), g:b:LATEST"
        );
    }

    #[test]
    fn snapshots_only_matter_in_a_release() {
        let deps = "<dependencies>\
             <dependency><groupId>g</groupId><artifactId>a</artifactId><version>2.0-SNAPSHOT</version></dependency>\
             <dependency><groupId>me</groupId><artifactId>sibling</artifactId><version>${project.version}</version></dependency>\
           </dependencies>";
        let snapshot = pom(
            &format!("<project><version>1.0-SNAPSHOT</version>{deps}</project>"),
            "/p/pom.xml",
        );
        assert_eq!(
            maven_checks(&project(vec![snapshot])),
            Vec::<Finding>::new()
        );

        let release = pom(
            &format!("<project><version>1.0</version>{deps}</project>"),
            "/p/pom.xml",
        );
        let findings = maven_checks(&project(vec![release]));
        assert_eq!(codes(&findings), vec!["version.snapshot"]);
        assert!(findings[0].message.ends_with("g:a:2.0-SNAPSHOT"));
        assert_eq!(findings[0].severity, Severity::Moderate);
    }

    #[test]
    fn unversioned_plugins_are_flagged_only_without_an_external_parent() {
        let root = pom(
            "<project><modules><module>a</module></modules><build>\
               <plugins><plugin><artifactId>maven-jar-plugin</artifactId></plugin>\
                        <plugin><artifactId>maven-surefire-plugin</artifactId></plugin></plugins>\
               <pluginManagement><plugins><plugin><artifactId>maven-surefire-plugin</artifactId><version>3.2.5</version></plugin></plugins></pluginManagement>\
             </build></project>",
            "/p/pom.xml",
        );
        let module = pom(
            "<project><build><plugins>\
               <plugin><groupId>org.codehaus.mojo</groupId><artifactId>exec-maven-plugin</artifactId></plugin>\
               <plugin><artifactId>maven-surefire-plugin</artifactId></plugin>\
             </plugins></build></project>",
            "/p/a/pom.xml",
        );
        let findings = maven_checks(&project(vec![root, module]));
        assert_eq!(
            codes(&findings),
            vec!["version.plugin-unpinned", "version.plugin-unpinned"]
        );
        assert_eq!(findings[0].path, "/p/pom.xml");
        assert!(findings[0]
            .message
            .ends_with("org.apache.maven.plugins:maven-jar-plugin"));
        assert_eq!(
            findings[1].path,
            PathBuf::from("/p/a/pom.xml").to_string_lossy()
        );
        assert!(findings[1]
            .message
            .ends_with("org.codehaus.mojo:exec-maven-plugin"));

        let with_parent = pom(
            "<project><parent><groupId>org.springframework.boot</groupId><artifactId>spring-boot-starter-parent</artifactId><version>3.5.0</version></parent>\
             <build><plugins><plugin><groupId>org.springframework.boot</groupId><artifactId>spring-boot-maven-plugin</artifactId></plugin></plugins></build></project>",
            "/p/pom.xml",
        );
        assert_eq!(
            maven_checks(&project(vec![with_parent])),
            Vec::<Finding>::new()
        );
    }

    #[test]
    fn long_lists_are_counted_not_listed() {
        let deps: String = (0..5)
            .map(|i| format!("<dependency><groupId>g</groupId><artifactId>a{i}</artifactId><version>RELEASE</version></dependency>"))
            .collect::<Vec<_>>()
            .concat();
        let p = pom(
            &format!("<project><version>1</version><dependencies>{deps}</dependencies></project>"),
            "/p/pom.xml",
        );
        let findings = maven_checks(&project(vec![p]));
        assert!(
            findings[0].message.ends_with("g:a2:RELEASE and 2 more"),
            "{}",
            findings[0].message
        );
    }
}

/// Is `version` chosen at resolve time rather than written down? Covers
/// Gradle's `1.+` prefixes, `latest.release`/`latest.integration`, and Maven
/// ranges such as `[1.0,2.0)` (an exact `[1.0]` is not a range).
/// `snapshot_counts` adds `-SNAPSHOT`, a changing module; it is off where a
/// `version` assignment may be the project's own version. Snapshots are
/// collected here and split out by `is_snapshot` when reported.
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

/// A collected entry (a coordinate literal, a bare version, or a catalog
/// `alias = version`) that names a `-SNAPSHOT`.
fn is_snapshot(entry: &str) -> bool {
    entry.contains("-SNAPSHOT")
}

fn version_finding(
    code: &str,
    what: &str,
    found: &[String],
    path: &Path,
    severity: Severity,
) -> Finding {
    const SHOWN: usize = 3;
    let mut shown: Vec<String> = found.iter().take(SHOWN).cloned().collect();
    if found.len() > SHOWN {
        shown.push(format!("+{} more", found.len() - SHOWN));
    }
    let listed = shown.join(", ");
    setting_finding(
        code,
        format!("gradle dependencies must not use {what} ({listed})"),
        severity,
        path,
        Manager::Gradle,
    )
}

/// `version.range` and `version.snapshot` for Gradle: at most one of each
/// per file that asks Gradle to pick a version at resolve time.
///
/// A range, `+` or `latest.*` without dependency locking (`locked` false)
/// lets the next build silently pull a new release, so it is moderate; with a
/// lockfile or verification metadata the drift is caught, and it is advice.
/// A `-SNAPSHOT` is a mutable artifact that locking does not pin, so it is
/// moderate either way, as it is for Maven.
#[must_use]
pub fn gradle_checks(
    scripts: &[super::GradleScript],
    catalogs: &[(std::path::PathBuf, toml::Value)],
    locked: bool,
) -> Vec<Finding> {
    let range_severity = if locked {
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
    let mut findings = Vec::new();
    for (path, found) in from_scripts.chain(from_catalogs) {
        let (snapshots, ranges): (Vec<String>, Vec<String>) =
            found.into_iter().partition(|entry| is_snapshot(entry));
        if !ranges.is_empty() {
            findings.push(version_finding(
                "version.range",
                "dynamic versions",
                &ranges,
                path,
                range_severity,
            ));
        }
        if !snapshots.is_empty() {
            findings.push(version_finding(
                "version.snapshot",
                "-SNAPSHOT versions",
                &snapshots,
                path,
                Severity::Moderate,
            ));
        }
    }
    findings
}

#[cfg(test)]
mod gradle_tests {
    use super::*;
    use crate::format::gradle::Script;
    use std::path::Path;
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
        let unlocked = gradle_checks(&scripts, &[], false);
        assert_eq!(unlocked.len(), 1);
        assert_eq!(unlocked[0].code, "version.range");
        assert_eq!(unlocked[0].severity, Severity::Moderate);
        assert!(unlocked[0].message.contains("a.b:c:1.+, a.b:d:2.+"));
        let locked = gradle_checks(&scripts, &[], true);
        assert_eq!(locked[0].severity, Severity::Info);
    }

    #[test]
    fn snapshots_are_reported_apart_from_ranges_and_locking_does_not_lower_them() {
        let scripts = [script(
            r#"implementation("a.b:c:1.+"); implementation("a.b:d:2.0-SNAPSHOT")"#,
        )];
        for locked in [false, true] {
            let findings = gradle_checks(&scripts, &[], locked);
            let codes: Vec<&str> = findings.iter().map(|f| f.code.as_str()).collect();
            assert_eq!(codes, vec!["version.range", "version.snapshot"]);
            assert_eq!(findings[1].severity, Severity::Moderate);
            assert!(findings[1].message.contains("a.b:d:2.0-SNAPSHOT"));
            assert!(!findings[0].message.contains("SNAPSHOT"));
        }
    }

    #[test]
    fn long_lists_are_truncated() {
        let found: Vec<String> = (0..5).map(|i| format!("a:b{i}:1.+")).collect();
        let finding = version_finding(
            "version.range",
            "dynamic versions",
            &found,
            Path::new("/p/build.gradle"),
            Severity::Info,
        );
        assert!(finding.message.ends_with("a:b2:1.+, +2 more)"));
    }
}
