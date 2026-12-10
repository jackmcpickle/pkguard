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
