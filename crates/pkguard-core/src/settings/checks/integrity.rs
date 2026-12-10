use super::{default_reliance_severity, fix_for, fixable_finding, pin_severity, setting_finding};
use crate::findings::{Finding, Severity};
use crate::fix::ConfigEdit;
use crate::format::gradle::VerificationConfig;
use crate::format::yaml::{self, Yaml};
use crate::manager::Manager;
use crate::maven::MavenProject;
use crate::policy::Preset;
use std::path::Path;

const STRICT_CHECKSUMS: [&str; 2] = ["-C", "--strict-checksums"];
const LAX_CHECKSUMS: [&str; 2] = ["-c", "--lax-checksums"];
const CHECKSUM_PROPERTY: &str = "aether.checksums.checksumPolicy";

/// Why Maven's checksum policy is not `fail`, or `None` when it is.
///
/// A global policy from the command line (`-C`, `-c`, or the resolver
/// property) overrides every repository's own `<checksumPolicy>`, so it is
/// consulted first. Without one, a repository explicitly set to `warn` or
/// `ignore` is the most specific answer; failing that, Maven's default for
/// every repository, Central included, is `warn`.
fn maven_checksum_gap(project: &MavenProject) -> Option<(String, Severity)> {
    let property = project.system_property(CHECKSUM_PROPERTY);
    if project.has_arg(&LAX_CHECKSUMS) || property.is_some_and(|p| p != "fail") {
        return Some((
            "Maven checksums are relaxed in .mvn/maven.config; use --strict-checksums".into(),
            Severity::High,
        ));
    }
    if project.has_arg(&STRICT_CHECKSUMS) || property == Some("fail") {
        return None;
    }
    let settings_repos = project.settings.iter().flat_map(|s| &s.repositories);
    let relaxed = project
        .reactor
        .iter()
        .flat_map(|pom| &pom.repositories)
        .chain(settings_repos)
        .find(|repo| repo.checksum_policies.iter().any(|p| p != "fail"));
    if let Some(repo) = relaxed {
        let label = if repo.id.is_empty() {
            crate::maven::redact_url(&repo.url)
        } else {
            repo.id.clone()
        };
        return Some((
            format!(
                "Maven repository {label} relaxes checksumPolicy; set --strict-checksums in .mvn/maven.config"
            ),
            Severity::High,
        ));
    }
    Some((
        "Maven only warns on checksum mismatches by default; set --strict-checksums in .mvn/maven.config".into(),
        Severity::Moderate,
    ))
}

/// `integrity.checksum-relaxed` for Maven. Fixed by adding
/// `--strict-checksums` to `.mvn/maven.config` (and dropping any lax flag),
/// which overrides every repository's own policy.
#[must_use]
pub fn maven_checksums(project: &MavenProject, config_path: &Path, preset: Preset) -> Vec<Finding> {
    let Some((message, severity)) = maven_checksum_gap(project) else {
        return Vec::new();
    };
    let severity = if preset == Preset::Strict {
        Severity::High
    } else {
        severity
    };
    let mut edits: Vec<ConfigEdit> = LAX_CHECKSUMS
        .iter()
        .filter(|flag| project.has_arg(&[flag]))
        .map(|flag| ConfigEdit::unset(*flag))
        .collect();
    if project.system_property(CHECKSUM_PROPERTY).is_some() {
        edits.push(ConfigEdit::unset(format!("-D{CHECKSUM_PROPERTY}")));
    }
    edits.push(ConfigEdit::set("--strict-checksums", true));
    vec![fixable_finding(
        "integrity.checksum-relaxed",
        message,
        severity,
        config_path,
        Manager::Maven,
        fix_for(Manager::Maven, config_path, edits),
    )]
}

/// `integrity.wrapper-unverified`: the Maven wrapper's download is unchecked.
///
/// The wrapper downloads Maven (and, for the jar-based wrapper, itself) and
/// runs it. Without the published
/// SHA-256 beside each URL, that download is trusted unverified.
///
/// Not fixable: the right hash comes from the download, which pkguard never
/// fetches.
#[must_use]
pub fn maven_wrapper(project: &MavenProject, properties_path: &Path) -> Vec<Finding> {
    let Some(wrapper) = &project.wrapper else {
        return Vec::new();
    };
    let missing: Vec<&str> = [
        ("distributionUrl", "distributionSha256Sum"),
        ("wrapperUrl", "wrapperSha256Sum"),
    ]
    .iter()
    .filter(|(url, sum)| {
        wrapper.get(*url).is_some_and(|u| !u.is_empty())
            && wrapper.get(*sum).is_none_or(String::is_empty)
    })
    .map(|(_, sum)| *sum)
    .collect();
    if missing.is_empty() {
        return Vec::new();
    }
    vec![setting_finding(
        "integrity.wrapper-unverified",
        format!(
            "maven-wrapper.properties must set {}",
            missing.join(" and ")
        ),
        Severity::Moderate,
        properties_path,
        Manager::Maven,
    )]
}

pub fn yarn_checks(yarnrc: &Yaml, yarnrc_path: &Path) -> Vec<Finding> {
    let mut findings = Vec::new();
    if let Some(behavior) = yaml::get(yarnrc, "checksumBehavior").and_then(yaml::as_str) {
        if behavior != "throw" {
            findings.push(fixable_finding(
                "integrity.checksum-relaxed",
                "yarn checksumBehavior must be \"throw\"",
                Severity::High,
                yarnrc_path,
                Manager::Yarn,
                fix_for(
                    Manager::Yarn,
                    yarnrc_path,
                    vec![ConfigEdit::set("checksumBehavior", "throw")],
                ),
            ));
        }
    }
    if yaml::is_false(yaml::get(yarnrc, "enableStrictSsl")) {
        findings.push(fixable_finding(
            "integrity.strict-ssl",
            "yarn enableStrictSsl must not be false",
            Severity::High,
            yarnrc_path,
            Manager::Yarn,
            fix_for(
                Manager::Yarn,
                yarnrc_path,
                vec![ConfigEdit::set("enableStrictSsl", true)],
            ),
        ));
    }
    if yaml::is_false(yaml::get(yarnrc, "enableHardenedMode")) {
        findings.push(fixable_finding(
            "integrity.hardened-mode",
            "yarn enableHardenedMode must not be false",
            Severity::Moderate,
            yarnrc_path,
            Manager::Yarn,
            fix_for(
                Manager::Yarn,
                yarnrc_path,
                vec![ConfigEdit::set("enableHardenedMode", true)],
            ),
        ));
    }
    findings
}

/// Gradle dependency verification (`gradle/verification-metadata.xml`): the
/// build fails on any artifact whose checksum the file does not list.
///
/// - absent → `integrity.verification-missing`. It is opt-in hardening, so it
///   carries pin severity like the other "you have not pinned this" findings.
/// - `verify-metadata` false → `integrity.verification-relaxed` at moderate:
///   POM and module metadata, which decide what gets fetched, go unchecked.
/// - `verify-signatures` off (Gradle's default) → `integrity.verification-relaxed`
///   at default-reliance severity: checksums still hold, but nothing ties a
///   new release to its publisher when someone regenerates them.
#[must_use]
pub fn gradle_verification(
    verification: Option<VerificationConfig>,
    path: &Path,
    preset: Preset,
) -> Vec<Finding> {
    let Some(config) = verification else {
        return vec![setting_finding(
            "integrity.verification-missing",
            "gradle dependency verification must be enabled (gradle/verification-metadata.xml)",
            pin_severity(preset),
            path,
            Manager::Gradle,
        )];
    };
    let mut findings = Vec::new();
    if config.verify_metadata == Some(false) {
        findings.push(setting_finding(
            "integrity.verification-relaxed",
            "gradle verify-metadata must not be false",
            Severity::Moderate,
            path,
            Manager::Gradle,
        ));
    }
    if config.verify_signatures != Some(true) {
        findings.push(setting_finding(
            "integrity.verification-relaxed",
            "gradle verify-signatures should be true",
            default_reliance_severity(preset),
            path,
            Manager::Gradle,
        ));
    }
    findings
}

#[cfg(test)]
mod gradle_tests {
    use super::*;

    fn codes(findings: &[Finding]) -> Vec<(&str, Severity)> {
        findings
            .iter()
            .map(|f| (f.code.as_str(), f.severity))
            .collect()
    }

    const fn config(metadata: Option<bool>, signatures: Option<bool>) -> VerificationConfig {
        VerificationConfig {
            verify_metadata: metadata,
            verify_signatures: signatures,
        }
    }

    #[test]
    fn missing_verification_scales_with_the_preset() {
        let path = Path::new("/p/gradle/verification-metadata.xml");
        assert_eq!(
            codes(&gradle_verification(None, path, Preset::Standard)),
            vec![("integrity.verification-missing", Severity::Info)]
        );
        assert_eq!(
            codes(&gradle_verification(None, path, Preset::Strict)),
            vec![("integrity.verification-missing", Severity::High)]
        );
    }

    #[test]
    fn full_verification_is_clean() {
        let full = config(Some(true), Some(true));
        assert_eq!(
            gradle_verification(Some(full), Path::new("/p"), Preset::Strict),
            Vec::<Finding>::new()
        );
    }

    #[test]
    fn checksums_without_signatures_is_advice_unless_strict() {
        let no_sigs = config(None, Some(false));
        assert_eq!(
            codes(&gradle_verification(
                Some(no_sigs),
                Path::new("/p"),
                Preset::Standard
            )),
            vec![("integrity.verification-relaxed", Severity::Info)]
        );
        assert_eq!(
            codes(&gradle_verification(
                Some(no_sigs),
                Path::new("/p"),
                Preset::Strict
            )),
            vec![("integrity.verification-relaxed", Severity::Moderate)]
        );
    }

    #[test]
    fn unverified_metadata_is_moderate() {
        let relaxed = config(Some(false), Some(true));
        assert_eq!(
            codes(&gradle_verification(
                Some(relaxed),
                Path::new("/p"),
                Preset::Standard
            )),
            vec![("integrity.verification-relaxed", Severity::Moderate)]
        );
    }

    #[test]
    fn every_gradle_integrity_finding_is_unfixable() {
        let findings = gradle_verification(None, Path::new("/p"), Preset::Strict);
        assert!(findings.iter().all(|f| !f.fixable && f.fix.is_none()));
    }
}
