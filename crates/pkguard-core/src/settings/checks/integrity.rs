use super::{default_reliance_severity, fix_for, fixable_finding, pin_severity, setting_finding};
use crate::findings::{Finding, Severity};
use crate::fix::ConfigEdit;
use crate::format::gradle::VerificationConfig;
use crate::format::yaml::{self, Yaml};
use crate::manager::Manager;
use crate::policy::Preset;
use std::path::Path;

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
