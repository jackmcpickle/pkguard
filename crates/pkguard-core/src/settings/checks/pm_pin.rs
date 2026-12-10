use super::{fixable_finding, pin_severity, setting_finding};
use crate::findings::{Finding, Severity};
use crate::fix::SettingsFix;
use crate::manager::{Manager, PackageManagerPin};
use crate::policy::Preset;
use std::collections::BTreeMap;
use std::path::Path;

/// Does `package.json#packageManager` pin this manager acceptably?
///
/// The rule varies: most managers just need the matching name, but yarn must
/// additionally be major 2 or later (yarn 1 is classic and unsupported). That
/// variation lives here so no caller has to know it.
fn is_pinned(pin: Option<&PackageManagerPin>, manager: Manager) -> bool {
    let Some(pin) = pin else {
        return false;
    };
    if pin.name != manager.name() {
        return false;
    }
    match manager {
        Manager::Yarn => pin.major >= 2,
        _ => true,
    }
}

/// The requirement, phrased for the user.
fn requirement(manager: Manager) -> String {
    match manager {
        Manager::Yarn => "package.json packageManager must be yarn@ major >= 2".to_string(),
        other => format!(
            "package.json packageManager must start with {}@",
            other.name()
        ),
    }
}

/// `pm.unpinned` for a manager whose `packageManager` pin is missing or wrong.
///
/// Takes the parsed pin rather than a pre-computed boolean, so the pin rule and
/// the message it produces stay in one place.
///
/// `fix` is `None` when the caller could not determine which version to pin;
/// the finding is then reported but not repairable.
#[must_use]
pub fn check(
    required: bool,
    pin: Option<&PackageManagerPin>,
    manager: Manager,
    preset: Preset,
    project_root: &Path,
    fix: Option<SettingsFix>,
) -> Vec<Finding> {
    if !required || is_pinned(pin, manager) {
        return Vec::new();
    }
    let manifest = project_root.join("package.json");
    let severity = pin_severity(preset);
    vec![match fix {
        Some(fix) => fixable_finding(
            "pm.unpinned",
            requirement(manager),
            severity,
            &manifest,
            manager,
            fix,
        ),
        None => setting_finding(
            "pm.unpinned",
            requirement(manager),
            severity,
            &manifest,
            manager,
        ),
    }]
}

/// `pm.unpinned` for Maven.
///
/// Maven has no `packageManager` field; the Maven
/// wrapper's `distributionUrl` is what pins the Maven version a project
/// builds with. Not fixable: generating the wrapper is `mvn wrapper:wrapper`,
/// which pkguard never runs.
#[must_use]
pub fn maven_check(
    required: bool,
    wrapper: Option<&std::collections::BTreeMap<String, String>>,
    preset: Preset,
    properties_path: &Path,
) -> Vec<Finding> {
    let pinned = wrapper
        .and_then(|w| w.get("distributionUrl"))
        .is_some_and(|url| !url.trim().is_empty());
    if !required || pinned {
        return Vec::new();
    }
    vec![setting_finding(
        "pm.unpinned",
        "Maven version must be pinned with the Maven wrapper (distributionUrl in .mvn/wrapper/maven-wrapper.properties)",
        pin_severity(preset),
        properties_path,
        Manager::Maven,
    )]
}

/// The Maven wrapper's downloads, checked like the Gradle wrapper's:
///
/// - a `distributionUrl` / `wrapperUrl` without the matching
///   `distributionSha256Sum` / `wrapperSha256Sum` → `pm.wrapper-unverified`:
///   the wrapper downloads Maven (and, for the jar-based wrapper, itself) and
///   runs it unchecked;
/// - either URL over plain http → `pm.wrapper-insecure`, always high.
///
/// Not fixable: the right hash comes from the download, which pkguard never
/// fetches. `wrapper` is the parsed properties file, `None` when it does not
/// exist (that case is `maven_check`'s `pm.unpinned`).
#[must_use]
pub fn maven_wrapper(
    wrapper: Option<&BTreeMap<String, String>>,
    wrapper_path: &Path,
    preset: Preset,
) -> Vec<Finding> {
    let Some(wrapper) = wrapper else {
        return Vec::new();
    };
    let url_of = |key: &str| wrapper.get(key).map(|u| u.trim()).filter(|u| !u.is_empty());
    let mut findings = Vec::new();
    if let Some(url) = ["distributionUrl", "wrapperUrl"]
        .into_iter()
        .filter_map(url_of)
        .find(|u| is_plain_http(u))
    {
        findings.push(setting_finding(
            "pm.wrapper-insecure",
            format!(
                "maven wrapper downloads must use https ({})",
                crate::maven::redact_url(url)
            ),
            Severity::High,
            wrapper_path,
            Manager::Maven,
        ));
    }
    let missing: Vec<&str> = [
        ("distributionUrl", "distributionSha256Sum"),
        ("wrapperUrl", "wrapperSha256Sum"),
    ]
    .into_iter()
    .filter(|(url, sum)| url_of(url).is_some() && url_of(sum).is_none())
    .map(|(_, sum)| sum)
    .collect();
    if !missing.is_empty() {
        findings.push(setting_finding(
            "pm.wrapper-unverified",
            format!(
                "maven-wrapper.properties must set {}",
                missing.join(" and ")
            ),
            pin_severity(preset),
            wrapper_path,
            Manager::Maven,
        ));
    }
    findings
}

fn is_plain_http(url: &str) -> bool {
    url.get(..7)
        .is_some_and(|scheme| scheme.eq_ignore_ascii_case("http://"))
}

/// The Gradle wrapper is Gradle's version pin: `gradlew` downloads exactly
/// the distribution `gradle-wrapper.properties` names.
///
/// - no wrapper → `pm.unpinned`, under the same `require_pm_pin` switch the
///   node managers' `packageManager` pin answers to;
/// - no `distributionSha256Sum` → `pm.wrapper-unverified`: the download is
///   run as the build tool without any integrity check;
/// - a plain-http `distributionUrl` → `pm.wrapper-insecure`, always high —
///   whoever sits on the path picks the build tool.
///
/// `wrapper` is the parsed properties file, `None` when it does not exist.
#[must_use]
pub fn gradle_wrapper(
    required: bool,
    wrapper: Option<&BTreeMap<String, String>>,
    wrapper_path: &Path,
    preset: Preset,
) -> Vec<Finding> {
    let Some(props) = wrapper else {
        if !required {
            return Vec::new();
        }
        return vec![setting_finding(
            "pm.unpinned",
            "gradle wrapper must pin the Gradle version (gradle/wrapper/gradle-wrapper.properties)",
            pin_severity(preset),
            wrapper_path,
            Manager::Gradle,
        )];
    };
    let mut findings = Vec::new();
    let url = props.get("distributionUrl").map_or("", |url| url.trim());
    if is_plain_http(url) {
        findings.push(setting_finding(
            "pm.wrapper-insecure",
            format!("gradle wrapper distributionUrl must use https ({url})"),
            Severity::High,
            wrapper_path,
            Manager::Gradle,
        ));
    }
    let checksum = props
        .get("distributionSha256Sum")
        .map(|sum| sum.trim())
        .filter(|sum| !sum.is_empty());
    if checksum.is_none() {
        findings.push(setting_finding(
            "pm.wrapper-unverified",
            "gradle wrapper must set distributionSha256Sum",
            pin_severity(preset),
            wrapper_path,
            Manager::Gradle,
        ));
    }
    findings
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pin(field: &str) -> PackageManagerPin {
        PackageManagerPin::parse(field).unwrap()
    }

    #[test]
    fn a_matching_name_pins_most_managers() {
        assert!(is_pinned(Some(&pin("npm@10.2.0")), Manager::Npm));
        assert!(is_pinned(Some(&pin("pnpm@9.0.0")), Manager::Pnpm));
        assert!(is_pinned(Some(&pin("bun@1.1.0")), Manager::Bun));
    }

    #[test]
    fn a_pin_for_another_manager_does_not_count() {
        assert!(!is_pinned(Some(&pin("pnpm@9.0.0")), Manager::Npm));
        assert!(!is_pinned(Some(&pin("npm@10.0.0")), Manager::Pnpm));
        assert!(!is_pinned(None, Manager::Npm));
    }

    #[test]
    fn yarn_classic_is_not_an_acceptable_pin() {
        assert!(!is_pinned(Some(&pin("yarn@1.22.19")), Manager::Yarn));
        assert!(is_pinned(Some(&pin("yarn@2.0.0")), Manager::Yarn));
        assert!(is_pinned(Some(&pin("yarn@4.1.0")), Manager::Yarn));
    }

    #[test]
    fn messages_name_the_manager() {
        assert_eq!(
            requirement(Manager::Npm),
            "package.json packageManager must start with npm@"
        );
        assert_eq!(
            requirement(Manager::Yarn),
            "package.json packageManager must be yarn@ major >= 2"
        );
    }

    #[test]
    fn nothing_is_reported_when_the_pin_is_not_required() {
        assert_eq!(
            check(
                false,
                None,
                Manager::Npm,
                Preset::Strict,
                Path::new("/p"),
                None
            ),
            Vec::<Finding>::new()
        );
    }

    #[test]
    fn the_finding_points_at_the_manifest() {
        let findings = check(
            true,
            None,
            Manager::Npm,
            Preset::Standard,
            Path::new("/p"),
            None,
        );
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].code, "pm.unpinned");
        assert!(findings[0].path.ends_with("package.json"));
    }

    /// Without a version to pin there is nothing to write, so the finding must
    /// not claim to be fixable.
    #[test]
    fn an_unfixable_pin_is_reported_but_not_marked_fixable() {
        let findings = check(
            true,
            None,
            Manager::Bun,
            Preset::Standard,
            Path::new("/p"),
            None,
        );
        assert!(!findings[0].fixable);
        assert!(findings[0].fix.is_none());
    }

    #[test]
    fn a_supplied_fix_makes_the_pin_repairable() {
        let fix = SettingsFix::new(
            Path::new("/p/package.json"),
            crate::fix::ConfigFormat::Json,
            vec![crate::fix::ConfigEdit::set("packageManager", "bun@1.3.13")],
        );
        let findings = check(
            true,
            None,
            Manager::Bun,
            Preset::Standard,
            Path::new("/p"),
            Some(fix.clone()),
        );
        assert!(findings[0].fixable);
        assert_eq!(findings[0].fix.as_ref(), Some(&fix));
    }

    fn wrapper(raw: &str) -> BTreeMap<String, String> {
        crate::format::gradle::parse_properties(raw)
    }

    fn gradle_codes(
        props: Option<&BTreeMap<String, String>>,
        preset: Preset,
    ) -> Vec<(String, Severity)> {
        gradle_wrapper(
            true,
            props,
            Path::new("/p/gradle/wrapper/gradle-wrapper.properties"),
            preset,
        )
        .into_iter()
        .map(|f| (f.code, f.severity))
        .collect()
    }

    #[test]
    fn a_checksummed_https_wrapper_is_clean() {
        let props = wrapper(
            "distributionSha256Sum=abc123\ndistributionUrl=https\\://services.gradle.org/distributions/gradle-8.14-bin.zip\n",
        );
        assert_eq!(gradle_codes(Some(&props), Preset::Strict), Vec::new());
    }

    #[test]
    fn no_wrapper_is_an_unpinned_gradle_unless_pins_are_not_required() {
        assert_eq!(
            gradle_codes(None, Preset::Standard),
            vec![("pm.unpinned".to_string(), Severity::Info)]
        );
        assert_eq!(
            gradle_wrapper(false, None, Path::new("/p"), Preset::Strict),
            Vec::<Finding>::new()
        );
    }

    #[test]
    fn an_unchecksummed_wrapper_scales_with_the_preset() {
        let props = wrapper("distributionUrl=https\\://services.gradle.org/x.zip\n");
        assert_eq!(
            gradle_codes(Some(&props), Preset::Standard),
            vec![("pm.wrapper-unverified".to_string(), Severity::Info)]
        );
        assert_eq!(
            gradle_codes(Some(&props), Preset::Strict),
            vec![("pm.wrapper-unverified".to_string(), Severity::High)]
        );
    }

    #[test]
    fn a_plain_http_distribution_is_always_high() {
        let props = wrapper(
            "distributionSha256Sum=abc\ndistributionUrl=HTTP\\://mirror.example/gradle.zip\n",
        );
        assert_eq!(
            gradle_codes(Some(&props), Preset::Relaxed),
            vec![("pm.wrapper-insecure".to_string(), Severity::High)]
        );
    }
}
