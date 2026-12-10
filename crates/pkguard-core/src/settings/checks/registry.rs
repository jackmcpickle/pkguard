use super::{fixable_finding, pin_severity, setting_finding};
use crate::config::ResolvedSettings;
use crate::findings::Finding;
use crate::findings::Severity;
use crate::fix::SettingsFix;
use crate::manager::Manager;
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
