use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Info,
    Low,
    Moderate,
    High,
    Critical,
}

impl Severity {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Critical => "critical",
            Self::High => "high",
            Self::Moderate => "moderate",
            Self::Low => "low",
            Self::Info => "info",
        }
    }
}

impl std::fmt::Display for Severity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum FindingKind {
    Settings,
    Advisory,
    LeftoverLockfile,
    UnsupportedPm,
    MissingBinary,
    NotUsingUv,
    Deprecated,
    Quarantine,
}

impl FindingKind {
    #[must_use]
    pub const fn is_advisory(self) -> bool {
        matches!(self, Self::Advisory | Self::Deprecated | Self::Quarantine)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Finding {
    pub kind: FindingKind,
    pub code: String,
    pub message: String,
    /// Extra context copied verbatim from the package manager's own audit
    /// output — version ranges, advisory URL, CVSS vector. Kept raw rather than
    /// reinterpreted so it stays correct as upstream formats change; rendered
    /// on a continuation line under the row.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    pub severity: Severity,
    pub path: String,
    pub fixable: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub manager: Option<crate::manager::Manager>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub package: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub current_version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fix_version: Option<String>,
    /// How `--fix` repairs this finding. `None` whenever `fixable` is false;
    /// `settings::checks` keeps the two in step (see the consistency test).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fix: Option<crate::fix::SettingsFix>,
}

pub mod codes {
    /// Every settings, agentic and discovery code pkguard can emit.
    ///
    /// CI pipelines and SARIF consumers key on these, so they are a contract:
    /// add a code here when a check emits a new one (the
    /// `every_emitted_settings_code_is_registered` test fails otherwise), and
    /// never rename or remove a released one.
    ///
    /// Advisory findings additionally use their upstream advisory id as the
    /// code.
    pub const STATIC_FINDING_CODES: [&str; 58] = [
        "advisory.abandoned",
        "advisory.unknown",
        "advisory.yanked",
        "agentic.cache-disabled",
        "audit.blocking-disabled",
        "audit.disabled",
        "audit.exceptions",
        "audit.malware-disabled",
        "cache.path-committed",
        "config.invalid",
        "integrity.checksum-relaxed",
        "integrity.fingerprint-relaxed",
        "integrity.hardened-mode",
        "integrity.strict-ssl",
        "integrity.verification-missing",
        "integrity.verification-relaxed",
        "layout.pnp",
        "layout.shamefully-hoist",
        "lockfile.leftover",
        "lockfile.missing",
        "lockfile.out-of-sync",
        "lockfile.run-verify",
        "lockfile.trust-bypass",
        "min-age.disabled",
        "min-age.exclude-all",
        "min-age.missing-time",
        "min-age.non-strict",
        "overrides.legacy-location",
        "overrides.present",
        "pm.missing-binary",
        "pm.multiple-node",
        "pm.multiple-python",
        "pm.unpinned",
        "pm.unsupported",
        "pm.wrapper-insecure",
        "pm.wrapper-unverified",
        "provenance.exclude-all",
        "provenance.ignore-after",
        "provenance.no-downgrade",
        "python.not-uv",
        "registry.deprecated",
        "registry.mismatch",
        "registry.unpinned",
        "scripts.allowlist-advisory",
        "scripts.allowlist-masked",
        "scripts.bypass-enabled",
        "scripts.legacy-config",
        "scripts.non-strict",
        "scripts.pin-missing",
        "scripts.unrestricted",
        "source-fallback.enabled",
        "source.branch-ref",
        "source.git-unrestricted",
        "source.non-registry",
        "source.unversioned",
        "version.plugin-unpinned",
        "version.range",
        "version.snapshot",
    ];
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn severity_orders_from_info_to_critical() {
        assert!(Severity::Critical > Severity::High);
        assert!(Severity::High > Severity::Moderate);
        assert!(Severity::Moderate > Severity::Low);
        assert!(Severity::Low > Severity::Info);
    }

    #[test]
    fn severity_serializes_lowercase() {
        assert_eq!(serde_json::to_string(&Severity::High).unwrap(), "\"high\"");
        assert_eq!(
            serde_json::from_str::<Severity>("\"moderate\"").unwrap(),
            Severity::Moderate
        );
    }

    // Pins the released codes so a rename or removal fails here. New codes
    // go into both this list and STATIC_FINDING_CODES.
    #[test]
    fn static_finding_codes_are_frozen() {
        let expected = [
            "advisory.abandoned",
            "advisory.unknown",
            "advisory.yanked",
            "agentic.cache-disabled",
            "audit.blocking-disabled",
            "audit.disabled",
            "audit.exceptions",
            "audit.malware-disabled",
            "cache.path-committed",
            "config.invalid",
            "integrity.checksum-relaxed",
            "integrity.fingerprint-relaxed",
            "integrity.hardened-mode",
            "integrity.strict-ssl",
            "integrity.verification-missing",
            "integrity.verification-relaxed",
            "layout.pnp",
            "layout.shamefully-hoist",
            "lockfile.leftover",
            "lockfile.missing",
            "lockfile.out-of-sync",
            "lockfile.run-verify",
            "lockfile.trust-bypass",
            "min-age.disabled",
            "min-age.exclude-all",
            "min-age.missing-time",
            "min-age.non-strict",
            "overrides.legacy-location",
            "overrides.present",
            "pm.missing-binary",
            "pm.multiple-node",
            "pm.multiple-python",
            "pm.unpinned",
            "pm.unsupported",
            "pm.wrapper-insecure",
            "pm.wrapper-unverified",
            "provenance.exclude-all",
            "provenance.ignore-after",
            "provenance.no-downgrade",
            "python.not-uv",
            "registry.deprecated",
            "registry.mismatch",
            "registry.unpinned",
            "scripts.allowlist-advisory",
            "scripts.allowlist-masked",
            "scripts.bypass-enabled",
            "scripts.legacy-config",
            "scripts.non-strict",
            "scripts.pin-missing",
            "scripts.unrestricted",
            "source-fallback.enabled",
            "source.branch-ref",
            "source.git-unrestricted",
            "source.non-registry",
            "source.unversioned",
            "version.plugin-unpinned",
            "version.range",
            "version.snapshot",
        ];
        assert_eq!(codes::STATIC_FINDING_CODES, expected);
    }

    #[test]
    fn finding_kind_serializes_kebab_case() {
        assert_eq!(
            serde_json::to_string(&FindingKind::MissingBinary).unwrap(),
            "\"missing-binary\""
        );
        assert_eq!(
            serde_json::to_string(&FindingKind::LeftoverLockfile).unwrap(),
            "\"leftover-lockfile\""
        );
    }

    #[test]
    fn advisory_kinds_are_advisory_deprecated_quarantine() {
        assert!(FindingKind::Advisory.is_advisory());
        assert!(FindingKind::Deprecated.is_advisory());
        assert!(FindingKind::Quarantine.is_advisory());
        assert!(!FindingKind::Settings.is_advisory());
        assert!(!FindingKind::MissingBinary.is_advisory());
    }

    /// Every string literal handed to a finding constructor (or written as a
    /// `code:` field) in non-test source, with the file it came from.
    fn emitted_code_literals() -> Vec<(String, String)> {
        const MARKERS: [&str; 5] = [
            "setting_finding(",
            "fixable_finding(",
            "advice_finding(",
            "version_finding(",
            "code:",
        ];
        fn walk(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
            for entry in std::fs::read_dir(dir).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    walk(&path, out);
                } else if path.extension().is_some_and(|e| e == "rs") {
                    out.push(path);
                }
            }
        }
        let mut files = Vec::new();
        walk(
            &std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src"),
            &mut files,
        );
        let mut found = Vec::new();
        for file in files {
            let src = std::fs::read_to_string(&file).unwrap();
            // Unit tests construct findings with made-up codes on purpose.
            let src = src.split("#[cfg(test)]").next().unwrap_or_default();
            for marker in MARKERS {
                for (at, _) in src.match_indices(marker) {
                    let rest = src[at + marker.len()..].trim_start();
                    let Some(literal) = rest.strip_prefix('"') else {
                        continue;
                    };
                    let Some(end) = literal.find('"') else {
                        continue;
                    };
                    found.push((literal[..end].to_string(), file.display().to_string()));
                }
            }
        }
        found
    }

    #[test]
    fn every_emitted_settings_code_is_registered() {
        let emitted = emitted_code_literals();
        // Guard the scanner itself: if a refactor renames the constructors,
        // this test must fail loudly instead of passing on an empty set.
        assert!(
            emitted.len() > 70,
            "found only {} code literals; has setting_finding been renamed?",
            emitted.len()
        );
        let unregistered: Vec<_> = emitted
            .iter()
            .filter(|(code, _)| !codes::STATIC_FINDING_CODES.contains(&code.as_str()))
            .collect();
        assert!(
            unregistered.is_empty(),
            "finding codes emitted but missing from STATIC_FINDING_CODES: {unregistered:?}"
        );
    }
}
