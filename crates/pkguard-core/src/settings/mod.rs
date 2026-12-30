pub mod checks;

use crate::clock::Clock;
use crate::config::ResolvedSettings;
use crate::discover::{DetectedManager, Role};
use crate::findings::Finding;
use crate::manager::Manager;
use std::path::Path;

/// What the settings audit needs to know about the world outside the config
/// files, gathered by the caller.
///
/// `audit_manager_settings` may not spawn a subprocess, but two fixes need
/// answers only the outside world has: which version of the package manager is
/// installed, and whether this project already points at a private registry.
/// Passing them in keeps the audit pure and testable.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProjectFacts {
    /// Version reported by *this* manager's binary, used to pin
    /// `package.json#packageManager` when `--fix` repairs `pm.unpinned`.
    /// `None` leaves the finding unfixable — a pin without a version is worse
    /// than no pin.
    pub pm_version: Option<String>,
    /// A registry this project already pins under some manager. An internal
    /// proxy that is already in use must win over the public default when
    /// `--fix` pins a registry for a second manager.
    pub existing_registry: Option<String>,
}

/// Pure-file settings audit for one detected manager.
///
/// Reads config files under the project root; never spawns anything. `clock`
/// is only consulted by uv's `exclude-newer` date check, but it is taken here
/// so the whole settings audit can be driven at a fixed instant.
pub fn audit_manager_settings(
    project_root: &Path,
    manager: &DetectedManager,
    settings: &ResolvedSettings,
    facts: &ProjectFacts,
    clock: &dyn Clock,
) -> Vec<Finding> {
    match manager.role {
        Role::Leftover => vec![checks::leftover_finding(project_root, manager)],
        Role::Unsupported => vec![checks::unsupported_finding(project_root, manager)],
        Role::Primary => match manager.manager {
            Manager::Npm => checks::npm_settings(project_root, manager, settings, facts),
            Manager::Pnpm => checks::pnpm_settings(project_root, manager, settings, facts),
            Manager::Yarn => checks::yarn_settings(project_root, manager, settings, facts),
            Manager::Bun => checks::bun_settings(project_root, manager, settings, facts),
            Manager::Uv => checks::uv_settings(project_root, manager, settings, clock),
            Manager::Cargo => checks::cargo_settings(project_root, manager, settings),
            Manager::Composer => checks::composer_settings(project_root, manager, settings),
            Manager::Bundler => checks::bundler_settings(project_root, manager, settings),
            Manager::Maven => checks::maven_settings(project_root, manager, settings),
            Manager::Gradle => checks::gradle_settings(project_root, manager, settings),
            Manager::SwiftPm => checks::swiftpm_settings(project_root, manager, settings),
            Manager::Cocoapods => checks::cocoapods_settings(project_root, manager, settings),
            Manager::Poetry | Manager::Pip | Manager::Pipenv => {
                vec![checks::python_not_uv(project_root, manager.manager)]
            }
        },
    }
}

#[cfg(test)]
mod tests {

    /// 2024-06-01. uv's `exclude-newer` date check consults the clock, so tests
    /// pin it rather than drifting with the wall clock.
    fn test_clock() -> crate::clock::FixedClock {
        crate::clock::FixedClock::at_day(19_875)
    }
    use super::*;
    use crate::config::{parse_config, resolve_settings, ConfigFile};
    use crate::discover::Role;
    use crate::findings::Severity;
    use crate::fix::{ConfigEdit, ConfigFormat, ConfigValue, SettingsFix};
    use std::collections::BTreeMap;
    use std::fs;
    use std::path::PathBuf;

    struct Fixture {
        _tmp: tempfile::TempDir,
        root: PathBuf,
    }

    fn fixture() -> Fixture {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().to_path_buf();
        fs::write(root.join("package.json"), "{}").unwrap();
        fs::write(root.join("package-lock.json"), "lock").unwrap();
        Fixture { _tmp: tmp, root }
    }

    fn npm_manager(root: &Path, with_lockfile: bool) -> DetectedManager {
        DetectedManager {
            manager: Manager::Npm,
            role: Role::Primary,
            lockfile_path: with_lockfile.then(|| root.join("package-lock.json")),
            config_path: root.join(".npmrc").exists().then(|| root.join(".npmrc")),
        }
    }

    fn settings_for(config_toml: &str) -> ResolvedSettings {
        let cfg: ConfigFile = parse_config(config_toml).unwrap();
        resolve_settings(&cfg, "npm")
    }

    fn codes(findings: &[Finding]) -> Vec<&str> {
        let mut codes: Vec<&str> = findings.iter().map(|f| f.code.as_str()).collect();
        codes.sort_unstable();
        codes
    }

    fn audit(fx: &Fixture, config_toml: &str) -> Vec<Finding> {
        let manager = npm_manager(&fx.root, fx.root.join("package-lock.json").exists());
        audit_manager_settings(
            &fx.root,
            &manager,
            &settings_for(config_toml),
            &ProjectFacts::default(),
            &test_clock(),
        )
    }

    #[test]
    fn bare_npm_repo_under_standard_preset_flags_the_baseline_set() {
        let fx = fixture();
        let findings = audit(&fx, "preset = \"standard\"");
        assert_eq!(
            codes(&findings),
            vec![
                "audit.disabled",
                "min-age.disabled",
                "pm.unpinned",
                "registry.unpinned",
                "scripts.pin-missing",
                "scripts.unrestricted",
            ]
        );
        // scripts.unrestricted is a hard setting; registry.unpinned is
        // pin-severity (info under standard); pin-missing default-reliance advice
        let by_code = |c: &str| findings.iter().find(|f| f.code == c).unwrap();
        assert_eq!(by_code("scripts.unrestricted").severity, Severity::High);
        assert_eq!(by_code("registry.unpinned").severity, Severity::Info);
        assert_eq!(by_code("scripts.pin-missing").severity, Severity::Info);
        assert_eq!(by_code("audit.disabled").severity, Severity::High);
    }

    #[test]
    fn compliant_npm_repo_is_clean() {
        let fx = fixture();
        fs::write(
            fx.root.join(".npmrc"),
            "ignore-scripts=true\nallow-scripts-pin=true\naudit=true\naudit-level=high\nmin-release-age=1\nregistry=https://registry.npmjs.org/\n",
        )
        .unwrap();
        fs::write(
            fx.root.join("package.json"),
            r#"{"packageManager": "npm@12.0.0"}"#,
        )
        .unwrap();
        assert_eq!(audit(&fx, "preset = \"standard\""), Vec::<Finding>::new());
    }

    #[test]
    fn relaxed_preset_skips_scripts_and_min_age() {
        let fx = fixture();
        let findings = audit(&fx, "preset = \"relaxed\"");
        // relaxed: ignore_scripts=false, min_age=0, require_pm_pin=false
        assert_eq!(
            codes(&findings),
            vec!["audit.disabled", "registry.unpinned"]
        );
    }

    #[test]
    fn missing_lockfile_is_flagged_high() {
        let fx = fixture();
        fs::remove_file(fx.root.join("package-lock.json")).unwrap();
        let findings = audit(&fx, "preset = \"standard\"");
        let lockfile = findings
            .iter()
            .find(|f| f.code == "lockfile.missing")
            .unwrap();
        assert_eq!(lockfile.severity, Severity::High);
    }

    #[test]
    fn dangerous_script_bypass_is_flagged() {
        let fx = fixture();
        fs::write(
            fx.root.join(".npmrc"),
            "ignore-scripts=true\ndangerously-allow-all-scripts=true\n",
        )
        .unwrap();
        let findings = audit(&fx, "preset = \"standard\"");
        assert!(codes(&findings).contains(&"scripts.bypass-enabled"));
    }

    #[test]
    fn registry_mismatch_when_policy_pins_a_registry() {
        let fx = fixture();
        fs::write(
            fx.root.join(".npmrc"),
            "registry=https://evil.example.com\n",
        )
        .unwrap();
        let findings = audit(
            &fx,
            "preset = \"strict\"\n[policy]\nregistry = \"https://registry.corp.dev\"",
        );
        let mismatch = findings
            .iter()
            .find(|f| f.code == "registry.mismatch")
            .unwrap();
        // pin severity under strict is high
        assert_eq!(mismatch.severity, Severity::High);
    }

    #[test]
    fn allow_scripts_interplay() {
        let fx = fixture();
        fs::write(
            fx.root.join("package.json"),
            r#"{"packageManager": "npm@11.0.0", "allowScripts": {"esbuild": true}}"#,
        )
        .unwrap();
        // allowScripts without strict-allow-scripts: unrestricted + advisory note
        let findings = audit(&fx, "preset = \"standard\"");
        let found = codes(&findings);
        assert!(found.contains(&"scripts.unrestricted"));
        assert!(found.contains(&"scripts.allowlist-advisory"));

        // with strict-allow-scripts=true it satisfies enforcement
        fs::write(fx.root.join(".npmrc"), "strict-allow-scripts=true\n").unwrap();
        let findings = audit(&fx, "preset = \"standard\"");
        assert!(!codes(&findings).contains(&"scripts.unrestricted"));

        // ignore-scripts=true masks the allowlist: advice finding
        fs::write(fx.root.join(".npmrc"), "ignore-scripts=true\n").unwrap();
        let findings = audit(&fx, "preset = \"standard\"");
        assert!(codes(&findings).contains(&"scripts.allowlist-masked"));
    }

    #[test]
    fn trailing_slash_registries_compare_equal() {
        let fx = fixture();
        fs::write(
            fx.root.join(".npmrc"),
            "registry=https://registry.npmjs.org\n",
        )
        .unwrap();
        let findings = audit(&fx, "preset = \"standard\"");
        assert!(!codes(&findings).contains(&"registry.unpinned"));
        assert!(!codes(&findings).contains(&"registry.mismatch"));
    }

    fn pnpm_fixture() -> Fixture {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().to_path_buf();
        fs::write(root.join("package.json"), "{}").unwrap();
        fs::write(root.join("pnpm-lock.yaml"), "lockfileVersion: '9.0'\n").unwrap();
        Fixture { _tmp: tmp, root }
    }

    fn pnpm_manager(root: &Path, with_lockfile: bool) -> DetectedManager {
        DetectedManager {
            manager: Manager::Pnpm,
            role: Role::Primary,
            lockfile_path: with_lockfile.then(|| root.join("pnpm-lock.yaml")),
            config_path: root
                .join("pnpm-workspace.yaml")
                .exists()
                .then(|| root.join("pnpm-workspace.yaml")),
        }
    }

    fn audit_pnpm(fx: &Fixture, config_toml: &str) -> Vec<Finding> {
        let cfg: ConfigFile = parse_config(config_toml).unwrap();
        let manager = pnpm_manager(&fx.root, fx.root.join("pnpm-lock.yaml").exists());
        audit_manager_settings(
            &fx.root,
            &manager,
            &resolve_settings(&cfg, "pnpm"),
            &ProjectFacts::default(),
            &test_clock(),
        )
    }

    #[test]
    fn bare_pnpm_repo_under_standard_preset_flags_the_baseline_set() {
        let fx = pnpm_fixture();
        let findings = audit_pnpm(&fx, "preset = \"standard\"");
        assert_eq!(
            codes(&findings),
            vec![
                "audit.disabled",
                "lockfile.run-verify",
                "pm.unpinned",
                "provenance.no-downgrade",
                "registry.unpinned",
                "scripts.unrestricted",
            ]
        );
        let by_code = |c: &str| findings.iter().find(|f| f.code == c).unwrap();
        assert_eq!(by_code("scripts.unrestricted").severity, Severity::Info);
        assert_eq!(by_code("audit.disabled").severity, Severity::High);
        assert_eq!(by_code("registry.unpinned").severity, Severity::Info);
        assert_eq!(by_code("lockfile.run-verify").severity, Severity::High);
    }

    #[test]
    fn compliant_pnpm_repo_is_clean() {
        let fx = pnpm_fixture();
        fs::write(
            fx.root.join("package.json"),
            r#"{"packageManager": "pnpm@11.7.0"}"#,
        )
        .unwrap();
        fs::write(
            fx.root.join("pnpm-workspace.yaml"),
            "allowBuilds:\n  esbuild: false\nminimumReleaseAge: 1440\nminimumReleaseAgeStrict: true\nminimumReleaseAgeIgnoreMissingTime: false\nblockExoticSubdeps: true\nstrictDepBuilds: true\naudit:\n  level: high\ntrustPolicyIgnoreAfter: 129600\ntrustPolicy: no-downgrade\nverifyDepsBeforeRun: error\nregistry: https://registry.npmjs.org/\n",
        )
        .unwrap();
        assert_eq!(
            audit_pnpm(&fx, "preset = \"standard\""),
            Vec::<Finding>::new()
        );
    }

    const PNPM_SITE_SUPPLY_CHAIN: &str = "\
allowBuilds:
  esbuild: false
minimumReleaseAge: 1440
minimumReleaseAgeStrict: true
minimumReleaseAgeIgnoreMissingTime: false
blockExoticSubdeps: true
strictDepBuilds: true
audit:
  level: high
trustPolicy: no-downgrade
trustPolicyIgnoreAfter: 129600
verifyDepsBeforeRun: error
registry: https://registry.npmjs.org/
";

    fn write_pnpm_workspace(fx: &Fixture, yaml: &str) {
        fs::write(fx.root.join("pnpm-workspace.yaml"), yaml).unwrap();
    }

    fn pin_pnpm(fx: &Fixture) {
        fs::write(
            fx.root.join("package.json"),
            r#"{"packageManager": "pnpm@11.22.0"}"#,
        )
        .unwrap();
    }

    #[test]
    fn pnpm_weak_gates_are_findings() {
        let fx = pnpm_fixture();
        pin_pnpm(&fx);
        write_pnpm_workspace(
            &fx,
            "allowBuilds:\n  esbuild: false\nminimumReleaseAge: 1440\nminimumReleaseAgeStrict: false\nblockExoticSubdeps: false\nstrictDepBuilds: false\naudit:\n  level: high\ntrustPolicy: no-downgrade\ntrustPolicyIgnoreAfter: 129600\nverifyDepsBeforeRun: error\nregistry: https://registry.npmjs.org/\n",
        );
        assert_eq!(
            codes(&audit_pnpm(&fx, "preset = \"standard\"")),
            vec![
                "min-age.non-strict",
                "scripts.non-strict",
                "source.non-registry",
            ]
        );
    }

    #[test]
    fn pnpm_ignore_missing_time_is_required_only_under_strict() {
        let fx = pnpm_fixture();
        pin_pnpm(&fx);
        write_pnpm_workspace(
            &fx,
            "allowBuilds:\n  esbuild: false\nminimumReleaseAge: 20160\nminimumReleaseAgeStrict: true\nblockExoticSubdeps: true\nstrictDepBuilds: true\naudit:\n  level: moderate\ntrustPolicy: no-downgrade\ntrustPolicyIgnoreAfter: 129600\nverifyDepsBeforeRun: error\nregistry: https://registry.npmjs.org/\n",
        );
        assert!(!codes(&audit_pnpm(&fx, "preset = \"standard\"")).contains(&"min-age.missing-time"));
        assert!(codes(&audit_pnpm(&fx, "preset = \"strict\"")).contains(&"min-age.missing-time"));

        write_pnpm_workspace(
            &fx,
            "allowBuilds:\n  esbuild: false\nminimumReleaseAge: 20160\nminimumReleaseAgeStrict: true\nminimumReleaseAgeIgnoreMissingTime: false\nblockExoticSubdeps: true\nstrictDepBuilds: true\naudit:\n  level: moderate\ntrustPolicy: no-downgrade\ntrustPolicyIgnoreAfter: 129600\nverifyDepsBeforeRun: error\nregistry: https://registry.npmjs.org/\n",
        );
        assert!(!codes(&audit_pnpm(&fx, "preset = \"strict\"")).contains(&"min-age.missing-time"));
    }

    #[test]
    fn pnpm_site_style_config_is_clean_under_standard() {
        let fx = pnpm_fixture();
        pin_pnpm(&fx);
        write_pnpm_workspace(&fx, PNPM_SITE_SUPPLY_CHAIN);
        assert_eq!(
            audit_pnpm(&fx, "preset = \"standard\""),
            Vec::<Finding>::new()
        );
        let strict_findings = audit_pnpm(&fx, "preset = \"strict\"");
        let strict = codes(&strict_findings);
        assert!(strict.contains(&"min-age.disabled"));
        assert!(!strict.contains(&"min-age.non-strict"));
        assert!(!strict.contains(&"min-age.missing-time"));
        assert!(!strict.contains(&"scripts.non-strict"));
        assert!(!strict.contains(&"source.non-registry"));
    }

    #[test]
    fn committed_site_pnpm_workspace_yaml_is_clean_under_standard() {
        let yaml = fs::read_to_string(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../site/pnpm-workspace.yaml"),
        )
        .unwrap();
        let fx = pnpm_fixture();
        pin_pnpm(&fx);
        write_pnpm_workspace(&fx, &yaml);
        assert_eq!(
            audit_pnpm(&fx, "preset = \"standard\""),
            Vec::<Finding>::new()
        );
    }

    #[test]
    fn leftover_npm_lockfile_beside_pnpm_is_high_and_not_fixable() {
        let fx = pnpm_fixture();
        fs::write(fx.root.join("package-lock.json"), "leftover").unwrap();
        let leftover = DetectedManager {
            manager: Manager::Npm,
            role: Role::Leftover,
            lockfile_path: Some(fx.root.join("package-lock.json")),
            config_path: None,
        };
        let findings = audit_manager_settings(
            &fx.root,
            &leftover,
            &settings_for("preset = \"standard\""),
            &ProjectFacts::default(),
            &test_clock(),
        );
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].code, "lockfile.leftover");
        assert_eq!(findings[0].severity, Severity::High);
        assert!(!findings[0].fixable);
    }

    #[test]
    fn pnpm_dangerously_allow_all_builds_is_unrestricted() {
        let fx = pnpm_fixture();
        fs::write(
            fx.root.join("pnpm-workspace.yaml"),
            "dangerouslyAllowAllBuilds: true\n",
        )
        .unwrap();
        let findings = audit_pnpm(&fx, "preset = \"standard\"");
        let unrestricted = findings
            .iter()
            .find(|f| f.code == "scripts.unrestricted")
            .unwrap();
        assert_eq!(unrestricted.severity, Severity::High);
        assert!(unrestricted.message.contains("dangerouslyAllowAllBuilds"));
    }

    #[test]
    fn relaxed_preset_skips_pnpm_scripts_and_min_age() {
        let fx = pnpm_fixture();
        let findings = audit_pnpm(&fx, "preset = \"relaxed\"");
        let found = codes(&findings);
        assert!(!found.contains(&"scripts.unrestricted"));
        assert!(!found.contains(&"min-age.disabled"));
        assert!(found.contains(&"audit.disabled"));
        assert!(found.contains(&"registry.unpinned"));
    }

    fn audit_named(fx: &Fixture, manager: &DetectedManager, name: &str) -> Vec<Finding> {
        let cfg: ConfigFile = parse_config("preset = \"standard\"").unwrap();
        audit_manager_settings(
            &fx.root,
            manager,
            &resolve_settings(&cfg, name),
            &ProjectFacts::default(),
            &test_clock(),
        )
    }

    fn yarn_fixture() -> Fixture {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().to_path_buf();
        fs::write(root.join("package.json"), "{}").unwrap();
        fs::write(root.join("yarn.lock"), "").unwrap();
        Fixture { _tmp: tmp, root }
    }

    fn yarn_manager(root: &Path) -> DetectedManager {
        DetectedManager {
            manager: Manager::Yarn,
            role: Role::Primary,
            lockfile_path: Some(root.join("yarn.lock")),
            config_path: root
                .join(".yarnrc.yml")
                .exists()
                .then(|| root.join(".yarnrc.yml")),
        }
    }

    #[test]
    fn bare_yarn_repo_under_standard_preset_flags_the_baseline_set() {
        let fx = yarn_fixture();
        let findings = audit_named(&fx, &yarn_manager(&fx.root), "yarn");
        assert_eq!(
            codes(&findings),
            vec![
                "pm.unpinned",
                "registry.unpinned",
                "scripts.unrestricted",
                "source.git-unrestricted",
            ]
        );
        let by_code = |c: &str| findings.iter().find(|f| f.code == c).unwrap();
        assert_eq!(by_code("scripts.unrestricted").severity, Severity::Info);
        assert_eq!(by_code("source.git-unrestricted").severity, Severity::High);
        assert!(!codes(&findings).contains(&"min-age.disabled"));
    }

    #[test]
    fn compliant_yarn_repo_is_clean() {
        let fx = yarn_fixture();
        fs::write(
            fx.root.join("package.json"),
            r#"{"packageManager": "yarn@4.15.0"}"#,
        )
        .unwrap();
        fs::write(
            fx.root.join(".yarnrc.yml"),
            "enableScripts: false\napprovedGitRepositories: []\nnpmRegistryServer: https://registry.npmjs.org/\n",
        )
        .unwrap();
        assert_eq!(
            audit_named(&fx, &yarn_manager(&fx.root), "yarn"),
            Vec::<Finding>::new()
        );
    }

    fn bun_fixture() -> Fixture {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().to_path_buf();
        fs::write(root.join("package.json"), "{}").unwrap();
        fs::write(root.join("bun.lock"), "").unwrap();
        Fixture { _tmp: tmp, root }
    }

    fn bun_manager(root: &Path) -> DetectedManager {
        DetectedManager {
            manager: Manager::Bun,
            role: Role::Primary,
            lockfile_path: Some(root.join("bun.lock")),
            config_path: root
                .join("bunfig.toml")
                .exists()
                .then(|| root.join("bunfig.toml")),
        }
    }

    #[test]
    fn bare_bun_repo_under_standard_preset_flags_the_baseline_set() {
        let fx = bun_fixture();
        let findings = audit_named(&fx, &bun_manager(&fx.root), "bun");
        assert_eq!(
            codes(&findings),
            vec![
                "min-age.disabled",
                // bun honours package.json#packageManager like the other node
                // managers, and is now asked about it.
                "pm.unpinned",
                "registry.unpinned",
                "scripts.unrestricted",
            ]
        );
        assert_eq!(
            findings
                .iter()
                .find(|f| f.code == "scripts.unrestricted")
                .unwrap()
                .severity,
            Severity::Info
        );
    }

    #[test]
    fn compliant_bun_repo_is_clean() {
        let fx = bun_fixture();
        fs::write(
            fx.root.join("bunfig.toml"),
            "[install]\nignoreScripts = true\nminimumReleaseAge = 86400\nregistry = \"https://registry.npmjs.org/\"\n",
        )
        .unwrap();
        fs::write(
            fx.root.join("package.json"),
            r#"{"packageManager": "bun@1.3.13"}"#,
        )
        .unwrap();
        assert_eq!(
            audit_named(&fx, &bun_manager(&fx.root), "bun"),
            Vec::<Finding>::new()
        );
    }

    #[test]
    fn a_bun_repo_pinned_to_another_manager_is_still_unpinned() {
        let fx = bun_fixture();
        fs::write(
            fx.root.join("package.json"),
            r#"{"packageManager": "pnpm@10.0.0"}"#,
        )
        .unwrap();
        assert!(codes(&audit_named(&fx, &bun_manager(&fx.root), "bun")).contains(&"pm.unpinned"));
    }

    fn uv_fixture() -> Fixture {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().to_path_buf();
        fs::write(root.join("pyproject.toml"), "[tool.uv]\n").unwrap();
        fs::write(root.join("uv.lock"), "").unwrap();
        Fixture { _tmp: tmp, root }
    }

    fn uv_manager(root: &Path) -> DetectedManager {
        DetectedManager {
            manager: Manager::Uv,
            role: Role::Primary,
            lockfile_path: Some(root.join("uv.lock")),
            config_path: Some(root.join("pyproject.toml")),
        }
    }

    #[test]
    fn bare_uv_repo_under_standard_preset_flags_the_baseline_set() {
        let fx = uv_fixture();
        let findings = audit_named(&fx, &uv_manager(&fx.root), "uv");
        assert_eq!(
            codes(&findings),
            vec!["audit.malware-disabled", "min-age.disabled"]
        );
    }

    #[test]
    fn compliant_uv_repo_is_clean() {
        let fx = uv_fixture();
        fs::write(
            fx.root.join("pyproject.toml"),
            "[tool.uv]\nexclude-newer = \"1 day\"\n\n[tool.uv.audit]\nmalware-check = true\n",
        )
        .unwrap();
        assert_eq!(
            audit_named(&fx, &uv_manager(&fx.root), "uv"),
            Vec::<Finding>::new()
        );
    }

    #[test]
    fn poetry_primary_is_python_not_uv() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().to_path_buf();
        fs::write(root.join("pyproject.toml"), "[tool.poetry]\nname = \"x\"\n").unwrap();
        let fx = Fixture { _tmp: tmp, root };
        let manager = DetectedManager {
            manager: Manager::Poetry,
            role: Role::Primary,
            lockfile_path: None,
            config_path: Some(fx.root.join("pyproject.toml")),
        };
        let findings = audit_named(&fx, &manager, "poetry");
        assert_eq!(codes(&findings), vec!["python.not-uv"]);
        assert_eq!(findings[0].severity, Severity::High);
        assert!(!findings[0].fixable);
    }

    fn cargo_fixture() -> Fixture {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().to_path_buf();
        fs::write(
            root.join("Cargo.toml"),
            "[package]\nname = \"x\"\nversion = \"0.1.0\"\n",
        )
        .unwrap();
        fs::write(root.join("Cargo.lock"), "").unwrap();
        Fixture { _tmp: tmp, root }
    }

    fn cargo_manager(root: &Path) -> DetectedManager {
        DetectedManager {
            manager: Manager::Cargo,
            role: Role::Primary,
            lockfile_path: Some(root.join("Cargo.lock")),
            config_path: root
                .join(".cargo/config.toml")
                .exists()
                .then(|| root.join(".cargo/config.toml")),
        }
    }

    #[test]
    fn bare_cargo_repo_under_standard_preset_flags_min_age() {
        let fx = cargo_fixture();
        let findings = audit_named(&fx, &cargo_manager(&fx.root), "cargo");
        assert_eq!(codes(&findings), vec!["min-age.disabled"]);
    }

    #[test]
    fn compliant_cargo_repo_is_clean() {
        let fx = cargo_fixture();
        fs::create_dir_all(fx.root.join(".cargo")).unwrap();
        fs::write(
            fx.root.join(".cargo/config.toml"),
            "[registry]\nglobal-min-publish-age = \"1 day\"\n",
        )
        .unwrap();
        assert_eq!(
            audit_named(&fx, &cargo_manager(&fx.root), "cargo"),
            Vec::<Finding>::new()
        );
    }

    fn composer_fixture() -> Fixture {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().to_path_buf();
        fs::write(root.join("composer.json"), "{}").unwrap();
        fs::write(root.join("composer.lock"), "{}").unwrap();
        Fixture { _tmp: tmp, root }
    }

    fn composer_manager(root: &Path) -> DetectedManager {
        DetectedManager {
            manager: Manager::Composer,
            role: Role::Primary,
            lockfile_path: Some(root.join("composer.lock")),
            config_path: Some(root.join("composer.json")),
        }
    }

    #[test]
    fn bare_composer_repo_lacks_only_the_cooldown() {
        let fx = composer_fixture();
        assert_eq!(
            codes(&audit_named(&fx, &composer_manager(&fx.root), "composer")),
            vec!["min-age.disabled"]
        );
    }

    #[test]
    fn composer_allow_plugins_true_is_unrestricted() {
        let fx = composer_fixture();
        fs::write(
            fx.root.join("composer.json"),
            r#"{"config":{"allow-plugins":true,"disable-tls":true,"policy":false,"source-fallback":true}}"#,
        )
        .unwrap();
        let findings = audit_named(&fx, &composer_manager(&fx.root), "composer");
        assert_eq!(
            codes(&findings),
            vec![
                "audit.disabled",
                "min-age.disabled",
                "registry.unpinned",
                "scripts.unrestricted",
                "source-fallback.enabled",
            ]
        );
    }

    fn bundler_fixture() -> Fixture {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().to_path_buf();
        fs::write(root.join("Gemfile"), "source 'https://rubygems.org'\n").unwrap();
        fs::write(root.join("Gemfile.lock"), "").unwrap();
        Fixture { _tmp: tmp, root }
    }

    fn bundler_manager(root: &Path) -> DetectedManager {
        DetectedManager {
            manager: Manager::Bundler,
            role: Role::Primary,
            lockfile_path: Some(root.join("Gemfile.lock")),
            config_path: root
                .join(".bundle/config")
                .exists()
                .then(|| root.join(".bundle/config")),
        }
    }

    const MAVEN_POM: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<project xmlns="http://maven.apache.org/POM/4.0.0">
  <modelVersion>4.0.0</modelVersion>
  <groupId>org.example</groupId>
  <artifactId>app</artifactId>
  <version>1.0.0-SNAPSHOT</version>
  <dependencies>
    <dependency><groupId>org.slf4j</groupId><artifactId>slf4j-api</artifactId><version>2.0.13</version></dependency>
  </dependencies>
</project>
"#;

    fn maven_fixture() -> Fixture {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().to_path_buf();
        fs::write(root.join("pom.xml"), MAVEN_POM).unwrap();
        Fixture { _tmp: tmp, root }
    }

    fn maven_manager(root: &Path) -> DetectedManager {
        DetectedManager {
            manager: Manager::Maven,
            role: Role::Primary,
            lockfile_path: None,
            config_path: Some(root.join("pom.xml")),
        }
    }

    fn make_maven_compliant(fx: &Fixture) {
        fs::create_dir_all(fx.root.join(".mvn/wrapper")).unwrap();
        fs::write(
            fx.root.join(".mvn/maven.config"),
            "--strict-checksums\n--settings\n${maven.multiModuleProjectDirectory}/.mvn/settings.xml\n",
        )
        .unwrap();
        fs::write(
            fx.root.join(".mvn/wrapper/maven-wrapper.properties"),
            "wrapperVersion=3.3.2\ndistributionType=only-script\ndistributionUrl=https://repo.maven.apache.org/maven2/org/apache/maven/apache-maven/3.9.9/apache-maven-3.9.9-bin.zip\ndistributionSha256Sum=7a9cdf674fc1703d6382f5f330b3d110ea1b512b51f1652846d9e4e8a588d766\n",
        )
        .unwrap();
        fs::write(
            fx.root.join(".mvn/settings.xml"),
            "<settings><mirrors><mirror><id>corp</id><mirrorOf>*</mirrorOf><url>https://nexus.example.com/repository/maven-public/</url></mirror></mirrors></settings>",
        )
        .unwrap();
    }

    #[test]
    fn bare_maven_repo_under_standard_preset_flags_the_baseline_set() {
        let fx = maven_fixture();
        let findings = audit_named(&fx, &maven_manager(&fx.root), "maven");
        assert_eq!(
            codes(&findings),
            vec![
                "integrity.checksum-relaxed",
                "pm.unpinned",
                "registry.unpinned",
            ]
        );
        let by_code = |c: &str| findings.iter().find(|f| f.code == c).unwrap();
        // Maven's own default is `warn`: below the standard gate, but reported.
        assert_eq!(
            by_code("integrity.checksum-relaxed").severity,
            Severity::Moderate
        );
        assert!(by_code("integrity.checksum-relaxed").fixable);
        assert_eq!(by_code("pm.unpinned").severity, Severity::Info);
        assert_eq!(by_code("registry.unpinned").severity, Severity::Info);
        // No lockfile format exists, so the lockfile family stays silent.
        assert!(!codes(&findings).contains(&"lockfile.missing"));
    }

    #[test]
    fn compliant_maven_repo_is_clean() {
        let fx = maven_fixture();
        make_maven_compliant(&fx);
        assert_eq!(
            audit_named(&fx, &maven_manager(&fx.root), "maven"),
            Vec::<Finding>::new()
        );
        // A policy registry the mirror does not match is a mismatch.
        let mismatch = audit_preset(
            &fx,
            &maven_manager(&fx.root),
            "maven",
            "preset = \"standard\"\n[policy]\nregistry = \"https://artifactory.example.com/maven\"",
        );
        assert_eq!(codes(&mismatch), vec!["registry.mismatch"]);
        assert_eq!(
            mismatch[0].path,
            fx.root.join(".mvn/settings.xml").to_string_lossy()
        );
    }

    #[test]
    fn maven_relaxed_checksums_and_insecure_repositories_are_high() {
        let fx = maven_fixture();
        make_maven_compliant(&fx);
        fs::write(
            fx.root.join("pom.xml"),
            MAVEN_POM.replace(
                "<dependencies>",
                "<repositories><repository><id>legacy</id><url>http://user:pw@repo.example.com/maven</url>\
                 <releases><checksumPolicy>ignore</checksumPolicy></releases></repository></repositories>\
                 <dependencies>",
            ),
        )
        .unwrap();
        fs::write(fx.root.join(".mvn/maven.config"), "-T4\n").unwrap();
        let findings = audit_named(&fx, &maven_manager(&fx.root), "maven");
        let checksum = findings
            .iter()
            .find(|f| f.code == "integrity.checksum-relaxed")
            .unwrap();
        assert_eq!(checksum.severity, Severity::High);
        assert!(checksum.message.contains("legacy"));
        let http = findings
            .iter()
            .find(|f| f.code == "registry.unpinned" && f.message.contains("https"))
            .unwrap();
        assert_eq!(http.path, fx.root.join("pom.xml").to_string_lossy());
        assert!(!http.message.contains("pw"), "{}", http.message);
        assert!(http.message.contains("http://repo.example.com/maven"));

        // --lax-checksums is relaxed whatever the repositories say; the fix
        // drops it and adds the strict flag.
        fs::write(fx.root.join(".mvn/maven.config"), "--lax-checksums\n-T4\n").unwrap();
        let findings = audit_named(&fx, &maven_manager(&fx.root), "maven");
        let fix = findings
            .iter()
            .find(|f| f.code == "integrity.checksum-relaxed")
            .and_then(|f| f.fix.clone())
            .unwrap();
        assert_eq!(fix.file, fx.root.join(".mvn/maven.config"));
        assert_eq!(fix.format, ConfigFormat::MavenConfig);
        assert_eq!(
            fix.edits,
            vec![
                ConfigEdit::unset("--lax-checksums"),
                ConfigEdit::set("--strict-checksums", true),
            ]
        );
    }

    #[test]
    fn maven_wrapper_without_a_checksum_is_unverified() {
        let fx = maven_fixture();
        make_maven_compliant(&fx);
        fs::write(
            fx.root.join(".mvn/wrapper/maven-wrapper.properties"),
            "distributionUrl=https://repo.maven.apache.org/maven2/org/apache/maven/apache-maven/3.9.9/apache-maven-3.9.9-bin.zip\nwrapperUrl=https://repo.maven.apache.org/maven2/org/apache/maven/wrapper/maven-wrapper/3.3.2/maven-wrapper-3.3.2.jar\n",
        )
        .unwrap();
        let findings = audit_named(&fx, &maven_manager(&fx.root), "maven");
        assert_eq!(codes(&findings), vec!["pm.wrapper-unverified"]);
        // The same severity as Gradle's unverified wrapper: a pin, so advice
        // under standard and a gate under strict.
        assert_eq!(findings[0].severity, Severity::Info);
        assert!(!findings[0].fixable);
        assert_eq!(
            findings[0].message,
            "maven-wrapper.properties must set distributionSha256Sum and wrapperSha256Sum"
        );
    }

    #[test]
    fn maven_wrapper_over_plain_http_is_insecure_not_a_registry_finding() {
        let fx = maven_fixture();
        make_maven_compliant(&fx);
        fs::write(
            fx.root.join(".mvn/wrapper/maven-wrapper.properties"),
            "distributionUrl=http://user:pw@repo.example.com/maven2/org/apache/maven/apache-maven/3.9.9/apache-maven-3.9.9-bin.zip\ndistributionSha256Sum=7a9cdf674fc1703d6382f5f330b3d110ea1b512b51f1652846d9e4e8a588d766\n",
        )
        .unwrap();
        let findings = audit_named(&fx, &maven_manager(&fx.root), "maven");
        assert_eq!(codes(&findings), vec!["pm.wrapper-insecure"]);
        assert_eq!(findings[0].severity, Severity::High);
        assert!(
            !findings[0].message.contains("pw"),
            "{}",
            findings[0].message
        );
        assert_eq!(
            findings[0].path,
            fx.root
                .join(".mvn/wrapper/maven-wrapper.properties")
                .to_string_lossy()
        );
    }

    #[test]
    fn strict_preset_raises_maven_pins_and_checksums_to_high() {
        let fx = maven_fixture();
        let findings = audit_preset(
            &fx,
            &maven_manager(&fx.root),
            "maven",
            "preset = \"strict\"",
        );
        for finding in &findings {
            assert_eq!(finding.severity, Severity::High, "{}", finding.code);
        }
        let relaxed = audit_preset(
            &fx,
            &maven_manager(&fx.root),
            "maven",
            "preset = \"relaxed\"",
        );
        assert!(!codes(&relaxed).contains(&"pm.unpinned"));
    }

    fn gradle_fixture() -> Fixture {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().to_path_buf();
        fs::write(root.join("settings.gradle"), "rootProject.name = 'x'\n").unwrap();
        fs::write(
            root.join("build.gradle"),
            "repositories { mavenCentral() }\n",
        )
        .unwrap();
        Fixture { _tmp: tmp, root }
    }

    fn gradle_manager(root: &Path) -> DetectedManager {
        DetectedManager {
            manager: Manager::Gradle,
            role: Role::Primary,
            lockfile_path: ["gradle.lockfile", "gradle/verification-metadata.xml"]
                .iter()
                .map(|name| root.join(name))
                .find(|path| path.is_file()),
            config_path: Some(root.join("settings.gradle")),
        }
    }

    #[test]
    fn bare_gradle_repo_under_standard_preset_flags_the_baseline_set() {
        let fx = gradle_fixture();
        let findings = audit_named(&fx, &gradle_manager(&fx.root), "gradle");
        assert_eq!(
            codes(&findings),
            vec![
                "integrity.verification-missing",
                "lockfile.missing",
                "pm.unpinned",
                "registry.unpinned",
            ]
        );
        let by_code = |c: &str| findings.iter().find(|f| f.code == c).unwrap();
        assert_eq!(by_code("lockfile.missing").severity, Severity::High);
        assert_eq!(by_code("registry.unpinned").severity, Severity::Info);
        assert!(by_code("registry.unpinned")
            .path
            .ends_with("settings.gradle"));
        assert!(findings.iter().all(|f| !f.fixable && f.fix.is_none()));
    }

    #[test]
    fn compliant_gradle_repo_is_clean() {
        let fx = gradle_fixture();
        fs::write(
            fx.root.join("settings.gradle"),
            "dependencyResolutionManagement {\n  repositoriesMode = RepositoriesMode.FAIL_ON_PROJECT_REPOS\n  repositories { mavenCentral() }\n}\n",
        )
        .unwrap();
        fs::write(fx.root.join("gradle.lockfile"), "empty=\n").unwrap();
        fs::create_dir_all(fx.root.join("gradle/wrapper")).unwrap();
        fs::write(
            fx.root.join("gradle/verification-metadata.xml"),
            "<verification-metadata><configuration><verify-metadata>true</verify-metadata><verify-signatures>true</verify-signatures></configuration></verification-metadata>",
        )
        .unwrap();
        fs::write(
            fx.root.join("gradle/wrapper/gradle-wrapper.properties"),
            "distributionSha256Sum=abc\ndistributionUrl=https\\://services.gradle.org/distributions/gradle-8.14-bin.zip\n",
        )
        .unwrap();
        fs::write(
            fx.root.join("gradle/libs.versions.toml"),
            "[libraries]\nguava = \"com.google.guava:guava:33.0.0-jre\"\n",
        )
        .unwrap();
        assert_eq!(
            audit_named(&fx, &gradle_manager(&fx.root), "gradle"),
            Vec::<Finding>::new()
        );
    }

    #[test]
    fn gradle_findings_point_at_the_file_that_causes_them() {
        let fx = gradle_fixture();
        fs::write(fx.root.join("gradle.lockfile"), "empty=\n").unwrap();
        fs::write(
            fx.root.join("dependencies.gradle"),
            "ext.libs = [lib: 'com.acme:lib:1.+']\n",
        )
        .unwrap();
        fs::create_dir_all(fx.root.join("app")).unwrap();
        fs::write(
            fx.root.join("app/build.gradle.kts"),
            "repositories { mavenLocal() }\n",
        )
        .unwrap();
        fs::create_dir_all(fx.root.join("gradle")).unwrap();
        fs::write(
            fx.root.join("gradle/libs.versions.toml"),
            "[versions]\nspring = \"latest.release\"\n",
        )
        .unwrap();
        let findings = audit_named(&fx, &gradle_manager(&fx.root), "gradle");
        let paths = |code: &str| {
            let mut paths: Vec<String> = findings
                .iter()
                .filter(|f| f.code == code)
                .map(|f| f.path.clone())
                .collect();
            paths.sort();
            paths
        };
        assert_eq!(
            paths("version.range"),
            vec![
                fx.root
                    .join("dependencies.gradle")
                    .to_string_lossy()
                    .into_owned(),
                fx.root
                    .join("gradle/libs.versions.toml")
                    .to_string_lossy()
                    .into_owned(),
            ]
        );
        assert_eq!(
            paths("source.non-registry"),
            vec![fx
                .root
                .join("app/build.gradle.kts")
                .to_string_lossy()
                .into_owned()]
        );
        // locked, so dynamic versions are advice
        assert!(findings
            .iter()
            .filter(|f| f.code == "version.range")
            .all(|f| f.severity == Severity::Info));
    }

    fn poetry_fixture() -> Fixture {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().to_path_buf();
        fs::write(root.join("pyproject.toml"), "[tool.poetry]\nname = \"x\"\n").unwrap();
        Fixture { _tmp: tmp, root }
    }

    fn poetry_manager(root: &Path) -> DetectedManager {
        DetectedManager {
            manager: Manager::Poetry,
            role: Role::Primary,
            lockfile_path: None,
            config_path: Some(root.join("pyproject.toml")),
        }
    }

    #[test]
    fn bare_bundler_repo_under_standard_preset_flags_min_age() {
        let fx = bundler_fixture();
        let findings = audit_named(&fx, &bundler_manager(&fx.root), "bundler");
        assert_eq!(codes(&findings), vec!["min-age.disabled"]);
    }

    #[test]
    fn compliant_bundler_repo_is_clean() {
        let fx = bundler_fixture();
        fs::create_dir_all(fx.root.join(".bundle")).unwrap();
        fs::write(fx.root.join(".bundle/config"), "BUNDLE_COOLDOWN: \"1\"\n").unwrap();
        assert_eq!(
            audit_named(&fx, &bundler_manager(&fx.root), "bundler"),
            Vec::<Finding>::new()
        );
    }

    const SWIFT_MANIFEST: &str = r#"// swift-tools-version:5.9
import PackageDescription
let package = Package(
    name: "Demo",
    dependencies: [
        .package(url: "https://github.com/apple/swift-nio.git", from: "2.40.0"),
    ]
)
"#;

    const SWIFT_RESOLVED_V3: &str = r#"{
  "originHash" : "1b2c",
  "pins" : [
    {
      "identity" : "swift-nio",
      "kind" : "remoteSourceControl",
      "location" : "https://github.com/apple/swift-nio.git",
      "state" : { "revision" : "fc63f0cf4e55a4597407a9fc95b16a2bc44b4982", "version" : "2.65.0" }
    }
  ],
  "version" : 3
}"#;

    fn swiftpm_fixture(manifest: &str, resolved: Option<&str>) -> Fixture {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().to_path_buf();
        fs::write(root.join("Package.swift"), manifest).unwrap();
        if let Some(resolved) = resolved {
            fs::write(root.join("Package.resolved"), resolved).unwrap();
        }
        Fixture { _tmp: tmp, root }
    }

    fn swiftpm_manager(root: &Path) -> DetectedManager {
        DetectedManager {
            manager: Manager::SwiftPm,
            role: Role::Primary,
            lockfile_path: root
                .join("Package.resolved")
                .exists()
                .then(|| root.join("Package.resolved")),
            config_path: Some(root.join("Package.swift")),
        }
    }

    #[test]
    fn compliant_swiftpm_package_is_clean() {
        let fx = swiftpm_fixture(SWIFT_MANIFEST, Some(SWIFT_RESOLVED_V3));
        assert_eq!(
            audit_named(&fx, &swiftpm_manager(&fx.root), "swiftpm"),
            Vec::<Finding>::new()
        );
        assert_eq!(
            audit_preset(
                &fx,
                &swiftpm_manager(&fx.root),
                "swiftpm",
                "preset = \"strict\""
            ),
            Vec::<Finding>::new()
        );
    }

    #[test]
    fn swiftpm_without_a_resolved_file_is_lockfile_missing() {
        let fx = swiftpm_fixture(SWIFT_MANIFEST, None);
        let findings = audit_named(&fx, &swiftpm_manager(&fx.root), "swiftpm");
        assert_eq!(codes(&findings), vec!["lockfile.missing"]);
        assert_eq!(findings[0].message, "Package.resolved is required");
        assert_eq!(
            findings[0].path,
            fx.root.join("Package.resolved").to_string_lossy()
        );
    }

    #[test]
    fn a_package_with_only_local_dependencies_needs_no_resolved_file() {
        let fx = swiftpm_fixture(
            "let package = Package(name: \"Feature\", dependencies: [.package(path: \"../Core\")])\n",
            None,
        );
        assert_eq!(
            audit_named(&fx, &swiftpm_manager(&fx.root), "swiftpm"),
            Vec::<Finding>::new()
        );
    }

    #[test]
    fn swiftpm_branch_revision_and_plaintext_sources_are_flagged() {
        let fx = swiftpm_fixture(
            r#"let package = Package(name: "Demo", dependencies: [
    .package(url: "https://github.com/a/tracking.git", branch: "main"),
    .package(url: "http://git.example.com/b/plain.git", from: "1.0.0"),
])
"#,
            Some(
                r#"{"pins":[
                {"identity":"tracking","kind":"remoteSourceControl","location":"https://github.com/a/tracking.git",
                 "state":{"branch":"main","revision":"abc"}},
                {"identity":"plain","kind":"remoteSourceControl","location":"http://git.example.com/b/plain.git",
                 "state":{"revision":"def","version":"1.2.0"}},
                {"identity":"transitive","kind":"remoteSourceControl","location":"git://example.com/t.git",
                 "state":{"revision":"0123"}}
                ],"version":2}"#,
            ),
        );
        let findings = audit_named(&fx, &swiftpm_manager(&fx.root), "swiftpm");
        assert_eq!(
            codes(&findings),
            vec![
                "registry.unpinned",
                "registry.unpinned",
                "source.branch-ref",
                "source.unversioned",
            ]
        );
        let by_code = |c: &str| findings.iter().find(|f| f.code == c).unwrap();
        assert_eq!(by_code("source.branch-ref").severity, Severity::Moderate);
        assert!(by_code("source.branch-ref").message.contains("tracking"));
        assert_eq!(
            by_code("source.branch-ref").path,
            fx.root.join("Package.swift").to_string_lossy()
        );
        let unversioned = by_code("source.unversioned");
        assert_eq!(unversioned.severity, Severity::Info);
        assert!(unversioned.message.ends_with("tracking, transitive"));
        // The declared plaintext URL is reported against the manifest, the
        // transitive one against the lockfile — each once.
        let plaintext: Vec<(&str, &str)> = findings
            .iter()
            .filter(|f| f.code == "registry.unpinned")
            .map(|f| (f.path.as_str(), f.message.as_str()))
            .collect();
        assert_eq!(plaintext.len(), 2);
        assert!(plaintext[0].0.ends_with("Package.swift"));
        assert!(plaintext[0]
            .1
            .contains("http://git.example.com/b/plain.git"));
        assert!(plaintext[1].0.ends_with("Package.resolved"));
        assert!(plaintext[1].1.contains("git://example.com/t.git"));
        assert!(findings
            .iter()
            .all(|f| f.severity != Severity::High || f.code == "registry.unpinned"));

        let strict = audit_preset(
            &fx,
            &swiftpm_manager(&fx.root),
            "swiftpm",
            "preset = \"strict\"",
        );
        let by_code = |c: &str| strict.iter().find(|f| f.code == c).unwrap();
        assert_eq!(by_code("source.branch-ref").severity, Severity::High);
        assert_eq!(by_code("source.unversioned").severity, Severity::Moderate);
    }

    #[test]
    fn an_xcode_project_is_audited_from_its_pbxproj() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().to_path_buf();
        let proj = root.join("App.xcodeproj");
        fs::create_dir_all(proj.join("project.xcworkspace/xcshareddata/swiftpm")).unwrap();
        fs::write(
            proj.join("project.pbxproj"),
            "\t\tA /* XCRemoteSwiftPackageReference \"lottie-spm\" */ = {\n\t\t\tisa = XCRemoteSwiftPackageReference;\n\t\t\trepositoryURL = \"https://github.com/airbnb/lottie-spm\";\n\t\t\trequirement = {\n\t\t\t\tbranch = main;\n\t\t\t\tkind = branch;\n\t\t\t};\n\t\t};\n",
        )
        .unwrap();
        let resolved = proj.join("project.xcworkspace/xcshareddata/swiftpm/Package.resolved");
        fs::write(
            &resolved,
            r#"{"pins":[{"identity":"lottie-spm","kind":"remoteSourceControl",
                "location":"https://github.com/airbnb/lottie-spm","state":{"branch":"main","revision":"abc"}}],"version":2}"#,
        )
        .unwrap();
        let fx = Fixture { _tmp: tmp, root };
        let manager = DetectedManager {
            manager: Manager::SwiftPm,
            role: Role::Primary,
            lockfile_path: Some(resolved.clone()),
            config_path: Some(proj.join("project.pbxproj")),
        };
        let findings = audit_named(&fx, &manager, "swiftpm");
        assert_eq!(
            codes(&findings),
            vec!["source.branch-ref", "source.unversioned"]
        );
        assert_eq!(
            findings[1].path,
            resolved.to_string_lossy(),
            "unversioned pins point at the embedded lockfile"
        );
        // Without the lockfile, the declared package still demands one.
        fs::remove_file(&resolved).unwrap();
        let manager = DetectedManager {
            lockfile_path: None,
            ..manager
        };
        assert!(codes(&audit_named(&fx, &manager, "swiftpm")).contains(&"lockfile.missing"));
    }

    const PODFILE_OK: &str = "source 'https://cdn.cocoapods.org/'\nplatform :ios, '15.0'\ntarget 'App' do\n  pod 'Alamofire', '~> 5.8'\n  pod 'Kit', :git => 'https://github.com/o/kit.git', :tag => '1.0.0'\nend\n";
    const PODFILE_LOCK_OK: &str = "PODS:\n  - Alamofire (5.8.1)\n  - Kit (1.0.0)\n\nDEPENDENCIES:\n  - Alamofire (~> 5.8)\n  - \"Kit (from `https://github.com/o/kit.git`, tag `1.0.0`)\"\n\nSPEC REPOS:\n  trunk:\n    - Alamofire\n\nPODFILE CHECKSUM: abc\n\nCOCOAPODS: 1.15.2\n";

    fn cocoapods_fixture(podfile: &str, lock: Option<&str>) -> Fixture {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().to_path_buf();
        fs::write(root.join("Podfile"), podfile).unwrap();
        if let Some(lock) = lock {
            fs::write(root.join("Podfile.lock"), lock).unwrap();
        }
        Fixture { _tmp: tmp, root }
    }

    fn cocoapods_manager(root: &Path) -> DetectedManager {
        DetectedManager {
            manager: Manager::Cocoapods,
            role: Role::Primary,
            lockfile_path: root
                .join("Podfile.lock")
                .exists()
                .then(|| root.join("Podfile.lock")),
            config_path: Some(root.join("Podfile")),
        }
    }

    #[test]
    fn compliant_cocoapods_app_is_only_told_trunk_is_frozen() {
        let fx = cocoapods_fixture(PODFILE_OK, Some(PODFILE_LOCK_OK));
        let findings = audit_named(&fx, &cocoapods_manager(&fx.root), "cocoapods");
        assert_eq!(codes(&findings), vec!["registry.deprecated"]);
        assert_eq!(findings[0].severity, Severity::Info);
    }

    #[test]
    fn cocoapods_weak_settings_are_findings() {
        let fx = cocoapods_fixture(
            "source 'http://specs.example.com/Specs.git'\ntarget 'App' do\n  pod 'Alamofire', '~> 5.8'\n  pod 'Kit', :git => 'https://github.com/o/kit.git', :tag => '1.0.0'\n  pod 'Edge', :git => 'https://github.com/o/edge.git', :branch => 'main'\nend\n",
            Some(PODFILE_LOCK_OK),
        );
        let findings = audit_named(&fx, &cocoapods_manager(&fx.root), "cocoapods");
        assert_eq!(
            codes(&findings),
            vec![
                "lockfile.out-of-sync",
                "registry.unpinned",
                "source.branch-ref",
            ]
        );
        let by_code = |c: &str| findings.iter().find(|f| f.code == c).unwrap();
        assert!(by_code("lockfile.out-of-sync").message.ends_with(": Edge"));
        assert_eq!(by_code("lockfile.out-of-sync").severity, Severity::Moderate);
        assert_eq!(by_code("registry.unpinned").severity, Severity::High);
        assert!(by_code("source.branch-ref").message.ends_with(": Edge"));
        assert!(findings.iter().all(|f| !f.fixable && f.fix.is_none()));
    }

    #[test]
    fn a_podfile_without_a_source_or_lock() {
        let fx = cocoapods_fixture("target 'App' do\n  pod 'Alamofire'\nend\n", None);
        let findings = audit_named(&fx, &cocoapods_manager(&fx.root), "cocoapods");
        assert_eq!(
            codes(&findings),
            vec![
                "lockfile.missing",
                "registry.deprecated",
                "registry.unpinned"
            ]
        );
        let by_code = |c: &str| findings.iter().find(|f| f.code == c).unwrap();
        assert_eq!(
            by_code("lockfile.missing").message,
            "Podfile.lock is required"
        );
        // Relying on the default trunk is a pin finding, like any registry.
        assert_eq!(by_code("registry.unpinned").severity, Severity::Info);
    }

    fn audit_preset(
        fx: &Fixture,
        manager: &DetectedManager,
        name: &str,
        toml: &str,
    ) -> Vec<Finding> {
        let cfg: ConfigFile = parse_config(toml).unwrap();
        audit_manager_settings(
            &fx.root,
            manager,
            &resolve_settings(&cfg, name),
            &ProjectFacts::default(),
            &test_clock(),
        )
    }

    #[test]
    fn yarn_version_defaults_match_ts() {
        let fx = yarn_fixture();
        fs::write(
            fx.root.join(".yarnrc.yml"),
            "npmRegistryServer: https://registry.npmjs.org/\nnpmMinimalAgeGate: 1440\napprovedGitRepositories: []\n",
        )
        .unwrap();
        fs::write(
            fx.root.join("package.json"),
            r#"{"packageManager":"yarn@4.13.0"}"#,
        )
        .unwrap();
        let old = audit_named(&fx, &yarn_manager(&fx.root), "yarn");
        assert_eq!(
            old.iter()
                .find(|f| f.code == "scripts.unrestricted")
                .unwrap()
                .severity,
            Severity::High
        );

        fs::write(
            fx.root.join("package.json"),
            r#"{"packageManager":"yarn@4.15.0"}"#,
        )
        .unwrap();
        let current = audit_named(&fx, &yarn_manager(&fx.root), "yarn");
        assert_eq!(
            current
                .iter()
                .find(|f| f.code == "scripts.unrestricted")
                .unwrap()
                .severity,
            Severity::Info
        );
        assert!(!codes(&current).contains(&"min-age.disabled"));
        assert!(!codes(&audit_preset(
            &fx,
            &yarn_manager(&fx.root),
            "yarn",
            "preset = \"strict\""
        ))
        .contains(&"source.git-unrestricted"));
    }

    #[test]
    fn yarn_duration_and_git_allowlist_match_ts() {
        let fx = yarn_fixture();
        fs::write(
            fx.root.join("package.json"),
            r#"{"packageManager":"yarn@4.15.0"}"#,
        )
        .unwrap();
        fs::write(
            fx.root.join(".yarnrc.yml"),
            "enableScripts: false\nnpmMinimalAgeGate: 7d\napprovedGitRepositories:\n  - https://github.com/myorg/*\nnpmRegistryServer: https://registry.npmjs.org/\n",
        )
        .unwrap();
        assert_eq!(
            audit_named(&fx, &yarn_manager(&fx.root), "yarn"),
            Vec::<Finding>::new()
        );

        fs::write(
            fx.root.join(".yarnrc.yml"),
            "enableScripts: false\nnpmMinimalAgeGate: 1440\napprovedGitRepositories:\n  - \"*\"\nnpmRegistryServer: https://registry.npmjs.org/\n",
        )
        .unwrap();
        assert!(codes(&audit_named(&fx, &yarn_manager(&fx.root), "yarn"))
            .contains(&"source.git-unrestricted"));
    }

    #[test]
    fn bun_minimum_release_age_is_seconds() {
        let fx = bun_fixture();
        fs::write(
            fx.root.join("package.json"),
            r#"{"packageManager": "bun@1.3.13", "trustedDependencies": ["foo"]}"#,
        )
        .unwrap();
        fs::write(
            fx.root.join("bunfig.toml"),
            "[install]\nregistry = \"https://registry.npmjs.org/\"\nminimumReleaseAge = 86400\n",
        )
        .unwrap();
        assert_eq!(
            audit_named(&fx, &bun_manager(&fx.root), "bun"),
            Vec::<Finding>::new()
        );
        fs::write(
            fx.root.join("bunfig.toml"),
            "[install]\nregistry = \"https://registry.npmjs.org/\"\nminimumReleaseAge = 43200\n",
        )
        .unwrap();
        assert!(
            codes(&audit_named(&fx, &bun_manager(&fx.root), "bun")).contains(&"min-age.disabled")
        );
    }

    #[test]
    fn cargo_duration_strings_and_legacy_config() {
        let fx = cargo_fixture();
        fs::create_dir_all(fx.root.join(".cargo")).unwrap();
        fs::write(
            fx.root.join(".cargo/config.toml"),
            "[registry]\nglobal-min-publish-age = \"1 day\"\n",
        )
        .unwrap();
        assert_eq!(
            audit_named(&fx, &cargo_manager(&fx.root), "cargo"),
            Vec::<Finding>::new()
        );
        fs::write(
            fx.root.join(".cargo/config.toml"),
            "[registry]\nglobal-min-publish-age = \"1 week\"\n",
        )
        .unwrap();
        assert_eq!(
            audit_named(&fx, &cargo_manager(&fx.root), "cargo"),
            Vec::<Finding>::new()
        );
        fs::write(
            fx.root.join(".cargo/config.toml"),
            "[registry]\nglobal-min-publish-age = \"12 hours\"\n",
        )
        .unwrap();
        assert!(codes(&audit_named(&fx, &cargo_manager(&fx.root), "cargo"))
            .contains(&"min-age.disabled"));
        fs::write(
            fx.root.join(".cargo/config.toml"),
            "[registry]\nglobal-min-publish-age = \"7 days\"\n",
        )
        .unwrap();
        assert_eq!(
            audit_named(&fx, &cargo_manager(&fx.root), "cargo"),
            Vec::<Finding>::new()
        );

        fs::remove_file(fx.root.join(".cargo/config.toml")).unwrap();
        fs::write(
            fx.root.join(".cargo/config"),
            "[registry]\nglobal-min-publish-age = \"1 day\"\n",
        )
        .unwrap();
        let no_path = DetectedManager {
            config_path: None,
            ..cargo_manager(&fx.root)
        };
        assert_eq!(audit_named(&fx, &no_path, "cargo"), Vec::<Finding>::new());
    }

    fn cargo_with_config(config: &str) -> (Fixture, Vec<Finding>) {
        let fx = cargo_fixture();
        fs::create_dir_all(fx.root.join(".cargo")).unwrap();
        fs::write(fx.root.join(".cargo/config.toml"), config).unwrap();
        let findings = audit_named(&fx, &cargo_manager(&fx.root), "cargo");
        (fx, findings)
    }

    /// The config `--fix` leaves behind for a single finding.
    fn fixed_config(config: &str, findings: &[Finding]) -> String {
        let fix = findings[0].fix.as_ref().expect("fixable");
        crate::format::edit(fix.format, config, &fix.edits).unwrap()
    }

    #[test]
    fn the_cargo_key_cargo_never_read_is_flagged_and_replaced() {
        let config = "[install]\nminimum-release-age = \"1 week\"\n";
        let (_fx, findings) = cargo_with_config(config);
        assert_eq!(codes(&findings), vec!["min-age.disabled"]);
        let fixed = fixed_config(config, &findings);
        assert!(!fixed.contains("minimum-release-age"), "{fixed}");
        let (_fx, after) = cargo_with_config(&fixed);
        assert_eq!(after, Vec::<Finding>::new(), "{fixed}");
    }

    #[test]
    fn cargo_overrides_that_defeat_the_gate_are_flagged_and_fixed() {
        for config in [
            "[registry]\nglobal-min-publish-age = \"7 days\"\n[resolver]\nincompatible-publish-age = \"allow\"\n",
            "[registry]\nglobal-min-publish-age = \"7 days\"\n[registries.crates-io]\nmin-publish-age = \"0\"\n",
        ] {
            let (_fx, findings) = cargo_with_config(config);
            assert_eq!(codes(&findings), vec!["min-age.disabled"], "{config}");
            let fixed = fixed_config(config, &findings);
            assert!(fixed.contains("7 days"), "a longer gate is kept: {fixed}");
            let (_fx, after) = cargo_with_config(&fixed);
            assert_eq!(after, Vec::<Finding>::new(), "{fixed}");
        }
    }

    #[test]
    fn uv_fix_writes_a_duration_uv_can_parse() {
        let fx = uv_fixture();
        let findings = audit_named(&fx, &uv_manager(&fx.root), "uv");
        let min_age = findings
            .iter()
            .find(|f| f.code == "min-age.disabled")
            .unwrap();
        assert_eq!(
            min_age.fix.as_ref().unwrap().edits,
            vec![ConfigEdit::set("tool.uv.exclude-newer", "1 day")]
        );
    }

    #[test]
    fn uv_duration_strings_and_uv_toml_match_ts() {
        let fx = uv_fixture();
        fs::write(
            fx.root.join("pyproject.toml"),
            "[tool.uv]\nexclude-newer = \"1 days\"\n\n[tool.uv.audit]\nmalware-check = true\n",
        )
        .unwrap();
        assert_eq!(
            audit_named(&fx, &uv_manager(&fx.root), "uv"),
            Vec::<Finding>::new()
        );
        fs::write(
            fx.root.join("pyproject.toml"),
            "[tool.uv]\nexclude-newer = \"12 hours\"\n\n[tool.uv.audit]\nmalware-check = true\n",
        )
        .unwrap();
        assert!(codes(&audit_named(&fx, &uv_manager(&fx.root), "uv")).contains(&"min-age.disabled"));

        fs::write(fx.root.join("pyproject.toml"), "[project]\nname = \"x\"\n").unwrap();
        fs::write(
            fx.root.join("uv.toml"),
            "exclude-newer = \"1 days\"\n\n[audit]\nmalware-check = true\n",
        )
        .unwrap();
        assert_eq!(
            audit_named(&fx, &uv_manager(&fx.root), "uv"),
            Vec::<Finding>::new()
        );
    }

    #[test]
    fn composer_allowlist_and_http_repo_match_ts() {
        let fx = composer_fixture();
        fs::write(
            fx.root.join("composer.json"),
            r#"{"config":{"allow-plugins":{"php-http/discovery":true},"policy":{"cooldown":{"period":"7 days"}}}}"#,
        )
        .unwrap();
        assert_eq!(
            audit_named(&fx, &composer_manager(&fx.root), "composer"),
            Vec::<Finding>::new()
        );
        fs::write(
            fx.root.join("composer.json"),
            r#"{"repositories":[{"type":"composer","url":"http://packagist.example"}]}"#,
        )
        .unwrap();
        let findings = audit_named(&fx, &composer_manager(&fx.root), "composer");
        let http = findings
            .iter()
            .find(|f| f.code == "registry.unpinned")
            .unwrap();
        assert_eq!(http.severity, Severity::Info);
        assert!(!http.fixable);
        let strict = audit_preset(
            &fx,
            &composer_manager(&fx.root),
            "composer",
            "preset = \"strict\"",
        );
        assert_eq!(
            strict
                .iter()
                .find(|f| f.code == "registry.unpinned")
                .unwrap()
                .severity,
            Severity::High
        );
    }

    #[test]
    fn bundler_unquoted_cooldown_is_read() {
        let fx = bundler_fixture();
        fs::create_dir_all(fx.root.join(".bundle")).unwrap();
        fs::write(fx.root.join(".bundle/config"), "---\nBUNDLE_COOLDOWN: 7\n").unwrap();
        assert_eq!(
            audit_named(&fx, &bundler_manager(&fx.root), "bundler"),
            Vec::<Finding>::new()
        );
    }

    #[test]
    fn leftover_yarn_beside_pnpm_is_multiple_node() {
        let project = crate::discover::Project {
            root: PathBuf::from("/p"),
            git_root: None,
            managers: vec![
                DetectedManager {
                    manager: Manager::Pnpm,
                    role: Role::Primary,
                    lockfile_path: Some(PathBuf::from("/p/pnpm-lock.yaml")),
                    config_path: None,
                },
                DetectedManager {
                    manager: Manager::Yarn,
                    role: Role::Leftover,
                    lockfile_path: Some(PathBuf::from("/p/yarn.lock")),
                    config_path: None,
                },
            ],
        };
        let findings = checks::multiple_pm_findings(&project);
        assert_eq!(codes(&findings), vec!["pm.multiple-node"]);
        assert!(!findings[0].fixable);
    }

    #[test]
    fn npm_and_uv_together_are_not_multiple_pm() {
        let project = crate::discover::Project {
            root: PathBuf::from("/p"),
            git_root: None,
            managers: vec![
                DetectedManager {
                    manager: Manager::Npm,
                    role: Role::Primary,
                    lockfile_path: None,
                    config_path: None,
                },
                DetectedManager {
                    manager: Manager::Uv,
                    role: Role::Primary,
                    lockfile_path: None,
                    config_path: None,
                },
            ],
        };
        assert_eq!(
            checks::multiple_pm_findings(&project),
            Vec::<Finding>::new()
        );
    }

    fn assert_fix_consistency(findings: &[Finding]) {
        for finding in findings {
            assert_eq!(
                finding.fixable,
                finding.fix.is_some(),
                "{} drifted: fixable={} fix={:?}",
                finding.code,
                finding.fixable,
                finding.fix
            );
        }
    }

    /// The Maven baseline, then a release POM with a version range so the
    /// `version.*` findings are swept too.
    fn maven_findings_for_sweep() -> Vec<Finding> {
        let maven = maven_fixture();
        let mut all = audit_named(&maven, &maven_manager(&maven.root), "maven");
        fs::write(
            maven.root.join("pom.xml"),
            MAVEN_POM
                .replace("1.0.0-SNAPSHOT", "1.0.0")
                .replace("2.0.13", "[2.0,)"),
        )
        .unwrap();
        all.extend(audit_named(&maven, &maven_manager(&maven.root), "maven"));
        all
    }

    fn collect_settings_findings() -> Vec<Finding> {
        let mut all = Vec::new();

        let npm = fixture();
        all.extend(audit(&npm, "preset = \"standard\""));
        fs::write(
            npm.root.join(".npmrc"),
            "ignore-scripts=true\ndangerously-allow-all-scripts=true\nallow-git=all\nallow-scripts-pin=false\n",
        )
        .unwrap();
        all.extend(audit(&npm, "preset = \"standard\""));
        fs::write(
            npm.root.join("package.json"),
            r#"{"packageManager":"npm@11.0.0","allowScripts":{"esbuild":true}}"#,
        )
        .unwrap();
        fs::write(npm.root.join(".npmrc"), "ignore-scripts=true\n").unwrap();
        all.extend(audit(&npm, "preset = \"standard\""));
        fs::remove_file(npm.root.join("package-lock.json")).unwrap();
        all.extend(audit(&npm, "preset = \"standard\""));
        fs::write(
            npm.root.join(".npmrc"),
            "registry=https://evil.example.com\n",
        )
        .unwrap();
        all.extend(audit(
            &npm,
            "preset = \"strict\"\n[policy]\nregistry = \"https://registry.corp.dev\"",
        ));

        let pnpm = pnpm_fixture();
        all.extend(audit_pnpm(&pnpm, "preset = \"standard\""));
        write_pnpm_workspace(
            &pnpm,
            "dangerouslyAllowAllBuilds: true\nonlyBuiltDependencies:\n  - esbuild\nminimumReleaseAgeExclude:\n  - \"*\"\ntrustLockfile: true\n",
        );
        all.extend(audit_pnpm(&pnpm, "preset = \"standard\""));
        pin_pnpm(&pnpm);
        write_pnpm_workspace(
            &pnpm,
            "allowBuilds:\n  esbuild: false\nminimumReleaseAge: 1440\nminimumReleaseAgeStrict: false\nblockExoticSubdeps: false\nstrictDepBuilds: false\naudit:\n  level: high\ntrustPolicy: no-downgrade\ntrustPolicyIgnoreAfter: 129600\nverifyDepsBeforeRun: error\nregistry: https://registry.npmjs.org/\n",
        );
        all.extend(audit_pnpm(&pnpm, "preset = \"standard\""));
        all.extend(audit_pnpm(&pnpm, "preset = \"strict\""));

        let leftover = DetectedManager {
            manager: Manager::Npm,
            role: Role::Leftover,
            lockfile_path: Some(pnpm.root.join("package-lock.json")),
            config_path: None,
        };
        fs::write(pnpm.root.join("package-lock.json"), "leftover").unwrap();
        all.extend(audit_manager_settings(
            &pnpm.root,
            &leftover,
            &settings_for("preset = \"standard\""),
            &ProjectFacts::default(),
            &test_clock(),
        ));

        let yarn = yarn_fixture();
        all.extend(audit_named(&yarn, &yarn_manager(&yarn.root), "yarn"));
        fs::write(
            yarn.root.join(".yarnrc.yml"),
            "enableScripts: true\naudit: false\nnpmAudit: false\nchecksumBehavior: update\nenableStrictSsl: false\nenableHardenedMode: false\nnpmPreapprovedPackages:\n  - \"*\"\n",
        )
        .unwrap();
        all.extend(audit_named(&yarn, &yarn_manager(&yarn.root), "yarn"));

        let bun = bun_fixture();
        all.extend(audit_named(&bun, &bun_manager(&bun.root), "bun"));

        let uv = uv_fixture();
        all.extend(audit_named(&uv, &uv_manager(&uv.root), "uv"));

        let cargo = cargo_fixture();
        all.extend(audit_named(&cargo, &cargo_manager(&cargo.root), "cargo"));

        let composer = composer_fixture();
        fs::write(
            composer.root.join("composer.json"),
            r#"{"config":{"allow-plugins":true,"disable-tls":true,"policy":false,"source-fallback":true}}"#,
        )
        .unwrap();
        all.extend(audit_named(
            &composer,
            &composer_manager(&composer.root),
            "composer",
        ));

        let bundler = bundler_fixture();
        all.extend(audit_named(
            &bundler,
            &bundler_manager(&bundler.root),
            "bundler",
        ));

        all.extend(maven_findings_for_sweep());

        let poetry = poetry_fixture();
        all.extend(audit_named(
            &poetry,
            &poetry_manager(&poetry.root),
            "poetry",
        ));

        all.extend(collect_swift_settings_findings());
        all
    }

    /// The Swift managers' part of the sweep below.
    fn collect_swift_settings_findings() -> Vec<Finding> {
        let mut all = Vec::new();
        let swiftpm = swiftpm_fixture(
            "let package = Package(dependencies: [.package(url: \"http://x/y.git\", branch: \"main\")])\n",
            None,
        );
        all.extend(audit_named(
            &swiftpm,
            &swiftpm_manager(&swiftpm.root),
            "swiftpm",
        ));

        let cocoapods = cocoapods_fixture(
            "pod 'A', :git => 'git://x/a.git'\n",
            Some("DEPENDENCIES:\n  - B\n"),
        );
        all.extend(audit_named(
            &cocoapods,
            &cocoapods_manager(&cocoapods.root),
            "cocoapods",
        ));

        all
    }

    #[test]
    fn fixable_flag_matches_presence_of_a_fix_for_every_emitted_code() {
        let findings = collect_settings_findings();
        assert!(
            !findings.is_empty(),
            "fixture sweep produced no findings to check"
        );
        assert_fix_consistency(&findings);
    }

    fn assert_fixes_target(findings: &[Finding], root: &std::path::Path, manager: Manager) {
        // Ask the production mapping rather than restating it: a test that
        // keeps its own copy can only catch the checks drifting from the copy.
        let (expected, format) = manager
            .write_target(root)
            .unwrap_or_else(|| panic!("{manager:?} has no write target"));
        for finding in findings.iter().filter(|f| f.fix.is_some()) {
            let fix = finding.fix.as_ref().unwrap();
            assert_eq!(
                fix.file,
                expected,
                "{} targeted {} instead of {}",
                finding.code,
                fix.file.display(),
                expected.display()
            );
            assert_eq!(fix.format, format, "{} used {:?}", finding.code, fix.format);
        }
    }

    fn assert_manager_fixes(label: &str, fx: &Fixture, manager: &DetectedManager) {
        let findings = audit_named(fx, manager, label);
        assert!(
            findings.iter().any(|f| f.fix.is_some()),
            "{label} produced no fixable findings"
        );
        assert_fixes_target(&findings, &fx.root, Manager::from_name(label).unwrap());
        assert_fix_consistency(&findings);
    }

    #[test]
    fn each_manager_fix_targets_its_write_file_and_format() {
        let npm = fixture();
        assert_manager_fixes("npm", &npm, &npm_manager(&npm.root, true));

        let pnpm = pnpm_fixture();
        assert_manager_fixes("pnpm", &pnpm, &pnpm_manager(&pnpm.root, true));

        let yarn = yarn_fixture();
        assert_manager_fixes("yarn", &yarn, &yarn_manager(&yarn.root));

        let bun = bun_fixture();
        assert_manager_fixes("bun", &bun, &bun_manager(&bun.root));

        let uv = uv_fixture();
        assert_manager_fixes("uv", &uv, &uv_manager(&uv.root));

        let cargo = cargo_fixture();
        assert_manager_fixes("cargo", &cargo, &cargo_manager(&cargo.root));

        let composer = composer_fixture();
        fs::write(
            composer.root.join("composer.json"),
            r#"{"config":{"allow-plugins":true,"disable-tls":true,"policy":false}}"#,
        )
        .unwrap();
        assert_manager_fixes("composer", &composer, &composer_manager(&composer.root));

        let bundler = bundler_fixture();
        assert_manager_fixes("bundler", &bundler, &bundler_manager(&bundler.root));

        let maven = maven_fixture();
        assert_manager_fixes("maven", &maven, &maven_manager(&maven.root));
    }

    #[test]
    fn npm_scripts_unrestricted_sets_ignore_scripts() {
        let fx = fixture();
        let finding = audit(&fx, "preset = \"standard\"")
            .into_iter()
            .find(|f| f.code == "scripts.unrestricted")
            .unwrap();
        assert_eq!(
            finding.fix,
            Some(SettingsFix::new(
                fx.root.join(".npmrc"),
                ConfigFormat::Npmrc,
                vec![ConfigEdit::set("ignore-scripts", true)],
            ))
        );
    }

    #[test]
    fn pnpm_scripts_unrestricted_includes_legacy_build_unsets() {
        let fx = pnpm_fixture();
        write_pnpm_workspace(
            &fx,
            "dangerouslyAllowAllBuilds: true\nonlyBuiltDependencies:\n  - esbuild\n",
        );
        let finding = audit_pnpm(&fx, "preset = \"standard\"")
            .into_iter()
            .find(|f| f.code == "scripts.unrestricted")
            .unwrap();
        let fix = finding.fix.expect("scripts.unrestricted must be fixable");
        assert_eq!(fix.file, fx.root.join("pnpm-workspace.yaml"));
        assert_eq!(fix.format, ConfigFormat::Yaml);
        assert_eq!(
            fix.edits,
            vec![
                ConfigEdit::set("dangerouslyAllowAllBuilds", false),
                ConfigEdit::unset("onlyBuiltDependencies"),
                ConfigEdit::set(
                    "allowBuilds",
                    ConfigValue::Table(BTreeMap::from([(
                        "esbuild".into(),
                        ConfigValue::Bool(true)
                    )]))
                ),
            ]
        );
    }

    #[test]
    fn uv_write_target_follows_uv_toml_when_present() {
        let fx = uv_fixture();
        fs::write(fx.root.join("uv.toml"), "").unwrap();
        let findings = audit_named(&fx, &uv_manager(&fx.root), "uv");
        let min_age = findings
            .iter()
            .find(|f| f.code == "min-age.disabled")
            .unwrap();
        let fix = min_age
            .fix
            .as_ref()
            .expect("min-age.disabled must be fixable");
        assert_eq!(fix.file, fx.root.join("uv.toml"));
        assert_eq!(fix.format, ConfigFormat::Toml);
        assert!(
            fix.edits.iter().any(|edit| edit.key() == "exclude-newer"),
            "uv.toml keys are unprefixed: {:?}",
            fix.edits
        );

        let py = uv_fixture();
        let findings = audit_named(&py, &uv_manager(&py.root), "uv");
        let min_age = findings
            .iter()
            .find(|f| f.code == "min-age.disabled")
            .unwrap();
        let fix = min_age
            .fix
            .as_ref()
            .expect("min-age.disabled must be fixable");
        assert_eq!(fix.file, py.root.join("pyproject.toml"));
        assert!(
            fix.edits
                .iter()
                .any(|edit| edit.key() == "tool.uv.exclude-newer"),
            "pyproject.toml keys use tool.uv. prefix: {:?}",
            fix.edits
        );
    }

    #[test]
    fn listed_unfixable_codes_carry_no_fix_even_when_the_manager_can_write() {
        const UNFIXABLE: &[&str] = &[
            "pm.missing-binary",
            "pm.unsupported",
            "pm.multiple-node",
            "pm.multiple-python",
            "python.not-uv",
            "lockfile.missing",
            "lockfile.leftover",
            "overrides.present",
            "overrides.legacy-location",
            "scripts.allowlist-advisory",
            "scripts.allowlist-masked",
            "min-age.exclude-all",
            "registry.mismatch",
            "layout.pnp",
            "layout.shamefully-hoist",
            "cache.path-committed",
            "advisory.unknown",
            "agentic.cache-disabled",
            "source.branch-ref",
            "source.unversioned",
            "lockfile.out-of-sync",
        ];
        let findings = collect_settings_findings();
        let seen: Vec<&str> = findings
            .iter()
            .map(|f| f.code.as_str())
            .filter(|code| UNFIXABLE.contains(code))
            .collect();
        assert!(
            seen.contains(&"lockfile.missing"),
            "sweep must emit lockfile.missing"
        );
        assert!(
            seen.contains(&"registry.mismatch"),
            "sweep must emit registry.mismatch"
        );
        assert!(
            seen.contains(&"lockfile.leftover"),
            "sweep must emit lockfile.leftover"
        );
        assert!(
            seen.contains(&"python.not-uv"),
            "sweep must emit python.not-uv"
        );
        assert!(
            seen.contains(&"scripts.allowlist-masked"),
            "sweep must emit scripts.allowlist-masked"
        );
        assert!(
            seen.contains(&"min-age.exclude-all"),
            "sweep must emit min-age.exclude-all"
        );
        assert!(
            seen.contains(&"source.branch-ref"),
            "sweep must emit source.branch-ref"
        );
        assert!(
            seen.contains(&"lockfile.out-of-sync"),
            "sweep must emit lockfile.out-of-sync"
        );
        for finding in findings
            .iter()
            .filter(|f| UNFIXABLE.contains(&f.code.as_str()))
        {
            assert!(
                finding.fix.is_none(),
                "{} must stay unfixable, got {:?}",
                finding.code,
                finding.fix
            );
            assert!(!finding.fixable, "{} must stay unfixable", finding.code);
        }
    }

    fn registry_fix_url(findings: Vec<Finding>) -> Option<String> {
        let fix = findings
            .into_iter()
            .find(|f| f.code == "registry.unpinned")?
            .fix?;
        match fix.edits.first()? {
            ConfigEdit::Set {
                value: ConfigValue::Str(url),
                ..
            } => Some(url.clone()),
            _ => None,
        }
    }

    /// With nothing else to go on, a node manager pins the public registry —
    /// a restatement of the default that silences `registry.unpinned`.
    #[test]
    fn registry_unpinned_without_any_registry_falls_back_to_the_public_one() {
        let fx = fixture();
        assert_eq!(
            registry_fix_url(audit(&fx, "preset = \"standard\"")).as_deref(),
            Some("https://registry.npmjs.org")
        );
    }

    /// The internal-proxy case: another manager in this project already points
    /// at a private mirror, so the fix must keep using it.
    #[test]
    fn a_registry_already_pinned_in_the_project_beats_the_public_default() {
        let fx = fixture();
        let manager = npm_manager(&fx.root, true);
        let findings = audit_manager_settings(
            &fx.root,
            &manager,
            &settings_for("preset = \"standard\""),
            &ProjectFacts {
                existing_registry: Some("https://npm.corp.example".into()),
                ..ProjectFacts::default()
            },
            &test_clock(),
        );
        assert_eq!(
            registry_fix_url(findings).as_deref(),
            Some("https://npm.corp.example")
        );
    }

    /// A configured registry is the most specific answer and outranks both.
    #[test]
    fn a_configured_registry_beats_one_observed_in_the_project() {
        let fx = fixture();
        let manager = npm_manager(&fx.root, true);
        let findings = audit_manager_settings(
            &fx.root,
            &manager,
            &settings_for(
                "preset = \"standard\"\n[policy]\nregistry = \"https://registry.corp.dev/\"",
            ),
            &ProjectFacts {
                existing_registry: Some("https://npm.corp.example".into()),
                ..ProjectFacts::default()
            },
            &test_clock(),
        );
        assert_eq!(
            registry_fix_url(findings).as_deref(),
            Some("https://registry.corp.dev/")
        );
    }

    #[test]
    fn registry_unpinned_with_a_configured_registry_writes_that_url() {
        let fx = fixture();
        let finding = audit(
            &fx,
            "preset = \"standard\"\n[policy]\nregistry = \"https://registry.corp.dev/\"",
        )
        .into_iter()
        .find(|f| f.code == "registry.unpinned")
        .unwrap();
        assert_eq!(
            finding.fix,
            Some(SettingsFix::new(
                fx.root.join(".npmrc"),
                ConfigFormat::Npmrc,
                vec![ConfigEdit::set("registry", "https://registry.corp.dev/")],
            ))
        );
    }
}
