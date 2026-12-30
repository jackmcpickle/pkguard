//! One deep module per check family; per-manager variation is data passed in
//! from the manager profile, not a per-manager reimplementation.

pub mod audit_gate;
pub mod integrity;
pub mod lockfile;
pub mod min_age;
pub mod pm_pin;
pub mod provenance;
pub mod registry;
pub mod scripts;
pub mod source;
pub mod version;

use crate::clock::Clock;
use crate::config::ResolvedSettings;
use crate::discover::{DetectedManager, Project};
use crate::findings::{Finding, FindingKind, Severity};
use crate::fix::{ConfigEdit, ConfigFormat, SettingsFix};
use crate::format::{bundle_config, gradle, npmrc, yaml};
use crate::manager::{Manager, PackageManagerPin};
use crate::maven::{self, MavenProject};
use crate::policy::Preset;
use crate::settings::ProjectFacts;
use std::collections::BTreeMap;
use std::path::Path;

/// Severity for "you're relying on a safe default instead of pinning it".
#[must_use]
pub fn default_reliance_severity(preset: Preset) -> Severity {
    if preset == Preset::Strict {
        Severity::Moderate
    } else {
        Severity::Info
    }
}

/// Severity for missing pins (registry, packageManager).
#[must_use]
pub fn pin_severity(preset: Preset) -> Severity {
    if preset == Preset::Strict {
        Severity::High
    } else {
        Severity::Info
    }
}

pub fn setting_finding(
    code: &str,
    message: impl Into<String>,
    severity: Severity,
    path: &Path,
    manager: Manager,
) -> Finding {
    Finding {
        kind: FindingKind::Settings,
        code: code.to_string(),
        message: message.into(),
        detail: None,
        severity,
        path: path.to_string_lossy().into_owned(),
        // Unfixable until a `SettingsFix` is attached via `fixable_finding`.
        // The two fields must stay in step — see the consistency test.
        fixable: false,
        manager: Some(manager),
        package: None,
        current_version: None,
        fix_version: None,
        fix: None,
    }
}

/// A settings finding that `--fix` can repair. `fixable` and `fix` must stay
/// in step; this builder is the only way to set them, so they cannot drift.
pub fn fixable_finding(
    code: &str,
    message: impl Into<String>,
    severity: Severity,
    path: &Path,
    manager: Manager,
    fix: SettingsFix,
) -> Finding {
    Finding {
        fixable: true,
        fix: Some(fix),
        ..setting_finding(code, message, severity, path, manager)
    }
}

/// Build a fix for `manager`'s config file. The format comes from
/// `Manager::config_format`, so a check module states *which manager* it is
/// checking — never which format that manager happens to use.
///
/// # Panics
///
/// Panics only for managers that cannot be written (`is_legacy_python`), which
/// never reach a check module.
#[must_use]
pub fn fix_for(manager: Manager, file: &Path, edits: Vec<ConfigEdit>) -> SettingsFix {
    let format = manager
        .config_format()
        .unwrap_or_else(|| panic!("{} has no writable config format", manager.name()));
    SettingsFix::new(file, format, edits)
}

/// Which registry URL `--fix` should pin, most specific first.
///
/// 1. The one configured in `.pkguard.toml` — an explicit corporate proxy.
/// 2. One this project already pins under another manager, so adding a
///    registry to a second manager cannot silently route it at the public
///    registry while the rest of the repo uses an internal mirror.
/// 3. The manager's public default, which is only a no-op restatement of what
///    it would have done anyway.
fn registry_fix_url(
    manager: Manager,
    settings: &ResolvedSettings,
    facts: &ProjectFacts,
) -> Option<String> {
    settings
        .registry
        .clone()
        .or_else(|| facts.existing_registry.clone())
        .or_else(|| manager.default_registry().map(ToOwned::to_owned))
}

fn registry_url_fix(
    manager: Manager,
    file: &Path,
    key: &str,
    settings: &ResolvedSettings,
    facts: &ProjectFacts,
) -> Option<SettingsFix> {
    registry_fix_url(manager, settings, facts)
        .map(|url| fix_for(manager, file, vec![ConfigEdit::set(key, url.as_str())]))
}

/// The `packageManager` value `--fix` writes, e.g. `bun@1.3.13`.
///
/// `package.json` is not the manager's own config file, so this cannot go
/// through `fix_for` — every node manager pins itself in the same JSON
/// manifest. Without a probed version there is no fix at all: writing
/// `packageManager: "bun@"` would be worse than leaving it unpinned.
fn pm_pin_fix(project_root: &Path, manager: Manager, facts: &ProjectFacts) -> Option<SettingsFix> {
    let version = facts.pm_version.as_deref()?;
    Some(SettingsFix::new(
        project_root.join("package.json"),
        ConfigFormat::Json,
        vec![ConfigEdit::set(
            "packageManager",
            format!("{}@{version}", manager.name()),
        )],
    ))
}

/// A registry this project already pins, under whichever manager names one.
///
/// Pure file reads, in the same spirit as the rest of this module — the caller
/// runs it once per project and hands the answer back in `ProjectFacts`.
#[must_use]
pub fn existing_registry(project_root: &Path, project: &Project) -> Option<String> {
    project.managers.iter().find_map(|detected| {
        let path = config_path_for(project_root, detected);
        match detected.manager {
            Manager::Npm => std::fs::read_to_string(&path)
                .ok()
                .and_then(|raw| npmrc::parse(&raw).get("registry").cloned()),
            Manager::Pnpm => pnpm_registry_url(&read_yaml(&path)),
            Manager::Yarn => yaml::get(&read_yaml(&path), "npmRegistryServer")
                .and_then(yaml::as_str)
                .map(ToOwned::to_owned),
            Manager::Bun => bun_registry_url(
                read_toml(&path)
                    .get("install")
                    .and_then(toml::Value::as_table),
            ),
            _ => None,
        }
        .map(|url| url.trim().to_string())
        .filter(|url| !url.is_empty())
    })
}

fn read_yaml(path: &Path) -> yaml::Yaml {
    std::fs::read_to_string(path).map_or_else(|_| yaml::parse(""), |raw| yaml::parse(&raw))
}

/// The config file to read and fix: whatever discovery found, else the
/// manager's default location.
fn config_path_for(project_root: &Path, manager: &DetectedManager) -> std::path::PathBuf {
    manager.config_path.clone().unwrap_or_else(|| {
        manager
            .manager
            .default_config_path(project_root)
            .unwrap_or_else(|| project_root.to_path_buf())
    })
}

/// The lockfile to report on: whatever discovery found, else the manager's
/// first accepted name.
fn lockfile_path_for(project_root: &Path, manager: &DetectedManager) -> std::path::PathBuf {
    manager.lockfile_path.clone().unwrap_or_else(|| {
        manager
            .manager
            .default_lockfile_path(project_root)
            .unwrap_or_else(|| project_root.to_path_buf())
    })
}

pub fn advice_finding(
    code: &str,
    message: impl Into<String>,
    severity: Severity,
    path: &Path,
    manager: Manager,
) -> Finding {
    Finding {
        fixable: false,
        ..setting_finding(code, message, severity, path, manager)
    }
}

/// The names in a composer `ignore` setting: a list, or a map whose keys are
/// the names.
fn json_names(value: Option<&serde_json::Value>) -> Vec<String> {
    match value {
        Some(serde_json::Value::Array(items)) => items
            .iter()
            .filter_map(|item| item.as_str().map(ToOwned::to_owned))
            .collect(),
        Some(serde_json::Value::Object(map)) => map.keys().cloned().collect(),
        _ => Vec::new(),
    }
}

fn manifest_json(project_root: &Path) -> Option<serde_json::Value> {
    let raw = std::fs::read_to_string(project_root.join("package.json")).ok()?;
    serde_json::from_str(&raw).ok()
}

/// The npm settings audit: check families composed over the parsed .npmrc.
pub fn npm_settings(
    project_root: &Path,
    manager: &DetectedManager,
    settings: &ResolvedSettings,
    facts: &ProjectFacts,
) -> Vec<Finding> {
    let npmrc_path = config_path_for(project_root, manager);
    let raw = std::fs::read_to_string(&npmrc_path).unwrap_or_default();
    let npmrc: BTreeMap<String, String> = npmrc::parse(&raw);
    let pin = PackageManagerPin::from_manifest(project_root);
    let npm_pin = pin.as_ref().filter(|p| p.name == "npm");
    let manifest = manifest_json(project_root);
    let preset = settings.preset;

    let mut findings = Vec::new();
    findings.extend(scripts::npm_checks(
        settings,
        &npmrc,
        manifest.as_ref(),
        &npmrc_path,
        preset,
    ));
    findings.extend(source::npm_check(settings, &npmrc, &npmrc_path, npm_pin));
    findings.extend(lockfile::check(
        settings.require_lockfile,
        manager.lockfile_path.as_deref().is_some_and(Path::is_file),
        &lockfile_path_for(project_root, manager),
        Manager::Npm,
    ));
    findings.extend(integrity::npm_tls(&npmrc, &npmrc_path));
    findings.extend(audit_gate::npm_check(settings, &npmrc, &npmrc_path));
    findings.extend(min_age::npm_check(
        settings,
        &npmrc,
        &npmrc::values(&raw, "min-release-age-exclude"),
        &npmrc_path,
    ));
    findings.extend(registry::check(
        npmrc.get("registry").map(String::as_str),
        settings,
        "registry must be set in .npmrc",
        &npmrc_path,
        Manager::Npm,
        registry_url_fix(Manager::Npm, &npmrc_path, "registry", settings, facts),
    ));
    findings.extend(pm_pin::check(
        settings.require_pm_pin,
        pin.as_ref(),
        Manager::Npm,
        preset,
        project_root,
        pm_pin_fix(project_root, Manager::Npm, facts),
    ));
    findings
}

fn role_path(project_root: &Path, manager: &DetectedManager) -> std::path::PathBuf {
    manager
        .lockfile_path
        .clone()
        .unwrap_or_else(|| project_root.to_path_buf())
}

#[must_use]
pub fn leftover_finding(project_root: &Path, manager: &DetectedManager) -> Finding {
    lockfile::leftover(&role_path(project_root, manager), manager.manager)
}

const NODE_MANAGERS: [Manager; 4] = [Manager::Npm, Manager::Pnpm, Manager::Yarn, Manager::Bun];
const PYTHON_MANAGERS: [Manager; 4] = [Manager::Uv, Manager::Poetry, Manager::Pip, Manager::Pipenv];

fn multiple_pm_finding(
    project: &Project,
    code: &str,
    label: &str,
    managers: &[Manager],
) -> Option<Finding> {
    let present: Vec<&DetectedManager> = project
        .managers
        .iter()
        .filter(|detected| managers.contains(&detected.manager))
        .collect();
    if present.len() < 2 {
        return None;
    }
    let primary = present
        .iter()
        .find(|detected| detected.role == crate::discover::Role::Primary)
        .or_else(|| present.first())
        .copied()?;
    let names = present
        .iter()
        .map(|detected| detected.manager.name())
        .collect::<Vec<_>>()
        .join(", ");
    Some(Finding {
        kind: FindingKind::Settings,
        code: code.into(),
        message: format!("Multiple {label} package managers in use: {names}"),
        detail: None,
        severity: Severity::High,
        path: project.root.to_string_lossy().into_owned(),
        fixable: false,
        manager: Some(primary.manager),
        package: None,
        current_version: None,
        fix_version: None,
        fix: None,
    })
}

/// Cross-manager findings from the TS `auditSettings` entry: leftover yarn
/// next to pnpm still counts as two node managers.
#[must_use]
pub fn multiple_pm_findings(project: &Project) -> Vec<Finding> {
    [
        multiple_pm_finding(project, "pm.multiple-node", "node", &NODE_MANAGERS),
        multiple_pm_finding(project, "pm.multiple-python", "python", &PYTHON_MANAGERS),
    ]
    .into_iter()
    .flatten()
    .collect()
}

#[must_use]
pub fn unsupported_finding(project_root: &Path, manager: &DetectedManager) -> Finding {
    lockfile::unsupported(&role_path(project_root, manager), manager.manager)
}

fn pnpm_registry_url(yaml_value: &yaml::Yaml) -> Option<String> {
    if let Some(url) = yaml::get(yaml_value, "registry")
        .and_then(yaml::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return Some(url.to_string());
    }
    yaml::get(yaml_value, "registries")
        .and_then(|registries| yaml::get(registries, "default"))
        .and_then(yaml::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
}

/// The pnpm settings audit: check families composed over pnpm-workspace.yaml.
pub fn pnpm_settings(
    project_root: &Path,
    manager: &DetectedManager,
    settings: &ResolvedSettings,
    facts: &ProjectFacts,
) -> Vec<Finding> {
    let yaml_path = config_path_for(project_root, manager);
    let yaml_value = std::fs::read_to_string(&yaml_path)
        .map_or_else(|_| yaml::parse(""), |raw| yaml::parse(&raw));
    let pin = PackageManagerPin::from_manifest(project_root).filter(|p| p.name == "pnpm");
    let uses_allow_builds = PackageManagerPin::at_least_or_unknown(pin.as_ref(), 11, 0);
    let preset = settings.preset;
    let lockfile_off = yaml::is_false(yaml::get(&yaml_value, "lockfile"));
    let registry = pnpm_registry_url(&yaml_value);

    let mut findings = Vec::new();
    findings.extend(scripts::pnpm_checks(
        settings,
        &yaml_value,
        &yaml_path,
        pin.as_ref(),
        preset,
    ));
    findings.extend(source::pnpm_check(&yaml_value, &yaml_path));
    findings.extend(lockfile::check(
        settings.require_lockfile,
        !lockfile_off && manager.lockfile_path.as_deref().is_some_and(Path::is_file),
        &lockfile_path_for(project_root, manager),
        Manager::Pnpm,
    ));
    findings.extend(audit_gate::pnpm_check(
        settings,
        &yaml_value,
        &yaml_path,
        pin.as_ref(),
    ));
    findings.extend(provenance::pnpm_checks(
        &yaml_value,
        &yaml_path,
        pin.as_ref(),
    ));
    findings.extend(min_age::pnpm_checks(
        settings,
        &yaml_value,
        &yaml_path,
        uses_allow_builds,
    ));
    findings.extend(integrity::pnpm_tls(&yaml_value, &yaml_path));
    let workspace_list = |section: &str, key: &str| {
        yaml::string_list(yaml::get(&yaml_value, section).and_then(|s| yaml::get(s, key)))
    };
    // pnpm 10 and older read the same lists from package.json.
    let manifest = manifest_json(project_root);
    let manifest_list = |key: &str| {
        json_names(
            manifest
                .as_ref()
                .and_then(|m| m.pointer(&format!("/pnpm/auditConfig/{key}"))),
        )
    };
    let workspace: Vec<String> = [
        workspace_list("audit", "ignore"),
        workspace_list("auditConfig", "ignoreGhsas"),
        workspace_list("auditConfig", "ignoreCves"),
    ]
    .concat();
    let in_manifest: Vec<String> =
        [manifest_list("ignoreGhsas"), manifest_list("ignoreCves")].concat();
    let manifest_path = project_root.join("package.json");
    for (ignored, setting, path) in [
        (workspace, "audit.ignore", &yaml_path),
        (in_manifest, "pnpm.auditConfig", &manifest_path),
    ] {
        findings.extend(audit_gate::exceptions(
            &ignored,
            setting,
            path,
            Manager::Pnpm,
        ));
    }
    findings.extend(lockfile::pnpm_trust_bypass(&yaml_value, &yaml_path));
    findings.extend(lockfile::pnpm_run_verify(
        &yaml_value,
        &yaml_path,
        pin.as_ref(),
    ));
    findings.extend(registry::check(
        registry.as_deref(),
        settings,
        "registry or registries.default must be set",
        &yaml_path,
        Manager::Pnpm,
        registry_url_fix(Manager::Pnpm, &yaml_path, "registry", settings, facts),
    ));
    findings.extend(pm_pin::check(
        settings.require_pm_pin,
        PackageManagerPin::from_manifest(project_root).as_ref(),
        Manager::Pnpm,
        preset,
        project_root,
        pm_pin_fix(project_root, Manager::Pnpm, facts),
    ));
    findings
}

fn read_toml(path: &Path) -> toml::Value {
    std::fs::read_to_string(path)
        .ok()
        .and_then(|raw| toml::from_str(&raw).ok())
        .unwrap_or_else(|| toml::Value::Table(toml::map::Map::new()))
}

fn read_uv_config(project_root: &Path) -> toml::Value {
    let mut merged = toml::map::Map::new();
    if let toml::Value::Table(pyproject) = read_toml(&project_root.join("pyproject.toml")) {
        if let Some(uv) = pyproject
            .get("tool")
            .and_then(|tool| tool.get("uv"))
            .and_then(toml::Value::as_table)
        {
            merged.extend(uv.clone());
        }
    }
    if let toml::Value::Table(uv_toml) = read_toml(&project_root.join("uv.toml")) {
        merged.extend(uv_toml);
    }
    toml::Value::Table(merged)
}

fn bun_registry_url(install: Option<&toml::Table>) -> Option<String> {
    let registry = install.and_then(|t| t.get("registry"))?;
    if let Some(url) = registry.as_str().map(str::trim).filter(|s| !s.is_empty()) {
        return Some(url.to_string());
    }
    registry
        .get("url")
        .and_then(toml::Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
}

fn uv_has_extra_indexes(cfg: &toml::Value) -> bool {
    let extra = cfg.get("extra-index-url");
    let extra_url = match extra {
        Some(toml::Value::String(s)) => !s.trim().is_empty(),
        Some(toml::Value::Array(items)) => !items.is_empty(),
        _ => false,
    };
    if extra_url {
        return true;
    }
    let Some(toml::Value::Array(index)) = cfg.get("index") else {
        return false;
    };
    index.len() > 1
        || index.iter().any(|entry| {
            entry
                .as_table()
                .is_some_and(|table| table.get("default") != Some(&toml::Value::Boolean(true)))
        })
}

fn json_bool(value: Option<&serde_json::Value>, fallback: bool) -> bool {
    value
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(fallback)
}

/// Composer's security-relevant manifest settings, read once.
///
/// Named fields rather than a tuple: these are eight adjacent booleans, and
/// positional destructuring let any two of them be swapped silently.
#[expect(
    clippy::struct_excessive_bools,
    reason = "the eight booleans are the point; see the doc comment above"
)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ComposerSecurity {
    pub allow_plugins_all: bool,
    pub disable_tls: bool,
    pub secure_http: bool,
    pub source_fallback: bool,
    pub policy_disabled: bool,
    pub advisories_block: bool,
    pub advisories_ignore: bool,
    pub malware_block: bool,
    pub http_repos: Vec<String>,
}

fn composer_security(manifest: &serde_json::Value) -> ComposerSecurity {
    let config = manifest.get("config").unwrap_or(&serde_json::Value::Null);
    let allow_plugins_all = config.get("allow-plugins") == Some(&serde_json::Value::Bool(true));
    let disable_tls = json_bool(config.get("disable-tls"), false);
    let secure_http = json_bool(config.get("secure-http"), true);
    let source_fallback = json_bool(config.get("source-fallback"), false);
    let policy = config.get("policy");
    let policy_disabled = policy == Some(&serde_json::Value::Bool(false));
    let advisories = policy
        .and_then(serde_json::Value::as_object)
        .and_then(|p| p.get("advisories"));
    let advisories_block = json_bool(
        advisories.and_then(|a| a.get("block")),
        json_bool(
            config.get("audit").and_then(|a| a.get("block-insecure")),
            true,
        ),
    );
    let advisories_ignore = advisories
        .and_then(|a| a.get("audit"))
        .and_then(serde_json::Value::as_str)
        == Some("ignore");
    let malware_block = policy
        .and_then(serde_json::Value::as_object)
        .and_then(|p| p.get("malware"))
        .is_none_or(|m| json_bool(m.get("block"), true));
    let mut http_repos = Vec::new();
    if let Some(repos) = manifest.get("repositories") {
        let entries: Vec<&serde_json::Value> = match repos {
            serde_json::Value::Array(items) => items.iter().collect(),
            serde_json::Value::Object(map) => map.values().collect(),
            _ => Vec::new(),
        };
        for entry in entries {
            if let Some(url) = entry.get("url").and_then(serde_json::Value::as_str) {
                if url.starts_with("http://") {
                    http_repos.push(url.to_string());
                }
            }
        }
    }
    ComposerSecurity {
        allow_plugins_all,
        disable_tls,
        secure_http,
        source_fallback,
        policy_disabled,
        advisories_block,
        advisories_ignore,
        malware_block,
        http_repos,
    }
}

#[must_use]
pub fn python_not_uv(project_root: &Path, manager: Manager) -> Finding {
    Finding {
        kind: FindingKind::NotUsingUv,
        code: "python.not-uv".into(),
        message: format!("{} project is not using uv", manager.name()),
        detail: None,
        severity: Severity::High,
        path: project_root.to_string_lossy().into_owned(),
        fixable: false,
        manager: Some(manager),
        package: None,
        current_version: None,
        fix_version: None,
        fix: None,
    }
}

pub fn yarn_settings(
    project_root: &Path,
    manager: &DetectedManager,
    settings: &ResolvedSettings,
    facts: &ProjectFacts,
) -> Vec<Finding> {
    let yarnrc_path = config_path_for(project_root, manager);
    let yarnrc = std::fs::read_to_string(&yarnrc_path)
        .map_or_else(|_| yaml::parse(""), |raw| yaml::parse(&raw));
    let pin = PackageManagerPin::from_manifest(project_root).filter(|p| p.name == "yarn");
    let preset = settings.preset;
    let registry = yaml::get(&yarnrc, "npmRegistryServer")
        .and_then(yaml::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);

    let mut findings = Vec::new();
    findings.extend(scripts::yarn_check(
        settings,
        &yarnrc,
        &yarnrc_path,
        pin.as_ref(),
        preset,
    ));
    findings.extend(min_age::yarn_checks(
        settings,
        &yarnrc,
        &yarnrc_path,
        pin.as_ref(),
    ));
    findings.extend(integrity::yarn_checks(&yarnrc, &yarnrc_path));
    findings.extend(source::yarn_git_check(
        settings,
        &yarnrc,
        &yarnrc_path,
        pin.as_ref(),
    ));
    findings.extend(lockfile::check(
        settings.require_lockfile,
        manager.lockfile_path.as_deref().is_some_and(Path::is_file),
        &lockfile_path_for(project_root, manager),
        Manager::Yarn,
    ));
    findings.extend(audit_gate::yarn_check(&yarnrc, &yarnrc_path));
    for key in ["npmAuditIgnoreAdvisories", "npmAuditExcludePackages"] {
        findings.extend(audit_gate::exceptions(
            &yaml::string_list(yaml::get(&yarnrc, key)),
            key,
            &yarnrc_path,
            Manager::Yarn,
        ));
    }
    findings.extend(registry::check(
        registry.as_deref(),
        settings,
        "npmRegistryServer must be set",
        &yarnrc_path,
        Manager::Yarn,
        registry_url_fix(
            Manager::Yarn,
            &yarnrc_path,
            "npmRegistryServer",
            settings,
            facts,
        ),
    ));
    findings.extend(pm_pin::check(
        settings.require_pm_pin,
        pin.as_ref(),
        Manager::Yarn,
        preset,
        project_root,
        pm_pin_fix(project_root, Manager::Yarn, facts),
    ));
    findings
}

pub fn bun_settings(
    project_root: &Path,
    manager: &DetectedManager,
    settings: &ResolvedSettings,
    facts: &ProjectFacts,
) -> Vec<Finding> {
    let bunfig_path = config_path_for(project_root, manager);
    let bunfig = read_toml(&bunfig_path);
    let install = bunfig.get("install").and_then(toml::Value::as_table);
    let registry = bun_registry_url(install);
    let lockfile_present = manager.lockfile_path.as_deref().is_some_and(Path::is_file)
        || project_root.join("bun.lock").is_file()
        || project_root.join("bun.lockb").is_file();

    let mut findings = Vec::new();
    findings.extend(scripts::bun_check(
        settings,
        &bunfig,
        manifest_json(project_root).as_ref(),
        &bunfig_path,
    ));
    findings.extend(lockfile::check(
        settings.require_lockfile,
        lockfile_present,
        &lockfile_path_for(project_root, manager),
        Manager::Bun,
    ));
    findings.extend(min_age::bun_checks(settings, install, &bunfig_path));
    findings.extend(registry::check(
        registry.as_deref(),
        settings,
        "install.registry must be set",
        &bunfig_path,
        Manager::Bun,
        registry_url_fix(
            Manager::Bun,
            &bunfig_path,
            "install.registry",
            settings,
            facts,
        ),
    ));
    // bun honours `package.json#packageManager` exactly as npm, pnpm and yarn
    // do; it was simply the one node manager never asked the question.
    findings.extend(pm_pin::check(
        settings.require_pm_pin,
        PackageManagerPin::from_manifest(project_root).as_ref(),
        Manager::Bun,
        settings.preset,
        project_root,
        pm_pin_fix(project_root, Manager::Bun, facts),
    ));
    findings
}

pub fn uv_settings(
    project_root: &Path,
    manager: &DetectedManager,
    settings: &ResolvedSettings,
    clock: &dyn Clock,
) -> Vec<Finding> {
    let config_path = Manager::Uv
        .write_target(project_root)
        .map_or_else(|| project_root.join("pyproject.toml"), |(path, _)| path);
    let key_prefix = Manager::uv_key_prefix(&config_path);
    let cfg = read_uv_config(project_root);
    let pin = PackageManagerPin::from_manifest(project_root).filter(|p| p.name == "uv");
    let mut findings = Vec::new();
    findings.extend(lockfile::check(
        settings.require_lockfile,
        manager.lockfile_path.as_deref().is_some_and(Path::is_file),
        &lockfile_path_for(project_root, manager),
        Manager::Uv,
    ));
    findings.extend(min_age::uv_checks(
        settings,
        &cfg,
        &config_path,
        key_prefix,
        clock,
    ));
    findings.extend(registry::uv_index_strategy(
        cfg.get("index-strategy").and_then(toml::Value::as_str),
        uv_has_extra_indexes(&cfg),
        settings.preset,
        &config_path,
        key_prefix,
    ));
    findings.extend(integrity::uv_tls(&cfg, &config_path, key_prefix));
    let ignored: Vec<String> = cfg
        .get("audit")
        .and_then(|audit| audit.get("ignore"))
        .and_then(toml::Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|id| id.as_str().map(ToOwned::to_owned))
        .collect();
    findings.extend(audit_gate::exceptions(
        &ignored,
        "audit.ignore",
        &config_path,
        Manager::Uv,
    ));
    findings.extend(audit_gate::uv_malware(
        &cfg,
        &config_path,
        pin.as_ref(),
        key_prefix,
    ));
    findings
}

fn cargo_config(
    project_root: &Path,
    manager: &DetectedManager,
) -> (std::path::PathBuf, toml::Value) {
    if let Some(path) = &manager.config_path {
        return (path.clone(), read_toml(path));
    }
    for rel in [".cargo/config.toml", ".cargo/config"] {
        let path = project_root.join(rel);
        if path.is_file() {
            return (path.clone(), read_toml(&path));
        }
    }
    let path = project_root.join(".cargo/config.toml");
    (path.clone(), read_toml(&path))
}

pub fn cargo_settings(
    project_root: &Path,
    manager: &DetectedManager,
    settings: &ResolvedSettings,
) -> Vec<Finding> {
    let (config_path, cfg) = cargo_config(project_root, manager);
    let mut findings = Vec::new();
    findings.extend(lockfile::check(
        settings.require_lockfile,
        manager.lockfile_path.as_deref().is_some_and(Path::is_file),
        &lockfile_path_for(project_root, manager),
        Manager::Cargo,
    ));
    let write_path = Manager::Cargo
        .write_target(project_root)
        .map_or(config_path, |(path, _)| path);
    findings.extend(min_age::cargo_check(settings, &cfg, &write_path));
    findings
}

pub fn composer_settings(
    project_root: &Path,
    manager: &DetectedManager,
    settings: &ResolvedSettings,
) -> Vec<Finding> {
    let config_path = config_path_for(project_root, manager);
    let manifest = std::fs::read_to_string(&config_path)
        .ok()
        .and_then(|raw| serde_json::from_str(&raw).ok())
        .unwrap_or(serde_json::Value::Object(serde_json::Map::new()));
    let security = composer_security(&manifest);

    let mut findings = Vec::new();
    findings.extend(lockfile::check(
        settings.require_lockfile,
        manager.lockfile_path.as_deref().is_some_and(Path::is_file),
        &lockfile_path_for(project_root, manager),
        Manager::Composer,
    ));
    findings.extend(scripts::composer_check(
        settings,
        security
            .allow_plugins_all
            .then_some(&serde_json::Value::Bool(true)),
        &config_path,
    ));
    if security.disable_tls || !security.secure_http {
        let mut edits = Vec::new();
        if security.disable_tls {
            edits.push(ConfigEdit::unset("config.disable-tls"));
        }
        edits.push(ConfigEdit::set("config.secure-http", true));
        findings.push(fixable_finding(
            "registry.unpinned",
            "composer must keep secure-http enabled and disable-tls off",
            Severity::High,
            &config_path,
            Manager::Composer,
            fix_for(Manager::Composer, &config_path, edits),
        ));
    }
    if let Some(url) = security.http_repos.first() {
        findings.push(advice_finding(
            "registry.unpinned",
            format!("composer repositories must use https ({url})"),
            pin_severity(settings.preset),
            &config_path,
            Manager::Composer,
        ));
    }
    findings.extend(audit_gate::composer_policy(&security, &config_path));
    let policy = manifest.pointer("/config/policy");
    findings.extend(min_age::composer_checks(settings, policy, &config_path));
    let advisories = policy.and_then(|p| p.get("advisories"));
    let mut ignored = json_names(advisories.and_then(|a| a.get("ignore")));
    ignored.extend(json_names(advisories.and_then(|a| a.get("ignore-id"))));
    ignored.extend(json_names(manifest.pointer("/config/audit/ignore")));
    findings.extend(audit_gate::exceptions(
        &ignored,
        "policy.advisories",
        &config_path,
        Manager::Composer,
    ));
    findings.extend(source::composer_source_fallback(
        security.source_fallback,
        settings.preset,
        &config_path,
    ));
    findings
}

pub fn bundler_settings(
    project_root: &Path,
    manager: &DetectedManager,
    settings: &ResolvedSettings,
) -> Vec<Finding> {
    let config_path = Manager::Bundler
        .write_target(project_root)
        .map_or_else(|| project_root.join(".bundle/config"), |(path, _)| path);
    let raw = std::fs::read_to_string(&config_path).unwrap_or_default();
    let config = bundle_config::parse(&raw);
    // Bundler lets its config override what the Gemfile says per source.
    let cooldown = match config.get("BUNDLE_COOLDOWN") {
        Some(days) => days.parse().ok(),
        None => std::fs::read_to_string(project_root.join("Gemfile"))
            .ok()
            .and_then(|gemfile| crate::manifest::gemfile::cooldown_days(&gemfile)),
    };
    let mut findings = Vec::new();
    findings.extend(lockfile::check(
        settings.require_lockfile,
        manager.lockfile_path.as_deref().is_some_and(Path::is_file),
        &lockfile_path_for(project_root, manager),
        Manager::Bundler,
    ));
    findings.extend(min_age::bundler_check(settings, cooldown, &config_path));
    findings
}

/// Plaintext repository URLs, one finding per file that declares any. Maven
/// 3.8.1+ blocks external `http://` repositories by default, but only through
/// a mirror in the global settings that a user or CI image can replace. The
/// wrapper's own URLs are `pm.wrapper-insecure` (see `pm_pin::maven_wrapper`).
fn maven_http_repositories(project: &MavenProject, preset: crate::policy::Preset) -> Vec<Finding> {
    let poms = project.reactor.iter().map(|pom| {
        let urls: Vec<String> = pom.repositories.iter().map(|r| r.url.clone()).collect();
        (pom.path.clone(), urls)
    });
    let settings = project.settings.as_ref().map(|settings| {
        let urls: Vec<String> = settings
            .mirrors
            .iter()
            .map(|m| m.url.clone())
            .chain(settings.repositories.iter().map(|r| r.url.clone()))
            .collect();
        (settings.path.clone(), urls)
    });
    poms.chain(settings)
        .filter_map(|(path, urls)| {
            let url = urls
                .iter()
                .find(|u| u.trim().to_ascii_lowercase().starts_with("http://"))?;
            Some(advice_finding(
                "registry.unpinned",
                format!(
                    "Maven repositories must use https ({})",
                    maven::redact_url(url.trim())
                ),
                pin_severity(preset),
                &path,
                Manager::Maven,
            ))
        })
        .collect()
}

/// The Maven settings audit: the reactor's POMs, `.mvn/maven.config`, the
/// wrapper's properties, and a project-local `settings.xml`.
///
/// Maven has no lockfile and no install scripts or release-age setting, so
/// those families do not apply. Only `.mvn/maven.config` is ever written.
#[must_use]
pub fn maven_settings(
    project_root: &Path,
    manager: &DetectedManager,
    settings: &ResolvedSettings,
) -> Vec<Finding> {
    let project = MavenProject::read(project_root);
    let preset = settings.preset;
    let config_path = Manager::Maven
        .write_target(project_root)
        .map_or_else(|| project_root.join(maven::MAVEN_CONFIG), |(path, _)| path);
    let pom_path = config_path_for(project_root, manager);
    let wrapper_path = project_root.join(maven::WRAPPER_PROPERTIES);

    let mut findings = Vec::new();
    findings.extend(integrity::maven_checksums(&project, &config_path, preset));
    findings.extend(pm_pin::maven_wrapper(
        project.wrapper.as_ref(),
        &wrapper_path,
        preset,
    ));
    findings.extend(pm_pin::maven_check(
        settings.require_pm_pin,
        project.wrapper.as_ref(),
        preset,
        &wrapper_path,
    ));
    findings.extend(maven_http_repositories(&project, preset));
    // One repository manager in front of everything: a mirror that catches
    // `*` in the project's own settings.xml.
    let mirror = project
        .settings
        .as_ref()
        .and_then(|s| s.mirrors.iter().find(|m| m.catches_all()));
    findings.extend(registry::check(
        mirror.map(|m| m.url.as_str()),
        settings,
        "Maven downloads must go through one repository: add a settings.xml mirror with mirrorOf \"*\" and pass it with -s in .mvn/maven.config",
        project.settings.as_ref().map_or(&pom_path, |s| &s.path),
        Manager::Maven,
        None,
    ));
    findings.extend(version::maven_checks(&project));
    findings
}

/// One Gradle build script (settings, build, or applied `*.gradle` file),
/// lexed once and shared by every check family that reads it.
#[derive(Debug, Clone)]
pub struct GradleScript {
    pub path: std::path::PathBuf,
    pub script: gradle::Script,
    /// `script.code()`, computed once: most checks only search tokens.
    pub code: String,
}

impl GradleScript {
    #[must_use]
    pub fn new(path: std::path::PathBuf, script: gradle::Script) -> Self {
        let code = script.code();
        Self { path, script, code }
    }

    fn read(path: std::path::PathBuf) -> Option<Self> {
        let raw = std::fs::read_to_string(&path).ok()?;
        Some(Self::new(path, gradle::Script::parse(&raw)))
    }
}

fn is_gradle_script_name(name: &str) -> bool {
    std::path::Path::new(name)
        .extension()
        .is_some_and(|ext| ext == "gradle")
        || name.ends_with(".gradle.kts")
}

fn is_version_catalog_name(name: &str) -> bool {
    name.ends_with(".versions.toml")
}

/// Where the settings script is, or would be: the existing one, else the
/// spelling that matches the root build script's DSL.
fn gradle_settings_path(project_root: &Path) -> std::path::PathBuf {
    let kts = project_root.join("settings.gradle.kts");
    let groovy = project_root.join("settings.gradle");
    if kts.is_file() {
        kts
    } else if groovy.is_file() || project_root.join("build.gradle").is_file() {
        groovy
    } else {
        kts
    }
}

/// The Gradle settings audit. Every finding is advice: build scripts are code
/// and `Manager::Gradle` has no config format, so nothing here is fixable.
pub fn gradle_settings(
    project_root: &Path,
    manager: &DetectedManager,
    settings: &ResolvedSettings,
) -> Vec<Finding> {
    let preset = settings.preset;
    let settings_path = gradle_settings_path(project_root);
    let settings_script = GradleScript::read(settings_path.clone());
    // Every script in the build — subprojects, `buildSrc`, and applied
    // scripts such as `dependencies.gradle` — since any of them can declare a
    // repository or a dependency.
    let scripts: Vec<GradleScript> =
        crate::discover::gradle_build_files(project_root, &|name| is_gradle_script_name(name))
            .into_iter()
            .filter_map(GradleScript::read)
            .collect();
    let catalogs: Vec<(std::path::PathBuf, toml::Value)> =
        crate::discover::gradle_build_files(project_root, &is_version_catalog_name)
            .into_iter()
            .filter_map(|path| {
                let raw = std::fs::read_to_string(&path).ok()?;
                let value = toml::from_str(&raw).ok()?;
                Some((path, value))
            })
            .collect();
    let wrapper_path = project_root.join("gradle/wrapper/gradle-wrapper.properties");
    let wrapper = std::fs::read_to_string(&wrapper_path)
        .ok()
        .map(|raw| gradle::parse_properties(&raw));
    let verification_path = project_root.join("gradle/verification-metadata.xml");
    let verification = std::fs::read_to_string(&verification_path)
        .ok()
        .map(|raw| gradle::verification_config(&raw));
    let locked = manager.lockfile_path.as_deref().is_some_and(Path::is_file);

    let mut findings = Vec::new();
    findings.extend(lockfile::check(
        settings.require_lockfile,
        locked,
        &lockfile_path_for(project_root, manager),
        Manager::Gradle,
    ));
    findings.extend(version::gradle_checks(&scripts, &catalogs, locked));
    findings.extend(integrity::gradle_verification(
        verification,
        &verification_path,
        preset,
    ));
    findings.extend(pm_pin::gradle_wrapper(
        settings.require_pm_pin,
        wrapper.as_ref(),
        &wrapper_path,
        preset,
    ));
    findings.extend(registry::gradle_repositories_mode(
        settings_script.as_ref(),
        &settings_path,
        preset,
    ));
    findings.extend(registry::gradle_insecure_repositories(&scripts));
    findings.extend(registry::gradle_deprecated_repositories(&scripts, preset));
    findings.extend(source::gradle_maven_local(&scripts, preset));
    findings
}

/// Plaintext URLs across several lists, each reported once.
fn plaintext_urls<'a>(urls: impl IntoIterator<Item = &'a str>) -> Vec<String> {
    let mut seen = Vec::new();
    for url in urls {
        if crate::manifest::is_plaintext_url(url) && !seen.iter().any(|s: &String| s == url) {
            seen.push(url.to_string());
        }
    }
    seen
}

/// The `SwiftPM` settings audit, over `Package.swift` (or, for an Xcode project
/// without one, `project.pbxproj`) and `Package.resolved`.
///
/// Both manifests are code, so nothing here is fixable.
pub fn swiftpm_settings(
    project_root: &Path,
    manager: &DetectedManager,
    settings: &ResolvedSettings,
) -> Vec<Finding> {
    use crate::manifest::swiftpm::{self, Requirement};
    let manifest_path = config_path_for(project_root, manager);
    let lockfile_path = lockfile_path_for(project_root, manager);
    let deps = swiftpm::read_dependencies(&manifest_path);
    let pins = std::fs::read_to_string(&lockfile_path)
        .ok()
        .and_then(|raw| swiftpm::parse_package_resolved(&raw))
        .unwrap_or_default();

    // SwiftPM writes no Package.resolved when nothing remote is declared — a
    // package with only local `path:` dependencies (typical of the feature
    // packages inside a modular app) has nothing to lock. A manifest this
    // parser could not read is given the benefit of the doubt only when it
    // also has no lockfile.
    let has_remote_deps = deps.iter().any(|d| d.requirement != Requirement::Local);
    let mut findings = Vec::new();
    findings.extend(lockfile::check(
        settings.require_lockfile && has_remote_deps,
        manager.lockfile_path.as_deref().is_some_and(Path::is_file),
        &lockfile_path,
        Manager::SwiftPm,
    ));
    let branch_deps: Vec<String> = deps
        .iter()
        .filter(|d| d.requirement == Requirement::Branch)
        .map(|d| d.name.clone())
        .collect();
    findings.extend(source::branch_ref(
        &branch_deps,
        settings.preset,
        &manifest_path,
        Manager::SwiftPm,
    ));
    let unversioned: Vec<String> = pins
        .iter()
        .filter(|p| p.version.is_none())
        .map(|p| p.identity.clone())
        .collect();
    findings.extend(source::unversioned(
        &unversioned,
        settings.preset,
        &lockfile_path,
        Manager::SwiftPm,
    ));
    let declared = plaintext_urls(deps.iter().filter_map(|d| d.url.as_deref()));
    findings.extend(registry::plaintext_sources(
        &declared,
        &manifest_path,
        Manager::SwiftPm,
    ));
    // Transitive dependencies only show up in the lockfile.
    let resolved: Vec<String> = plaintext_urls(pins.iter().map(|p| p.location.as_str()))
        .into_iter()
        .filter(|url| !declared.contains(url))
        .collect();
    findings.extend(registry::plaintext_sources(
        &resolved,
        &lockfile_path,
        Manager::SwiftPm,
    ));
    findings.extend(integrity::swiftpm_resolver_flags(project_root));
    findings
}

/// The `CocoaPods` settings audit, over `Podfile` and `Podfile.lock`.
///
/// A Podfile is Ruby, so nothing here is fixable.
pub fn cocoapods_settings(
    project_root: &Path,
    manager: &DetectedManager,
    settings: &ResolvedSettings,
) -> Vec<Finding> {
    use crate::manifest::cocoapods;
    let podfile_path = config_path_for(project_root, manager);
    let lockfile_path = lockfile_path_for(project_root, manager);
    let lockfile_present = manager.lockfile_path.as_deref().is_some_and(Path::is_file);
    let podfile = std::fs::read_to_string(&podfile_path).map_or_else(
        |_| cocoapods::Podfile::default(),
        |raw| cocoapods::parse_podfile(&raw),
    );

    let mut findings = Vec::new();
    findings.extend(lockfile::check(
        settings.require_lockfile,
        lockfile_present,
        &lockfile_path,
        Manager::Cocoapods,
    ));
    if lockfile_present {
        if let Some(lock) = std::fs::read_to_string(&lockfile_path)
            .ok()
            .and_then(|raw| cocoapods::parse_podfile_lock(&raw))
        {
            let mut missing: Vec<String> = Vec::new();
            for pod in &podfile.pods {
                if !lock.dependencies.contains(&pod.name) && !missing.contains(&pod.name) {
                    missing.push(pod.name.clone());
                }
            }
            findings.extend(lockfile::out_of_sync(
                &missing,
                &lockfile_path,
                Manager::Cocoapods,
            ));
        }
    }
    let branch_pods: Vec<String> = podfile
        .pods
        .iter()
        .filter(|pod| pod.follows_branch())
        .map(|pod| pod.name.clone())
        .collect();
    findings.extend(source::branch_ref(
        &branch_pods,
        settings.preset,
        &podfile_path,
        Manager::Cocoapods,
    ));
    if podfile.sources.is_empty() {
        findings.push(setting_finding(
            "registry.unpinned",
            "Podfile must name its spec repos with source lines",
            pin_severity(settings.preset),
            &podfile_path,
            Manager::Cocoapods,
        ));
    }
    let has_registry_pods = podfile
        .pods
        .iter()
        .any(|pod| pod.git.is_none() && !pod.path && pod.podspec.is_none());
    findings.extend(registry::cocoapods_trunk(
        &podfile.sources,
        has_registry_pods,
        &podfile_path,
    ));
    let insecure = plaintext_urls(
        podfile
            .sources
            .iter()
            .map(String::as_str)
            .chain(podfile.pods.iter().filter_map(|pod| pod.git.as_deref()))
            .chain(podfile.pods.iter().filter_map(|pod| pod.podspec.as_deref())),
    );
    findings.extend(registry::plaintext_sources(
        &insecure,
        &podfile_path,
        Manager::Cocoapods,
    ));
    findings
}

#[cfg(test)]
mod composer_security_tests {
    use super::*;

    fn read(json: &str) -> ComposerSecurity {
        composer_security(&serde_json::from_str(json).unwrap())
    }

    #[test]
    fn an_empty_manifest_uses_composers_safe_defaults() {
        let s = read("{}");
        assert!(!s.allow_plugins_all);
        assert!(!s.disable_tls);
        assert!(s.secure_http);
        assert!(!s.source_fallback);
        assert!(!s.policy_disabled);
        assert!(s.advisories_block);
        assert!(!s.advisories_ignore);
        assert!(s.malware_block);
        assert_eq!(s.http_repos, Vec::<String>::new());
    }

    #[test]
    fn each_flag_is_read_from_its_own_key() {
        let s = read(
            r#"{"config":{"allow-plugins":true,"disable-tls":true,
                 "secure-http":false,"source-fallback":true}}"#,
        );
        assert!(s.allow_plugins_all);
        assert!(s.disable_tls);
        assert!(!s.secure_http);
        assert!(s.source_fallback);
    }

    #[test]
    fn policy_false_disables_the_whole_policy() {
        assert!(read(r#"{"config":{"policy":false}}"#).policy_disabled);
        assert!(!read(r#"{"config":{"policy":{}}}"#).policy_disabled);
    }

    #[test]
    fn advisories_audit_ignore_is_detected() {
        let s = read(r#"{"config":{"policy":{"advisories":{"audit":"ignore"}}}}"#);
        assert!(s.advisories_ignore);
        assert!(
            !read(r#"{"config":{"policy":{"advisories":{"audit":"fail"}}}}"#).advisories_ignore
        );
    }

    #[test]
    fn advisories_block_falls_back_to_legacy_audit_block_insecure() {
        assert!(!read(r#"{"config":{"audit":{"block-insecure":false}}}"#).advisories_block);
        // The modern key wins over the legacy fallback.
        let s = read(
            r#"{"config":{"audit":{"block-insecure":false},
                 "policy":{"advisories":{"block":true}}}}"#,
        );
        assert!(s.advisories_block);
    }

    #[test]
    fn malware_block_defaults_true_but_can_be_turned_off() {
        assert!(read(r#"{"config":{"policy":{}}}"#).malware_block);
        assert!(!read(r#"{"config":{"policy":{"malware":{"block":false}}}}"#).malware_block);
    }

    #[test]
    fn plaintext_repositories_are_collected_from_arrays_and_objects() {
        let from_array = read(r#"{"repositories":[{"url":"http://a"},{"url":"https://b"}]}"#);
        assert_eq!(from_array.http_repos, vec!["http://a".to_string()]);
        let from_object = read(r#"{"repositories":{"one":{"url":"http://c"}}}"#);
        assert_eq!(from_object.http_repos, vec!["http://c".to_string()]);
    }
}
