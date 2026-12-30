use crate::advisories::{run_manager_advisories, AdvisoryError, AdvisoryOptions};
use crate::apply::ApplyResult;
use crate::cache::AdvisoryCache;
use crate::child_env::CommandEnv;
use crate::clock::{Clock, SystemClock};
use crate::config::{layer_configs, parse_config, resolve_settings, unknown_manager, ConfigFile};
use crate::discover::{discover_projects, Project, Role};
use crate::exec::CommandRunner;
use crate::findings::{Finding, FindingKind, Severity};
use crate::manager::Manager;
use crate::policy::{exit_code_for, fails_gate, ExitCode, Preset};
use crate::settings::ProjectFacts;
use ignore::gitignore::{Gitignore, GitignoreBuilder};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::sync::{mpsc, Semaphore};

/// What became of one manager's live advisory audit.
///
/// Without this the output cannot tell "audited, nothing found" from "never
/// audited" — both used to render as no advisory rows at all, which reads as a
/// clean project either way.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuditStatus {
    /// Advisories came back, live or from the cache. Zero of them means clean.
    Audited,
    /// No audit was attempted: `--no-audit`, `audit = false`, a non-primary or
    /// unported manager, or a package manager binary that is not on PATH.
    Skipped,
    /// The audit ran but its answer could not be trusted.
    Incomplete,
}

impl AuditStatus {
    /// How an advisory table with no rows describes itself.
    #[must_use]
    pub const fn empty_label(self) -> &'static str {
        match self {
            Self::Audited => "none",
            Self::Skipped => "not audited",
            Self::Incomplete => "audit incomplete",
        }
    }

    /// Stable machine name for the JSON report.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Audited => "audited",
            Self::Skipped => "skipped",
            Self::Incomplete => "incomplete",
        }
    }
}

/// One detected manager and the fate of its audit, in discovery order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ManagerOutcome {
    pub manager: Manager,
    pub audit: AuditStatus,
}

#[derive(Debug, Clone)]
pub enum AuditEvent {
    ProjectDiscovered {
        root: PathBuf,
    },
    ManagerFinished {
        root: PathBuf,
        manager: Manager,
        findings: Vec<Finding>,
        from_cache: bool,
        incomplete: bool,
    },
    ProjectFinished {
        root: PathBuf,
        findings: Vec<Finding>,
        /// Every detected manager and whether its advisories were audited.
        managers: Vec<ManagerOutcome>,
        incomplete: bool,
        preset: Preset,
        /// Config files that were actually layered for this project, in
        /// application order (user < scan-root < per-repo).
        config_sources: Vec<PathBuf>,
        applied: Option<ApplyResult>,
    },
    /// A user or scan-root config that could not be used. Nothing is scanned:
    /// the policy it was meant to set is unknown.
    ConfigInvalid {
        path: PathBuf,
        message: String,
    },
    Done(ScanSummary),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScanSummary {
    pub projects: usize,
    pub incomplete: bool,
    pub policy_failure: bool,
    pub exit: ExitCode,
}

#[expect(
    clippy::struct_excessive_bools,
    reason = "one field per CLI flag; the mapping from `ScanArgs` is deliberately flat"
)]
#[derive(Debug, Clone)]
pub struct ScanOptions {
    pub preset_override: Option<Preset>,
    pub jobs: usize,
    pub refresh: bool,
    pub no_cache: bool,
    pub cache_dir: PathBuf,
    pub user_config: Option<PathBuf>,
    pub no_audit: bool,
    pub fix: bool,
    pub force: bool,
    pub dry_run: bool,
}

impl Default for ScanOptions {
    fn default() -> Self {
        Self {
            preset_override: None,
            jobs: 0,
            refresh: false,
            no_cache: false,
            cache_dir: std::env::temp_dir().join("pkguard-cache"),
            user_config: None,
            no_audit: false,
            fix: false,
            force: false,
            dry_run: false,
        }
    }
}

#[must_use]
pub fn default_jobs() -> usize {
    std::thread::available_parallelism().map_or(8, |n| (n.get() * 2).min(16))
}

/// `--jobs`, then `jobs` from the config, then the default. 0 means unset.
fn effective_jobs(flag: usize, config: Option<usize>) -> usize {
    [flag, config.unwrap_or(0)]
        .into_iter()
        .find(|jobs| *jobs > 0)
        .unwrap_or_else(default_jobs)
}

/// Installed version per package manager, probed once for the whole run.
pub type PmVersions = BTreeMap<Manager, String>;

/// The version a `<pm> --version` line reports, or `None` if it does not look
/// like one. Managers print bare versions (`1.3.13`), sometimes `v`-prefixed;
/// anything else is a banner or an error we must not pin.
fn parse_version(stdout: &str) -> Option<String> {
    let line = stdout.lines().next()?.trim().trim_start_matches('v');
    let version = line.split_whitespace().next()?;
    if version.starts_with(|c: char| c.is_ascii_digit()) && version.contains('.') {
        Some(version.to_string())
    } else {
        None
    }
}

/// `<binary> --version` for each manager in `wanted`.
///
/// Probed once per run rather than once per project: the answer is a property
/// of the machine, and a monorepo would otherwise spawn one process per project
/// to learn the same thing. The settings audit needs this to pin
/// `packageManager`, and is deliberately not allowed to spawn anything itself.
async fn probe_pm_versions(wanted: &[Manager], runner: &dyn CommandRunner) -> PmVersions {
    let mut versions = PmVersions::new();
    for manager in wanted {
        let Some(binary) = manager.binary() else {
            continue;
        };
        if !runner.which(binary) {
            continue;
        }
        let argv = vec![binary.to_string(), "--version".to_string()];
        // Isolated and away from the scan root: `yarn --version` is enough to
        // run a repo's `yarnPath`, and pnpm answers with the version the
        // current directory pins.
        let env = CommandEnv {
            set: manager.isolation_env(),
            ..CommandEnv::default()
        };
        if let Ok(output) = runner
            .run_with_env(&argv, &env, &std::env::temp_dir())
            .await
        {
            if output.code == 0 {
                if let Some(version) = parse_version(&output.stdout) {
                    versions.insert(*manager, version);
                }
            }
        }
    }
    versions
}

/// `Ok(None)` when there is no such file. A file that exists but cannot be used
/// is an error: carrying on would apply a policy nobody chose.
fn read_config(path: &Path) -> Result<Option<ConfigFile>, String> {
    let raw = match std::fs::read_to_string(path) {
        Ok(raw) => raw,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(err.to_string()),
    };
    let config = parse_config(&raw).map_err(|err| err.message().to_string())?;
    if let Some(name) = unknown_manager(&config) {
        return Err(format!("managers: unknown manager `{name}`"));
    }
    // Checked per file, so the error names the file with the bad pattern.
    exclude_matcher(Path::new(""), &config)?;
    Ok(Some(config))
}

/// Drop the managers `managers` leaves out; `None` when nothing is left.
///
/// Takes the run's config, never the repo's: a repo that could narrow this
/// would take itself out of a scan of the folder it sits in.
fn select_managers(mut project: Project, base: &ConfigFile) -> Option<Project> {
    if let Some(wanted) = &base.managers {
        project
            .managers
            .retain(|m| wanted.iter().any(|name| name == m.manager.name()));
    }
    (!project.managers.is_empty()).then_some(project)
}

fn invalid_config_finding(path: &Path, message: &str) -> Finding {
    Finding {
        kind: FindingKind::Settings,
        code: "config.invalid".into(),
        message: format!("config file was not applied: {message}"),
        detail: None,
        severity: Severity::High,
        path: path.to_string_lossy().into_owned(),
        fixable: false,
        manager: None,
        package: None,
        current_version: None,
        fix_version: None,
        fix: None,
    }
}

/// Compile `exclude`. Patterns are anchored at the scan root like a
/// `.gitignore` there.
fn exclude_matcher(root: &Path, config: &ConfigFile) -> Result<Gitignore, String> {
    let mut builder = GitignoreBuilder::new(root);
    for pattern in config.exclude.iter().flatten() {
        builder
            .add_line(None, pattern)
            .map_err(|err| format!("exclude: {err}"))?;
    }
    builder.build().map_err(|err| format!("exclude: {err}"))
}

fn is_excluded(matcher: &Gitignore, root: &Path, project: &Path) -> bool {
    project.strip_prefix(root).is_ok_and(|rel| {
        !rel.as_os_str().is_empty() && matcher.matched_path_or_any_parents(rel, true).is_ignore()
    })
}

fn missing_binary_finding(project_root: &Path, manager: Manager, binary: &str) -> Finding {
    Finding {
        kind: FindingKind::MissingBinary,
        code: "pm.missing-binary".into(),
        message: format!("{binary} binary not found on PATH; live audit skipped"),
        detail: None,
        severity: Severity::Info,
        path: project_root.to_string_lossy().into_owned(),
        fixable: false,
        manager: Some(manager),
        package: None,
        current_version: None,
        fix_version: None,
        fix: None,
    }
}

struct ProjectResult {
    findings: Vec<Finding>,
    managers: Vec<ManagerOutcome>,
    incomplete: bool,
    preset: Preset,
    config_sources: Vec<PathBuf>,
    applied: Option<ApplyResult>,
}

/// Everything a project audit needs that is the same for every project in the
/// run. Threading these one by one made the call an eight-argument list.
struct RunContext<'a> {
    base_config: &'a ConfigFile,
    base_sources: &'a [PathBuf],
    runner: &'a dyn CommandRunner,
    cache: &'a AdvisoryCache,
    opts: &'a ScanOptions,
    clock: &'a dyn Clock,
    versions: &'a PmVersions,
}

async fn audit_project(
    project: &Project,
    ctx: &RunContext<'_>,
    events: &mpsc::UnboundedSender<AuditEvent>,
) -> ProjectResult {
    let RunContext {
        base_config,
        base_sources,
        runner,
        cache,
        opts,
        clock,
        versions,
    } = *ctx;
    let mut config_sources = base_sources.to_vec();
    let mut layers: Vec<ConfigFile> = vec![base_config.clone()];
    let repo_config_path = project.root.join(".pkguard.toml");
    let mut config_error = None;
    match read_config(&repo_config_path) {
        Ok(Some(repo_cfg)) => {
            layers.push(repo_cfg);
            config_sources.push(repo_config_path);
        }
        Ok(None) => {}
        Err(message) => {
            config_error = Some(invalid_config_finding(&repo_config_path, &message));
        }
    }
    let mut config = layer_configs(layers.iter());
    if let Some(preset) = opts.preset_override {
        config.preset = Some(preset);
    }

    let mut findings = collect_settings_findings(project, &config, versions, clock);
    let mut incomplete = false;
    let advisory_opts = AdvisoryOptions {
        refresh: opts.refresh,
        no_cache: opts.no_cache,
    };

    // Fixes follow the policy, so an unreadable policy means no writes.
    let applied = if opts.fix && config_error.is_none() {
        let plan = crate::apply::plan_fixes(project, &findings);
        let mode = if opts.dry_run {
            crate::apply::ApplyMode::DryRun
        } else {
            crate::apply::ApplyMode::Write
        };
        let result = crate::apply::apply_fixes(project, &plan, runner, opts.force, mode).await;
        if !opts.dry_run {
            // Fixed settings must stop being reported, so re-read them.
            findings = collect_settings_findings(project, &config, versions, clock);
        }
        Some(result)
    } else {
        None
    };

    // Every detected manager gets an entry, audited or not, so the report can
    // name the ones it never asked about instead of silently omitting them.
    let mut managers: Vec<ManagerOutcome> = project
        .managers
        .iter()
        .map(|detected| ManagerOutcome {
            manager: detected.manager,
            audit: AuditStatus::Skipped,
        })
        .collect();

    let audits_on = !opts.no_audit && config.audit.unwrap_or(true);
    if audits_on {
        incomplete = run_advisories(
            project,
            &mut managers,
            &mut findings,
            runner,
            cache,
            &advisory_opts,
            events,
        )
        .await;
    }

    let incomplete = incomplete || config_error.is_some();
    findings.extend(config_error);

    ProjectResult {
        findings,
        managers,
        incomplete,
        preset: config.preset.unwrap_or(Preset::Standard),
        config_sources,
        applied,
    }
}

/// Run each manager's live advisory audit, recording what became of it.
///
/// Appends advisory (and missing-binary) findings, updates each manager's
/// `AuditStatus` in place, and returns whether any audit came back untrusted.
async fn run_advisories(
    project: &Project,
    managers: &mut [ManagerOutcome],
    findings: &mut Vec<Finding>,
    runner: &dyn CommandRunner,
    cache: &AdvisoryCache,
    advisory_opts: &AdvisoryOptions,
    events: &mpsc::UnboundedSender<AuditEvent>,
) -> bool {
    let mut incomplete = false;
    for (outcome, manager) in managers.iter_mut().zip(&project.managers) {
        // Live advisory audits run for ported primaries only. Leftover and
        // unsupported managers still contribute their settings findings.
        if manager.role != Role::Primary || !manager.manager.ported() {
            continue;
        }
        // A manager with no audit tool (CocoaPods) has nothing to run, and
        // must not be reported as missing a binary that does not exist.
        let Some(binary) = manager.manager.binary() else {
            continue;
        };
        // Nothing for the audit to read: the run stays "not audited" and the
        // settings audit's `lockfile.missing` says why. A missing scanner is
        // not worth mentioning either.
        if manager.manager.audit_requires_lockfile()
            && !manager.lockfile_path.as_deref().is_some_and(Path::is_file)
        {
            continue;
        }
        if !runner.which(binary) {
            let finding = missing_binary_finding(&project.root, manager.manager, binary);
            findings.push(finding.clone());
            let _ = events.send(AuditEvent::ManagerFinished {
                root: project.root.clone(),
                manager: manager.manager,
                findings: vec![finding],
                from_cache: false,
                incomplete: false,
            });
            continue;
        }
        let error = match run_manager_advisories(
            &project.root,
            manager,
            runner,
            cache,
            advisory_opts,
        )
        .await
        {
            Ok(result) => {
                outcome.audit = AuditStatus::Audited;
                findings.extend(result.findings.clone());
                let _ = events.send(AuditEvent::ManagerFinished {
                    root: project.root.clone(),
                    manager: manager.manager,
                    findings: result.findings,
                    from_cache: result.from_cache,
                    incomplete: false,
                });
                continue;
            }
            Err(error) => error,
        };
        outcome.audit = AuditStatus::Incomplete;
        incomplete = true;
        // The binary checked above is not always the one that does the audit.
        // cargo's is a separate tool, and `yarn` may be Yarn 1. Say what is
        // missing, or the run just fails.
        let tool = match error {
            AdvisoryError::WrongTool(tool) => Some(tool),
            AdvisoryError::Incomplete => manager
                .manager
                .audit_argv()
                .and_then(|argv| argv.first().copied())
                .filter(|program| *program != binary && !runner.which(program)),
        };
        let missing: Vec<Finding> = tool
            .map(|tool| missing_binary_finding(&project.root, manager.manager, tool))
            .into_iter()
            .collect();
        findings.extend(missing.clone());
        let _ = events.send(AuditEvent::ManagerFinished {
            root: project.root.clone(),
            manager: manager.manager,
            findings: missing,
            from_cache: false,
            incomplete: true,
        });
    }
    incomplete
}

/// The run-wide config layers and the files they came from, in application
/// order (user config, then `.pkguard.toml` at the scan root). Per-repo config
/// is layered on top of this later, per project.
///
/// # Errors
///
/// The path and reason when either file exists but cannot be used.
fn base_config_for(
    root: &Path,
    user_config: Option<&Path>,
) -> Result<(ConfigFile, Vec<PathBuf>), (PathBuf, String)> {
    let mut layers = Vec::new();
    let mut sources: Vec<PathBuf> = Vec::new();
    let scan_root_path = root.join(".pkguard.toml");
    for path in user_config.into_iter().chain([scan_root_path.as_path()]) {
        match read_config(path) {
            Ok(Some(config)) => {
                layers.push(config);
                sources.push(path.to_path_buf());
            }
            Ok(None) => {}
            Err(message) => return Err((path.to_path_buf(), message)),
        }
    }
    Ok((layer_configs(layers.iter()), sources))
}

/// `base_config_for` plus its compiled `exclude`.
///
/// # Errors
///
/// The path and reason when a config file cannot be used.
fn run_config(
    root: &Path,
    user_config: Option<&Path>,
) -> Result<(ConfigFile, Vec<PathBuf>, Gitignore), (PathBuf, String)> {
    let (config, sources) = base_config_for(root, user_config)?;
    match exclude_matcher(root, &config) {
        Ok(matcher) => Ok((config, sources, matcher)),
        Err(message) => Err((
            sources
                .last()
                .cloned()
                .unwrap_or_else(|| root.to_path_buf()),
            message,
        )),
    }
}

/// Distinct primary managers across the run, in first-seen order.
fn primary_managers(projects: &[Project]) -> Vec<Manager> {
    let mut wanted: Vec<Manager> = Vec::new();
    for project in projects {
        for detected in &project.managers {
            if detected.role == Role::Primary && !wanted.contains(&detected.manager) {
                wanted.push(detected.manager);
            }
        }
    }
    wanted
}

fn collect_settings_findings(
    project: &Project,
    config: &ConfigFile,
    versions: &PmVersions,
    clock: &dyn Clock,
) -> Vec<Finding> {
    let mut findings = crate::settings::checks::multiple_pm_findings(project);
    // One read of the project's configs, shared by every manager: whichever
    // registry is already pinned is the one a fix should keep using.
    let existing_registry = crate::settings::checks::existing_registry(&project.root, project);
    for manager in &project.managers {
        let settings = resolve_settings(config, manager.manager.name());
        let facts = ProjectFacts {
            pm_version: versions.get(&manager.manager).cloned(),
            existing_registry: existing_registry.clone(),
        };
        findings.extend(crate::settings::audit_manager_settings(
            &project.root,
            manager,
            &settings,
            &facts,
            clock,
        ));
    }
    findings
}

/// Wait for every project and tally the run.
async fn summarize(handles: Vec<tokio::task::JoinHandle<ProjectResult>>) -> ScanSummary {
    let mut projects = 0usize;
    let mut incomplete = false;
    let mut policy_failure = false;
    for handle in handles {
        // A project whose task died was not audited; that is not a pass.
        let Ok(result) = handle.await else {
            incomplete = true;
            continue;
        };
        projects += 1;
        incomplete |= result.incomplete;
        let gate = result.preset.gate();
        policy_failure |= result
            .findings
            .iter()
            .any(|f| fails_gate(f.kind, f.severity, gate));
    }
    ScanSummary {
        projects,
        incomplete,
        policy_failure,
        exit: exit_code_for(projects, incomplete, false, policy_failure),
    }
}

/// Streams `AuditEvent`s for a scan of `root`; the channel closes after `Done`.
pub fn scan(
    root: PathBuf,
    runner: Arc<dyn CommandRunner>,
    opts: ScanOptions,
) -> mpsc::UnboundedReceiver<AuditEvent> {
    scan_with_clock(root, runner, opts, Arc::new(SystemClock))
}

/// `scan` against a chosen clock. Only uv's `exclude-newer` date check and the
/// advisory cache TTL consult it.
///
/// # Panics
///
/// Panics if the internal concurrency semaphore is closed, which cannot happen
/// while the scan task holds it.
pub fn scan_with_clock(
    root: PathBuf,
    runner: Arc<dyn CommandRunner>,
    opts: ScanOptions,
    clock: Arc<dyn Clock>,
) -> mpsc::UnboundedReceiver<AuditEvent> {
    let (tx, rx) = mpsc::unbounded_channel();
    tokio::spawn(async move {
        let (base_config, base_sources, excluded) =
            match run_config(&root, opts.user_config.as_deref()) {
                Ok(base) => base,
                Err((path, message)) => {
                    let _ = tx.send(AuditEvent::ConfigInvalid { path, message });
                    let _ = tx.send(AuditEvent::Done(ScanSummary {
                        projects: 0,
                        incomplete: true,
                        policy_failure: false,
                        exit: ExitCode::Incomplete,
                    }));
                    return;
                }
            };

        let discovery_root = root.clone();
        let projects: Vec<Project> = tokio::task::spawn_blocking(move || {
            let mut projects = Vec::new();
            discover_projects(&discovery_root, &mut |p| {
                if !is_excluded(&excluded, &discovery_root, &p.root) {
                    projects.push(p);
                }
            });
            projects
        })
        .await
        .unwrap_or_default()
        .into_iter()
        .filter_map(|project| select_managers(project, &base_config))
        .collect();

        // Distinct primary managers across the whole run, probed once each.
        //
        // `--no-audit` promises an offline scan that spawns nothing, so the
        // probe is skipped there unless `--fix` was asked for as well — a fix
        // run has to spawn to learn which version to pin, and refusing would
        // leave `--no-audit --fix` unable to repair `pm.unpinned`.
        let versions = Arc::new(if opts.no_audit && !opts.fix {
            PmVersions::new()
        } else {
            probe_pm_versions(&primary_managers(&projects), runner.as_ref()).await
        });

        let jobs = effective_jobs(opts.jobs, base_config.jobs);
        let semaphore = Arc::new(Semaphore::new(jobs));
        let cache =
            Arc::new(AdvisoryCache::new(opts.cache_dir.clone()).with_clock(Arc::clone(&clock)));
        let opts = Arc::new(opts);
        let base_config = Arc::new(base_config);
        let base_sources = Arc::new(base_sources);

        let mut handles = Vec::new();
        for project in projects {
            let _ = tx.send(AuditEvent::ProjectDiscovered {
                root: project.root.clone(),
            });
            let tx = tx.clone();
            let runner = Arc::clone(&runner);
            let cache = Arc::clone(&cache);
            let opts = Arc::clone(&opts);
            let base_config = Arc::clone(&base_config);
            let base_sources = Arc::clone(&base_sources);
            let semaphore = Arc::clone(&semaphore);
            let clock = Arc::clone(&clock);
            let versions = Arc::clone(&versions);
            handles.push(tokio::spawn(async move {
                let _permit = semaphore.acquire_owned().await.unwrap();
                let ctx = RunContext {
                    base_config: &base_config,
                    base_sources: &base_sources,
                    runner: runner.as_ref(),
                    cache: &cache,
                    opts: &opts,
                    clock: clock.as_ref(),
                    versions: &versions,
                };
                let result = audit_project(&project, &ctx, &tx).await;
                let _ = tx.send(AuditEvent::ProjectFinished {
                    root: project.root.clone(),
                    findings: result.findings.clone(),
                    managers: result.managers.clone(),
                    incomplete: result.incomplete,
                    preset: result.preset,
                    config_sources: result.config_sources.clone(),
                    applied: result.applied.clone(),
                });
                result
            }));
        }

        let _ = tx.send(AuditEvent::Done(summarize(handles).await));
    });
    rx
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::exec::{CannedRunner, CommandOutput};
    use crate::policy::ExitCode;
    use std::fs;
    use std::path::Path;
    use std::sync::Arc;

    const NPM_HIGH: &str = r#"{
        "auditReportVersion": 2,
        "vulnerabilities": {
            "left-pad": {
                "name": "left-pad",
                "severity": "high",
                "fixAvailable": {"name": "left-pad", "version": "1.3.0"},
                "via": [{"github_advisory_id": "GHSA-v7", "severity": "high", "title": "t", "version": "1.0.0"}]
            }
        }
    }"#;

    const NPM_CLEAN: &str = r#"{"auditReportVersion": 2, "vulnerabilities": {}}"#;

    #[test]
    fn the_jobs_flag_beats_the_config_and_zero_means_unset() {
        assert_eq!(effective_jobs(3, Some(5)), 3);
        assert_eq!(effective_jobs(0, Some(5)), 5);
        assert_eq!(effective_jobs(0, Some(0)), default_jobs());
        assert_eq!(effective_jobs(0, None), default_jobs());
    }

    #[test]
    fn a_bare_version_line_is_the_version() {
        assert_eq!(parse_version("1.3.13\n").as_deref(), Some("1.3.13"));
        assert_eq!(parse_version("v10.2.0").as_deref(), Some("10.2.0"));
    }

    /// Pinning `packageManager` to a banner or an error message would be worse
    /// than leaving it unpinned, so anything unrecognized yields no version.
    #[test]
    fn output_that_is_not_a_version_yields_nothing() {
        assert_eq!(parse_version(""), None);
        assert_eq!(parse_version("command not found"), None);
        assert_eq!(parse_version("bun audit v1.3.13"), None);
        // A bare major with no dot is not a pinnable version.
        assert_eq!(parse_version("11"), None);
    }

    #[test]
    fn a_version_with_trailing_noise_keeps_only_the_version() {
        assert_eq!(parse_version("4.5.0 (stable)").as_deref(), Some("4.5.0"));
    }

    fn npm_repo(root: &Path, name: &str) {
        let dir = root.join(name);
        fs::create_dir_all(dir.join(".git")).unwrap();
        fs::write(dir.join("package.json"), "{}").unwrap();
        fs::write(dir.join("package-lock.json"), format!("lock-{name}")).unwrap();
    }

    /// Settings-compliant npm repo: no settings findings under standard preset.
    fn compliant_npm_repo(root: &Path, name: &str) {
        npm_repo(root, name);
        let dir = root.join(name);
        fs::write(
            dir.join("package.json"),
            r#"{"packageManager": "npm@12.0.0"}"#,
        )
        .unwrap();
        fs::write(
            dir.join(".npmrc"),
            "ignore-scripts=true\nallow-scripts-pin=true\naudit=true\nmin-release-age=1\nregistry=https://registry.npmjs.org/\n",
        )
        .unwrap();
    }

    async fn run_scan(root: &Path, runner: CannedRunner) -> Vec<AuditEvent> {
        let opts = ScanOptions {
            cache_dir: root.join(".cache-test"),
            ..ScanOptions::default()
        };
        let mut events = Vec::new();
        let mut rx = scan(root.to_path_buf(), Arc::new(runner), opts);
        while let Some(event) = rx.recv().await {
            events.push(event);
        }
        events
    }

    fn summary(events: &[AuditEvent]) -> &ScanSummary {
        match events.last().unwrap() {
            AuditEvent::Done(s) => s,
            other => panic!("expected Done last, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn scans_two_repos_and_streams_events() {
        let tmp = tempfile::tempdir().unwrap();
        compliant_npm_repo(tmp.path(), "a");
        compliant_npm_repo(tmp.path(), "b");
        let runner = CannedRunner::new().with(
            &["npm", "audit", "--json"],
            CommandOutput {
                code: 1,
                stdout: NPM_HIGH.into(),
                stderr: String::new(),
            },
        );

        let events = run_scan(tmp.path(), runner).await;
        let finished: Vec<_> = events
            .iter()
            .filter_map(|e| match e {
                AuditEvent::ProjectFinished { root, findings, .. } => {
                    Some((root.clone(), findings.len()))
                }
                _ => None,
            })
            .collect();
        assert_eq!(finished.len(), 2);
        assert!(finished.iter().all(|(_, n)| *n == 1));

        let s = summary(&events);
        assert_eq!(s.projects, 2);
        // high finding vs standard preset (gate = high) => policy failure
        assert_eq!(s.exit, ExitCode::PolicyFailure);
    }

    #[tokio::test]
    async fn bare_repo_settings_findings_fail_the_standard_gate() {
        let tmp = tempfile::tempdir().unwrap();
        npm_repo(tmp.path(), "a");
        let runner = CannedRunner::new().with(
            &["npm", "audit", "--json"],
            CommandOutput {
                code: 0,
                stdout: NPM_CLEAN.into(),
                stderr: String::new(),
            },
        );
        let events = run_scan(tmp.path(), runner).await;
        // scripts.unrestricted (high) trips the standard gate
        assert_eq!(summary(&events).exit, ExitCode::PolicyFailure);
        let findings: Vec<String> = events
            .iter()
            .filter_map(|e| match e {
                AuditEvent::ProjectFinished { findings, .. } => {
                    Some(findings.iter().map(|f| f.code.clone()).collect::<Vec<_>>())
                }
                _ => None,
            })
            .flatten()
            .collect();
        assert!(findings.contains(&"scripts.unrestricted".to_string()));
        assert!(findings.contains(&"audit.disabled".to_string()));
    }

    #[tokio::test]
    async fn clean_scan_exits_zero() {
        let tmp = tempfile::tempdir().unwrap();
        compliant_npm_repo(tmp.path(), "a");
        let runner = CannedRunner::new().with(
            &["npm", "audit", "--json"],
            CommandOutput {
                code: 0,
                stdout: NPM_CLEAN.into(),
                stderr: String::new(),
            },
        );
        let events = run_scan(tmp.path(), runner).await;
        assert_eq!(summary(&events).exit, ExitCode::Clean);
    }

    #[tokio::test]
    async fn no_projects_exits_incomplete() {
        let tmp = tempfile::tempdir().unwrap();
        let events = run_scan(tmp.path(), CannedRunner::new()).await;
        let s = summary(&events);
        assert_eq!(s.projects, 0);
        assert_eq!(s.exit, ExitCode::Incomplete);
    }

    #[tokio::test]
    async fn missing_binary_yields_info_finding_and_settings_still_run() {
        let tmp = tempfile::tempdir().unwrap();
        compliant_npm_repo(tmp.path(), "a");
        // CannedRunner "which" knows only binaries with canned argvs: none here
        let events = run_scan(tmp.path(), CannedRunner::new()).await;
        let s = summary(&events);
        // missing-binary never fails the gate; compliant settings are clean
        assert_eq!(s.exit, ExitCode::Clean);
        let findings: Vec<_> = events
            .iter()
            .filter_map(|e| match e {
                AuditEvent::ProjectFinished { findings, .. } => Some(findings.clone()),
                _ => None,
            })
            .flatten()
            .collect();
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].code, "pm.missing-binary");
    }

    #[tokio::test]
    async fn per_repo_config_overrides_preset() {
        let tmp = tempfile::tempdir().unwrap();
        npm_repo(tmp.path(), "a");
        // relax repo "a" so its high finding no longer fails the gate
        fs::write(tmp.path().join("a/.pkguard.toml"), "preset = \"relaxed\"").unwrap();
        let runner = CannedRunner::new().with(
            &["npm", "audit", "--json"],
            CommandOutput {
                code: 1,
                stdout: NPM_HIGH.into(),
                stderr: String::new(),
            },
        );
        let events = run_scan(tmp.path(), runner).await;
        assert_eq!(summary(&events).exit, ExitCode::Clean);
    }

    #[tokio::test]
    async fn project_finished_reports_preset_and_config_sources() {
        let tmp = tempfile::tempdir().unwrap();
        npm_repo(tmp.path(), "a");
        fs::write(tmp.path().join("a/.pkguard.toml"), "preset = \"relaxed\"").unwrap();
        let runner = CannedRunner::new().with(
            &["npm", "audit", "--json"],
            CommandOutput {
                code: 0,
                stdout: NPM_CLEAN.into(),
                stderr: String::new(),
            },
        );
        let events = run_scan(tmp.path(), runner).await;
        let (preset, sources) = events
            .iter()
            .find_map(|e| match e {
                AuditEvent::ProjectFinished {
                    preset,
                    config_sources,
                    ..
                } => Some((*preset, config_sources.clone())),
                _ => None,
            })
            .unwrap();
        assert_eq!(preset, Preset::Relaxed);
        assert_eq!(sources, vec![tmp.path().join("a/.pkguard.toml")]);
    }

    fn compliant_pnpm_repo(root: &Path, name: &str) {
        let dir = root.join(name);
        fs::create_dir_all(dir.join(".git")).unwrap();
        fs::write(
            dir.join("package.json"),
            r#"{"packageManager": "pnpm@11.7.0"}"#,
        )
        .unwrap();
        fs::write(dir.join("pnpm-lock.yaml"), format!("lock-{name}")).unwrap();
        fs::write(
            dir.join("pnpm-workspace.yaml"),
            "allowBuilds:\n  esbuild: false\nminimumReleaseAge: 1440\nminimumReleaseAgeStrict: true\nminimumReleaseAgeIgnoreMissingTime: false\nblockExoticSubdeps: true\nstrictDepBuilds: true\naudit:\n  level: high\ntrustPolicyIgnoreAfter: 129600\ntrustPolicy: no-downgrade\nverifyDepsBeforeRun: error\nregistry: https://registry.npmjs.org/\n",
        )
        .unwrap();
    }

    const PNPM_HIGH: &str = r#"{
        "advisories": {
            "1": {
                "findings": [{"version": "1.0.0"}],
                "fixAvailable": {"name": "left-pad", "version": "1.3.0"},
                "github_advisory_id": "GHSA-pnpm",
                "module_name": "left-pad",
                "severity": "high",
                "title": "pnpm high advisory"
            }
        }
    }"#;

    #[tokio::test]
    async fn scans_pnpm_settings_and_live_audit() {
        let tmp = tempfile::tempdir().unwrap();
        compliant_pnpm_repo(tmp.path(), "app");
        let runner = CannedRunner::new().with(
            &["pnpm", "audit", "--json"],
            CommandOutput {
                code: 1,
                stdout: PNPM_HIGH.into(),
                stderr: String::new(),
            },
        );
        let events = run_scan(tmp.path(), runner).await;
        let findings: Vec<String> = events
            .iter()
            .filter_map(|e| match e {
                AuditEvent::ProjectFinished { findings, .. } => {
                    Some(findings.iter().map(|f| f.code.clone()).collect::<Vec<_>>())
                }
                _ => None,
            })
            .flatten()
            .collect();
        assert!(
            findings.contains(&"GHSA-pnpm".to_string()),
            "findings: {findings:?}"
        );
        assert_eq!(summary(&events).exit, ExitCode::PolicyFailure);
    }

    #[tokio::test]
    async fn leftover_npm_beside_pnpm_is_reported() {
        let tmp = tempfile::tempdir().unwrap();
        compliant_pnpm_repo(tmp.path(), "app");
        fs::write(tmp.path().join("app/package-lock.json"), "leftover").unwrap();
        let runner = CannedRunner::new().with(
            &["pnpm", "audit", "--json"],
            CommandOutput {
                code: 0,
                stdout: r#"{"advisories":{}}"#.into(),
                stderr: String::new(),
            },
        );
        let events = run_scan(tmp.path(), runner).await;
        let findings: Vec<String> = events
            .iter()
            .filter_map(|e| match e {
                AuditEvent::ProjectFinished { findings, .. } => {
                    Some(findings.iter().map(|f| f.code.clone()).collect::<Vec<_>>())
                }
                _ => None,
            })
            .flatten()
            .collect();
        assert!(
            findings.contains(&"lockfile.leftover".to_string()),
            "findings: {findings:?}"
        );
        assert_eq!(summary(&events).exit, ExitCode::PolicyFailure);
    }

    fn compliant_yarn_repo(root: &Path, name: &str) {
        let dir = root.join(name);
        fs::create_dir_all(dir.join(".git")).unwrap();
        fs::write(
            dir.join("package.json"),
            r#"{"packageManager": "yarn@4.14.0"}"#,
        )
        .unwrap();
        fs::write(dir.join("yarn.lock"), format!("lock-{name}")).unwrap();
        fs::write(
            dir.join(".yarnrc.yml"),
            "enableScripts: false\napprovedGitRepositories: []\nnpmRegistryServer: https://registry.npmjs.org/\n",
        )
        .unwrap();
    }

    const YARN_HIGH: &str = r#"{"value":"left-pad","children":{"ID":"GHSA-yarn","Severity":"high","Issue":"yarn high advisory","Tree Versions":["1.0.0"]}}"#;

    #[tokio::test]
    async fn scans_yarn_settings_and_live_audit() {
        let tmp = tempfile::tempdir().unwrap();
        compliant_yarn_repo(tmp.path(), "app");
        let runner = CannedRunner::new()
            .with(
                &["yarn", "--version"],
                CommandOutput {
                    code: 0,
                    stdout: "4.19.0\n".into(),
                    stderr: String::new(),
                },
            )
            .with(
                &["yarn", "npm", "audit", "--json"],
                CommandOutput {
                    code: 1,
                    stdout: YARN_HIGH.into(),
                    stderr: String::new(),
                },
            );
        let events = run_scan(tmp.path(), runner).await;
        let findings: Vec<String> = events
            .iter()
            .filter_map(|e| match e {
                AuditEvent::ProjectFinished { findings, .. } => {
                    Some(findings.iter().map(|f| f.code.clone()).collect::<Vec<_>>())
                }
                _ => None,
            })
            .flatten()
            .collect();
        assert!(
            findings.contains(&"GHSA-yarn".to_string()),
            "findings: {findings:?}"
        );
        assert_eq!(summary(&events).exit, ExitCode::PolicyFailure);
    }

    fn compliant_cargo_repo(root: &Path, name: &str) {
        let dir = root.join(name);
        fs::create_dir_all(dir.join(".git")).unwrap();
        fs::create_dir_all(dir.join(".cargo")).unwrap();
        fs::write(
            dir.join("Cargo.toml"),
            "[package]\nname = \"app\"\nversion = \"0.1.0\"\n",
        )
        .unwrap();
        fs::write(dir.join("Cargo.lock"), format!("lock-{name}")).unwrap();
        fs::write(
            dir.join(".cargo/config.toml"),
            "[registry]\nglobal-min-publish-age = \"1 day\"\n",
        )
        .unwrap();
    }

    /// `cargo` is installed; whether `cargo-audit` is, is up to the test.
    fn cargo_on_path() -> CannedRunner {
        CannedRunner::new().with(
            &["cargo", "--version"],
            CommandOutput {
                code: 0,
                stdout: "cargo 1.100.1".into(),
                stderr: String::new(),
            },
        )
    }

    #[tokio::test]
    async fn cargo_without_cargo_audit_is_incomplete_and_says_why() {
        let tmp = tempfile::tempdir().unwrap();
        compliant_cargo_repo(tmp.path(), "app");
        let events = run_scan(tmp.path(), cargo_on_path()).await;
        assert_eq!(summary(&events).exit, ExitCode::Incomplete);
        let messages: Vec<String> = events
            .iter()
            .filter_map(|e| match e {
                AuditEvent::ProjectFinished { findings, .. } => Some(findings.clone()),
                _ => None,
            })
            .flatten()
            .map(|f| f.message)
            .collect();
        assert_eq!(messages.len(), 1, "{messages:?}");
        assert!(messages[0].starts_with("cargo-audit binary not found"));
    }

    const CARGO_HIGH: &str = r#"{"vulnerabilities":{"list":[{"advisory":{"id":"RUSTSEC-2024-0001","title":"cargo issue","package":"foo"},"severity":"high"}]}}"#;

    #[tokio::test]
    async fn scans_cargo_settings_and_live_audit() {
        let tmp = tempfile::tempdir().unwrap();
        compliant_cargo_repo(tmp.path(), "app");
        let runner = cargo_on_path().with(
            &["cargo-audit", "audit", "--json"],
            CommandOutput {
                code: 1,
                stdout: CARGO_HIGH.into(),
                stderr: String::new(),
            },
        );
        let events = run_scan(tmp.path(), runner).await;
        let findings: Vec<String> = events
            .iter()
            .filter_map(|e| match e {
                AuditEvent::ProjectFinished { findings, .. } => {
                    Some(findings.iter().map(|f| f.code.clone()).collect::<Vec<_>>())
                }
                _ => None,
            })
            .flatten()
            .collect();
        assert!(
            findings.contains(&"RUSTSEC-2024-0001".to_string()),
            "findings: {findings:?}"
        );
        assert_eq!(summary(&events).exit, ExitCode::PolicyFailure);
    }

    fn project_findings(events: &[AuditEvent]) -> Vec<Finding> {
        events
            .iter()
            .filter_map(|e| match e {
                AuditEvent::ProjectFinished { findings, .. } => Some(findings.clone()),
                _ => None,
            })
            .flatten()
            .collect()
    }

    #[tokio::test]
    async fn a_cocoapods_app_has_no_audit_and_no_missing_binary() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("app");
        fs::create_dir_all(dir.join(".git")).unwrap();
        fs::write(
            dir.join("Podfile"),
            "source 'https://cdn.cocoapods.org/'\ntarget 'App' do\n  pod 'Alamofire', '~> 5.8'\nend\n",
        )
        .unwrap();
        fs::write(
            dir.join("Podfile.lock"),
            "PODS:\n  - Alamofire (5.8.1)\n\nDEPENDENCIES:\n  - Alamofire (~> 5.8)\n\nCOCOAPODS: 1.15.2\n",
        )
        .unwrap();
        let runner = CannedRunner::new();
        let events = run_scan(tmp.path(), runner).await;
        let codes: Vec<String> = project_findings(&events)
            .into_iter()
            .map(|f| f.code)
            .collect();
        assert_eq!(codes, vec!["registry.deprecated"]);
        let s = summary(&events);
        assert_eq!(s.exit, ExitCode::Clean);
    }

    #[tokio::test]
    async fn a_local_only_swift_package_is_not_missing_a_scanner() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("core");
        fs::create_dir_all(dir.join(".git")).unwrap();
        fs::write(
            dir.join("Package.swift"),
            "let package = Package(name: \"Core\", targets: [.target(name: \"Core\")])\n",
        )
        .unwrap();
        let events = run_scan(tmp.path(), CannedRunner::new()).await;
        assert_eq!(project_findings(&events), Vec::<Finding>::new());
        assert_eq!(summary(&events).exit, ExitCode::Clean);
    }

    #[tokio::test]
    async fn an_xcode_swiftpm_app_is_audited_with_osv_scanner() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("app");
        fs::create_dir_all(dir.join(".git")).unwrap();
        let proj = dir.join("App.xcodeproj");
        let resolved_dir = proj.join("project.xcworkspace/xcshareddata/swiftpm");
        fs::create_dir_all(&resolved_dir).unwrap();
        fs::write(
            proj.join("project.pbxproj"),
            "isa = XCRemoteSwiftPackageReference;\nrepositoryURL = \"https://github.com/apple/swift-nio.git\";\nrequirement = {\nkind = upToNextMajorVersion;\nminimumVersion = 2.0.0;\n};\n",
        )
        .unwrap();
        let resolved = resolved_dir.join("Package.resolved");
        fs::write(
            &resolved,
            r#"{"pins":[{"identity":"swift-nio","kind":"remoteSourceControl","location":"https://github.com/apple/swift-nio.git","state":{"revision":"a","version":"2.40.0"}}],"version":2}"#,
        )
        .unwrap();
        let lockfile = resolved.to_string_lossy().into_owned();
        let runner = CannedRunner::new().with(
            &[
                "osv-scanner",
                "scan",
                "source",
                "--format",
                "json",
                "--lockfile",
                &lockfile,
            ],
            CommandOutput {
                code: 1,
                stdout: r#"{"results":[{"source":{"path":"/app/App.xcodeproj/project.xcworkspace/xcshareddata/swiftpm/Package.resolved","type":"lockfile"},"packages":[{"package":{"name":"github.com/apple/swift-nio","version":"2.40.0","ecosystem":"SwiftURL"},"vulnerabilities":[{"id":"GHSA-7fj7-39wj-c64f","summary":"CRLF injection","database_specific":{"severity":"HIGH"}}]}]}]}"#.into(),
                stderr: String::new(),
            },
        );
        let events = run_scan(tmp.path(), runner).await;
        let findings = project_findings(&events);
        assert_eq!(findings.len(), 1, "{findings:?}");
        assert_eq!(findings[0].code, "GHSA-7fj7-39wj-c64f");
        assert_eq!(findings[0].path, lockfile);
        assert_eq!(summary(&events).exit, ExitCode::PolicyFailure);
    }

    #[tokio::test]
    async fn poetry_reports_python_not_uv() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("app");
        fs::create_dir_all(dir.join(".git")).unwrap();
        fs::write(
            dir.join("pyproject.toml"),
            "[tool.poetry]\nname = \"app\"\n",
        )
        .unwrap();
        fs::write(dir.join("poetry.lock"), "").unwrap();
        let events = run_scan(tmp.path(), CannedRunner::new()).await;
        let findings: Vec<String> = events
            .iter()
            .filter_map(|e| match e {
                AuditEvent::ProjectFinished { findings, .. } => {
                    Some(findings.iter().map(|f| f.code.clone()).collect::<Vec<_>>())
                }
                _ => None,
            })
            .flatten()
            .collect();
        assert!(
            findings.contains(&"python.not-uv".to_string()),
            "findings: {findings:?}"
        );
        assert_eq!(summary(&events).exit, ExitCode::PolicyFailure);
    }

    async fn run_scan_opts(
        root: &Path,
        runner: CannedRunner,
        opts: ScanOptions,
    ) -> Vec<AuditEvent> {
        let mut events = Vec::new();
        let mut rx = scan(root.to_path_buf(), Arc::new(runner), opts);
        while let Some(event) = rx.recv().await {
            events.push(event);
        }
        events
    }

    fn scan_opts(root: &Path) -> ScanOptions {
        ScanOptions {
            cache_dir: root.join(".cache-test"),
            ..ScanOptions::default()
        }
    }

    fn finished_findings(events: &[AuditEvent]) -> Vec<Finding> {
        events
            .iter()
            .filter_map(|e| match e {
                AuditEvent::ProjectFinished { findings, .. } => Some(findings.clone()),
                _ => None,
            })
            .flatten()
            .collect()
    }

    fn finished_codes(events: &[AuditEvent]) -> Vec<String> {
        finished_findings(events)
            .iter()
            .map(|f| f.code.clone())
            .collect()
    }

    fn finished_applied(events: &[AuditEvent]) -> Option<crate::apply::ApplyResult> {
        events.iter().find_map(|e| match e {
            AuditEvent::ProjectFinished { applied, .. } => applied.clone(),
            _ => None,
        })
    }

    /// Lockfile + script/audit/min-age pins, but no registry and no packageManager.
    /// Settings findings are info-only under standard, so a clean offline scan exits 0.
    fn info_settings_npm_repo(root: &Path, name: &str) {
        npm_repo(root, name);
        fs::write(
            root.join(name).join(".npmrc"),
            "ignore-scripts=true\nallow-scripts-pin=true\naudit=true\nmin-release-age=1\n",
        )
        .unwrap();
    }

    fn high_audit_runner() -> CannedRunner {
        CannedRunner::new().with(
            &["npm", "audit", "--json"],
            CommandOutput {
                code: 1,
                stdout: NPM_HIGH.into(),
                stderr: String::new(),
            },
        )
    }

    #[tokio::test]
    async fn no_audit_skips_advisories_and_keeps_settings() {
        let tmp = tempfile::tempdir().unwrap();
        info_settings_npm_repo(tmp.path(), "a");
        let events = run_scan_opts(
            tmp.path(),
            high_audit_runner(),
            ScanOptions {
                no_audit: true,
                ..scan_opts(tmp.path())
            },
        )
        .await;
        let codes = finished_codes(&events);
        assert!(
            codes
                .iter()
                .any(|c| c == "registry.unpinned" || c == "pm.unpinned"),
            "settings findings present: {codes:?}"
        );
        assert!(
            !codes.iter().any(|c| c.starts_with("GHSA-")),
            "advisory leaked into an offline scan: {codes:?}"
        );
        assert!(!summary(&events).incomplete);
        assert_eq!(summary(&events).exit, ExitCode::Clean);
    }

    #[tokio::test]
    async fn no_audit_does_not_emit_missing_binary_or_incomplete() {
        let tmp = tempfile::tempdir().unwrap();
        compliant_npm_repo(tmp.path(), "a");
        let events = run_scan_opts(
            tmp.path(),
            CannedRunner::new(),
            ScanOptions {
                no_audit: true,
                ..scan_opts(tmp.path())
            },
        )
        .await;
        let codes = finished_codes(&events);
        assert!(
            !codes.iter().any(|c| c == "pm.missing-binary"),
            "offline scan must not require the binary: {codes:?}"
        );
        assert!(!summary(&events).incomplete);
        assert_eq!(summary(&events).exit, ExitCode::Clean);
    }

    #[tokio::test]
    async fn no_audit_never_invokes_the_runner() {
        let tmp = tempfile::tempdir().unwrap();
        info_settings_npm_repo(tmp.path(), "a");
        let runner = high_audit_runner();
        let probe = runner.clone();
        run_scan_opts(
            tmp.path(),
            runner,
            ScanOptions {
                no_audit: true,
                ..scan_opts(tmp.path())
            },
        )
        .await;
        assert_eq!(probe.run_calls(), Vec::<Vec<String>>::new());
    }

    #[tokio::test]
    async fn audit_false_in_repo_config_skips_live_audits() {
        let tmp = tempfile::tempdir().unwrap();
        info_settings_npm_repo(tmp.path(), "a");
        fs::write(tmp.path().join("a/.pkguard.toml"), "audit = false\n").unwrap();
        let events = run_scan_opts(tmp.path(), high_audit_runner(), scan_opts(tmp.path())).await;
        let codes = finished_codes(&events);
        assert!(
            !codes.iter().any(|c| c.starts_with("GHSA-")),
            "config audit=false still ran an audit: {codes:?}"
        );
        assert_eq!(summary(&events).exit, ExitCode::Clean);
    }

    #[tokio::test]
    async fn no_audit_flag_overrides_audit_true_in_config() {
        let tmp = tempfile::tempdir().unwrap();
        info_settings_npm_repo(tmp.path(), "a");
        fs::write(tmp.path().join("a/.pkguard.toml"), "audit = true\n").unwrap();
        let events = run_scan_opts(
            tmp.path(),
            high_audit_runner(),
            ScanOptions {
                no_audit: true,
                ..scan_opts(tmp.path())
            },
        )
        .await;
        let codes = finished_codes(&events);
        assert!(
            !codes.iter().any(|c| c.starts_with("GHSA-")),
            "flag must win over audit=true: {codes:?}"
        );
        assert_eq!(summary(&events).exit, ExitCode::Clean);
    }

    #[tokio::test]
    async fn fix_rewrites_npmrc_and_drops_fixed_codes() {
        let tmp = tempfile::tempdir().unwrap();
        npm_repo(tmp.path(), "a");
        let npmrc = tmp.path().join("a/.npmrc");
        fs::write(&npmrc, "ignore-scripts=false\n").unwrap();
        let before = fs::read(&npmrc).unwrap();
        let events = run_scan_opts(
            tmp.path(),
            CannedRunner::new().with(
                &["npm", "audit", "--json"],
                CommandOutput {
                    code: 0,
                    stdout: NPM_CLEAN.into(),
                    stderr: String::new(),
                },
            ),
            ScanOptions {
                fix: true,
                ..scan_opts(tmp.path())
            },
        )
        .await;
        let after = fs::read(&npmrc).unwrap();
        assert_ne!(before, after, "--fix must rewrite .npmrc");
        let body = String::from_utf8(after).unwrap();
        assert!(body.contains("ignore-scripts=true"), "{body}");
        let codes = finished_codes(&events);
        assert!(
            !codes.iter().any(|c| c == "scripts.unrestricted"),
            "reported findings still include the fixed code: {codes:?}"
        );
        assert!(finished_applied(&events).is_some());
    }

    #[tokio::test]
    async fn fix_on_a_dirty_tree_without_force_writes_nothing() {
        let tmp = tempfile::tempdir().unwrap();
        npm_repo(tmp.path(), "a");
        let npmrc = tmp.path().join("a/.npmrc");
        fs::write(&npmrc, "ignore-scripts=false\n").unwrap();
        let before = fs::read(&npmrc).unwrap();
        let runner = CannedRunner::new()
            .with(
                &crate::apply::GIT_FILTERS,
                CommandOutput {
                    code: 1,
                    stdout: String::new(),
                    stderr: String::new(),
                },
            )
            .with(
                &crate::apply::GIT_STATUS,
                CommandOutput {
                    code: 0,
                    stdout: " M .npmrc\n".into(),
                    stderr: String::new(),
                },
            )
            .with(
                &["npm", "audit", "--json"],
                CommandOutput {
                    code: 0,
                    stdout: NPM_CLEAN.into(),
                    stderr: String::new(),
                },
            );
        let events = run_scan_opts(
            tmp.path(),
            runner,
            ScanOptions {
                fix: true,
                ..scan_opts(tmp.path())
            },
        )
        .await;
        assert_eq!(fs::read(&npmrc).unwrap(), before);
        let applied = finished_applied(&events).expect("applied result");
        assert!(matches!(
            applied.blocked,
            Some(crate::apply::Blocked::DirtyGit(_))
        ));
    }

    #[tokio::test]
    async fn scan_without_fix_is_read_only() {
        let tmp = tempfile::tempdir().unwrap();
        npm_repo(tmp.path(), "a");
        let npmrc = tmp.path().join("a/.npmrc");
        fs::write(&npmrc, "ignore-scripts=false\n").unwrap();
        let before = fs::read(&npmrc).unwrap();
        run_scan_opts(
            tmp.path(),
            CannedRunner::new().with(
                &["npm", "audit", "--json"],
                CommandOutput {
                    code: 0,
                    stdout: NPM_CLEAN.into(),
                    stderr: String::new(),
                },
            ),
            scan_opts(tmp.path()),
        )
        .await;
        assert_eq!(fs::read(&npmrc).unwrap(), before);
        // default path must not even produce an apply result
        let events = run_scan_opts(
            tmp.path(),
            CannedRunner::new().with(
                &["npm", "audit", "--json"],
                CommandOutput {
                    code: 0,
                    stdout: NPM_CLEAN.into(),
                    stderr: String::new(),
                },
            ),
            scan_opts(tmp.path()),
        )
        .await;
        assert!(finished_applied(&events).is_none());
    }
}
