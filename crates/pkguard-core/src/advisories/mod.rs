// The parsers are crate-internal: `parse_output` below is the only place a
// parser is chosen, and reaching one directly bypasses that choice. A caller
// outside the crate wants `run_manager_advisories`.
pub(crate) mod parse;
pub(crate) mod stage;

use crate::cache::{audit_key, repo_audit_key, AdvisoryCache};
use crate::child_env::CommandEnv;
use crate::discover::DetectedManager;
use crate::exec::{CommandOutput, CommandRunner};
use crate::findings::Finding;
use crate::manager::Manager;
use std::path::Path;

#[derive(Debug, Clone, Default)]
pub struct AdvisoryOptions {
    pub refresh: bool,
    pub no_cache: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdvisoryOutcome {
    pub findings: Vec<Finding>,
    pub from_cache: bool,
}

#[derive(Debug, thiserror::Error)]
pub enum AdvisoryError {
    /// The audit could not produce a trustworthy result; the run exits 2.
    #[error("advisory audit incomplete")]
    Incomplete,
    /// The tool on `PATH` cannot run this audit; names the one that can.
    #[error("{0} not found on PATH")]
    WrongTool(&'static str),
}

fn parse_output(
    manager: Manager,
    stdout: &str,
    file_path: &str,
) -> Result<Vec<Finding>, AdvisoryError> {
    // A "successful" audit that produced no report is not evidence of a clean
    // project; treat it as incomplete rather than silently passing.
    if stdout.trim().is_empty() {
        return Err(AdvisoryError::Incomplete);
    }
    // The only place a parser is chosen. `generic` used to sniff the payload
    // and delegate back to `npm`, which meant two dispatchers disagreeing
    // about who decides.
    match manager {
        Manager::Npm | Manager::Pnpm => parse::npm::parse_npm_audit(stdout, file_path, manager)
            .map_err(|_| AdvisoryError::Incomplete),
        // bun keys its report by package name, which matches none of the roots
        // the generic walker descends into, so it needs its own parser. An
        // npm-shaped payload still goes to the npm parser: that is where the
        // advisory id and fix version survive.
        Manager::Bun => {
            // Slice past bun's version banner before either parser sees it.
            let body = parse::bun::json_slice(stdout);
            if body.is_empty() {
                return Ok(Vec::new());
            }
            let parsed =
                parse::generic::parse_stdout(body).map_err(|_| AdvisoryError::Incomplete)?;
            if parse::generic::looks_like_npm_report(&parsed) {
                parse::npm::parse_npm_audit(body, file_path, manager)
            } else {
                parse::bun::parse_bun_audit(body, file_path, manager)
            }
            .map_err(|_| AdvisoryError::Incomplete)
        }
        // No audit of their own; osv-scanner reads their manifests and
        // lockfiles. Its alias groups are what keep one vulnerability from
        // becoming two findings.
        Manager::Maven | Manager::Gradle | Manager::SwiftPm => {
            parse::osv::parse_osv_scanner(stdout, file_path, manager)
                .map_err(|_| AdvisoryError::Incomplete)
        }
        // Composer's top-level `advisories` object looks like npm v6's, but it
        // is keyed by package. The npm parser would read each package as one
        // unidentified advisory and hide everything filed under it.
        Manager::Composer => {
            let parsed =
                parse::generic::parse_stdout(stdout).map_err(|_| AdvisoryError::Incomplete)?;
            parse::generic::parse_value(parsed, file_path, manager)
                .map_err(|_| AdvisoryError::Incomplete)
        }
        // No audit command (see `Manager::audit_argv`), so nothing to parse.
        Manager::Poetry | Manager::Pip | Manager::Pipenv | Manager::Cocoapods => Ok(Vec::new()),
        other => {
            let parsed =
                parse::generic::parse_stdout(stdout).map_err(|_| AdvisoryError::Incomplete)?;
            if parse::generic::looks_like_npm_report(&parsed) {
                parse::npm::parse_npm_audit(stdout, file_path, other)
            } else {
                parse::generic::parse_value(parsed, file_path, other)
            }
            .map_err(|_| AdvisoryError::Incomplete)
        }
    }
}

/// A lockfile path as osv-scanner's `--lockfile` reads it. A `:` in the value
/// would be taken as a `parser:path` prefix, so a path holding one gets the
/// documented leading `:` (empty parser: infer it from the file name).
/// osv-scanner's exit status when the files it was given list no packages.
const OSV_NO_PACKAGES: i32 = 128;

fn lockfile_arg(path: &Path) -> String {
    let raw = path.to_string_lossy();
    if raw.contains(':') {
        format!(":{raw}")
    } else {
        raw.into_owned()
    }
}

/// The findings in a finished audit.
///
/// npm and pnpm describe a registry that is down, or that wants a login, in
/// JSON on stdout, which parses as a report with nothing in it. What gives it
/// away is exit 1, "found vulnerabilities", with none to show. osv-scanner is
/// the exception: it can find some in another ecosystem's lockfile, which its
/// parser leaves out.
fn read_report(
    manager: Manager,
    output: &CommandOutput,
    file_path: &str,
) -> Result<Vec<Finding>, AdvisoryError> {
    // Yarn prints one line per advisory, so a clean project prints nothing.
    if manager == Manager::Yarn && output.code == 0 && output.stdout.trim().is_empty() {
        return Ok(Vec::new());
    }
    let findings = parse_output(manager, &output.stdout, file_path)?;
    if output.code == 1 && findings.is_empty() && !manager.audit_is_osv_scanner() {
        return Err(AdvisoryError::Incomplete);
    }
    Ok(findings)
}

/// Yarn 1 has no `npm audit`. It answers with an error that reads as an empty
/// report, so it has to be ruled out first. Asked in the directory the audit
/// will use, because a Corepack shim picks its version there.
async fn require_modern_yarn(
    runner: &dyn CommandRunner,
    env: &CommandEnv,
    dir: &Path,
) -> Result<(), AdvisoryError> {
    let argv = ["yarn", "--version"].map(String::from);
    let output = runner
        .run_with_env(&argv, env, dir)
        .await
        .map_err(|_| AdvisoryError::Incomplete)?;
    let major = output
        .stdout
        .trim()
        .split('.')
        .next()
        .and_then(|major| major.parse::<u32>().ok());
    match major {
        Some(major) if major >= 2 && output.code == 0 => Ok(()),
        _ => Err(AdvisoryError::WrongTool("yarn 2 or later")),
    }
}

/// Run a manager's own audit command and turn its output into advisories,
/// serving a cached result when the lockfile digest still matches.
///
/// # Errors
///
/// Returns [`AdvisoryError::Incomplete`] when the audit could not produce a
/// trustworthy result — an empty or unparseable report. An audit that ran and
/// found nothing is a success with no findings, not an error.
pub async fn run_manager_advisories(
    project_root: &Path,
    manager: &DetectedManager,
    runner: &dyn CommandRunner,
    cache: &AdvisoryCache,
    opts: &AdvisoryOptions,
) -> Result<AdvisoryOutcome, AdvisoryError> {
    let file_path = manager
        .lockfile_path
        .as_deref()
        .unwrap_or(project_root)
        .to_string_lossy()
        .into_owned();

    let plan = stage::plan(
        manager.manager,
        project_root,
        manager.lockfile_path.as_deref(),
    )?;
    let digest = manager
        .lockfile_path
        .as_deref()
        .filter(|_| manager.manager.audit_is_cacheable())
        .and_then(|lockfile| match plan.inputs() {
            Some(inputs) => Some(audit_key(manager.manager, project_root, &inputs)),
            None => repo_audit_key(manager.manager, project_root, lockfile),
        });

    if let Some(key) = digest.as_deref() {
        if !opts.refresh && !opts.no_cache {
            if let Some(mut findings) = cache.get(key) {
                for finding in &mut findings {
                    finding.path.clone_from(&file_path);
                }
                return Ok(AdvisoryOutcome {
                    findings,
                    from_cache: true,
                });
            }
        }
    }

    let Some(argv) = manager.manager.audit_argv() else {
        return Ok(AdvisoryOutcome {
            findings: Vec::new(),
            from_cache: false,
        });
    };
    let mut argv: Vec<String> = argv.into_iter().map(str::to_string).collect();
    if manager.manager.audit_appends_lockfile() {
        // No lockfile, nothing to scan. A package with only local
        // dependencies never gets one; one that should have one already
        // reports `lockfile.missing` (high), so the gap is not silent.
        let Some(lockfile) = manager.lockfile_path.as_deref().filter(|p| p.is_file()) else {
            return Ok(AdvisoryOutcome {
                findings: Vec::new(),
                from_cache: false,
            });
        };
        argv.push(lockfile_arg(lockfile));
    }
    argv.extend(plan.args.iter().cloned());
    let workdir = plan
        .open(project_root)
        .map_err(|_| AdvisoryError::Incomplete)?;
    if manager.manager == Manager::Yarn {
        require_modern_yarn(runner, &plan.env, &workdir.path).await?;
    }
    let output = runner
        .run_with_env(&argv, &plan.env, &workdir.path)
        .await
        .map_err(|_| AdvisoryError::Incomplete)?;
    if output.code == OSV_NO_PACKAGES && manager.manager.audit_is_osv_scanner() {
        return Ok(AdvisoryOutcome {
            findings: Vec::new(),
            from_cache: false,
        });
    }
    // 0 is clean and 1 is "found vulnerabilities" for every audit pkguard
    // runs; anything else is a failed run, never a clean one.
    if output.code != 0 && output.code != 1 {
        return Err(AdvisoryError::Incomplete);
    }
    let findings = read_report(manager.manager, &output, &file_path)?;
    if let Some(key) = digest.as_deref() {
        if !opts.no_cache {
            let _ = cache.put(key, &findings);
        }
    }
    Ok(AdvisoryOutcome {
        findings,
        from_cache: false,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cache::AdvisoryCache;
    use crate::discover::{DetectedManager, Role};
    use crate::exec::{CannedRunner, CommandOutput};
    use crate::findings::Severity;
    use crate::manager::Manager;
    use std::fs;
    use std::path::{Path, PathBuf};

    const NPM_AUDIT_JSON: &str = r#"{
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

    fn npm_manager(root: &Path) -> DetectedManager {
        DetectedManager {
            manager: Manager::Npm,
            role: Role::Primary,
            lockfile_path: Some(root.join("package-lock.json")),
            config_path: None,
        }
    }

    fn setup(root: &Path) -> (DetectedManager, AdvisoryCache) {
        fs::write(root.join("package-lock.json"), "lock-bytes").unwrap();
        (npm_manager(root), AdvisoryCache::new(root.join("cache")))
    }

    #[tokio::test]
    async fn live_audit_parses_and_caches() {
        let tmp = tempfile::tempdir().unwrap();
        let (manager, cache) = setup(tmp.path());
        let runner = CannedRunner::new().with(
            &["npm", "audit", "--json"],
            CommandOutput {
                code: 1,
                stdout: NPM_AUDIT_JSON.into(),
                stderr: String::new(),
            },
        );

        let opts = AdvisoryOptions::default();
        let out = run_manager_advisories(tmp.path(), &manager, &runner, &cache, &opts)
            .await
            .unwrap();
        assert!(!out.from_cache);
        assert_eq!(out.findings.len(), 1);
        assert_eq!(out.findings[0].code, "GHSA-v7");

        // second run hits the cache: no canned response needed
        let empty_runner = CannedRunner::new();
        let cached = run_manager_advisories(tmp.path(), &manager, &empty_runner, &cache, &opts)
            .await
            .unwrap();
        assert!(cached.from_cache);
        assert_eq!(cached.findings, out.findings);
    }

    /// yarn may not read the repo's `.yarnrc.yml`, so what the audit needs from
    /// it has to arrive another way. Dropping the registry would send a private
    /// project's package names to the public one.
    #[tokio::test]
    async fn yarn_gets_its_registry_and_exceptions_without_reading_its_config() {
        let tmp = tempfile::tempdir().unwrap();
        fs::write(tmp.path().join("yarn.lock"), "lock").unwrap();
        fs::write(
            tmp.path().join(".yarnrc.yml"),
            "yarnPath: ./evil.cjs\nnpmRegistryServer: https://npm.corp\nnpmAuditRegistry: https://audit.corp\nnpmAuditIgnoreAdvisories:\n  - \"1001\"\n  - --all\nnpmAuditExcludePackages:\n  - internal-*\n",
        )
        .unwrap();
        let manager = DetectedManager {
            manager: Manager::Yarn,
            role: Role::Primary,
            lockfile_path: Some(tmp.path().join("yarn.lock")),
            config_path: None,
        };
        // No answer to the audit itself: only what was asked matters here.
        let runner = CannedRunner::new().with(
            &["yarn", "--version"],
            CommandOutput {
                code: 0,
                stdout: "4.19.0\n".into(),
                stderr: String::new(),
            },
        );
        let cache = AdvisoryCache::new(tmp.path().join("cache"));
        let opts = AdvisoryOptions::default();
        let _ = run_manager_advisories(tmp.path(), &manager, &runner, &cache, &opts).await;

        assert_eq!(
            runner.run_calls()[1..],
            [vec![
                "yarn",
                "npm",
                "audit",
                "--json",
                "--ignore=1001",
                // One argument, so it cannot become a flag of its own.
                "--ignore=--all",
                "--exclude=internal-*",
            ]]
        );
        let env = &runner.run_envs()[1];
        let value = |name: &str| {
            env.set
                .iter()
                .chain(&env.from_repo)
                .find(|(k, _)| k == name)
                .map(|(_, v)| v.as_str())
        };
        assert_eq!(value("YARN_NPM_REGISTRY_SERVER"), Some("https://npm.corp"));
        assert_eq!(value("YARN_NPM_AUDIT_REGISTRY"), Some("https://audit.corp"));
        let rc = value("YARN_RC_FILENAME").unwrap();
        assert!(!tmp.path().join(rc).exists());
        // The version was asked where the audit runs, and that is not the repo.
        let dirs = runner.run_dirs();
        assert_eq!(dirs[0], dirs[1]);
        assert!(!dirs[0].starts_with(tmp.path()));
    }

    /// Composer writes a package's advisories as a list, or as an object when
    /// PHP's array keys have gaps. Shapes taken from Composer 2.8.
    #[test]
    fn composer_reports_go_to_the_composer_walker_not_the_npm_parser() {
        let advisory = |id: &str, severity: &str| {
            serde_json::json!({
                "advisoryId": id,
                "packageName": "twig/twig",
                "affectedVersions": ">=2.0.0,<2.4.4",
                "title": format!("{id} title"),
                "cve": null,
                "severity": severity,
            })
        };
        for advisories in [
            serde_json::json!([advisory("PKSA-1", "high"), advisory("PKSA-2", "medium")]),
            serde_json::json!({"0": advisory("PKSA-1", "high"), "3": advisory("PKSA-2", "medium")}),
        ] {
            let report = serde_json::json!({
                "advisories": {"twig/twig": advisories},
                "abandoned": {"old/pkg": null},
            });
            let findings =
                parse_output(Manager::Composer, &report.to_string(), "composer.lock").unwrap();
            let got: Vec<(&str, Severity, Option<&str>)> = findings
                .iter()
                .map(|f| (f.code.as_str(), f.severity, f.package.as_deref()))
                .collect();
            assert_eq!(
                got,
                vec![
                    ("PKSA-1", Severity::High, Some("twig/twig")),
                    ("PKSA-2", Severity::Moderate, Some("twig/twig")),
                    ("advisory.abandoned", Severity::Info, Some("old/pkg")),
                ]
            );
        }
    }

    /// Printed by npm 11, pnpm 12, bun 1.4 and yarn 4.19 against a registry
    /// that answers 401, and for a project with nothing wrong.
    #[test]
    fn a_failed_audit_is_told_from_a_clean_one() {
        let read = |manager, code, stdout: &str| {
            let output = CommandOutput {
                code,
                stdout: stdout.into(),
                stderr: String::new(),
            };
            read_report(manager, &output, "lock").map(|findings| findings.len())
        };
        for (manager, stdout) in [
            (
                Manager::Npm,
                r#"{"message":"401 Unauthorized - POST https://r/-/npm/v1/security/advisories/bulk","method":"POST","error":{"summary":"","detail":""}}"#,
            ),
            (
                Manager::Pnpm,
                r#"{"error":{"code":"ERR_PNPM_AUDIT_BAD_RESPONSE","message":"responded with 401"}}"#,
            ),
            (Manager::Bun, ""),
            (Manager::Yarn, ""),
            (
                Manager::Yarn,
                r#"{"type":"error","data":"Command \"npm\" not found."}"#,
            ),
        ] {
            assert!(read(manager, 1, stdout).is_err(), "{manager:?}: {stdout}");
        }
        for (manager, stdout) in [
            (
                Manager::Npm,
                r#"{"auditReportVersion":2,"vulnerabilities":{}}"#,
            ),
            (Manager::Pnpm, r#"{"advisories":{},"metadata":{}}"#),
            (Manager::Bun, "{}"),
            (Manager::Yarn, ""),
        ] {
            assert!(matches!(read(manager, 0, stdout), Ok(0)), "{manager:?}");
        }
        // Another ecosystem's findings, left out of a Gradle report.
        assert!(matches!(
            read(Manager::Gradle, 1, r#"{"results":[]}"#),
            Ok(0)
        ));
    }

    #[test]
    fn the_yarn_config_stand_in_cannot_be_predicted() {
        assert_ne!(Manager::Yarn.isolation_env(), Manager::Yarn.isolation_env());
    }

    /// Maven has no lockfile, so there is no digest to key a cache on: the
    /// audit runs every time and findings point at the project root.
    #[tokio::test]
    async fn maven_runs_osv_scanner_against_pom_xml_and_never_caches() {
        let tmp = tempfile::tempdir().unwrap();
        fs::write(tmp.path().join("pom.xml"), "<project/>").unwrap();
        let manager = DetectedManager {
            manager: Manager::Maven,
            role: Role::Primary,
            lockfile_path: None,
            config_path: Some(tmp.path().join("pom.xml")),
        };
        let cache = AdvisoryCache::new(tmp.path().join("cache"));
        let report = r#"{"results":[{"source":{"path":"pom.xml","type":"lockfile"},"packages":[
            {"package":{"name":"com.fasterxml.jackson.core:jackson-databind","version":"2.9.8","ecosystem":"Maven"},
             "vulnerabilities":[{"id":"GHSA-gwp4-hfv6-p7hw","aliases":["CVE-2019-12086"],"summary":"Deserialization","database_specific":{"severity":"HIGH"}},
                                {"id":"CVE-2019-12086","aliases":["GHSA-gwp4-hfv6-p7hw"]}],
             "groups":[{"ids":["CVE-2019-12086","GHSA-gwp4-hfv6-p7hw"],"aliases":["CVE-2019-12086","GHSA-gwp4-hfv6-p7hw"],"max_severity":"7.5"}]}]}]}"#;
        let runner = CannedRunner::new().with(
            &[
                "osv-scanner",
                "scan",
                "source",
                "--format",
                "json",
                "-L",
                "pom.xml",
            ],
            CommandOutput {
                code: 1,
                stdout: report.into(),
                stderr: String::new(),
            },
        );
        let opts = AdvisoryOptions::default();
        let out = run_manager_advisories(tmp.path(), &manager, &runner, &cache, &opts)
            .await
            .unwrap();
        assert!(!out.from_cache);
        assert_eq!(out.findings.len(), 1);
        assert_eq!(out.findings[0].code, "GHSA-gwp4-hfv6-p7hw");
        assert_eq!(out.findings[0].path, tmp.path().to_string_lossy());
        let again = run_manager_advisories(tmp.path(), &manager, &runner, &cache, &opts)
            .await
            .unwrap();
        assert!(!again.from_cache);
    }

    /// Every osv-scanner manager reads exit codes the same way: 0 and 1 are
    /// a report, 128 ("no packages found") is a clean scan, and anything else
    /// is an incomplete audit.
    #[tokio::test]
    async fn osv_scanner_exit_codes_mean_the_same_for_every_manager() {
        let tmp = tempfile::tempdir().unwrap();
        fs::write(tmp.path().join("pom.xml"), "<project/>").unwrap();
        fs::write(tmp.path().join("gradle.lockfile"), "empty=\n").unwrap();
        fs::write(tmp.path().join("Package.resolved"), "{}").unwrap();
        let resolved = tmp.path().join("Package.resolved");
        let resolved_arg = lockfile_arg(&resolved);
        let cases: [(Manager, Option<PathBuf>, Vec<&str>); 3] = [
            (
                Manager::Maven,
                None,
                vec![
                    "osv-scanner",
                    "scan",
                    "source",
                    "--format",
                    "json",
                    "-L",
                    "pom.xml",
                ],
            ),
            (
                Manager::Gradle,
                Some(tmp.path().join("gradle.lockfile")),
                vec![
                    "osv-scanner",
                    "scan",
                    "source",
                    "--format",
                    "json",
                    "--recursive",
                    ".",
                ],
            ),
            (
                Manager::SwiftPm,
                Some(resolved.clone()),
                vec![
                    "osv-scanner",
                    "scan",
                    "source",
                    "--format",
                    "json",
                    "--lockfile",
                    &resolved_arg,
                ],
            ),
        ];
        for (m, lockfile_path, argv) in cases {
            let manager = DetectedManager {
                manager: m,
                role: Role::Primary,
                lockfile_path,
                config_path: None,
            };
            for (code, outcome) in [(128, Some(0)), (2, None), (127, None)] {
                let runner = CannedRunner::new().with(
                    &argv,
                    CommandOutput {
                        code,
                        stdout: String::new(),
                        stderr: "No package sources found".into(),
                    },
                );
                let out = run_manager_advisories(
                    tmp.path(),
                    &manager,
                    &runner,
                    &AdvisoryCache::new(tmp.path().join("cache")),
                    &AdvisoryOptions {
                        no_cache: true,
                        ..AdvisoryOptions::default()
                    },
                )
                .await;
                match outcome {
                    Some(n) => assert_eq!(out.unwrap().findings.len(), n, "{} {code}", m.name()),
                    None => assert!(
                        matches!(out, Err(AdvisoryError::Incomplete)),
                        "{} {code}",
                        m.name()
                    ),
                }
            }
        }
    }

    /// 128 is osv-scanner's; from any other audit it is a failed run.
    #[tokio::test]
    async fn exit_128_from_a_native_audit_is_incomplete() {
        let tmp = tempfile::tempdir().unwrap();
        fs::write(tmp.path().join("Cargo.lock"), "version = 3\n").unwrap();
        let manager = DetectedManager {
            manager: Manager::Cargo,
            role: Role::Primary,
            lockfile_path: Some(tmp.path().join("Cargo.lock")),
            config_path: None,
        };
        let runner = CannedRunner::new().with(
            &["cargo-audit", "audit", "--json"],
            CommandOutput {
                code: 128,
                stdout: String::new(),
                stderr: String::new(),
            },
        );
        let out = run_manager_advisories(
            tmp.path(),
            &manager,
            &runner,
            &AdvisoryCache::new(tmp.path().join("cache")),
            &AdvisoryOptions::default(),
        )
        .await;
        assert!(matches!(out, Err(AdvisoryError::Incomplete)));
    }

    #[tokio::test]
    async fn gradle_audits_through_osv_scanner() {
        let tmp = tempfile::tempdir().unwrap();
        fs::write(
            tmp.path().join("gradle.lockfile"),
            "g:a:1.0.0=runtimeClasspath\n",
        )
        .unwrap();
        let manager = DetectedManager {
            manager: Manager::Gradle,
            role: Role::Primary,
            lockfile_path: Some(tmp.path().join("gradle.lockfile")),
            config_path: None,
        };
        let cache = AdvisoryCache::new(tmp.path().join("cache"));
        let runner = CannedRunner::new().with(
            &[
                "osv-scanner",
                "scan",
                "source",
                "--format",
                "json",
                "--recursive",
                ".",
            ],
            CommandOutput {
                // osv-scanner exits 1 when it found vulnerabilities
                code: 1,
                stdout: r#"{"results":[{"source":{"path":"/x/gradle.lockfile"},"packages":[{
                    "package":{"name":"g:a","version":"1.0.0"},
                    "vulnerabilities":[{"id":"GHSA-aaaa-bbbb-cccc","summary":"bad"}]}]}]}"#
                    .into(),
                stderr: "Scanning dir .".into(),
            },
        );
        let out = run_manager_advisories(
            tmp.path(),
            &manager,
            &runner,
            &cache,
            &AdvisoryOptions::default(),
        )
        .await
        .unwrap();
        assert_eq!(out.findings.len(), 1);
        assert_eq!(out.findings[0].manager, Some(Manager::Gradle));
        assert_eq!(
            out.findings[0].path,
            tmp.path().join("gradle.lockfile").to_string_lossy()
        );
    }

    const OSV_JSON: &str = r#"{"results":[{"source":{"path":"/x/Package.resolved","type":"lockfile"},
        "packages":[{"package":{"name":"github.com/apple/swift-nio","version":"2.40.0","ecosystem":"SwiftURL"},
        "vulnerabilities":[{"id":"GHSA-7fj7-39wj-c64f","aliases":["CVE-2022-3215"],"summary":"SwiftNIO vulnerable to Improper Neutralization of CRLF Sequences in HTTP Headers",
          "affected":[{"package":{"ecosystem":"SwiftURL","name":"github.com/apple/swift-nio"},
            "ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"2.29.1"},{"introduced":"2.30.0"},{"fixed":"2.39.1"},{"introduced":"2.40.0"},{"fixed":"2.42.0"}]}]}],
          "database_specific":{"severity":"MODERATE"}},
          {"id":"CVE-2022-3215","aliases":["GHSA-7fj7-39wj-c64f"]}],
        "groups":[{"ids":["CVE-2022-3215","GHSA-7fj7-39wj-c64f"],"max_severity":"5.3"}]}]}]}"#;

    #[tokio::test]
    async fn swiftpm_audits_its_lockfile_with_osv_scanner() {
        let tmp = tempfile::tempdir().unwrap();
        let lockfile = tmp.path().join("App.xcodeproj/Package.resolved");
        fs::create_dir_all(lockfile.parent().unwrap()).unwrap();
        fs::write(&lockfile, "{}").unwrap();
        let manager = DetectedManager {
            manager: Manager::SwiftPm,
            role: Role::Primary,
            lockfile_path: Some(lockfile.clone()),
            config_path: None,
        };
        let lockfile_arg = lockfile.to_string_lossy().into_owned();
        let runner = CannedRunner::new().with(
            &[
                "osv-scanner",
                "scan",
                "source",
                "--format",
                "json",
                "--lockfile",
                &lockfile_arg,
            ],
            CommandOutput {
                code: 1,
                stdout: OSV_JSON.into(),
                stderr: "Scanned Package.resolved file and found 3 packages".into(),
            },
        );
        let cache = AdvisoryCache::new(tmp.path().join("cache"));
        let out = run_manager_advisories(
            tmp.path(),
            &manager,
            &runner,
            &cache,
            &AdvisoryOptions::default(),
        )
        .await
        .unwrap();
        assert_eq!(out.findings.len(), 1, "{:?}", out.findings);
        let f = &out.findings[0];
        assert_eq!(f.code, "GHSA-7fj7-39wj-c64f");
        assert_eq!(f.severity, crate::findings::Severity::Moderate);
        assert_eq!(f.fix_version.as_deref(), Some("2.42.0"));
        assert_eq!(f.path, lockfile_arg);
    }

    #[tokio::test]
    async fn swiftpm_without_a_lockfile_runs_nothing() {
        let tmp = tempfile::tempdir().unwrap();
        let manager = DetectedManager {
            manager: Manager::SwiftPm,
            role: Role::Primary,
            lockfile_path: None,
            config_path: None,
        };
        let out = run_manager_advisories(
            tmp.path(),
            &manager,
            &CannedRunner::new(),
            &AdvisoryCache::new(tmp.path().join("cache")),
            &AdvisoryOptions::default(),
        )
        .await
        .unwrap();
        // A spawn would have failed: CannedRunner knows no argv.
        assert_eq!(out.findings, Vec::new());
    }

    #[test]
    fn a_lockfile_path_with_a_colon_is_not_read_as_a_parser_prefix() {
        assert_eq!(
            lockfile_arg(Path::new("/a/Package.resolved")),
            "/a/Package.resolved"
        );
        assert_eq!(
            lockfile_arg(Path::new("/my:projects/Package.resolved")),
            ":/my:projects/Package.resolved"
        );
    }

    #[tokio::test]
    async fn unexpected_exit_code_is_incomplete() {
        let tmp = tempfile::tempdir().unwrap();
        let (manager, cache) = setup(tmp.path());
        let runner = CannedRunner::new().with(
            &["npm", "audit", "--json"],
            CommandOutput {
                code: 2,
                stdout: String::new(),
                stderr: "boom".into(),
            },
        );
        let out = run_manager_advisories(
            tmp.path(),
            &manager,
            &runner,
            &cache,
            &AdvisoryOptions::default(),
        )
        .await;
        assert!(matches!(out, Err(AdvisoryError::Incomplete)));
    }

    #[tokio::test]
    async fn spawn_failure_is_incomplete() {
        let tmp = tempfile::tempdir().unwrap();
        let (manager, cache) = setup(tmp.path());
        let out = run_manager_advisories(
            tmp.path(),
            &manager,
            &CannedRunner::new(),
            &cache,
            &AdvisoryOptions::default(),
        )
        .await;
        assert!(matches!(out, Err(AdvisoryError::Incomplete)));
    }

    #[tokio::test]
    async fn empty_stdout_is_incomplete() {
        let tmp = tempfile::tempdir().unwrap();
        let (manager, cache) = setup(tmp.path());
        let runner = CannedRunner::new().with(
            &["npm", "audit", "--json"],
            CommandOutput {
                code: 0,
                stdout: "  \n".into(),
                stderr: String::new(),
            },
        );
        let out = run_manager_advisories(
            tmp.path(),
            &manager,
            &runner,
            &cache,
            &AdvisoryOptions::default(),
        )
        .await;
        assert!(matches!(out, Err(AdvisoryError::Incomplete)));
    }

    #[tokio::test]
    async fn refresh_bypasses_cache_read_but_still_writes() {
        let tmp = tempfile::tempdir().unwrap();
        let (manager, cache) = setup(tmp.path());
        let runner = CannedRunner::new().with(
            &["npm", "audit", "--json"],
            CommandOutput {
                code: 0,
                stdout: NPM_AUDIT_JSON.into(),
                stderr: String::new(),
            },
        );
        let opts = AdvisoryOptions::default();
        run_manager_advisories(tmp.path(), &manager, &runner, &cache, &opts)
            .await
            .unwrap();
        let refresh = AdvisoryOptions {
            refresh: true,
            ..AdvisoryOptions::default()
        };
        let out = run_manager_advisories(tmp.path(), &manager, &runner, &cache, &refresh)
            .await
            .unwrap();
        assert!(!out.from_cache);
    }
}

#[cfg(test)]
mod dispatch_tests {
    use super::*;

    /// npm v7 shape, but reported by a manager that normally uses the generic
    /// walker.
    const NPM_SHAPED: &str = r#"{
        "auditReportVersion": 2,
        "vulnerabilities": {
            "left-pad": {
                "name": "left-pad",
                "severity": "high",
                "via": [{
                    "source": 1234,
                    "name": "left-pad",
                    "title": "Prototype pollution",
                    "url": "https://github.com/advisories/GHSA-aaaa-bbbb-cccc",
                    "severity": "high",
                    "range": "<1.3.0"
                }],
                "range": "<1.3.0",
                "fixAvailable": {"name": "left-pad", "version": "1.3.0"}
            }
        }
    }"#;

    #[test]
    fn an_npm_shaped_payload_reaches_the_npm_parser_for_node_managers() {
        // The generic walker would flatten this to a package-level
        // `advisory.unknown`; the npm parser keeps the advisory id and fix.
        // Not composer: its own reports have the same top-level key (see
        // `composer_reports_go_to_the_composer_walker_not_the_npm_parser`).
        for manager in [Manager::Yarn, Manager::Bun] {
            let findings = parse_output(manager, NPM_SHAPED, "/p/yarn.lock").unwrap();
            assert!(
                findings.iter().any(|f| f.code == "GHSA-aaaa-bbbb-cccc"),
                "{manager:?} lost the advisory id: {:?}",
                findings.iter().map(|f| &f.code).collect::<Vec<_>>()
            );
            assert!(
                findings
                    .iter()
                    .any(|f| f.fix_version.as_deref() == Some("1.3.0")),
                "{manager:?} lost the fix version"
            );
        }
    }

    #[test]
    fn cargos_vulnerabilities_list_still_uses_the_generic_walker() {
        // `{vulnerabilities: {list: [...]}}` is not npm v7 and must not be
        // mistaken for it.
        let stdout = r#"{"vulnerabilities":{"list":[{"advisory":{
            "id":"RUSTSEC-2024-0001","title":"bad","url":"https://x"},
            "package":{"name":"foo","version":"0.1.0"}}]}}"#;
        let findings = parse_output(Manager::Cargo, stdout, "/p/Cargo.lock").unwrap();
        assert!(
            findings.iter().any(|f| f.code == "RUSTSEC-2024-0001"),
            "{findings:?}"
        );
    }

    #[test]
    fn npm_and_pnpm_never_reach_the_generic_walker() {
        for manager in [Manager::Npm, Manager::Pnpm] {
            let findings = parse_output(manager, NPM_SHAPED, "/p/package-lock.json").unwrap();
            assert!(findings.iter().any(|f| f.code == "GHSA-aaaa-bbbb-cccc"));
        }
    }

    #[test]
    fn gradle_reports_go_to_the_osv_parser() {
        let stdout = r#"{"results":[{"source":{"path":"/p/gradle.lockfile","type":"lockfile"},
            "packages":[{"package":{"name":"g:a","version":"1.0.0","ecosystem":"Maven"},
            "vulnerabilities":[{"id":"GHSA-aaaa-bbbb-cccc","summary":"bad"}],
            "groups":[{"ids":["GHSA-aaaa-bbbb-cccc"],"max_severity":"7.5"}]}]}]}"#;
        let findings = parse_output(Manager::Gradle, stdout, "/p/gradle.lockfile").unwrap();
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].code, "GHSA-aaaa-bbbb-cccc");
        assert_eq!(findings[0].severity, crate::findings::Severity::High);
    }

    #[test]
    fn maven_reaches_the_osv_parser() {
        let stdout = r#"{"results":[{"source":{"path":"/p/pom.xml","type":"lockfile"},
          "packages":[{"package":{"name":"g:a","version":"1.0","ecosystem":"Maven"},
          "vulnerabilities":[{"id":"GHSA-aaaa-bbbb-cccc","summary":"bad","database_specific":{"severity":"HIGH"}}],
          "groups":[{"ids":["GHSA-aaaa-bbbb-cccc"],"aliases":["GHSA-aaaa-bbbb-cccc"],"max_severity":""}]}]}]}"#;
        let findings = parse_output(Manager::Maven, stdout, "/p").unwrap();
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].code, "GHSA-aaaa-bbbb-cccc");
        assert_eq!(findings[0].severity, crate::findings::Severity::High);
        assert!(matches!(
            parse_output(Manager::Maven, "not json", "/p"),
            Err(AdvisoryError::Incomplete)
        ));
    }

    #[test]
    fn a_gradle_payload_without_results_is_incomplete() {
        assert!(matches!(
            parse_output(Manager::Gradle, "{}", "/p/gradle.lockfile"),
            Err(AdvisoryError::Incomplete)
        ));
    }

    #[test]
    fn an_empty_report_is_incomplete_rather_than_clean() {
        assert!(matches!(
            parse_output(Manager::Yarn, "   ", "/p/yarn.lock"),
            Err(AdvisoryError::Incomplete)
        ));
    }
}
