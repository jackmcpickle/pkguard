//! The output seam. Each finished project crosses it; two formats render it.
//!
//! What a finding means for the run (does it block, what would `--fix` change)
//! is decided here, once, so the table and the JSON cannot disagree.

use crate::render::{self, RenderOptions};
use pkguard_core::apply::{preview_fix, ApplyResult, Blocked, PlannedChange};
use pkguard_core::findings::Finding;
use pkguard_core::maven::redact_url;
use pkguard_core::pipeline::{ManagerOutcome, ScanSummary};
use pkguard_core::policy::{fails_gate, Preset};
use serde_json::{json, Value};
use std::path::PathBuf;

/// A finding with what it means for this run.
pub struct ReportedFinding {
    pub finding: Finding,
    /// It fails the run under the project's preset.
    pub blocking: bool,
    /// What `--fix` would change. Empty when it cannot repair this.
    pub changes: Vec<PlannedChange>,
}

/// One project's finished audit, exactly as both formats consume it.
pub struct ProjectReport {
    pub root: PathBuf,
    pub findings: Vec<ReportedFinding>,
    /// Every detected manager and the fate of its advisory audit, in discovery
    /// order.
    pub managers: Vec<ManagerOutcome>,
    pub incomplete: bool,
    pub preset: Preset,
    pub config_sources: Vec<PathBuf>,
    /// The outcome of `--fix`; `None` when it was not asked for.
    pub applied: Option<ApplyResult>,
    /// `applied` is a preview: nothing was written.
    pub dry_run: bool,
}

impl ProjectReport {
    pub fn new(
        root: PathBuf,
        findings: Vec<Finding>,
        managers: Vec<ManagerOutcome>,
        incomplete: bool,
        preset: Preset,
        config_sources: Vec<PathBuf>,
    ) -> Self {
        // `--fix` leaves a project alone while its config cannot be used.
        let fixable = findings.iter().all(|f| f.code != "config.invalid");
        let findings = findings
            .into_iter()
            .map(|finding| ReportedFinding {
                blocking: fails_gate(finding.kind, finding.severity, preset.gate()),
                changes: finding
                    .fix
                    .as_ref()
                    .filter(|_| fixable)
                    .map_or_else(Vec::new, |fix| preview_fix(&root, fix)),
                finding,
            })
            .collect();
        Self {
            root,
            findings,
            managers,
            incomplete,
            preset,
            config_sources,
            applied: None,
            dry_run: false,
        }
    }

    pub fn blocking(&self) -> usize {
        self.findings.iter().filter(|f| f.blocking).count()
    }
}

/// Renders a run in one output format.
pub trait Reporter {
    fn project(&mut self, report: ProjectReport);
    /// The whole document. Called once, after the last project.
    fn finish(&mut self, summary: &ScanSummary) -> String;
}

/// Tables for the whole run, sorted by what matters rather than by which
/// project finished first.
pub struct TableReporter {
    opts: RenderOptions,
    reports: Vec<ProjectReport>,
}

impl TableReporter {
    pub const fn new(opts: RenderOptions) -> Self {
        Self {
            opts,
            reports: Vec::new(),
        }
    }
}

impl Reporter for TableReporter {
    fn project(&mut self, report: ProjectReport) {
        self.reports.push(report);
    }

    fn finish(&mut self, summary: &ScanSummary) -> String {
        self.reports.sort_by(|a, b| a.root.cmp(&b.root));
        render::document(&self.reports, summary, &self.opts)
    }
}

/// One JSON document: indented for a terminal, compact for a program.
#[derive(Default)]
pub struct JsonReporter {
    pretty: bool,
    blocking: usize,
    advice: usize,
    projects: Vec<Value>,
}

impl JsonReporter {
    pub fn new(pretty: bool) -> Self {
        Self {
            pretty,
            ..Self::default()
        }
    }
}

impl Reporter for JsonReporter {
    fn project(&mut self, report: ProjectReport) {
        let blocking = report.blocking();
        self.blocking += blocking;
        self.advice += report.findings.len() - blocking;
        self.projects.push(project_json(&report));
    }

    fn finish(&mut self, summary: &ScanSummary) -> String {
        let doc = json!({
            "schemaVersion": 2,
            "exitCode": summary.exit.code(),
            "incomplete": summary.incomplete,
            "policyFailure": summary.policy_failure,
            "summary": {
                "projects": summary.projects,
                "blocking": std::mem::take(&mut self.blocking),
                "advice": std::mem::take(&mut self.advice),
            },
            "projects": std::mem::take(&mut self.projects),
        });
        if self.pretty {
            format!("{doc:#}\n")
        } else {
            format!("{doc}\n")
        }
    }
}

fn project_json(report: &ProjectReport) -> Value {
    let mut project = json!({
        "root": report.root,
        "managers": report.managers.iter().map(|outcome| {
            json!({"manager": outcome.manager.name(), "audit": outcome.audit.as_str()})
        }).collect::<Vec<_>>(),
        "incomplete": report.incomplete,
        "preset": report.preset,
        "configSources": report.config_sources,
        "findings": report.findings.iter().map(finding_json).collect::<Vec<_>>(),
    });
    if let Some(applied) = &report.applied {
        project["applied"] = applied_json(applied, report.dry_run);
    }
    project
}

fn finding_json(reported: &ReportedFinding) -> Value {
    let mut value = json!(reported.finding);
    // `--fix` can copy a registry the project already uses, password and all.
    if let Some(edits) = value
        .pointer_mut("/fix/edits")
        .and_then(Value::as_array_mut)
    {
        for text in edits.iter_mut().filter_map(|edit| edit.get_mut("value")) {
            if let Some(url) = text.as_str().map(redact_url) {
                *text = url.into();
            }
        }
    }
    value["blocking"] = json!(reported.blocking);
    if !reported.changes.is_empty() {
        value["changes"] = reported
            .changes
            .iter()
            .map(|c| json!({"setting": c.setting, "current": c.current, "next": c.next}))
            .collect();
    }
    value
}

fn applied_json(applied: &ApplyResult, dry_run: bool) -> Value {
    json!({
        "dryRun": dry_run,
        "written": applied.written,
        "changes": applied.changes.iter().map(|change| {
            json!({
                "file": change.file,
                "setting": change.setting,
                "current": change.current,
                "next": change.next,
            })
        }).collect::<Vec<_>>(),
        "skipped": applied.skipped.iter().map(|(file, reason)| {
            json!({"file": file, "reason": reason.as_str()})
        }).collect::<Vec<_>>(),
        "blocked": match &applied.blocked {
            Some(Blocked::DirtyGit(path)) => json!({"dirtyGit": path}),
            Some(Blocked::Nothing) => json!("nothing"),
            None => Value::Null,
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use pkguard_core::findings::{FindingKind, Severity};
    use pkguard_core::fix::{ConfigEdit, ConfigFormat, SettingsFix};
    use pkguard_core::manager::Manager;
    use pkguard_core::pipeline::AuditStatus;
    use pkguard_core::policy::ExitCode;

    fn finding(code: &str, severity: Severity) -> Finding {
        Finding {
            kind: FindingKind::Settings,
            code: code.into(),
            message: format!("{code} message"),
            detail: None,
            severity,
            path: "/p/.npmrc".into(),
            fixable: false,
            manager: Some(Manager::Npm),
            package: None,
            current_version: None,
            fix_version: None,
            fix: None,
        }
    }

    fn report(applied: Option<ApplyResult>) -> ProjectReport {
        ProjectReport {
            applied,
            ..ProjectReport::new(
                PathBuf::from("/scan/app"),
                vec![finding("scripts.enabled", Severity::High)],
                vec![ManagerOutcome {
                    manager: Manager::Npm,
                    audit: AuditStatus::Audited,
                }],
                false,
                Preset::Standard,
                vec![],
            )
        }
    }

    fn summary() -> ScanSummary {
        ScanSummary {
            projects: 1,
            incomplete: false,
            policy_failure: true,
            exit: ExitCode::PolicyFailure,
        }
    }

    fn change() -> PlannedChange {
        PlannedChange {
            project_root: PathBuf::from("/scan/app"),
            file: PathBuf::from("/scan/app/.npmrc"),
            setting: "ignore-scripts".into(),
            current: "(unset)".into(),
            next: "true".into(),
        }
    }

    fn parse(text: &str) -> Value {
        serde_json::from_str(text).unwrap()
    }

    #[test]
    fn json_accumulates_projects_and_emits_one_document() {
        let mut reporter = JsonReporter::new(false);
        reporter.project(report(None));
        reporter.project(report(None));
        let doc = parse(&reporter.finish(&summary()));
        assert_eq!(doc["schemaVersion"], 2);
        assert_eq!(doc["exitCode"], 1);
        assert_eq!(doc["policyFailure"], true);
        assert_eq!(doc["projects"].as_array().unwrap().len(), 2);
        assert_eq!(doc["projects"][0]["findings"][0]["code"], "scripts.enabled");
    }

    #[test]
    fn a_project_without_a_fix_run_has_no_applied_block() {
        let mut reporter = JsonReporter::new(false);
        reporter.project(report(None));
        let doc = parse(&reporter.finish(&summary()));
        assert!(doc["projects"][0].get("applied").is_none());
    }

    #[test]
    fn applied_changes_are_reported_field_by_field() {
        let applied = ApplyResult {
            written: vec![PathBuf::from("/scan/app/.npmrc")],
            skipped: vec![],
            changes: vec![change()],
            blocked: None,
        };
        let mut reporter = JsonReporter::new(false);
        reporter.project(report(Some(applied)));
        let doc = parse(&reporter.finish(&summary()));
        let applied = &doc["projects"][0]["applied"];
        assert_eq!(applied["written"][0], "/scan/app/.npmrc");
        assert_eq!(applied["changes"][0]["setting"], "ignore-scripts");
        assert_eq!(applied["changes"][0]["current"], "(unset)");
        assert_eq!(applied["changes"][0]["next"], "true");
        assert_eq!(applied["blocked"], Value::Null);
    }

    #[test]
    fn each_blocked_reason_has_its_own_encoding() {
        let cases = [
            (None, Value::Null),
            (Some(Blocked::Nothing), json!("nothing")),
            (
                Some(Blocked::DirtyGit(PathBuf::from("/scan"))),
                json!({"dirtyGit": "/scan"}),
            ),
        ];
        for (blocked, expected) in cases {
            let applied = ApplyResult {
                written: vec![],
                skipped: vec![],
                changes: vec![],
                blocked,
            };
            let mut reporter = JsonReporter::new(false);
            reporter.project(report(Some(applied)));
            let doc = parse(&reporter.finish(&summary()));
            assert_eq!(doc["projects"][0]["applied"]["blocked"], expected);
        }
    }

    #[test]
    fn the_document_is_reset_between_runs() {
        let mut reporter = JsonReporter::new(false);
        reporter.project(report(None));
        reporter.finish(&summary());
        let doc = parse(&reporter.finish(&summary()));
        assert_eq!(doc["projects"].as_array().unwrap().len(), 0);
    }

    #[test]
    fn json_says_which_findings_block_and_what_fix_would_change() {
        let mut repairable = finding("audit.disabled", Severity::High);
        repairable.fixable = true;
        repairable.fix = Some(SettingsFix::new(
            "/scan/app/.npmrc",
            ConfigFormat::Npmrc,
            vec![ConfigEdit::set("audit", true)],
        ));
        let mut reporter = JsonReporter::new(false);
        reporter.project(ProjectReport::new(
            PathBuf::from("/scan/app"),
            vec![repairable, finding("registry.unpinned", Severity::Info)],
            vec![],
            false,
            Preset::Standard,
            vec![],
        ));
        let doc = parse(&reporter.finish(&summary()));
        assert_eq!(
            doc["summary"],
            json!({"projects": 1, "blocking": 1, "advice": 1})
        );
        let findings = &doc["projects"][0]["findings"];
        assert_eq!(findings[0]["blocking"], true);
        assert_eq!(
            findings[0]["changes"],
            json!([{"setting": "audit", "current": "(unset)", "next": "true"}])
        );
        assert_eq!(findings[1]["blocking"], false);
        assert!(findings[1].get("changes").is_none());
    }

    #[test]
    fn what_blocks_follows_the_preset() {
        let blocking = |preset| {
            ProjectReport::new(
                PathBuf::from("/scan/app"),
                vec![finding("a.b", Severity::Moderate)],
                vec![],
                false,
                preset,
                vec![],
            )
            .blocking()
        };
        assert_eq!(blocking(Preset::Standard), 0);
        assert_eq!(blocking(Preset::Strict), 1);
    }

    #[test]
    fn json_is_one_line_unless_it_is_for_reading() {
        for (pretty, one_line) in [(false, true), (true, false)] {
            let mut reporter = JsonReporter::new(pretty);
            reporter.project(report(None));
            let text = reporter.finish(&summary());
            assert_eq!(text.lines().count() == 1, one_line);
            assert_eq!(parse(&text)["schemaVersion"], 2);
        }
    }

    #[test]
    fn the_table_lists_projects_by_path_whatever_finished_first() {
        let mut reporter = TableReporter::new(RenderOptions {
            scan_root: PathBuf::from("/scan"),
            ..RenderOptions::default()
        });
        for name in ["zeta", "alpha"] {
            reporter.project(ProjectReport {
                root: PathBuf::from("/scan").join(name),
                ..report(None)
            });
        }
        let text = reporter.finish(&summary());
        assert!(text.find("alpha").unwrap() < text.find("zeta").unwrap());
    }
}
