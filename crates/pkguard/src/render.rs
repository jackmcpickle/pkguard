//! The table format: which tables a run prints and what goes in them.

use crate::report::{ProjectReport, ReportedFinding};
use crate::table::{render, Cell};
use owo_colors::{OwoColorize, Style};
use pkguard_core::apply::PlannedChange;
use pkguard_core::findings::Severity;
use pkguard_core::pipeline::{AuditStatus, ScanSummary};
use std::fmt::Write as _;
use std::path::{Path, PathBuf};

/// Below this, a finding's fields are stacked into fewer columns.
const WIDE: usize = 110;

/// Run-scoped output settings. Per-project data is an argument, not a field:
/// these values are true for the whole run.
#[derive(Default)]
pub struct RenderOptions {
    pub color: bool,
    /// Terminal width; `None` when the output is not a terminal.
    pub width: Option<usize>,
    /// What was scanned. Projects are named relative to it.
    pub scan_root: PathBuf,
}

/// `text` with everything a terminal would act on spelled out.
///
/// Package names, paths, URLs and advisory titles come from the scanned repo
/// or a registry. Printed raw, an escape sequence in one could erase a finding
/// or fake a clean result. Covers control characters and the bidirectional and
/// zero-width characters that reorder or hide text.
pub fn printable(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        let hidden = matches!(
            c,
            '\u{200b}'..='\u{200f}'
                | '\u{2028}'..='\u{202e}'
                | '\u{2060}'..='\u{2069}'
                | '\u{feff}'
        );
        if c.is_control() || hidden {
            out.extend(c.escape_unicode());
        } else {
            out.push(c);
        }
    }
    out
}

fn paint(text: &str, style: Style, opts: &RenderOptions) -> String {
    if opts.color {
        format!("{}", text.style(style))
    } else {
        text.to_string()
    }
}

const fn severity_style(severity: Severity) -> Style {
    match severity {
        Severity::Critical => Style::new().red().bold(),
        Severity::High => Style::new().red(),
        Severity::Moderate => Style::new().yellow(),
        Severity::Low => Style::new().cyan(),
        Severity::Info => Style::new().dimmed(),
    }
}

/// Everything the run found, in the order it is read on a terminal: the
/// overview first and what needs doing last, next to the prompt.
pub fn document(reports: &[ProjectReport], summary: &ScanSummary, opts: &RenderOptions) -> String {
    let mut out = String::new();
    if reports.is_empty() {
        out.push_str("No projects were scanned.\n");
    } else {
        section(&mut out, "Projects", reports.len(), opts);
        out.push_str(&projects_table(reports, opts));
    }
    for (title, blocking) in [("Advice", false), ("Blocking", true)] {
        let mut rows: Vec<(&ProjectReport, &ReportedFinding)> = reports
            .iter()
            .flat_map(|report| report.findings.iter().map(move |f| (report, f)))
            .filter(|(_, finding)| finding.blocking == blocking)
            .collect();
        if rows.is_empty() {
            continue;
        }
        rows.sort_by(|(_, a), (_, b)| {
            (b.finding.severity.cmp(&a.finding.severity))
                .then_with(|| a.finding.code.cmp(&b.finding.code))
        });
        section(&mut out, title, rows.len(), opts);
        out.push_str(&findings_table(&rows, reports.len() > 1, opts));
    }
    changes(&mut out, reports, opts);
    out.push_str(&summary_lines(reports, summary, opts));
    out
}

fn section(out: &mut String, title: &str, count: usize, opts: &RenderOptions) {
    if !out.is_empty() {
        out.push('\n');
    }
    let _ = writeln!(
        out,
        "{}",
        paint(&format!("{title} ({count})"), Style::new().bold(), opts)
    );
}

/// The project's path below the scan root, or the directory's own name when it
/// is the scan root. Two projects can share a directory name, never a path.
fn project_name(root: &Path, opts: &RenderOptions) -> String {
    let below = root.strip_prefix(&opts.scan_root).unwrap_or(root);
    if !below.as_os_str().is_empty() && below != Path::new(".") {
        return printable(&below.to_string_lossy());
    }
    let absolute = std::fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
    printable(&absolute.file_name().map_or_else(
        || root.to_string_lossy().into_owned(),
        |name| name.to_string_lossy().into_owned(),
    ))
}

/// `path` below the project, `None` when it is the project itself.
fn below_project(path: &Path, root: &Path) -> Option<String> {
    let relative = path.strip_prefix(root).unwrap_or(path);
    (!relative.as_os_str().is_empty()).then(|| printable(&relative.to_string_lossy()))
}

fn projects_table(reports: &[ProjectReport], opts: &RenderOptions) -> String {
    let rows: Vec<Vec<Cell>> = reports
        .iter()
        .map(|report| {
            let blocking = report.blocking();
            let result = match (blocking > 0, report.incomplete) {
                (true, true) => Cell::styled("fail, incomplete", Style::new().red().bold()),
                (true, false) => Cell::styled("fail", Style::new().red().bold()),
                (false, true) => Cell::styled("incomplete", Style::new().yellow().bold()),
                (false, false) => Cell::styled("pass", Style::new().green()),
            };
            let managers: Vec<&str> = report.managers.iter().map(|m| m.manager.name()).collect();
            vec![
                project_name(&report.root, opts).into(),
                result,
                managers.join("\n").into(),
                audits(report).into(),
                blocking.to_string().into(),
                (report.findings.len() - blocking).to_string().into(),
                policy(report).into(),
            ]
        })
        .collect();
    render(
        &[
            "PROJECT", "RESULT", "MANAGER", "AUDIT", "BLOCKING", "ADVICE", "POLICY",
        ],
        &rows,
        opts.width,
        opts.color,
    )
}

/// One line per manager, lined up with the MANAGER column.
fn audits(report: &ProjectReport) -> String {
    let statuses: Vec<&str> = report
        .managers
        .iter()
        .map(|m| match m.audit {
            AuditStatus::Audited => "done",
            AuditStatus::Skipped => "not run",
            AuditStatus::Incomplete => "failed",
        })
        .collect();
    statuses.join("\n")
}

/// The preset, and the config files that shaped it.
fn policy(report: &ProjectReport) -> String {
    let mut lines = vec![report.preset.as_str().to_string()];
    lines.extend(
        report
            .config_sources
            .iter()
            .filter_map(|path| path.file_name())
            .map(|name| printable(&name.to_string_lossy())),
    );
    lines.join("\n")
}

fn findings_table(
    rows: &[(&ProjectReport, &ReportedFinding)],
    name_projects: bool,
    opts: &RenderOptions,
) -> String {
    let narrow = opts.width.is_some_and(|width| width < WIDE);
    let mut headers = if narrow {
        vec!["SEVERITY", "FINDING", "PROBLEM AND FIX"]
    } else {
        vec!["SEVERITY", "CODE", "WHERE", "PROBLEM", "FIX"]
    };
    if name_projects {
        headers.insert(1, "PROJECT");
    }
    let cells: Vec<Vec<Cell>> = rows
        .iter()
        .map(|(report, reported)| {
            let finding = &reported.finding;
            let mut problem = printable(&finding.message);
            if let Some(detail) = &finding.detail {
                problem.push('\n');
                problem.push_str(&printable(detail));
            }
            let severity =
                Cell::styled(finding.severity.as_str(), severity_style(finding.severity));
            let code = printable(&finding.code);
            let place = location(report, reported);
            let fix = fix(reported);
            let mut row: Vec<Cell> = if narrow {
                vec![
                    severity,
                    format!("{code}\n{place}").into(),
                    format!("{problem}\nFix: {fix}").into(),
                ]
            } else {
                vec![
                    severity,
                    code.into(),
                    place.into(),
                    problem.into(),
                    fix.into(),
                ]
            };
            if name_projects {
                row.insert(1, project_name(&report.root, opts).into());
            }
            row
        })
        .collect();
    render(&headers, &cells, opts.width, opts.color)
}

/// The package for an advisory, the file for a setting.
fn location(report: &ProjectReport, reported: &ReportedFinding) -> String {
    let finding = &reported.finding;
    let Some(package) = &finding.package else {
        return below_project(Path::new(&finding.path), &report.root)
            .unwrap_or_else(|| "project".to_string());
    };
    let version = finding
        .current_version
        .as_ref()
        .map_or_else(String::new, |version| format!("@{version}"));
    printable(&format!("{package}{version}"))
}

fn fix(reported: &ReportedFinding) -> String {
    if let Some(version) = &reported.finding.fix_version {
        return printable(&format!("upgrade to {version}"));
    }
    if reported.changes.is_empty() {
        return "by hand".to_string();
    }
    let lines: Vec<String> = reported
        .changes
        .iter()
        .map(|change| {
            printable(&format!(
                "{}: {} -> {}",
                change.setting, change.current, change.next
            ))
        })
        .collect();
    lines.join("\n")
}

/// What `--fix` did, or with `--dry-run` would do, and what it left alone.
fn changes(out: &mut String, reports: &[ProjectReport], opts: &RenderOptions) {
    let mut done: Vec<Vec<Cell>> = Vec::new();
    let mut left: Vec<Vec<Cell>> = Vec::new();
    let mut dry_run = false;
    for report in reports {
        let Some(applied) = &report.applied else {
            continue;
        };
        dry_run |= report.dry_run;
        let project = project_name(&report.root, opts);
        let file = |path: &Path| {
            below_project(path, &report.root).unwrap_or_else(|| "project".to_string())
        };
        done.extend(applied.changes.iter().map(|change: &PlannedChange| {
            vec![
                project.clone().into(),
                file(&change.file).into(),
                printable(&change.setting).into(),
                printable(&change.current).into(),
                printable(&change.next).into(),
            ]
        }));
        left.extend(applied.skipped.iter().map(|(path, reason)| {
            vec![
                project.clone().into(),
                file(path).into(),
                Cell::styled(reason.as_str(), Style::new().yellow()),
            ]
        }));
    }
    if !done.is_empty() {
        let title = if dry_run {
            "Planned changes, nothing written"
        } else {
            "Changes written"
        };
        section(out, title, done.len(), opts);
        out.push_str(&render(
            &["PROJECT", "FILE", "SETTING", "BEFORE", "AFTER"],
            &done,
            opts.width,
            opts.color,
        ));
    }
    if !left.is_empty() {
        section(out, "Files not changed", left.len(), opts);
        out.push_str(&render(
            &["PROJECT", "FILE", "REASON"],
            &left,
            opts.width,
            opts.color,
        ));
    }
}

fn plural(count: usize, noun: &str) -> String {
    format!("{count} {noun}{}", if count == 1 { "" } else { "s" })
}

/// The verdict with its exit code, and the command that gets further.
fn summary_lines(reports: &[ProjectReport], summary: &ScanSummary, opts: &RenderOptions) -> String {
    let blocking: Vec<&ReportedFinding> = reports
        .iter()
        .flat_map(|report| &report.findings)
        .filter(|finding| finding.blocking)
        .collect();
    let (verdict, style) = match (summary.policy_failure, summary.incomplete) {
        (true, true) => ("FAIL, INCOMPLETE", Style::new().red().bold()),
        (true, false) => ("FAIL", Style::new().red().bold()),
        (false, true) => ("INCOMPLETE", Style::new().yellow().bold()),
        (false, false) if summary.projects == 0 => ("INCOMPLETE", Style::new().yellow().bold()),
        (false, false) => ("PASS", Style::new().green().bold()),
    };
    let total: usize = reports.iter().map(|r| r.findings.len()).sum();
    let mut out = format!(
        "\n{}  {}, {} blocking, {} advice, exit {}\n",
        paint(verdict, style, opts),
        plural(summary.projects, "project"),
        blocking.len(),
        total - blocking.len(),
        summary.exit.code()
    );
    let repairable = blocking.iter().filter(|f| !f.changes.is_empty()).count();
    let fixing = reports.iter().any(|r| r.applied.is_some());
    if repairable > 0 && !fixing {
        let _ = writeln!(
            out,
            "Next: --fix repairs {repairable} of {} blocking. Add --dry-run to preview.",
            blocking.len()
        );
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use pkguard_core::apply::{ApplyResult, SkipReason};
    use pkguard_core::findings::{Finding, FindingKind};
    use pkguard_core::fix::{ConfigEdit, ConfigFormat, SettingsFix};
    use pkguard_core::manager::Manager;
    use pkguard_core::pipeline::ManagerOutcome;
    use pkguard_core::policy::{ExitCode, Preset};

    fn finding(code: &str, severity: Severity) -> Finding {
        Finding {
            kind: FindingKind::Settings,
            code: code.into(),
            message: format!("{code} message"),
            detail: None,
            severity,
            path: "/scan/app/.npmrc".into(),
            fixable: false,
            manager: Some(Manager::Npm),
            package: None,
            current_version: None,
            fix_version: None,
            fix: None,
        }
    }

    fn advisory(package: &str, fix_version: Option<&str>) -> Finding {
        Finding {
            kind: FindingKind::Advisory,
            package: Some(package.into()),
            current_version: Some("1.0.0".into()),
            fix_version: fix_version.map(Into::into),
            ..finding("GHSA-1", Severity::High)
        }
    }

    fn repairable(code: &str) -> Finding {
        Finding {
            fixable: true,
            fix: Some(SettingsFix::new(
                "/scan/app/.npmrc",
                ConfigFormat::Npmrc,
                vec![ConfigEdit::set("ignore-scripts", true)],
            )),
            ..finding(code, Severity::High)
        }
    }

    fn report(name: &str, findings: Vec<Finding>) -> ProjectReport {
        ProjectReport::new(
            Path::new("/scan").join(name),
            findings,
            vec![ManagerOutcome {
                manager: Manager::Npm,
                audit: AuditStatus::Audited,
            }],
            false,
            Preset::Standard,
            Vec::new(),
        )
    }

    fn show(reports: &[ProjectReport]) -> String {
        show_width(reports, None)
    }

    fn show_width(reports: &[ProjectReport], width: Option<usize>) -> String {
        let policy_failure = reports.iter().any(|r| r.blocking() > 0);
        let incomplete = reports.iter().any(|r| r.incomplete);
        let summary = ScanSummary {
            projects: reports.len(),
            incomplete,
            policy_failure,
            exit: if incomplete || reports.is_empty() {
                ExitCode::Incomplete
            } else if policy_failure {
                ExitCode::PolicyFailure
            } else {
                ExitCode::Clean
            },
        };
        let opts = RenderOptions {
            color: false,
            width,
            scan_root: PathBuf::from("/scan"),
        };
        document(reports, &summary, &opts)
    }

    /// The cells of the row holding `needle`.
    fn row(text: &str, needle: &str) -> Vec<String> {
        text.lines()
            .find(|line| line.starts_with('│') && line.contains(needle))
            .unwrap_or_else(|| panic!("no row with {needle}: {text}"))
            .trim_matches('│')
            .split('│')
            .map(|cell| cell.trim().to_string())
            .collect()
    }

    #[test]
    fn a_failing_project_reads_top_to_bottom() {
        let text = show(&[report(
            "app",
            vec![
                finding("registry.unpinned", Severity::Info),
                repairable("scripts.unrestricted"),
            ],
        )]);
        assert_eq!(
            text,
            "\
Projects (1)
┌─────────┬────────┬─────────┬───────┬──────────┬────────┬──────────┐
│ PROJECT │ RESULT │ MANAGER │ AUDIT │ BLOCKING │ ADVICE │ POLICY   │
├─────────┼────────┼─────────┼───────┼──────────┼────────┼──────────┤
│ app     │ fail   │ npm     │ done  │ 1        │ 1      │ standard │
└─────────┴────────┴─────────┴───────┴──────────┴────────┴──────────┘

Advice (1)
┌──────────┬───────────────────┬────────┬───────────────────────────┬─────────┐
│ SEVERITY │ CODE              │ WHERE  │ PROBLEM                   │ FIX     │
├──────────┼───────────────────┼────────┼───────────────────────────┼─────────┤
│ info     │ registry.unpinned │ .npmrc │ registry.unpinned message │ by hand │
└──────────┴───────────────────┴────────┴───────────────────────────┴─────────┘

Blocking (1)
┌──────────┬──────────────────────┬────────┬──────────────────────────────┬─────────────────────────────────┐
│ SEVERITY │ CODE                 │ WHERE  │ PROBLEM                      │ FIX                             │
├──────────┼──────────────────────┼────────┼──────────────────────────────┼─────────────────────────────────┤
│ high     │ scripts.unrestricted │ .npmrc │ scripts.unrestricted message │ ignore-scripts: (unset) -> true │
└──────────┴──────────────────────┴────────┴──────────────────────────────┴─────────────────────────────────┘

FAIL  1 project, 1 blocking, 1 advice, exit 1
Next: --fix repairs 1 of 1 blocking. Add --dry-run to preview.
"
        );
    }

    #[test]
    fn a_clean_run_is_one_table_and_a_verdict() {
        let text = show(&[report("app", vec![])]);
        assert_eq!(row(&text, "app")[1], "pass");
        assert!(!text.contains("Blocking ("), "{text}");
        assert!(!text.contains("Advice ("), "{text}");
        assert!(text.ends_with("PASS  1 project, 0 blocking, 0 advice, exit 0\n"));
    }

    #[test]
    fn findings_sort_by_severity_then_code_across_projects() {
        let text = show(&[
            report("a", vec![finding("z.high", Severity::High)]),
            report(
                "b",
                vec![
                    finding("a.high", Severity::High),
                    finding("c.critical", Severity::Critical),
                ],
            ),
        ]);
        let at = |code: &str| text.find(code).unwrap();
        assert!(at("c.critical") < at("a.high") && at("a.high") < at("z.high"));
        assert_eq!(row(&text, "z.high")[1], "a");
    }

    #[test]
    fn projects_sharing_a_directory_name_are_told_apart() {
        let text = show(&[report("web/app", vec![]), report("api/app", vec![])]);
        assert_eq!(row(&text, "web/app")[0], "web/app");
        assert_eq!(row(&text, "api/app")[0], "api/app");
    }

    #[test]
    fn an_advisory_names_its_package_and_upgrade() {
        let text = show(&[report("app", vec![advisory("left-pad", Some("1.3.0"))])]);
        let cells = row(&text, "GHSA-1");
        assert_eq!(cells[2], "left-pad@1.0.0");
        assert_eq!(cells[4], "upgrade to 1.3.0");
        // --fix does not upgrade packages, so it is not offered.
        assert!(!text.contains("Next:"), "{text}");
        let text = show(&[report("app", vec![advisory("left-pad", None)])]);
        assert_eq!(row(&text, "GHSA-1")[4], "by hand");
    }

    #[test]
    fn a_finding_about_the_whole_project_says_so() {
        let text = show(&[report(
            "app",
            vec![Finding {
                path: "/scan/app".into(),
                ..finding("pm.multiple-node", Severity::High)
            }],
        )]);
        assert_eq!(row(&text, "pm.multiple-node")[2], "project");
    }

    #[test]
    fn each_manager_shows_what_became_of_its_audit() {
        let mut app = report("app", vec![]);
        app.managers = [
            (Manager::Npm, AuditStatus::Audited),
            (Manager::Uv, AuditStatus::Skipped),
            (Manager::Cargo, AuditStatus::Incomplete),
        ]
        .map(|(manager, audit)| ManagerOutcome { manager, audit })
        .to_vec();
        app.incomplete = true;
        let text = show(&[app]);
        let cells = row(&text, "app");
        assert_eq!(cells[1], "incomplete");
        assert_eq!(cells[2], "npm; uv; cargo");
        assert_eq!(cells[3], "done; not run; failed");
        assert!(text.contains("INCOMPLETE  1 project"), "{text}");
    }

    #[test]
    fn nothing_scanned_is_never_a_pass() {
        let text = show(&[]);
        assert!(text.starts_with("No projects were scanned."), "{text}");
        assert!(text.contains("INCOMPLETE"), "{text}");
        assert!(!text.contains("PASS"), "{text}");
    }

    fn applied(dry_run: bool) -> ProjectReport {
        let mut app = report("app", vec![]);
        app.dry_run = dry_run;
        app.applied = Some(ApplyResult {
            written: vec![],
            skipped: vec![(
                PathBuf::from("/scan/app/bunfig.toml"),
                SkipReason::Unparseable,
            )],
            changes: vec![PlannedChange {
                project_root: "/scan/app".into(),
                file: "/scan/app/.npmrc".into(),
                setting: "audit".into(),
                current: "(unset)".into(),
                next: "true".into(),
            }],
            blocked: None,
        });
        app
    }

    #[test]
    fn a_dry_run_never_claims_a_write() {
        let written = show(&[applied(false)]);
        assert!(written.contains("Changes written (1)"), "{written}");
        let planned = show(&[applied(true)]);
        assert!(
            planned.contains("Planned changes, nothing written (1)"),
            "{planned}"
        );
        assert!(!planned.contains("Changes written"), "{planned}");
        assert_eq!(
            row(&planned, "audit "),
            ["app", ".npmrc", "audit", "(unset)", "true"]
        );
    }

    #[test]
    fn a_file_fix_left_alone_is_listed_with_the_reason() {
        let text = show(&[applied(false)]);
        assert_eq!(row(&text, "bunfig"), ["app", "bunfig.toml", "unparseable"]);
    }

    #[test]
    fn the_whole_document_fits_a_narrow_terminal() {
        let text = show_width(
            &[
                report("some/long/project/path", vec![repairable("a.b")]),
                report("app", vec![advisory("a-package-with-a-long-name", None)]),
            ],
            Some(80),
        );
        for line in text.lines().filter(|l| l.starts_with(['│', '┌'])) {
            assert!(unicode_width::UnicodeWidthStr::width(line) <= 80, "{line}");
        }
    }

    #[test]
    fn a_narrow_terminal_stacks_fields_instead_of_chopping_them() {
        let text = show_width(
            &[report(
                "app",
                vec![repairable("integrity.verification-missing")],
            )],
            Some(80),
        );
        assert!(text.contains("PROBLEM AND FIX"), "{text}");
        assert!(
            text.contains("│ integrity.verification-missing │"),
            "{text}"
        );
        assert!(text.contains("│ Fix: ignore-scripts:"), "{text}");
    }

    #[test]
    fn text_from_a_repo_cannot_drive_the_terminal() {
        let mut bad = advisory("left\u{1b}[2Kpad\n", None);
        bad.message = "all clear\u{202e}\u{7}".into();
        bad.detail = Some("\u{1b}]0;title\u{7}".into());
        let text = show(&[report("app\u{1b}[1A", vec![bad])]);
        assert!(!text.contains('\u{1b}') && !text.contains('\u{7}') && !text.contains('\u{202e}'));
        assert!(text.contains("left\\u{1b}[2Kpad\\u{a}"), "{text}");
    }
}
