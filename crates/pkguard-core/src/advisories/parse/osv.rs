//! `osv-scanner scan source --format json` — the audit for managers with no
//! native one.
//!
//! ```json
//! {"results": [{"source": {"path": "/abs/Package.resolved", "type": "lockfile"},
//!   "packages": [{"package": {"name": "github.com/apple/swift-nio", "version": "2.40.0",
//!                             "ecosystem": "SwiftURL"},
//!                 "vulnerabilities": [{"id": "GHSA-…", "aliases": ["CVE-…"], "summary": "…",
//!                                      "affected": [...], "database_specific": {"severity": "HIGH"}}],
//!                 "groups": [{"ids": ["GHSA-…", "CVE-…"], "max_severity": "7.5"}]}]}]}
//! ```
//!
//! OSV aggregates several databases and does not merge them, so one
//! vulnerability can arrive as a GHSA record and again as a CVE (or
//! ecosystem-specific) record listing it among its aliases. osv-scanner says
//! which records are the same in `groups`; this parser reports one finding per
//! group, coded by its GHSA where there is one, the same rule uv's twins
//! follow.

use crate::advisories::parse::normalize_severity;
use crate::findings::{Finding, FindingKind, Severity};
use crate::manager::Manager;
use serde_json::Value;
use std::cmp::Ordering;

fn strings(value: Option<&Value>) -> Vec<&str> {
    value
        .and_then(Value::as_array)
        .map_or_else(Vec::new, |items| {
            items.iter().filter_map(Value::as_str).collect()
        })
}

fn vuln_id(vuln: &Value) -> Option<&str> {
    vuln.get("id")
        .and_then(Value::as_str)
        .filter(|id| !id.is_empty())
}

/// Every id a record answers to: its own, then its aliases.
fn names_of(vuln: &Value) -> Vec<&str> {
    vuln_id(vuln)
        .into_iter()
        .chain(strings(vuln.get("aliases")))
        .collect()
}

/// Partition `vulns` into groups of records describing one vulnerability.
///
/// osv-scanner's own `groups` are authoritative when present. A record they
/// do not mention (or an older osv-scanner with no `groups` at all) joins the
/// first group it shares an id or alias with.
fn group_indices(vulns: &[Value], groups: &[Value]) -> Vec<Vec<usize>> {
    let mut out: Vec<Vec<usize>> = Vec::new();
    let mut placed = vec![false; vulns.len()];
    for group in groups {
        let ids = strings(group.get("ids"));
        let members: Vec<usize> = (0..vulns.len())
            .filter(|&i| !placed[i] && vuln_id(&vulns[i]).is_some_and(|id| ids.contains(&id)))
            .collect();
        for &i in &members {
            placed[i] = true;
        }
        if !members.is_empty() {
            out.push(members);
        }
    }
    for i in 0..vulns.len() {
        if placed[i] {
            continue;
        }
        let names = names_of(&vulns[i]);
        let existing = out.iter().position(|members| {
            members
                .iter()
                .any(|&m| names_of(&vulns[m]).iter().any(|n| names.contains(n)))
        });
        match existing {
            Some(at) => out[at].push(i),
            None => out.push(vec![i]),
        }
    }
    // Report in the order the scanner listed the records.
    out.sort_by_key(|members| members.iter().min().copied());
    out
}

/// The finding code for a group: a GHSA id if any record has one, so the code
/// matches what npm, bun and uv report for the same vulnerability.
fn group_code(members: &[&Value]) -> String {
    let ids: Vec<&str> = members.iter().copied().filter_map(vuln_id).collect();
    let aliases: Vec<&str> = members
        .iter()
        .flat_map(|v| strings(v.get("aliases")))
        .collect();
    let code = ids
        .iter()
        .chain(aliases.iter())
        .find(|id| id.starts_with("GHSA-"))
        .or_else(|| ids.first())
        .copied()
        .unwrap_or_default();
    super::advisory_code(code.to_string())
}

/// A CVSS base score, bucketed the way the CVSS v3 spec names its ranges.
fn severity_from_score(score: f64) -> Severity {
    if score >= 9.0 {
        Severity::Critical
    } else if score >= 7.0 {
        Severity::High
    } else if score >= 4.0 {
        Severity::Moderate
    } else if score > 0.0 {
        Severity::Low
    } else {
        Severity::Info
    }
}

/// The publishing database's own rating (GHSA's `database_specific.severity`)
/// wins; otherwise osv-scanner's computed `max_severity` score for the group.
fn group_severity(members: &[&Value], group: Option<&Value>) -> Severity {
    let rated = members
        .iter()
        .filter_map(|v| v.get("database_specific").and_then(|d| d.get("severity")))
        .map(|s| normalize_severity(Some(s)))
        .max();
    rated.unwrap_or_else(|| {
        group
            .and_then(|g| g.get("max_severity"))
            .and_then(|s| match s {
                Value::String(s) => s.trim().parse::<f64>().ok(),
                other => other.as_f64(),
            })
            .map_or(Severity::Info, severity_from_score)
    })
}

/// Numeric dotted-version comparison, enough to order fix versions. Any
/// non-numeric segment compares as zero.
fn compare_versions(a: &str, b: &str) -> Ordering {
    let parts = |v: &str| -> Vec<u64> {
        v.trim_start_matches('v')
            .split(['.', '-', '+'])
            .map(|p| p.parse().unwrap_or(0))
            .collect()
    };
    let (a, b) = (parts(a), parts(b));
    for i in 0..a.len().max(b.len()) {
        let ord = a.get(i).unwrap_or(&0).cmp(b.get(i).unwrap_or(&0));
        if ord != Ordering::Equal {
            return ord;
        }
    }
    Ordering::Equal
}

/// The lowest `fixed` event above the installed version, across every record
/// in the group, for the affected entry naming this package.
fn fix_version(members: &[&Value], package: &str, installed: Option<&str>) -> Option<String> {
    let mut fixes: Vec<&str> = members
        .iter()
        .filter_map(|v| v.get("affected").and_then(Value::as_array))
        .flatten()
        .filter(|affected| {
            affected
                .get("package")
                .and_then(|p| p.get("name"))
                .and_then(Value::as_str)
                .is_none_or(|name| name == package)
        })
        .filter_map(|affected| affected.get("ranges").and_then(Value::as_array))
        .flatten()
        .filter_map(|range| range.get("events").and_then(Value::as_array))
        .flatten()
        .filter_map(|event| event.get("fixed").and_then(Value::as_str))
        .filter(|fixed| installed.is_none_or(|i| compare_versions(fixed, i) == Ordering::Greater))
        .collect();
    fixes.sort_by(|a, b| compare_versions(a, b));
    fixes.first().map(|v| (*v).to_string())
}

fn detail_for(code: &str, members: &[&Value]) -> Option<String> {
    let mut others: Vec<&str> = Vec::new();
    for name in members.iter().flat_map(|v| names_of(v)) {
        if name != code && !others.contains(&name) {
            others.push(name);
        }
    }
    let mut parts = Vec::new();
    if !others.is_empty() {
        parts.push(format!("aliases {}", others.join(", ")));
    }
    if code != super::advisory_code(String::new()) {
        parts.push(format!("https://osv.dev/vulnerability/{code}"));
    }
    if parts.is_empty() {
        None
    } else {
        Some(parts.join(" · "))
    }
}

fn package_findings(entry: &Value, path: &str, manager: Manager, out: &mut Vec<Finding>) {
    let package = entry.get("package");
    let Some(name) = package.and_then(|p| p.get("name")).and_then(Value::as_str) else {
        return;
    };
    let installed = package
        .and_then(|p| p.get("version"))
        .and_then(Value::as_str)
        .filter(|v| !v.is_empty());
    let vulns = entry
        .get("vulnerabilities")
        .and_then(Value::as_array)
        .map_or(&[][..], Vec::as_slice);
    let groups = entry
        .get("groups")
        .and_then(Value::as_array)
        .map_or(&[][..], Vec::as_slice);
    for indices in group_indices(vulns, groups) {
        let members: Vec<&Value> = indices.iter().map(|&i| &vulns[i]).collect();
        let code = group_code(&members);
        // The scanner's group for these records, for its max_severity.
        let group = groups.iter().find(|g| {
            let ids = strings(g.get("ids"));
            members
                .iter()
                .filter_map(|v| vuln_id(v))
                .any(|id| ids.contains(&id))
        });
        let severity = group_severity(&members, group);
        // Prefer the representative's own summary, then any member's.
        let message = members
            .iter()
            .filter(|v| vuln_id(v) == Some(code.as_str()))
            .chain(members.iter())
            .find_map(|v| {
                v.get("summary")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
            })
            .map_or_else(|| format!("{name} {severity} advisory"), ToOwned::to_owned);
        let fix = fix_version(&members, name, installed);
        out.push(Finding {
            kind: FindingKind::Advisory,
            detail: detail_for(&code, &members),
            code,
            message,
            severity,
            path: path.to_string(),
            fixable: fix.is_some(),
            manager: Some(manager),
            package: Some(name.to_string()),
            current_version: installed.map(ToOwned::to_owned),
            fix_version: fix,
            fix: None,
        });
    }
}

/// The same vulnerability in the same installed package, reported from two
/// sources (or twice by one), is one finding.
fn dedupe(findings: Vec<Finding>) -> Vec<Finding> {
    let mut out: Vec<Finding> = Vec::with_capacity(findings.len());
    for finding in findings {
        let unknown = finding.code == super::advisory_code(String::new());
        let twin = out.iter_mut().find(|kept| {
            !unknown
                && kept.code == finding.code
                && kept.package == finding.package
                && kept.current_version == finding.current_version
        });
        match twin {
            Some(kept) => {
                kept.severity = kept.severity.max(finding.severity);
                if kept.fix_version.is_none() {
                    kept.fix_version = finding.fix_version;
                    kept.fixable = kept.fix_version.is_some();
                }
            }
            None => out.push(finding),
        }
    }
    out
}

/// Findings from an osv-scanner JSON report, all attributed to `file_path`.
///
/// osv-scanner lists only vulnerable packages, so a clean scan is
/// `{"results": []}` (or `null`), which parses to no findings.
///
/// # Errors
///
/// Returns the JSON error when stdout is not a JSON document at all.
pub fn parse_osv_scanner(
    stdout: &str,
    file_path: &str,
    manager: Manager,
) -> Result<Vec<Finding>, serde_json::Error> {
    // osv-scanner logs to stderr, but tolerate a banner that reaches stdout.
    let body = stdout.find('{').map_or(stdout, |start| &stdout[start..]);
    let report: Value = serde_json::from_str(body)?;
    let mut findings = Vec::new();
    for result in report
        .get("results")
        .and_then(Value::as_array)
        .map_or(&[][..], Vec::as_slice)
    {
        for entry in result
            .get("packages")
            .and_then(Value::as_array)
            .map_or(&[][..], Vec::as_slice)
        {
            package_findings(entry, file_path, manager, &mut findings);
        }
    }
    Ok(dedupe(findings))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The shape of `osv-scanner scan source --format json --lockfile
    /// Package.resolved` (v2): a GHSA record and its CVE twin, grouped, for
    /// one package; a second package with a GHSA-only record and no
    /// `groups`; and an unrated record that only has a group score.
    const OSV_SWIFT: &str = r#"{
      "results": [
        {
          "source": {"path": "/work/App/Package.resolved", "type": "lockfile"},
          "packages": [
            {
              "package": {"name": "github.com/apple/swift-nio-http2", "version": "1.19.1", "ecosystem": "SwiftURL"},
              "vulnerabilities": [
                {
                  "modified": "2024-03-01T00:00:00Z",
                  "published": "2022-02-10T00:00:00Z",
                  "schema_version": "1.6.0",
                  "id": "GHSA-w3f6-pc54-gfw7",
                  "aliases": ["CVE-2022-24666"],
                  "summary": "Denial of service via HTTP/2 HEADERS frames padding in swift-nio-http2",
                  "details": "A program using swift-nio-http2 is vulnerable to a denial of service attack...",
                  "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H"}],
                  "affected": [
                    {
                      "package": {"ecosystem": "SwiftURL", "name": "github.com/apple/swift-nio-http2", "purl": "pkg:swift/github.com/apple/swift-nio-http2"},
                      "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "1.19.2"}]}]
                    }
                  ],
                  "references": [{"type": "ADVISORY", "url": "https://github.com/apple/swift-nio-http2/security/advisories/GHSA-w3f6-pc54-gfw7"}],
                  "database_specific": {"cwe_ids": ["CWE-400"], "github_reviewed": true, "severity": "HIGH"}
                },
                {
                  "id": "CVE-2022-24666",
                  "aliases": ["GHSA-w3f6-pc54-gfw7"],
                  "details": "A program using swift-nio-http2 is vulnerable to a denial of service attack...",
                  "affected": [
                    {
                      "package": {"ecosystem": "SwiftURL", "name": "github.com/apple/swift-nio-http2"},
                      "ranges": [
                        {"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "1.19.2"}]},
                        {"type": "SEMVER", "events": [{"introduced": "1.0.0"}, {"fixed": "1.20.0"}]}
                      ]
                    }
                  ]
                }
              ],
              "groups": [
                {"ids": ["CVE-2022-24666", "GHSA-w3f6-pc54-gfw7"], "aliases": ["CVE-2022-24666", "GHSA-w3f6-pc54-gfw7"], "max_severity": "7.5"}
              ]
            },
            {
              "package": {"name": "github.com/vapor/vapor", "version": "4.40.0", "ecosystem": "SwiftURL"},
              "vulnerabilities": [
                {
                  "id": "GHSA-hj4h-h8vp-6v9v",
                  "aliases": ["CVE-2021-21328"],
                  "summary": "Vapor's 'shouldClose' can cause a denial of service",
                  "affected": [{"package": {"ecosystem": "SwiftURL", "name": "github.com/vapor/vapor"},
                                "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "4.40.1"}]}]}],
                  "database_specific": {"severity": "MODERATE"}
                },
                {
                  "id": "CVE-2021-21328",
                  "aliases": ["GHSA-hj4h-h8vp-6v9v"]
                },
                {
                  "id": "CVE-2024-0001",
                  "affected": []
                }
              ],
              "groups": [
                {"ids": ["CVE-2024-0001"], "max_severity": "9.1"}
              ]
            }
          ]
        }
      ]
    }"#;

    fn parse(stdout: &str) -> Vec<Finding> {
        parse_osv_scanner(stdout, "/work/App/Package.resolved", Manager::SwiftPm).unwrap()
    }

    #[test]
    fn grouped_twins_are_one_finding_coded_by_ghsa() {
        let findings = parse(OSV_SWIFT);
        let codes: Vec<&str> = findings.iter().map(|f| f.code.as_str()).collect();
        assert_eq!(
            codes,
            vec![
                "GHSA-w3f6-pc54-gfw7",
                // vapor's GHSA and CVE records were not grouped by the scanner,
                // so the alias walk folds them together.
                "GHSA-hj4h-h8vp-6v9v",
                "CVE-2024-0001",
            ]
        );
    }

    #[test]
    fn a_finding_carries_package_version_severity_and_fix() {
        let findings = parse(OSV_SWIFT);
        let nio = &findings[0];
        assert_eq!(nio.kind, FindingKind::Advisory);
        assert_eq!(nio.manager, Some(Manager::SwiftPm));
        assert_eq!(
            nio.package.as_deref(),
            Some("github.com/apple/swift-nio-http2")
        );
        assert_eq!(nio.current_version.as_deref(), Some("1.19.1"));
        assert_eq!(nio.severity, Severity::High);
        // Lowest fixed event above the installed version, across both twins.
        assert_eq!(nio.fix_version.as_deref(), Some("1.19.2"));
        assert!(nio.fixable);
        assert_eq!(nio.path, "/work/App/Package.resolved");
        assert!(nio.message.starts_with("Denial of service"));
        assert_eq!(
            nio.detail.as_deref(),
            Some("aliases CVE-2022-24666 · https://osv.dev/vulnerability/GHSA-w3f6-pc54-gfw7")
        );
    }

    #[test]
    fn an_unrated_record_takes_the_group_score() {
        let findings = parse(OSV_SWIFT);
        assert_eq!(findings[1].severity, Severity::Moderate);
        let unrated = &findings[2];
        assert_eq!(unrated.severity, Severity::Critical);
        assert_eq!(unrated.message, "github.com/vapor/vapor critical advisory");
        assert_eq!(unrated.fix_version, None);
        assert!(!unrated.fixable);
    }

    #[test]
    fn a_clean_scan_is_no_findings_not_an_error() {
        assert_eq!(parse(r#"{"results": []}"#), Vec::<Finding>::new());
        assert_eq!(parse(r#"{"results": null}"#), Vec::<Finding>::new());
        assert_eq!(parse("{}"), Vec::<Finding>::new());
        assert!(parse_osv_scanner("Scanning dir .", "/p", Manager::SwiftPm).is_err());
    }

    #[test]
    fn the_same_vulnerability_from_two_sources_is_reported_once() {
        let doubled = format!(
            r#"{{"results": [{0}, {0}]}}"#,
            r#"{"source": {"path": "/p/Package.resolved"}, "packages": [{
                "package": {"name": "github.com/a/b", "version": "1.0.0"},
                "vulnerabilities": [{"id": "GHSA-aaaa-bbbb-cccc", "summary": "s",
                                     "database_specific": {"severity": "LOW"}}]}]}"#
        );
        let findings = parse(&doubled);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].severity, Severity::Low);
    }

    #[test]
    fn versions_compare_numerically() {
        assert_eq!(compare_versions("1.10.0", "1.9.0"), Ordering::Greater);
        assert_eq!(compare_versions("v2.0", "2.0.0"), Ordering::Equal);
        assert_eq!(compare_versions("1.19.1", "1.19.2"), Ordering::Less);
    }

    #[test]
    fn cvss_scores_bucket_into_severities() {
        assert_eq!(severity_from_score(9.8), Severity::Critical);
        assert_eq!(severity_from_score(7.0), Severity::High);
        assert_eq!(severity_from_score(5.3), Severity::Moderate);
        assert_eq!(severity_from_score(0.1), Severity::Low);
        assert_eq!(severity_from_score(0.0), Severity::Info);
    }
}
