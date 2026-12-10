//! `osv-scanner scan source --format json` — Google's OSV scanner, used by
//! managers that ship no audit of their own (Maven).
//!
//! ```json
//! {"results": [{"source": {"path": "/p/pom.xml", "type": "lockfile"},
//!   "packages": [{"package": {"name": "g:a", "version": "1.0", "ecosystem": "Maven"},
//!     "vulnerabilities": [{"id": "GHSA-…", "aliases": ["CVE-…"], "summary": "…",
//!                          "affected": [{"package": {…}, "ranges": [{"events": [{"fixed": "1.1"}]}]}],
//!                          "database_specific": {"severity": "HIGH"}}],
//!     "groups": [{"ids": ["GHSA-…"], "aliases": ["CVE-…", "GHSA-…"], "max_severity": "7.5"}]}]}]}
//! ```
//!
//! OSV merges several databases, so one vulnerability can arrive as two
//! records (a GHSA and the CVE- or ecosystem-specific record aliasing it).
//! osv-scanner already says which records are the same vulnerability in
//! `groups`; one finding is reported per group, never per record. Older
//! scanners that emit no `groups` are grouped here by shared ids and aliases.

use crate::advisories::parse::advisory_code;
use crate::findings::{Finding, FindingKind, Severity};
use crate::manager::Manager;
use serde_json::Value;
use std::cmp::Ordering;
use std::collections::BTreeSet;

fn str_at<'a>(value: &'a Value, key: &str) -> Option<&'a str> {
    value
        .get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

fn strings(value: Option<&Value>) -> Vec<String> {
    value
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .map(ToOwned::to_owned)
        .collect()
}

fn ids_of(vuln: &Value) -> BTreeSet<String> {
    let mut ids: BTreeSet<String> = strings(vuln.get("aliases")).into_iter().collect();
    if let Some(id) = str_at(vuln, "id") {
        ids.insert(id.to_string());
    }
    ids
}

/// One vulnerability as osv-scanner grouped it: every record id it covers,
/// every alias, and the scanner's own max CVSS score for the group.
struct Group<'a> {
    ids: Vec<String>,
    aliases: BTreeSet<String>,
    max_severity: Option<&'a str>,
    records: Vec<&'a Value>,
}

fn groups_from_scanner<'a>(package: &'a Value, vulns: &'a [Value]) -> Option<Vec<Group<'a>>> {
    let groups = package.get("groups")?.as_array()?;
    if groups.is_empty() {
        return None;
    }
    let mut claimed: BTreeSet<String> = BTreeSet::new();
    let mut out: Vec<Group<'a>> = groups
        .iter()
        .map(|group| {
            let ids = strings(group.get("ids"));
            claimed.extend(ids.iter().cloned());
            let records = vulns
                .iter()
                .filter(|v| str_at(v, "id").is_some_and(|id| ids.iter().any(|g| g == id)))
                .collect();
            let mut aliases: BTreeSet<String> = strings(group.get("aliases")).into_iter().collect();
            aliases.extend(ids.iter().cloned());
            Group {
                ids,
                aliases,
                max_severity: str_at(group, "max_severity"),
                records,
            }
        })
        .collect();
    // A record the scanner left out of every group still counts.
    for vuln in vulns {
        if str_at(vuln, "id").is_some_and(|id| !claimed.contains(id)) {
            out.extend(groups_by_alias(std::slice::from_ref(vuln)));
        }
    }
    Some(out)
}

/// Fallback grouping for scanners that emit no `groups`: two records are the
/// same vulnerability when their id/alias sets intersect.
fn groups_by_alias(vulns: &[Value]) -> Vec<Group<'_>> {
    let mut out: Vec<Group<'_>> = Vec::new();
    for vuln in vulns {
        let ids = ids_of(vuln);
        let own = str_at(vuln, "id").map(ToOwned::to_owned);
        if let Some(group) = out.iter_mut().find(|g| !g.aliases.is_disjoint(&ids)) {
            group.aliases.extend(ids);
            group.ids.extend(own);
            group.records.push(vuln);
        } else {
            out.push(Group {
                ids: own.into_iter().collect(),
                aliases: ids,
                max_severity: None,
                records: vec![vuln],
            });
        }
    }
    out
}

/// A GHSA id wherever the group names one, so the code matches what every
/// other manager reports for the same vulnerability; else the first record id.
fn group_code(group: &Group<'_>) -> String {
    let ghsa = group
        .ids
        .iter()
        .chain(group.aliases.iter())
        .find(|id| id.starts_with("GHSA-"));
    advisory_code(
        ghsa.or_else(|| group.ids.first())
            .or_else(|| group.aliases.iter().next())
            .cloned()
            .unwrap_or_default(),
    )
}

/// `max_severity` is a CVSS base score as a string ("7.5"); bucket it the way
/// CVSS v3 does.
fn severity_from_score(score: &str) -> Option<Severity> {
    let score: f64 = score.parse().ok()?;
    Some(if score >= 9.0 {
        Severity::Critical
    } else if score >= 7.0 {
        Severity::High
    } else if score >= 4.0 {
        Severity::Moderate
    } else if score > 0.0 {
        Severity::Low
    } else {
        Severity::Info
    })
}

/// GHSA records carry `database_specific.severity` (`"HIGH"`, `"MODERATE"`).
fn severity_from_records(records: &[&Value]) -> Option<Severity> {
    records
        .iter()
        .filter_map(|r| r.get("database_specific").and_then(|d| d.get("severity")))
        .map(|s| super::normalize_severity(Some(s)))
        .max()
}

fn group_severity(group: &Group<'_>) -> Severity {
    group
        .max_severity
        .and_then(severity_from_score)
        .filter(|s| *s != Severity::Info)
        .or_else(|| severity_from_records(&group.records))
        .unwrap_or(Severity::Info)
}

fn version_tokens(version: &str) -> Vec<Result<u64, String>> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut numeric = false;
    let flush = |current: &mut String, numeric: bool, tokens: &mut Vec<Result<u64, String>>| {
        if current.is_empty() {
            return;
        }
        tokens.push(if numeric {
            current.parse().map_err(|_| current.clone())
        } else {
            Err(current.to_lowercase())
        });
        current.clear();
    };
    for c in version.chars() {
        if c.is_ascii_alphanumeric() {
            let digit = c.is_ascii_digit();
            if !current.is_empty() && digit != numeric {
                flush(&mut current, numeric, &mut tokens);
            }
            numeric = digit;
            current.push(c);
        } else {
            flush(&mut current, numeric, &mut tokens);
        }
    }
    flush(&mut current, numeric, &mut tokens);
    tokens
}

/// Enough of Maven's version ordering to choose between fixed versions:
/// numeric segments compare numerically, a qualifier sorts below a release.
fn compare_versions(a: &str, b: &str) -> Ordering {
    let (a, b) = (version_tokens(a), version_tokens(b));
    for i in 0..a.len().max(b.len()) {
        let ordering = match (a.get(i), b.get(i)) {
            (Some(Ok(x)), Some(Ok(y))) => x.cmp(y),
            (Some(Err(x)), Some(Err(y))) => x.cmp(y),
            // A missing numeric segment is zero: 2.0 == 2.0.0.
            (Some(Ok(x)), None) => x.cmp(&0),
            (None, Some(Ok(y))) => 0.cmp(y),
            (Some(Ok(_)) | None, Some(Err(_))) => Ordering::Greater,
            (Some(Err(_)), Some(Ok(_)) | None) => Ordering::Less,
            (None, None) => Ordering::Equal,
        };
        if ordering != Ordering::Equal {
            return ordering;
        }
    }
    Ordering::Equal
}

/// The lowest `fixed` event above the installed version, across every record
/// in the group that describes this package.
fn fix_version(group: &Group<'_>, name: &str, installed: Option<&str>) -> Option<String> {
    let mut fixed: Vec<String> = group
        .records
        .iter()
        .filter_map(|r| r.get("affected").and_then(Value::as_array))
        .flatten()
        .filter(|affected| {
            affected
                .get("package")
                .and_then(|p| str_at(p, "name"))
                .is_none_or(|n| n == name)
        })
        .filter_map(|affected| affected.get("ranges").and_then(Value::as_array))
        .flatten()
        .filter_map(|range| range.get("events").and_then(Value::as_array))
        .flatten()
        .filter_map(|event| str_at(event, "fixed"))
        .filter(|v| installed.is_none_or(|i| compare_versions(v, i) == Ordering::Greater))
        .map(ToOwned::to_owned)
        .collect();
    fixed.sort_by(|a, b| compare_versions(a, b));
    fixed.into_iter().next()
}

fn group_message(group: &Group<'_>, name: &str, severity: Severity) -> String {
    group
        .records
        .iter()
        .find_map(|r| str_at(r, "summary").or_else(|| str_at(r, "details")))
        .map_or_else(
            || format!("{name} {severity} advisory"),
            |s| s.lines().next().unwrap_or(s).to_string(),
        )
}

/// The other names this vulnerability goes by, plus where to read about it.
fn group_detail(group: &Group<'_>, code: &str) -> Option<String> {
    let others: Vec<&str> = group
        .aliases
        .iter()
        .map(String::as_str)
        .filter(|id| *id != code)
        .collect();
    let mut parts = Vec::new();
    if !others.is_empty() {
        parts.push(format!("aliases {}", others.join(", ")));
    }
    if code != "advisory.unknown" {
        parts.push(format!("https://osv.dev/vulnerability/{code}"));
    }
    (!parts.is_empty()).then(|| parts.join(" · "))
}

fn package_findings(package: &Value, file_path: &str, manager: Manager) -> Vec<Finding> {
    let info = package.get("package").unwrap_or(&Value::Null);
    let Some(name) = str_at(info, "name") else {
        return Vec::new();
    };
    let installed = str_at(info, "version");
    let vulns = package
        .get("vulnerabilities")
        .and_then(Value::as_array)
        .map_or(&[][..], Vec::as_slice);
    let groups = groups_from_scanner(package, vulns).unwrap_or_else(|| groups_by_alias(vulns));
    groups
        .iter()
        .map(|group| {
            let code = group_code(group);
            let severity = group_severity(group);
            let fix = fix_version(group, name, installed);
            Finding {
                kind: FindingKind::Advisory,
                message: group_message(group, name, severity),
                detail: group_detail(group, &code),
                code,
                severity,
                path: file_path.to_string(),
                fixable: fix.is_some(),
                manager: Some(manager),
                package: Some(name.to_string()),
                current_version: installed.map(ToOwned::to_owned),
                fix_version: fix,
                fix: None,
            }
        })
        .collect()
}

/// Ecosystems a manager's audit may report. osv-scanner reports whatever it
/// was pointed at, so anything outside the manager's ecosystem is dropped
/// rather than attributed to the wrong manager.
const fn ecosystem(manager: Manager) -> Option<&'static str> {
    match manager {
        Manager::Maven => Some("Maven"),
        _ => None,
    }
}

/// Parse an osv-scanner JSON report into one finding per vulnerability per
/// package.
///
/// # Errors
///
/// Returns the JSON error when `stdout` is not a JSON document. A document
/// without `results` is a clean scan, not an error.
pub fn parse_osv_scanner(
    stdout: &str,
    file_path: &str,
    manager: Manager,
) -> Result<Vec<Finding>, serde_json::Error> {
    let start = stdout.find('{').unwrap_or(0);
    let report: Value = serde_json::from_str(&stdout[start..])?;
    let wanted = ecosystem(manager);
    let mut findings: Vec<Finding> = Vec::new();
    let packages = report
        .get("results")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|result| result.get("packages").and_then(Value::as_array))
        .flatten()
        .filter(|package| {
            let eco = package.get("package").and_then(|p| str_at(p, "ecosystem"));
            wanted.is_none_or(|w| eco.is_none_or(|e| e.eq_ignore_ascii_case(w)))
        });
    for package in packages {
        for finding in package_findings(package, file_path, manager) {
            // The same package can be reported once per scanned source.
            let duplicate = findings.iter().any(|f| {
                f.code == finding.code
                    && f.package == finding.package
                    && f.current_version == finding.current_version
            });
            if !duplicate {
                findings.push(finding);
            }
        }
    }
    Ok(findings)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Trimmed to the fields pkguard reads from a real
    /// `osv-scanner scan source --format json -L pom.xml` run: one package
    /// reported under a GHSA and the CVE record aliasing it, grouped by the
    /// scanner, plus a second package with a lone moderate record.
    const REPORT: &str = r#"{
      "results": [{
        "source": {"path": "/work/app/pom.xml", "type": "lockfile"},
        "packages": [
          {
            "package": {"name": "org.apache.commons:commons-text", "version": "1.9", "ecosystem": "Maven"},
            "dependency_groups": ["compile"],
            "vulnerabilities": [
              {
                "id": "CVE-2022-42889",
                "aliases": ["GHSA-599f-7c49-w659"],
                "details": "Apache Commons Text performs variable interpolation...\nmore text",
                "affected": [{"package": {"ecosystem": "Maven", "name": "org.apache.commons:commons-text"},
                              "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "1.5"}, {"fixed": "1.10.0"}]}]}]
              },
              {
                "id": "GHSA-599f-7c49-w659",
                "aliases": ["CVE-2022-42889"],
                "summary": "Arbitrary code execution in Apache Commons Text",
                "affected": [{"package": {"ecosystem": "Maven", "name": "org.apache.commons:commons-text"},
                              "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "1.5"}, {"fixed": "1.10.0"}]}]}],
                "database_specific": {"severity": "CRITICAL", "github_reviewed": true}
              }
            ],
            "groups": [{
              "ids": ["CVE-2022-42889", "GHSA-599f-7c49-w659"],
              "aliases": ["CVE-2022-42889", "GHSA-599f-7c49-w659"],
              "max_severity": "9.8"
            }]
          },
          {
            "package": {"name": "com.google.guava:guava", "version": "30.1-jre", "ecosystem": "Maven"},
            "vulnerabilities": [{
              "id": "GHSA-7g45-4rm6-3mm3",
              "aliases": ["CVE-2023-2976"],
              "summary": "Guava vulnerable to insecure use of temporary directory",
              "affected": [{"package": {"ecosystem": "Maven", "name": "com.google.guava:guava"},
                            "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "1.0"}, {"fixed": "32.0.0-android"}]}]},
                           {"package": {"ecosystem": "Maven", "name": "com.google.guava:guava"},
                            "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "1.0"}, {"fixed": "32.0.0-jre"}]}]}],
              "database_specific": {"severity": "MODERATE"}
            }],
            "groups": [{"ids": ["GHSA-7g45-4rm6-3mm3"], "aliases": ["CVE-2023-2976", "GHSA-7g45-4rm6-3mm3"], "max_severity": "5.5"}]
          }
        ]
      }],
      "experimental_config": {"licenses": {"summary": false, "allowlist": null}}
    }"#;

    fn parse(stdout: &str) -> Vec<Finding> {
        parse_osv_scanner(stdout, "/work/app", Manager::Maven).unwrap()
    }

    #[test]
    fn one_vulnerability_reported_under_two_ids_is_one_finding() {
        let findings = parse(REPORT);
        assert_eq!(findings.len(), 2, "{findings:#?}");
        let text = &findings[0];
        assert_eq!(text.code, "GHSA-599f-7c49-w659");
        assert_eq!(text.severity, Severity::Critical);
        assert_eq!(
            text.message,
            "Apache Commons Text performs variable interpolation..."
        );
        assert_eq!(
            text.package.as_deref(),
            Some("org.apache.commons:commons-text")
        );
        assert_eq!(text.current_version.as_deref(), Some("1.9"));
        assert_eq!(text.fix_version.as_deref(), Some("1.10.0"));
        assert!(text.fixable);
        assert_eq!(text.kind, FindingKind::Advisory);
        assert_eq!(text.manager, Some(Manager::Maven));
        assert_eq!(
            text.detail.as_deref(),
            Some("aliases CVE-2022-42889 · https://osv.dev/vulnerability/GHSA-599f-7c49-w659")
        );
    }

    #[test]
    fn cvss_score_buckets_and_fix_version_ordering() {
        let findings = parse(REPORT);
        let guava = &findings[1];
        assert_eq!(guava.code, "GHSA-7g45-4rm6-3mm3");
        assert_eq!(guava.severity, Severity::Moderate);
        // "32.0.0-android" sorts below "32.0.0-jre"; both are above 30.1-jre.
        assert_eq!(guava.fix_version.as_deref(), Some("32.0.0-android"));
    }

    #[test]
    fn without_scanner_groups_records_sharing_an_alias_collapse() {
        let mut stripped: Value = serde_json::from_str(REPORT).unwrap();
        for package in stripped["results"][0]["packages"].as_array_mut().unwrap() {
            package.as_object_mut().unwrap().remove("groups");
        }
        let findings = parse(&stripped.to_string());
        assert_eq!(findings.len(), 2);
        assert_eq!(findings[0].code, "GHSA-599f-7c49-w659");
        // No max_severity: the GHSA record's own rating is used.
        assert_eq!(findings[0].severity, Severity::Critical);
    }

    #[test]
    fn a_clean_scan_has_no_findings() {
        assert_eq!(
            parse(r#"{"results": [], "experimental_config": {}}"#),
            Vec::<Finding>::new()
        );
        assert_eq!(parse("{}"), Vec::<Finding>::new());
    }

    #[test]
    fn other_ecosystems_are_not_attributed_to_maven() {
        let stdout = r#"{"results":[{"source":{"path":"/p/package-lock.json","type":"lockfile"},
          "packages":[{"package":{"name":"left-pad","version":"1.0.0","ecosystem":"npm"},
          "vulnerabilities":[{"id":"GHSA-xxxx","summary":"npm thing"}]}]}]}"#;
        assert_eq!(parse(stdout), Vec::<Finding>::new());
    }

    #[test]
    fn the_same_package_in_two_sources_is_reported_once() {
        let report: Value = serde_json::from_str(REPORT).unwrap();
        let mut doubled = report.clone();
        let first = report["results"][0].clone();
        doubled["results"].as_array_mut().unwrap().push(first);
        assert_eq!(parse(&doubled.to_string()).len(), 2);
    }

    #[test]
    fn a_record_with_no_id_falls_back_to_the_unknown_code() {
        let stdout = r#"{"results":[{"packages":[{"package":{"name":"g:a","version":"1.0","ecosystem":"Maven"},
          "vulnerabilities":[{"summary":"mystery"}]}]}]}"#;
        let findings = parse(stdout);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].code, "advisory.unknown");
        assert_eq!(findings[0].severity, Severity::Info);
        assert_eq!(findings[0].detail, None);
    }

    #[test]
    fn non_json_output_is_an_error() {
        assert!(parse_osv_scanner("scan failed", "/p", Manager::Maven).is_err());
    }

    #[test]
    fn maven_version_ordering() {
        assert_eq!(compare_versions("1.10.0", "1.9"), Ordering::Greater);
        assert_eq!(compare_versions("2.0", "2.0.0"), Ordering::Equal);
        assert_eq!(compare_versions("1.0-beta", "1.0"), Ordering::Less);
        assert_eq!(compare_versions("1.0", "1.0"), Ordering::Equal);
    }
}
