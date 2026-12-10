//! `osv-scanner scan source --format json` — the audit for managers with no
//! audit command of their own (Gradle, Maven, `SwiftPM`).
//!
//! ```json
//! {"results": [{
//!   "source": {"path": "/abs/gradle.lockfile", "type": "lockfile"},
//!   "packages": [{
//!     "package": {"name": "g:a", "version": "1.0", "ecosystem": "Maven"},
//!     "vulnerabilities": [{"id": "GHSA-…", "aliases": ["CVE-…"], "summary": "…",
//!                          "affected": [...], "database_specific": {"severity": "HIGH"}}],
//!     "groups": [{"ids": ["GHSA-…", "BIT-…"], "aliases": [...], "max_severity": "9.8"}]
//!   }]
//! }]}
//! ```
//!
//! One vulnerability can arrive several times: as records from different
//! databases that alias each other (osv-scanner's `groups` say which; records
//! no group mentions are joined by shared ids and aliases), and once per
//! source when two files list the same package — a `gradle.lockfile` and
//! `gradle/verification-metadata.xml` both name every resolved artifact. Each
//! distinct vulnerability against a package version is reported once, coded
//! by its GHSA id when it has one.

use crate::advisories::parse::{advisory_code, normalize_severity};
use crate::findings::{Finding, FindingKind, Severity};
use crate::manager::Manager;
use serde_json::Value;
use std::cmp::Ordering;
use std::collections::HashMap;

const UNKNOWN: &str = "advisory.unknown";

fn invalid(message: &str) -> serde_json::Error {
    <serde_json::Error as serde::de::Error>::custom(message)
}

/// The OSV ecosystem a manager's packages belong to. osv-scanner reports
/// whatever it found, so a package from another ecosystem is dropped rather
/// than attributed to the wrong manager.
const fn ecosystem(manager: Manager) -> Option<&'static str> {
    match manager {
        Manager::Gradle | Manager::Maven => Some("Maven"),
        Manager::SwiftPm => Some("SwiftURL"),
        _ => None,
    }
}

/// Does a result's source file belong to `manager`? Gradle's scan is
/// recursive, so a build holding a `pom.xml` or a `package-lock.json` would
/// otherwise report those advisories under Gradle too. A result with no
/// source path is kept; the ecosystem filter still applies.
fn owns_source(manager: Manager, path: &str) -> bool {
    if path.is_empty() {
        return true;
    }
    let file = path.rsplit(['/', '\\']).next().unwrap_or(path);
    match manager {
        // gradle.lockfile, buildscript-gradle.lockfile, settings-gradle.lockfile
        Manager::Gradle => file.ends_with("gradle.lockfile") || file == "verification-metadata.xml",
        Manager::Maven => file == "pom.xml",
        Manager::SwiftPm => file == "Package.resolved",
        _ => true,
    }
}

fn str_field<'a>(value: &'a Value, key: &str) -> Option<&'a str> {
    value
        .get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

fn strings(value: Option<&Value>) -> Vec<&str> {
    value
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .collect()
}

/// CVSS base score → severity, using the CVSS v3 qualitative bands.
fn severity_from_score(score: &str) -> Option<Severity> {
    let score: f64 = score.trim().parse().ok()?;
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

/// Compare two versions segment by segment: numbers numerically, anything
/// else as text. A leading `v` is ignored and missing numeric segments count
/// as zero (`2.0` = `2.0.0`). Good enough to order fix releases, which is all
/// it is used for.
fn compare_versions(a: &str, b: &str) -> Ordering {
    let split = |v: &str| -> Vec<String> {
        v.trim_start_matches(['v', 'V'])
            .split(['.', '-', '_', '+'])
            .map(str::to_ascii_lowercase)
            .collect()
    };
    let (left, right) = (split(a), split(b));
    // A segment present on one side only: a number beats nothing unless it
    // is zero, and a trailing qualifier (`1.0-beta`) sorts before the
    // release it precedes.
    let lone = |segment: &str| match segment.parse::<u64>() {
        Ok(0) => Ordering::Equal,
        Ok(_) => Ordering::Greater,
        Err(_) => Ordering::Less,
    };
    for at in 0..left.len().max(right.len()) {
        let ordering = match (left.get(at), right.get(at)) {
            (Some(l), Some(r)) => match (l.parse::<u64>(), r.parse::<u64>()) {
                (Ok(l), Ok(r)) => l.cmp(&r),
                (Ok(_), Err(_)) => Ordering::Greater,
                (Err(_), Ok(_)) => Ordering::Less,
                (Err(_), Err(_)) => l.cmp(r),
            },
            (Some(l), None) => lone(l),
            (None, Some(r)) => lone(r).reverse(),
            (None, None) => Ordering::Equal,
        };
        if ordering != Ordering::Equal {
            return ordering;
        }
    }
    Ordering::Equal
}

/// The nearest release that fixes `vuln` for this package: the lowest
/// `fixed` event above the installed version. An advisory listing several
/// branches (`fixed 2.3.1`, `2.12.2`, `2.15.0`) thus yields the fix on the
/// installed branch rather than the oldest one.
fn fix_version(vuln: &Value, package: &str, installed: Option<&str>) -> Option<String> {
    let installed = installed?;
    vuln.get("affected")
        .and_then(Value::as_array)?
        .iter()
        .filter(|affected| {
            affected
                .get("package")
                .and_then(|p| str_field(p, "name"))
                .is_none_or(|name| name == package)
        })
        .flat_map(|affected| {
            affected
                .get("ranges")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
        })
        .flat_map(|range| {
            range
                .get("events")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
        })
        .filter_map(|event| str_field(event, "fixed"))
        .filter(|fixed| compare_versions(fixed, installed) == Ordering::Greater)
        .min_by(|a, b| compare_versions(a, b))
        .map(ToOwned::to_owned)
}

/// A vulnerability's ids: its own plus its aliases.
fn ids_of(vuln: &Value) -> Vec<&str> {
    let mut ids: Vec<&str> = str_field(vuln, "id").into_iter().collect();
    ids.extend(strings(vuln.get("aliases")));
    ids
}

/// Join the records at `indexes` that share any id or alias.
fn join_by_alias(vulns: &[&Value], indexes: impl Iterator<Item = usize>) -> Vec<Vec<usize>> {
    let mut groups: Vec<Vec<usize>> = Vec::new();
    for at in indexes {
        let ids = ids_of(vulns[at]);
        let joins: Vec<usize> = groups
            .iter()
            .enumerate()
            .filter(|(_, members)| {
                !ids.is_empty()
                    && members
                        .iter()
                        .any(|m| ids_of(vulns[*m]).iter().any(|id| ids.contains(id)))
            })
            .map(|(g, _)| g)
            .collect();
        let mut merged = vec![at];
        for g in joins.into_iter().rev() {
            merged.extend(groups.remove(g));
        }
        merged.sort_unstable();
        groups.push(merged);
    }
    groups.sort_by_key(|members| members[0]);
    groups
}

/// Groups of vulnerability indexes that describe one vulnerability, each
/// with osv-scanner's group score when it gave one.
///
/// osv-scanner's own `groups` are authoritative for the records they name.
/// Records no group mentions (and every record, on scanners too old to emit
/// `groups`) are joined by shared ids and aliases.
fn group_indexes(package: &Value, vulns: &[&Value]) -> Vec<(Vec<usize>, Option<String>)> {
    let index_of: HashMap<&str, usize> = vulns
        .iter()
        .enumerate()
        .filter_map(|(at, v)| str_field(v, "id").map(|id| (id, at)))
        .collect();
    let mut seen = vec![false; vulns.len()];
    let mut out = Vec::new();
    for group in package
        .get("groups")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let members: Vec<usize> = strings(group.get("ids"))
            .into_iter()
            .filter_map(|id| index_of.get(id).copied())
            .filter(|at| !std::mem::replace(&mut seen[*at], true))
            .collect();
        if !members.is_empty() {
            out.push((
                members,
                str_field(group, "max_severity").map(ToOwned::to_owned),
            ));
        }
    }
    let rest = (0..vulns.len()).filter(|at| !seen[*at]);
    out.extend(
        join_by_alias(vulns, rest)
            .into_iter()
            .map(|members| (members, None)),
    );
    out.sort_by_key(|(members, _)| members.iter().min().copied());
    out
}

/// The code for a group: a GHSA id when any member or alias is one, so the
/// code matches what every other manager reports for the same advisory; else
/// the first record's own id.
fn group_code(members: &[&Value]) -> String {
    let ids: Vec<&str> = members.iter().flat_map(|v| ids_of(v)).collect();
    let ghsa = ids.iter().find(|id| id.starts_with("GHSA-"));
    advisory_code(
        ghsa.or_else(|| ids.first())
            .map_or_else(String::new, |id| (*id).to_string()),
    )
}

/// osv-scanner's group score first, then the highest rating any database
/// gave; unrated is info.
fn group_severity(members: &[&Value], max_severity: Option<&str>) -> Severity {
    max_severity
        .and_then(severity_from_score)
        .or_else(|| {
            members
                .iter()
                .filter_map(|v| {
                    v.get("database_specific")
                        .and_then(|d| d.get("severity"))
                        .map(|s| normalize_severity(Some(s)))
                })
                .max()
        })
        .unwrap_or(Severity::Info)
}

/// Any record's summary, else the first line of any record's details.
fn message(members: &[&Value], name: &str, severity: Severity) -> String {
    members
        .iter()
        .find_map(|v| str_field(v, "summary"))
        .or_else(|| {
            members
                .iter()
                .find_map(|v| str_field(v, "details"))
                .and_then(|d| d.lines().next())
        })
        .map_or_else(
            || format!("{name} {} advisory", severity.as_str()),
            ToOwned::to_owned,
        )
}

/// The other names this vulnerability goes by, where to read about it, and
/// (when it is not the audited file itself) which file listed the package.
fn detail(members: &[&Value], code: &str, source: &str, file_path: &str) -> Option<String> {
    let mut parts = Vec::new();
    let mut aliases: Vec<&str> = members
        .iter()
        .flat_map(|v| ids_of(v))
        .filter(|id| *id != code)
        .collect();
    aliases.sort_unstable();
    aliases.dedup();
    if !aliases.is_empty() {
        parts.push(format!("aliases {}", aliases.join(", ")));
    }
    if code != UNKNOWN {
        parts.push(format!("https://osv.dev/vulnerability/{code}"));
    }
    if !source.is_empty() && source != file_path {
        parts.push(source.to_string());
    }
    (!parts.is_empty()).then(|| parts.join(" · "))
}

fn package_findings(package: &Value, source: &str, path: &str, manager: Manager) -> Vec<Finding> {
    let info = package.get("package").unwrap_or(&Value::Null);
    let Some(name) = str_field(info, "name") else {
        return Vec::new();
    };
    if let (Some(want), Some(got)) = (ecosystem(manager), str_field(info, "ecosystem")) {
        if !got.eq_ignore_ascii_case(want) {
            return Vec::new();
        }
    }
    let version = str_field(info, "version");
    let vulns: Vec<&Value> = package
        .get("vulnerabilities")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .collect();
    group_indexes(package, &vulns)
        .into_iter()
        .map(|(indexes, max_severity)| {
            let members: Vec<&Value> = indexes.iter().map(|at| vulns[*at]).collect();
            let code = group_code(&members);
            let severity = group_severity(&members, max_severity.as_deref());
            let fix = members
                .iter()
                .filter_map(|v| fix_version(v, name, version))
                .min_by(|a, b| compare_versions(a, b));
            Finding {
                kind: FindingKind::Advisory,
                message: message(&members, name, severity),
                detail: detail(&members, &code, source, path),
                code,
                severity,
                path: path.to_string(),
                fixable: fix.is_some(),
                manager: Some(manager),
                package: Some(name.to_string()),
                current_version: version.map(ToOwned::to_owned),
                fix_version: fix,
                fix: None,
            }
        })
        .collect()
}

/// Fold a duplicate from another source into the finding already kept. The
/// two describe one vulnerability, so take the better of each field.
fn merge(kept: &mut Finding, twin: Finding) {
    if twin.severity > kept.severity {
        kept.severity = twin.severity;
    }
    if kept.fix_version.is_none() {
        kept.fix_version = twin.fix_version;
        kept.fixable = kept.fix_version.is_some();
    }
}

/// Parse osv-scanner's JSON report into advisories for `manager`, keeping
/// only results whose source file and ecosystem belong to it.
///
/// # Errors
///
/// Returns an error when stdout is not an osv-scanner report — not JSON, or
/// no `results` key. A report is never guessed to be clean.
pub fn parse_osv_scanner(
    stdout: &str,
    file_path: &str,
    manager: Manager,
) -> Result<Vec<Finding>, serde_json::Error> {
    // osv-scanner logs to stderr, but tolerate a banner that reaches stdout.
    let body = stdout.find('{').map_or(stdout, |start| &stdout[start..]);
    let report: Value = serde_json::from_str(body)?;
    let results = match report.get("results") {
        Some(Value::Array(results)) => results.as_slice(),
        Some(Value::Null) => &[],
        _ => return Err(invalid("not an osv-scanner report: no results")),
    };
    let mut out: Vec<Finding> = Vec::new();
    let mut seen: HashMap<(String, Option<String>, Option<String>), usize> = HashMap::new();
    for result in results {
        let source = result
            .get("source")
            .and_then(|s| str_field(s, "path"))
            .unwrap_or_default();
        if !owns_source(manager, source) {
            continue;
        }
        let packages = result
            .get("packages")
            .and_then(Value::as_array)
            .into_iter()
            .flatten();
        for package in packages {
            for finding in package_findings(package, source, file_path, manager) {
                if finding.code == UNKNOWN {
                    out.push(finding);
                    continue;
                }
                let key = (
                    finding.code.clone(),
                    finding.package.clone(),
                    finding.current_version.clone(),
                );
                if let Some(&at) = seen.get(&key) {
                    merge(&mut out[at], finding);
                } else {
                    seen.insert(key, out.len());
                    out.push(finding);
                }
            }
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Modelled on `osv-scanner scan source --format json --recursive .` over
    /// a Gradle build with dependency locking and verification metadata, plus
    /// a stray frontend `package-lock.json`. Records are trimmed OSV entries
    /// for real advisories: the log4j remote code execution, its follow-up,
    /// and a jackson-databind denial of service.
    const REPORT: &str = r#"{
      "results": [
        {
          "source": {"path": "/work/app/gradle.lockfile", "type": "lockfile"},
          "packages": [
            {
              "package": {"name": "org.apache.logging.log4j:log4j-core", "version": "2.14.1", "ecosystem": "Maven"},
              "vulnerabilities": [
                {
                  "modified": "2024-05-01T00:00:00Z",
                  "published": "2021-12-10T00:00:00Z",
                  "schema_version": "1.6.0",
                  "id": "GHSA-jfh8-c2jp-5v3q",
                  "aliases": ["CVE-2021-44228"],
                  "summary": "Remote code injection in Log4j",
                  "details": "long prose",
                  "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"}],
                  "affected": [
                    {
                      "package": {"ecosystem": "Maven", "name": "org.apache.logging.log4j:log4j-core", "purl": "pkg:maven/org.apache.logging.log4j/log4j-core"},
                      "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "2.13.0"}, {"fixed": "2.15.0"}]}]
                    },
                    {
                      "package": {"ecosystem": "Maven", "name": "org.apache.logging.log4j:log4j-core"},
                      "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "2.4"}, {"fixed": "2.12.2"}]}]
                    },
                    {
                      "package": {"ecosystem": "Maven", "name": "org.apache.logging.log4j:log4j-core"},
                      "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "2.0-beta9"}, {"fixed": "2.3.1"}]}]
                    },
                    {
                      "package": {"ecosystem": "Maven", "name": "org.ops4j.pax.logging:pax-logging-log4j2"},
                      "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "1.9.2"}]}]
                    }
                  ],
                  "database_specific": {"cwe_ids": ["CWE-502"], "github_reviewed": true, "severity": "CRITICAL"}
                },
                {
                  "id": "BIT-log4j-2021-44228",
                  "aliases": ["CVE-2021-44228", "GHSA-jfh8-c2jp-5v3q"],
                  "details": "no summary on this database's record",
                  "affected": [
                    {
                      "package": {"ecosystem": "Maven", "name": "org.apache.logging.log4j:log4j-core"},
                      "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "2.13.0"}, {"fixed": "2.15.0"}]}]
                    }
                  ]
                },
                {
                  "id": "GHSA-7rjr-3q55-vv33",
                  "aliases": ["CVE-2021-45046"],
                  "summary": "Incomplete fix for Apache Log4j vulnerability",
                  "affected": [
                    {
                      "package": {"ecosystem": "Maven", "name": "org.apache.logging.log4j:log4j-core"},
                      "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "2.13.0"}, {"fixed": "2.16.0"}]}]
                    }
                  ],
                  "database_specific": {"severity": "CRITICAL"}
                }
              ],
              "groups": [
                {"ids": ["BIT-log4j-2021-44228", "GHSA-jfh8-c2jp-5v3q"], "aliases": ["BIT-log4j-2021-44228", "CVE-2021-44228", "GHSA-jfh8-c2jp-5v3q"], "max_severity": "10.0"},
                {"ids": ["GHSA-7rjr-3q55-vv33"], "aliases": ["CVE-2021-45046", "GHSA-7rjr-3q55-vv33"], "max_severity": "9.0"}
              ]
            },
            {
              "package": {"name": "com.fasterxml.jackson.core:jackson-databind", "version": "2.13.4", "ecosystem": "Maven"},
              "vulnerabilities": [
                {
                  "id": "GHSA-jjjh-jjxp-wpff",
                  "aliases": ["CVE-2022-42003"],
                  "summary": "Uncontrolled Resource Consumption in Jackson-databind",
                  "affected": [
                    {
                      "package": {"ecosystem": "Maven", "name": "com.fasterxml.jackson.core:jackson-databind"},
                      "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "2.4.0-rc1"}, {"fixed": "2.12.7.1"}]}, {"type": "ECOSYSTEM", "events": [{"introduced": "2.13.0"}, {"fixed": "2.13.4.2"}]}]
                    }
                  ],
                  "database_specific": {"severity": "HIGH"}
                }
              ],
              "groups": [
                {"ids": ["GHSA-jjjh-jjxp-wpff"], "aliases": ["CVE-2022-42003", "GHSA-jjjh-jjxp-wpff"], "max_severity": ""}
              ]
            }
          ]
        },
        {
          "source": {"path": "/work/app/gradle/verification-metadata.xml", "type": "lockfile"},
          "packages": [
            {
              "package": {"name": "org.apache.logging.log4j:log4j-core", "version": "2.14.1", "ecosystem": "Maven"},
              "vulnerabilities": [
                {"id": "GHSA-jfh8-c2jp-5v3q", "aliases": ["CVE-2021-44228"], "summary": "Remote code injection in Log4j", "database_specific": {"severity": "CRITICAL"}}
              ],
              "groups": [{"ids": ["GHSA-jfh8-c2jp-5v3q"], "max_severity": "10.0"}]
            }
          ]
        },
        {
          "source": {"path": "/work/app/frontend/package-lock.json", "type": "lockfile"},
          "packages": [
            {
              "package": {"name": "lodash", "version": "4.17.15", "ecosystem": "npm"},
              "vulnerabilities": [{"id": "GHSA-p6mc-m468-83gw", "summary": "Prototype Pollution in lodash"}],
              "groups": [{"ids": ["GHSA-p6mc-m468-83gw"], "max_severity": "7.4"}]
            }
          ]
        }
      ],
      "experimental_config": {"licenses": {"summary": false, "allowlist": null}}
    }"#;

    const LOCKFILE: &str = "/work/app/gradle.lockfile";

    fn parse(stdout: &str) -> Vec<Finding> {
        parse_osv_scanner(stdout, LOCKFILE, Manager::Gradle).unwrap()
    }

    fn codes(findings: &[Finding]) -> Vec<&str> {
        findings.iter().map(|f| f.code.as_str()).collect()
    }

    #[test]
    fn one_finding_per_distinct_vulnerability_and_package() {
        assert_eq!(
            codes(&parse(REPORT)),
            vec![
                "GHSA-jfh8-c2jp-5v3q",
                "GHSA-7rjr-3q55-vv33",
                "GHSA-jjjh-jjxp-wpff"
            ]
        );
    }

    #[test]
    fn alias_records_from_another_database_collapse_into_the_ghsa() {
        let findings = parse(REPORT);
        let log4shell = &findings[0];
        assert_eq!(log4shell.message, "Remote code injection in Log4j");
        let detail = log4shell.detail.as_deref().unwrap();
        assert!(detail.contains("BIT-log4j-2021-44228"), "{detail}");
        assert!(detail.contains("CVE-2021-44228"), "{detail}");
        assert!(
            detail.contains("https://osv.dev/vulnerability/GHSA-jfh8-c2jp-5v3q"),
            "{detail}"
        );
        // The audited lockfile is the source, so it is not repeated.
        assert!(!detail.contains("gradle.lockfile"), "{detail}");
    }

    #[test]
    fn the_same_package_in_lockfile_and_verification_metadata_is_reported_once() {
        let findings = parse(REPORT);
        assert_eq!(
            findings
                .iter()
                .filter(|f| f.code == "GHSA-jfh8-c2jp-5v3q")
                .count(),
            1
        );
    }

    #[test]
    fn other_ecosystems_in_the_tree_are_not_gradles() {
        assert!(parse(REPORT)
            .iter()
            .all(|f| f.package.as_deref() != Some("lodash")));
    }

    #[test]
    fn findings_carry_package_version_manager_and_path() {
        let f = &parse(REPORT)[0];
        assert_eq!(f.kind, FindingKind::Advisory);
        assert_eq!(
            f.package.as_deref(),
            Some("org.apache.logging.log4j:log4j-core")
        );
        assert_eq!(f.current_version.as_deref(), Some("2.14.1"));
        assert_eq!(f.manager, Some(Manager::Gradle));
        assert_eq!(f.path, LOCKFILE);
    }

    #[test]
    fn severity_comes_from_the_group_score_then_the_database() {
        let findings = parse(REPORT);
        assert_eq!(findings[0].severity, Severity::Critical);
        assert_eq!(findings[1].severity, Severity::Critical);
        // empty max_severity falls back to GHSA's database_specific
        assert_eq!(findings[2].severity, Severity::High);
    }

    #[test]
    fn the_fix_is_the_nearest_release_on_the_installed_branch() {
        let findings = parse(REPORT);
        // 2.14.1 sits above the 2.12.2 and 2.3.1 branch fixes
        assert_eq!(findings[0].fix_version.as_deref(), Some("2.15.0"));
        assert!(findings[0].fixable);
        assert_eq!(findings[1].fix_version.as_deref(), Some("2.16.0"));
        assert_eq!(findings[2].fix_version.as_deref(), Some("2.13.4.2"));
    }

    #[test]
    fn a_clean_report_is_zero_findings() {
        assert_eq!(parse(r#"{"results": []}"#), Vec::<Finding>::new());
        assert_eq!(parse(r#"{"results": null}"#), Vec::<Finding>::new());
    }

    #[test]
    fn a_payload_that_is_not_an_osv_report_is_an_error() {
        assert!(parse_osv_scanner("{}", LOCKFILE, Manager::Gradle).is_err());
        assert!(parse_osv_scanner("Scanning dir .", LOCKFILE, Manager::Gradle).is_err());
    }

    #[test]
    fn a_log_line_before_the_json_is_skipped() {
        let stdout =
            format!("Scanned /work/app/gradle.lockfile file and found 2 packages\n{REPORT}");
        assert_eq!(parse(&stdout).len(), 3);
    }

    #[test]
    fn without_groups_records_sharing_an_alias_are_joined() {
        let stdout = r#"{"results": [{"source": {"path": "/p/gradle.lockfile"}, "packages": [{
            "package": {"name": "g:a", "version": "1.0.0"},
            "vulnerabilities": [
              {"id": "CVE-2024-0001", "aliases": []},
              {"id": "GHSA-aaaa-bbbb-cccc", "aliases": ["CVE-2024-0001"], "summary": "bad",
               "database_specific": {"severity": "MODERATE"}}
            ]}]}]}"#;
        let findings = parse(stdout);
        assert_eq!(codes(&findings), vec!["GHSA-aaaa-bbbb-cccc"]);
        assert_eq!(findings[0].message, "bad");
        assert_eq!(findings[0].severity, Severity::Moderate);
        assert_eq!(findings[0].fix_version, None);
        assert!(!findings[0].fixable);
    }

    #[test]
    fn a_record_with_no_summary_or_severity_still_reports() {
        let stdout = r#"{"results": [{"source": {"path": "/p/sub/gradle.lockfile"}, "packages": [{
            "package": {"name": "g:a", "version": "1.0.0"},
            "vulnerabilities": [{"id": "MAL-2024-1"}],
            "groups": [{"ids": ["MAL-2024-1"]}]}]}]}"#;
        let findings = parse(stdout);
        assert_eq!(codes(&findings), vec!["MAL-2024-1"]);
        assert_eq!(findings[0].message, "g:a info advisory");
        assert_eq!(findings[0].severity, Severity::Info);
    }

    #[test]
    fn subproject_and_buildscript_lockfiles_are_gradle_sources() {
        for path in [
            "/p/app/gradle.lockfile",
            "/p/buildscript-gradle.lockfile",
            "/p/settings-gradle.lockfile",
            "/p/gradle/verification-metadata.xml",
            "C:\\p\\gradle.lockfile",
        ] {
            assert!(owns_source(Manager::Gradle, path), "{path}");
        }
        for path in ["/p/pom.xml", "/p/package-lock.json", "/p/Cargo.lock"] {
            assert!(!owns_source(Manager::Gradle, path), "{path}");
        }
    }

    #[test]
    fn maven_versions_order_numerically() {
        assert_eq!(compare_versions("2.15.0", "2.14.1"), Ordering::Greater);
        assert_eq!(compare_versions("2.12.2", "2.14.1"), Ordering::Less);
        assert_eq!(compare_versions("2.13.4.2", "2.13.4"), Ordering::Greater);
        assert_eq!(compare_versions("1.0-beta", "1.0"), Ordering::Less);
        assert_eq!(compare_versions("1.0", "1.0"), Ordering::Equal);
        assert_eq!(compare_versions("10.0", "9.9"), Ordering::Greater);
    }

    #[test]
    fn cvss_scores_map_to_severity_bands() {
        assert_eq!(severity_from_score("9.8"), Some(Severity::Critical));
        assert_eq!(severity_from_score("7.5"), Some(Severity::High));
        assert_eq!(severity_from_score("5.3"), Some(Severity::Moderate));
        assert_eq!(severity_from_score("2.0"), Some(Severity::Low));
        assert_eq!(severity_from_score(""), None);
    }

    mod maven {
        use super::super::*;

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
            // A summary from any record in the group beats another's details.
            assert_eq!(
                text.message,
                "Arbitrary code execution in Apache Commons Text"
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
            Some(
                "aliases CVE-2022-42889 · https://osv.dev/vulnerability/GHSA-599f-7c49-w659 · /work/app/pom.xml"
            )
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
        }

        #[test]
        fn other_ecosystems_are_not_attributed_to_maven() {
            let stdout = r#"{"results":[{"source":{"path":"/p/pom.xml","type":"lockfile"},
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
            assert!(parse_osv_scanner("{}", "/p", Manager::Maven).is_err());
        }

        #[test]
        fn maven_version_ordering() {
            assert_eq!(compare_versions("1.10.0", "1.9"), Ordering::Greater);
            assert_eq!(compare_versions("2.0", "2.0.0"), Ordering::Equal);
            assert_eq!(compare_versions("1.0-beta", "1.0"), Ordering::Less);
            assert_eq!(compare_versions("1.0", "1.0"), Ordering::Equal);
        }
    }

    mod swift {
        use super::super::*;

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
            assert!(parse_osv_scanner("{}", "/p", Manager::SwiftPm).is_err());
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
        fn swift_packages_from_other_ecosystems_are_dropped() {
            let stdout = r#"{"results": [{"source": {"path": "/p/Package.resolved"}, "packages": [{
            "package": {"name": "left-pad", "version": "1.0.0", "ecosystem": "npm"},
            "vulnerabilities": [{"id": "GHSA-aaaa-bbbb-cccc"}]}]}]}"#;
            assert_eq!(parse(stdout), Vec::<Finding>::new());
        }
    }
}
