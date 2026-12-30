use crate::advisories::parse::{advisory_id, concrete_version, normalize_severity};
use crate::findings::{Finding, FindingKind, Severity};
use crate::manager::Manager;
use serde_json::{Map, Value};

pub fn parse_stdout(stdout: &str) -> Result<Value, serde_json::Error> {
    if let Ok(value) = serde_json::from_str(stdout) {
        return Ok(value);
    }
    let lines: Vec<&str> = stdout
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .collect();
    if lines.len() <= 1 {
        return serde_json::from_str(stdout);
    }
    let mut items = Vec::new();
    for line in lines {
        items.push(serde_json::from_str(line)?);
    }
    Ok(Value::Array(items))
}

/// npm-shaped reports need the dedicated npm parser. Cargo's
/// `{vulnerabilities: {list: [...]}}` is not npm v7 and must stay on this
/// walker.
///
/// The caller acts on this; `parse_output` is the only dispatcher.
pub fn looks_like_npm_report(value: &Value) -> bool {
    if value.get("advisories").is_some_and(Value::is_object)
        || value.get("auditReportVersion").is_some()
    {
        return true;
    }
    match value.get("vulnerabilities") {
        Some(Value::Object(map)) => !map.contains_key("list"),
        _ => false,
    }
}

fn string_field<'a>(item: &'a Value, keys: &[&str]) -> Option<&'a str> {
    keys.iter()
        .find_map(|key| item.get(*key).and_then(Value::as_str))
}

/// uv lists every release that clears the advisory in `fix_versions`, oldest
/// first, so the first concrete entry is the nearest upgrade. An empty array
/// means there is no fix yet.
fn fix_version(item: &Value) -> Option<String> {
    item.get("fix_versions")
        .and_then(Value::as_array)?
        .iter()
        .filter_map(Value::as_str)
        .find_map(concrete_version)
}

/// uv is the only manager that reports one vulnerability more than once. It
/// queries several advisory databases and does not merge them, so a
/// vulnerability arrives as its GHSA record and again as the PYSEC record that
/// lists that GHSA among its aliases. Preferring the GHSA gives the twins a
/// shared code, which is what lets them be collapsed — and keeps uv codes
/// comparable with every other manager, the precedence `bun.rs` set for the
/// same reason.
fn ghsa_alias(item: &Value) -> Option<String> {
    item.get("aliases")
        .and_then(Value::as_array)?
        .iter()
        .filter_map(Value::as_str)
        .find(|alias| alias.starts_with("GHSA-"))
        .map(ToOwned::to_owned)
}

fn yarn_tree_finding(item: &Value, path: &str, manager: Manager) -> Option<Finding> {
    let name = item.get("value").and_then(Value::as_str)?;
    let children = item.get("children")?;
    if !children.is_object() {
        return None;
    }
    let severity = normalize_severity(
        children
            .get("Severity")
            .or_else(|| children.get("severity")),
    );
    let message = string_field(children, &["Issue", "issue"]).map_or_else(
        || format!("{name} {} advisory", severity.as_str()),
        ToOwned::to_owned,
    );
    let id = match children.get("ID") {
        Some(Value::String(s)) if !s.is_empty() => s.clone(),
        Some(Value::Number(n)) => n.to_string(),
        _ => advisory_id(
            children.get("github_advisory_id"),
            children.get("id"),
            children.get("cve"),
            children.get("url").and_then(Value::as_str),
        ),
    };
    let version = children
        .get("Tree Versions")
        .and_then(Value::as_array)
        .and_then(|items| items.first())
        .and_then(Value::as_str)
        .and_then(concrete_version);
    Some(Finding {
        kind: FindingKind::Advisory,
        code: super::advisory_code(id),
        message,
        detail: None,
        severity,
        path: path.to_string(),
        fixable: false,
        manager: Some(manager),
        package: Some(name.to_string()),
        current_version: version,
        fix_version: None,
        fix: None,
    })
}

/// Every spelling a manager uses for the vulnerable package: `packageName` is
/// composer's, `gem` is bundler's, `dependency` is uv's.
fn package_name<'a>(item: &'a Value, source: &'a Value) -> Option<&'a str> {
    string_field(item, &["name", "package", "module_name", "packageName"])
        .or_else(|| string_field(source, &["package", "name"]))
        .or_else(|| {
            item.get("package")
                .and_then(|pkg| pkg.get("name"))
                .and_then(Value::as_str)
        })
        .or_else(|| {
            item.get("gem").and_then(|gem| {
                gem.as_str()
                    .or_else(|| gem.get("name").and_then(Value::as_str))
            })
        })
        .or_else(|| {
            item.get("dependency")
                .and_then(|dep| dep.get("name"))
                .and_then(Value::as_str)
        })
}

/// The resolved version in the lockfile, wherever the manager hangs it. A
/// range is not a version, so `concrete_version` has the last word.
fn installed_version(item: &Value) -> Option<String> {
    string_field(item, &["version", "installedVersion"])
        .or_else(|| {
            item.get("gem")
                .and_then(|gem| gem.get("version"))
                .and_then(Value::as_str)
        })
        .or_else(|| {
            item.get("package")
                .and_then(|pkg| pkg.get("version"))
                .and_then(Value::as_str)
        })
        .or_else(|| {
            item.get("dependency")
                .and_then(|dep| dep.get("version"))
                .and_then(Value::as_str)
        })
        .and_then(concrete_version)
}

fn advisory_like(item: &Value, path: &str, manager: Manager) -> Option<Finding> {
    if item.get("value").is_some() && item.get("children").is_some() {
        return yarn_tree_finding(item, path, manager);
    }
    // uv reports neither a severity nor a title: an entry is an advisory
    // because it names a `dependency` and carries an id.
    let uv_shaped =
        item.get("dependency").is_some_and(Value::is_object) && item.get("id").is_some();
    let has_signal = item.get("severity").is_some()
        || item.get("title").is_some()
        || item.get("advisory").is_some()
        || item.get("github_advisory_id").is_some()
        || item.get("advisoryId").is_some()
        || uv_shaped;
    if !has_signal {
        return None;
    }
    let nested = item.get("advisory");
    let source = nested.filter(|v| v.is_object()).unwrap_or(item);
    let severity = normalize_severity(
        source
            .get("severity")
            .or_else(|| source.get("criticality"))
            .or_else(|| item.get("severity"))
            .or_else(|| item.get("criticality")),
    );
    let package = package_name(item, source);
    let id = advisory_id(
        source
            .get("github_advisory_id")
            .or_else(|| item.get("github_advisory_id")),
        source
            .get("id")
            .or_else(|| source.get("advisoryId"))
            .or_else(|| item.get("id")),
        source.get("cve").or_else(|| item.get("cve")),
        source
            .get("url")
            .or_else(|| item.get("url"))
            .and_then(Value::as_str),
    );
    // Only uv carries `aliases`, and only uv reports a vulnerability twice, so
    // every other manager's id precedence is left alone.
    let id = if uv_shaped && !id.starts_with("GHSA-") {
        ghsa_alias(item).unwrap_or(id)
    } else {
        id
    };
    let message = string_field(source, &["title", "summary", "Issue"])
        .or_else(|| string_field(item, &["title", "summary"]))
        .map_or_else(
            || {
                format!(
                    "{} {} advisory",
                    package.unwrap_or("unknown"),
                    severity.as_str()
                )
            },
            ToOwned::to_owned,
        );
    let fix = fix_version(item).or_else(|| fix_version(source));
    Some(Finding {
        kind: FindingKind::Advisory,
        code: super::advisory_code(id),
        message,
        detail: None,
        severity,
        path: path.to_string(),
        fixable: fix.is_some(),
        manager: Some(manager),
        package: package.map(ToOwned::to_owned),
        current_version: installed_version(item),
        fix_version: fix,
        fix: None,
    })
}

/// The message `advisory_like` invents when a payload names no title or
/// summary. uv's PYSEC records usually carry neither, so this is what marks the
/// twin worth dropping in favour of its GHSA counterpart.
fn message_was_generated(finding: &Finding) -> bool {
    finding.message
        == format!(
            "{} {} advisory",
            finding.package.as_deref().unwrap_or("unknown"),
            finding.severity.as_str()
        )
}

/// Fold a twin into the record already kept.
///
/// Neither twin is wholly authoritative — they are separate databases
/// describing one vulnerability, so one may name it while the other knows the
/// fix. Taking the better of each field means collapsing the pair cannot lose
/// remediation information the way discarding a whole row could. Everything not
/// merged here is equal by construction: the code, package and installed
/// version are the key, and uv reports one severity for all of them.
fn merge_twin(kept: &mut Finding, twin: Finding) {
    if message_was_generated(kept) && !message_was_generated(&twin) {
        kept.message = twin.message;
    }
    if kept.fix_version.is_none() {
        kept.fix_version = twin.fix_version;
        kept.fixable = kept.fix_version.is_some();
    }
}

/// Collapse entries describing the same advisory against the same installed
/// package into one, keeping the best of what each says about it.
///
/// Scoped to uv because uv is the only manager that reports a vulnerability
/// more than once. Elsewhere two rows sharing a code and a package are two
/// genuine findings, and merging them would hide one.
fn dedupe_alias_twins(findings: Vec<Finding>) -> Vec<Finding> {
    let mut out: Vec<Finding> = Vec::with_capacity(findings.len());
    let mut seen: std::collections::HashMap<(String, Option<String>, Option<String>), usize> =
        std::collections::HashMap::new();
    for finding in findings {
        // An unidentified advisory has no id to match on, so it can never be
        // shown to be the same as another and is always kept.
        if finding.code == super::advisory_code(String::new()) {
            out.push(finding);
            continue;
        }
        let key = (
            finding.code.clone(),
            finding.package.clone(),
            finding.current_version.clone(),
        );
        if let Some(&at) = seen.get(&key) {
            merge_twin(&mut out[at], finding);
        } else {
            seen.insert(key, out.len());
            out.push(finding);
        }
    }
    out
}

fn walk_item(value: &Value, path: &str, manager: Manager, out: &mut Vec<Finding>) {
    if let Some(finding) = advisory_like(value, path, manager) {
        out.push(finding);
        return;
    }
    walk_collection(value, path, manager, out);
}

fn walk_collection(value: &Value, path: &str, manager: Manager, out: &mut Vec<Finding>) {
    match value {
        Value::Array(items) => {
            for item in items {
                walk_item(item, path, manager, out);
            }
        }
        Value::Object(map) => {
            for child in map.values() {
                walk_item(child, path, manager, out);
            }
        }
        _ => {}
    }
}

fn walk_abandoned(abandoned: &Value, path: &str, manager: Manager, out: &mut Vec<Finding>) {
    let Some(map) = abandoned.as_object() else {
        return;
    };
    for name in map.keys() {
        if name.is_empty() {
            continue;
        }
        out.push(Finding {
            kind: FindingKind::Deprecated,
            code: "advisory.abandoned".into(),
            message: format!("{name} is abandoned"),
            detail: None,
            severity: Severity::Info,
            path: path.to_string(),
            fixable: false,
            manager: Some(manager),
            package: Some(name.clone()),
            current_version: None,
            fix_version: None,
            fix: None,
        });
    }
}

/// `cargo audit`'s `warnings`: yanked crates, and `RustSec` notices that are not
/// vulnerabilities. cargo-audit does not fail on them, so neither does the
/// standard gate: yanked and unsound are moderate, the rest is info.
fn walk_cargo_warnings(warnings: &Value, path: &str, out: &mut Vec<Finding>) {
    let entries = warnings
        .as_object()
        .into_iter()
        .flat_map(Map::values)
        .filter_map(Value::as_array)
        .flatten();
    for entry in entries {
        let Some(name) = entry.pointer("/package/name").and_then(Value::as_str) else {
            continue;
        };
        let kind = entry
            .get("kind")
            .and_then(Value::as_str)
            .unwrap_or("notice");
        let id = entry.pointer("/advisory/id").and_then(Value::as_str);
        let title = entry.pointer("/advisory/title").and_then(Value::as_str);
        out.push(Finding {
            kind: FindingKind::Advisory,
            code: match (kind, id) {
                ("yanked", _) => "advisory.yanked".to_string(),
                (_, id) => super::advisory_code(id.unwrap_or_default().to_string()),
            },
            message: title.map_or_else(|| format!("{name} is {kind}"), ToOwned::to_owned),
            detail: None,
            severity: if matches!(kind, "yanked" | "unsound") {
                Severity::Moderate
            } else {
                Severity::Info
            },
            path: path.to_string(),
            fixable: false,
            manager: Some(Manager::Cargo),
            package: Some(name.to_string()),
            current_version: entry
                .pointer("/package/version")
                .and_then(Value::as_str)
                .and_then(concrete_version),
            fix_version: None,
            fix: None,
        });
    }
}

/// `bundle-audit` also reports gem sources fetched without TLS, and exits 1 for
/// one alone. It names no gem, so the advisory walker passes over it.
fn insecure_gem_sources(results: &Value, path: &str, out: &mut Vec<Finding>) {
    for source in results
        .as_array()
        .into_iter()
        .flatten()
        .filter(|item| item.get("type").and_then(Value::as_str) == Some("insecure_source"))
        .filter_map(|item| item.get("source").and_then(Value::as_str))
    {
        out.push(Finding {
            kind: FindingKind::Settings,
            code: "registry.unpinned".into(),
            message: format!(
                "gem sources must use https ({})",
                crate::maven::redact_url(source)
            ),
            detail: None,
            severity: Severity::High,
            path: path.to_string(),
            fixable: false,
            manager: Some(Manager::Bundler),
            package: None,
            current_version: None,
            fix_version: None,
            fix: None,
        });
    }
}

fn walk_audit_roots(
    obj: &Map<String, Value>,
    path: &str,
    manager: Manager,
    out: &mut Vec<Finding>,
) {
    if let Some(advisories) = obj.get("advisories") {
        walk_collection(advisories, path, manager, out);
    }
    match obj.get("vulnerabilities") {
        Some(Value::Object(vulns)) if vulns.get("list").is_some_and(Value::is_array) => {
            if let Some(list) = vulns.get("list") {
                walk_collection(list, path, manager, out);
            }
        }
        Some(vulns) => walk_collection(vulns, path, manager, out),
        None => {}
    }
    for key in ["results", "dependencies", "audits"] {
        if let Some(child) = obj.get(key) {
            walk_collection(child, path, manager, out);
        }
    }
    if manager == Manager::Bundler {
        if let Some(results) = obj.get("results") {
            insecure_gem_sources(results, path, out);
        }
    }
    if manager == Manager::Cargo {
        if let Some(warnings) = obj.get("warnings") {
            walk_cargo_warnings(warnings, path, out);
        }
    }
    if let Some(abandoned) = obj.get("abandoned") {
        walk_abandoned(abandoned, path, manager, out);
    }
}

/// Walk an already-parsed audit payload. Takes the `Value` so the dispatcher
/// can inspect the shape without this module parsing it twice.
///
/// # Errors
///
/// Currently infallible. The `Result` is part of the published signature and
/// matches the other parsers, which do fail; narrowing it would be a breaking
/// change for a promise this function may need again.
#[expect(
    clippy::unnecessary_wraps,
    reason = "the Result is a published API contract; see the doc comment"
)]
pub fn parse_value(
    parsed: Value,
    lockfile_path: &str,
    manager: Manager,
) -> Result<Vec<Finding>, serde_json::Error> {
    let mut findings = Vec::new();
    match parsed {
        Value::Array(_) => walk_collection(&parsed, lockfile_path, manager, &mut findings),
        Value::Object(map)
            if map.get("value").and_then(Value::as_str).is_some()
                && map.get("children").is_some_and(Value::is_object) =>
        {
            walk_item(&Value::Object(map), lockfile_path, manager, &mut findings);
        }
        Value::Object(map) => walk_audit_roots(&map, lockfile_path, manager, &mut findings),
        _ => {}
    }
    if manager == Manager::Uv {
        findings = dedupe_alias_twins(findings);
    }
    Ok(findings)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Parse then walk. Deliberately not a production entry point: walking a
    /// payload and *choosing* which walker it needs are separate jobs, and only
    /// `advisories::parse_output` does the choosing.
    fn parse_audit_json(
        stdout: &str,
        lockfile_path: &str,
        manager: Manager,
    ) -> Result<Vec<Finding>, serde_json::Error> {
        parse_value(parse_stdout(stdout)?, lockfile_path, manager)
    }

    #[test]
    fn parses_yarn_tree_node() {
        let stdout = r#"{"value":"left-pad","children":{"ID":"GHSA-yarn","Severity":"high","Issue":"yarn tree advisory","Tree Versions":["1.0.0"]}}"#;
        let findings = parse_audit_json(stdout, "/p/yarn.lock", Manager::Yarn).unwrap();
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].code, "GHSA-yarn");
        assert_eq!(findings[0].package.as_deref(), Some("left-pad"));
    }

    #[test]
    fn parses_yarn_ndjson_tree() {
        let stdout = r#"{"value":"a","children":{"ID":"GHSA-a","Severity":"high","Issue":"one"}}
{"value":"b","children":{"ID":"GHSA-b","Severity":"moderate","Issue":"two"}}
"#;
        let findings = parse_audit_json(stdout, "/p/yarn.lock", Manager::Yarn).unwrap();
        assert_eq!(findings.len(), 2);
        assert_eq!(findings[0].code, "GHSA-a");
        assert_eq!(findings[1].code, "GHSA-b");
    }

    #[test]
    fn parses_cargo_vuln_list_once() {
        let stdout = r#"{"vulnerabilities":{"list":[{"advisory":{"id":"RUSTSEC-2024-0001","title":"cargo issue","package":"foo"},"severity":"high"}]}}"#;
        let findings = parse_audit_json(stdout, "/p/Cargo.lock", Manager::Cargo).unwrap();
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].code, "RUSTSEC-2024-0001");
        assert_eq!(findings[0].manager, Some(Manager::Cargo));
    }

    #[test]
    fn parses_bundle_audit_results() {
        let stdout = r#"{"results":[{"advisory":{"criticality":"high","id":"CVE-2015-7576","title":"Possible XSS in rails"},"gem":{"name":"rails","version":"4.2.0"}}],"version":"0.9.3"}"#;
        let findings = parse_audit_json(stdout, "/p/Gemfile.lock", Manager::Bundler).unwrap();
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].code, "CVE-2015-7576");
        assert_eq!(findings[0].package.as_deref(), Some("rails"));
        assert_eq!(findings[0].current_version.as_deref(), Some("4.2.0"));
        assert_eq!(findings[0].severity, Severity::High);
    }

    /// Trimmed from real `uv audit --output-format json --frozen` output.
    /// uv reports no severity at all, and hangs the package name off a
    /// `dependency` object rather than the advisory.
    const UV_AUDIT: &str = r#"{
      "schema": {"version": "preview"},
      "summary": {"audited_packages": 2, "vulnerabilities": 2, "adverse_statuses": 0},
      "vulnerabilities": [
        {
          "dependency": {"name": "jinja2", "version": "3.1.2"},
          "id": "GHSA-cpwx-vrp4-4pq7",
          "display_id": "GHSA-cpwx-vrp4-4pq7",
          "aliases": ["CVE-2025-27516", "PYSEC-2026-1471"],
          "summary": "Jinja2 vulnerable to sandbox breakout through attr filter",
          "description": "long prose",
          "link": "https://nvd.nist.gov/vuln/detail/CVE-2025-27516",
          "fix_versions": ["3.1.6"]
        },
        {
          "dependency": {"name": "jinja2", "version": "3.1.2"},
          "id": "GHSA-gmj6-6f8f-6699",
          "display_id": "GHSA-gmj6-6f8f-6699",
          "aliases": ["CVE-2024-56201"],
          "summary": "Jinja has a sandbox breakout through malicious filenames",
          "description": "long prose",
          "link": "https://example.test/2",
          "fix_versions": []
        }
      ]
    }"#;

    #[test]
    fn every_uv_vulnerability_becomes_a_finding() {
        let findings = parse_audit_json(UV_AUDIT, "/p/uv.lock", Manager::Uv).unwrap();
        assert_eq!(findings.len(), 2);
        assert_eq!(findings[0].code, "GHSA-cpwx-vrp4-4pq7");
        assert_eq!(findings[1].code, "GHSA-gmj6-6f8f-6699");
    }

    #[test]
    fn a_uv_finding_carries_the_dependency_name_and_version() {
        let findings = parse_audit_json(UV_AUDIT, "/p/uv.lock", Manager::Uv).unwrap();
        assert_eq!(findings[0].package.as_deref(), Some("jinja2"));
        assert_eq!(findings[0].current_version.as_deref(), Some("3.1.2"));
        assert_eq!(findings[0].manager, Some(Manager::Uv));
        assert_eq!(findings[0].path, "/p/uv.lock");
    }

    #[test]
    fn a_uv_finding_keeps_the_first_fix_version() {
        let findings = parse_audit_json(UV_AUDIT, "/p/uv.lock", Manager::Uv).unwrap();
        assert_eq!(findings[0].fix_version.as_deref(), Some("3.1.6"));
        assert!(findings[0].fixable);
    }

    #[test]
    fn a_uv_finding_without_fix_versions_is_not_fixable() {
        let findings = parse_audit_json(UV_AUDIT, "/p/uv.lock", Manager::Uv).unwrap();
        assert_eq!(findings[1].fix_version, None);
        assert!(!findings[1].fixable);
    }

    /// uv queries several advisory databases and does not merge them, so one
    /// vulnerability arrives twice: its GHSA record, and the PYSEC record that
    /// lists that GHSA among its aliases. The PYSEC twin usually carries no
    /// summary, so it used to render as a placeholder row directly beneath the
    /// row that had the real text.
    const UV_ALIAS_TWINS: &str = r#"{
      "schema": {"version": "preview"},
      "vulnerabilities": [
        {
          "dependency": {"name": "urllib3", "version": "1.26.5"},
          "id": "GHSA-v845-jxx5-vc9f",
          "aliases": ["CVE-2023-43804", "PYSEC-2023-192"],
          "summary": "`Cookie` HTTP header isn't stripped on cross-origin redirects",
          "fix_versions": ["1.26.17", "2.0.6"]
        },
        {
          "dependency": {"name": "urllib3", "version": "1.26.5"},
          "id": "PYSEC-2023-192",
          "aliases": ["CVE-2023-43804", "GHSA-v845-jxx5-vc9f"],
          "fix_versions": ["1.26.17", "2.0.6"]
        }
      ]
    }"#;

    #[test]
    fn one_uv_vulnerability_listed_by_two_databases_is_reported_once() {
        let findings = parse_audit_json(UV_ALIAS_TWINS, "/p/uv.lock", Manager::Uv).unwrap();
        assert_eq!(findings.len(), 1, "{findings:?}");
        assert_eq!(findings[0].code, "GHSA-v845-jxx5-vc9f");
    }

    #[test]
    fn the_surviving_uv_twin_is_the_one_carrying_the_summary() {
        let findings = parse_audit_json(UV_ALIAS_TWINS, "/p/uv.lock", Manager::Uv).unwrap();
        assert_eq!(
            findings[0].message,
            "`Cookie` HTTP header isn't stripped on cross-origin redirects"
        );
    }

    /// Order is uv's, not ours: the twin without a summary may arrive first.
    #[test]
    fn the_summary_wins_whichever_twin_uv_lists_first() {
        let reversed = r#"{"vulnerabilities":[
          {"dependency":{"name":"urllib3","version":"1.26.5"},"id":"PYSEC-2023-192",
           "aliases":["GHSA-v845-jxx5-vc9f"]},
          {"dependency":{"name":"urllib3","version":"1.26.5"},"id":"GHSA-v845-jxx5-vc9f",
           "aliases":["PYSEC-2023-192"],"summary":"the real text"}]}"#;
        let findings = parse_audit_json(reversed, "/p/uv.lock", Manager::Uv).unwrap();
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].message, "the real text");
    }

    /// Collapsing must not cost remediation information. uv's databases can
    /// disagree about what they carry, so the twin that names the vulnerability
    /// is not necessarily the one that knows the fix.
    #[test]
    fn a_collapsed_twin_keeps_the_fix_the_other_record_knew() {
        let stdout = r#"{"vulnerabilities":[
          {"dependency":{"name":"urllib3","version":"1.26.5"},"id":"GHSA-v845-jxx5-vc9f",
           "aliases":["PYSEC-2023-192"],"summary":"the real text","fix_versions":[]},
          {"dependency":{"name":"urllib3","version":"1.26.5"},"id":"PYSEC-2023-192",
           "aliases":["GHSA-v845-jxx5-vc9f"],"fix_versions":["1.26.17"]}]}"#;
        let findings = parse_audit_json(stdout, "/p/uv.lock", Manager::Uv).unwrap();
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].message, "the real text");
        assert_eq!(findings[0].fix_version.as_deref(), Some("1.26.17"));
        assert!(findings[0].fixable);
    }

    /// The same, with uv listing the records the other way round.
    #[test]
    fn the_summary_and_the_fix_survive_whichever_twin_arrives_first() {
        let stdout = r#"{"vulnerabilities":[
          {"dependency":{"name":"urllib3","version":"1.26.5"},"id":"PYSEC-2023-192",
           "aliases":["GHSA-v845-jxx5-vc9f"],"fix_versions":["1.26.17"]},
          {"dependency":{"name":"urllib3","version":"1.26.5"},"id":"GHSA-v845-jxx5-vc9f",
           "aliases":["PYSEC-2023-192"],"summary":"the real text","fix_versions":[]}]}"#;
        let findings = parse_audit_json(stdout, "/p/uv.lock", Manager::Uv).unwrap();
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].message, "the real text");
        assert_eq!(findings[0].fix_version.as_deref(), Some("1.26.17"));
        assert!(findings[0].fixable);
    }

    #[test]
    fn a_uv_pysec_id_with_no_ghsa_alias_keeps_its_own_id() {
        let stdout = r#"{"vulnerabilities":[
          {"dependency":{"name":"foo","version":"1.0"},"id":"PYSEC-2023-112",
           "aliases":["CVE-2023-1"],"summary":"s"}]}"#;
        let findings = parse_audit_json(stdout, "/p/uv.lock", Manager::Uv).unwrap();
        assert_eq!(findings[0].code, "PYSEC-2023-112");
    }

    #[test]
    fn the_same_uv_advisory_against_two_packages_stays_two_findings() {
        let stdout = r#"{"vulnerabilities":[
          {"dependency":{"name":"foo","version":"1.0"},"id":"GHSA-a-b-c","summary":"s"},
          {"dependency":{"name":"bar","version":"1.0"},"id":"GHSA-a-b-c","summary":"s"}]}"#;
        let findings = parse_audit_json(stdout, "/p/uv.lock", Manager::Uv).unwrap();
        assert_eq!(findings.len(), 2);
    }

    /// Only uv reports a vulnerability twice. Collapsing rows for any other
    /// manager would hide a genuine second finding.
    #[test]
    fn other_managers_keep_every_row_even_when_a_code_repeats() {
        let stdout = r#"{"vulnerabilities":{"list":[
          {"advisory":{"id":"RUSTSEC-2024-0001","title":"bad"},"package":{"name":"foo","version":"0.1.0"}},
          {"advisory":{"id":"RUSTSEC-2024-0001","title":"bad"},"package":{"name":"foo","version":"0.1.0"}}]}}"#;
        let findings = parse_audit_json(stdout, "/p/Cargo.lock", Manager::Cargo).unwrap();
        assert_eq!(findings.len(), 2);
    }

    #[test]
    fn a_uv_summary_is_the_message() {
        let findings = parse_audit_json(UV_AUDIT, "/p/uv.lock", Manager::Uv).unwrap();
        assert_eq!(
            findings[0].message,
            "Jinja2 vulnerable to sandbox breakout through attr filter"
        );
    }

    #[test]
    fn uv_reports_no_severity_so_findings_land_on_info() {
        let findings = parse_audit_json(UV_AUDIT, "/p/uv.lock", Manager::Uv).unwrap();
        assert_eq!(findings[0].severity, Severity::Info);
    }

    #[test]
    fn the_uv_summary_block_is_not_mistaken_for_an_advisory() {
        let findings = parse_audit_json(UV_AUDIT, "/p/uv.lock", Manager::Uv).unwrap();
        assert!(findings
            .iter()
            .all(|f| f.package.as_deref() == Some("jinja2")));
    }

    #[test]
    fn a_clean_uv_report_is_zero_findings() {
        let stdout = r#"{"schema":{"version":"preview"},"summary":{"audited_packages":2,"vulnerabilities":0,"adverse_statuses":0},"vulnerabilities":[]}"#;
        let findings = parse_audit_json(stdout, "/p/uv.lock", Manager::Uv).unwrap();
        assert!(findings.is_empty(), "{findings:?}");
    }

    #[test]
    fn parses_composer_advisories() {
        let stdout = r#"{"advisories":{"acme/lib":[{
            "advisoryId":"PKSA-1111-2222-3333","packageName":"acme/lib",
            "affectedVersions":"<1.2.0","title":"Remote code execution",
            "cve":"CVE-2024-0001","severity":"high",
            "link":"https://example.test/a"}]}}"#;
        let findings = parse_audit_json(stdout, "/p/composer.lock", Manager::Composer).unwrap();
        assert_eq!(findings.len(), 1);
        // composer's own advisory id wins over the CVE alias.
        assert_eq!(findings[0].code, "PKSA-1111-2222-3333");
        assert_eq!(findings[0].package.as_deref(), Some("acme/lib"));
        assert_eq!(findings[0].severity, Severity::High);
        assert_eq!(findings[0].message, "Remote code execution");
    }

    #[test]
    fn reports_abandoned_packages() {
        let stdout = r#"{"abandoned":{"left-pad":true}}"#;
        let findings = parse_audit_json(stdout, "/p/composer.lock", Manager::Composer).unwrap();
        assert_eq!(findings[0].code, "advisory.abandoned");
        assert_eq!(findings[0].kind, FindingKind::Deprecated);
        assert_eq!(findings[0].package.as_deref(), Some("left-pad"));
    }

    /// Shape taken from `cargo-audit audit --json`.
    #[test]
    fn cargo_warnings_are_reported_below_the_standard_gate() {
        let report = serde_json::json!({
            "vulnerabilities": {"list": []},
            "warnings": {
                "unmaintained": [{"kind": "unmaintained",
                    "package": {"name": "unsafe-libyaml", "version": "0.2.11"},
                    "advisory": {"id": "RUSTSEC-2024-0449", "title": "unsafe-libyaml is unmaintained"}}],
                "unsound": [{"kind": "unsound",
                    "package": {"name": "shaky", "version": "1.0.0"},
                    "advisory": {"id": "RUSTSEC-2024-0001", "title": "unsound API"}}],
                "yanked": [{"kind": "yanked",
                    "package": {"name": "gone", "version": "2.0.0"}, "advisory": null}]
            }
        });
        let findings = parse_value(report.clone(), "Cargo.lock", Manager::Cargo).unwrap();
        let mut got: Vec<(&str, Severity, &str, Option<&str>)> = findings
            .iter()
            .map(|f| {
                (
                    f.code.as_str(),
                    f.severity,
                    f.message.as_str(),
                    f.current_version.as_deref(),
                )
            })
            .collect();
        got.sort_unstable();
        assert_eq!(
            got,
            vec![
                (
                    "RUSTSEC-2024-0001",
                    Severity::Moderate,
                    "unsound API",
                    Some("1.0.0")
                ),
                (
                    "RUSTSEC-2024-0449",
                    Severity::Info,
                    "unsafe-libyaml is unmaintained",
                    Some("0.2.11")
                ),
                (
                    "advisory.yanked",
                    Severity::Moderate,
                    "gone is yanked",
                    Some("2.0.0")
                ),
            ]
        );
        // `Deprecated` fails every gate, so these must not use it.
        assert!(findings.iter().all(|f| f.kind == FindingKind::Advisory));
        // Another manager's `warnings` key means something else.
        assert_eq!(
            parse_value(report, "composer.lock", Manager::Composer).unwrap(),
            Vec::<Finding>::new()
        );
    }

    /// Shape taken from `bundle-audit check --format json`.
    #[test]
    fn an_insecure_gem_source_is_a_finding_of_its_own() {
        let report = serde_json::json!({
            "version": "0.9.2",
            "results": [
                {"type": "insecure_source", "source": "http://user:pw@rubygems.org/"},
                {"type": "unpatched_gem",
                 "gem": {"name": "rack", "version": "1.0.0"},
                 "advisory": {"id": "CVE-1", "title": "t", "criticality": "high"}}
            ]
        });
        let findings = parse_value(report, "Gemfile.lock", Manager::Bundler).unwrap();
        let mut codes: Vec<&str> = findings.iter().map(|f| f.code.as_str()).collect();
        codes.sort_unstable();
        assert_eq!(codes, ["CVE-1", "registry.unpinned"]);
        let source = findings
            .iter()
            .find(|f| f.code == "registry.unpinned")
            .unwrap();
        assert_eq!(source.severity, Severity::High);
        assert!(!source.message.contains("pw"), "{}", source.message);
    }
}
