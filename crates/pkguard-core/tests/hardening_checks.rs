//! Settings checks driven through the public API: a config goes in, and the
//! findings and the file `--fix` would leave behind come out.

use pkguard_core::clock::FixedClock;
use pkguard_core::config::{parse_config, resolve_settings};
use pkguard_core::discover::{discover_projects, Project};
use pkguard_core::findings::{Finding, Severity};
use pkguard_core::format;
use pkguard_core::settings::{audit_manager_settings, ProjectFacts};
use std::fs;
use std::path::Path;

/// Write `files` into a fresh repo and audit every manager found in it.
fn audit(preset: &str, files: &[(&str, &str)]) -> Vec<Finding> {
    let tmp = tempfile::tempdir().unwrap();
    for (name, body) in files {
        write(tmp.path(), name, body);
    }
    audit_dir(tmp.path(), preset)
}

fn write(root: &Path, name: &str, body: &str) {
    let path = root.join(name);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, body).unwrap();
}

fn audit_dir(root: &Path, preset: &str) -> Vec<Finding> {
    let config = parse_config(&format!("preset = \"{preset}\"")).unwrap();
    let mut projects: Vec<Project> = Vec::new();
    discover_projects(root, &mut |project| projects.push(project));
    assert_eq!(projects.len(), 1, "expected one project");
    projects[0]
        .managers
        .iter()
        .flat_map(|manager| {
            audit_manager_settings(
                &projects[0].root,
                manager,
                &resolve_settings(&config, manager.manager.name()),
                &ProjectFacts::default(),
                &FixedClock::at_day(20_000),
            )
        })
        .collect()
}

fn severity(findings: &[Finding], code: &str) -> Option<Severity> {
    findings
        .iter()
        .find(|finding| finding.code == code)
        .map(|finding| finding.severity)
}

/// Audit, apply the fix for `code`, and return the new file plus what a second
/// audit still says about `code`.
fn fix(files: &[(&str, &str)], code: &str) -> (String, Option<Severity>) {
    let tmp = tempfile::tempdir().unwrap();
    for (name, body) in files {
        write(tmp.path(), name, body);
    }
    let findings = audit_dir(tmp.path(), "standard");
    let fix = findings
        .iter()
        .find(|finding| finding.code == code)
        .unwrap_or_else(|| panic!("{code} not raised"))
        .fix
        .clone()
        .unwrap_or_else(|| panic!("{code} not fixable"));
    let raw = fs::read_to_string(&fix.file).unwrap_or_default();
    let body = format::edit(fix.format, &raw, &fix.edits).unwrap();
    fs::create_dir_all(fix.file.parent().unwrap()).unwrap();
    fs::write(&fix.file, &body).unwrap();
    (body, severity(&audit_dir(tmp.path(), "standard"), code))
}

const NPM_LOCK: (&str, &str) = ("package-lock.json", "{}");
const PNPM_LOCK: (&str, &str) = ("pnpm-lock.yaml", "lockfileVersion: '9.0'\n");
const YARN_LOCK: (&str, &str) = ("yarn.lock", "__metadata:\n  version: 8\n");

fn npm(npmrc: &str) -> [(&'static str, String); 3] {
    [
        ("package.json", "{}".into()),
        ("package-lock.json", "{}".into()),
        (".npmrc", npmrc.into()),
    ]
}

fn borrowed<'a>(files: &'a [(&'a str, String)]) -> Vec<(&'a str, &'a str)> {
    files.iter().map(|(n, b)| (*n, b.as_str())).collect()
}

fn yarn(version: &str, yarnrc: &str) -> Vec<(&'static str, String)> {
    vec![
        (
            "package.json",
            format!(r#"{{"packageManager":"yarn@{version}"}}"#),
        ),
        (YARN_LOCK.0, YARN_LOCK.1.into()),
        (".yarnrc.yml", yarnrc.into()),
    ]
}

fn composer(manifest: &str) -> Vec<(&'static str, String)> {
    vec![
        ("composer.json", manifest.into()),
        ("composer.lock", "{}".into()),
    ]
}

fn uv(config: &str) -> Vec<(&'static str, String)> {
    vec![
        (
            "pyproject.toml",
            format!("[project]\nname = \"x\"\n\n{config}"),
        ),
        ("uv.lock", "version = 1\n".into()),
    ]
}

// ---- TLS

#[test]
fn disabled_tls_is_high_under_every_preset() {
    let cases: Vec<Vec<(&str, String)>> = vec![
        npm("strict-ssl=false\n").to_vec(),
        vec![
            ("package.json", "{}".into()),
            (PNPM_LOCK.0, PNPM_LOCK.1.into()),
            ("pnpm-workspace.yaml", "strictSsl: false\n".into()),
        ],
        yarn("4.19.0", "enableStrictSsl: false\n"),
        yarn("4.19.0", "enforceUnsafeHttp: true\n"),
        yarn("4.19.0", "unsafeHttpWhitelist:\n  - \"*\"\n"),
        uv("[tool.uv]\nallow-insecure-host = [\"pypi.corp\"]\n"),
    ];
    for files in &cases {
        for preset in ["relaxed", "standard", "strict"] {
            assert_eq!(
                severity(&audit(preset, &borrowed(files)), "integrity.strict-ssl"),
                Some(Severity::High),
                "{preset}: {files:?}"
            );
        }
    }
}

#[test]
fn tls_left_on_or_relaxed_for_this_machine_only_is_not_a_finding() {
    for files in [
        npm("strict-ssl=true\n").to_vec(),
        npm("").to_vec(),
        yarn("4.19.0", "unsafeHttpWhitelist:\n  - \"nexus.corp\"\n"),
        uv("[tool.uv]\nallow-insecure-host = [\"localhost:8080\", \"127.0.0.1\", \"https://[::1]:9\", \"::1\"]\n"),
    ] {
        assert_eq!(
            severity(&audit("strict", &borrowed(&files)), "integrity.strict-ssl"),
            None,
            "{files:?}"
        );
    }
}

#[test]
fn a_host_that_only_looks_like_loopback_is_flagged() {
    for host in [
        "localhost.evil.example",
        "127.0.0.1.evil.example",
        "10.0.0.1",
    ] {
        let files = uv(&format!("[tool.uv]\nallow-insecure-host = [\"{host}\"]\n"));
        assert_eq!(
            severity(
                &audit("standard", &borrowed(&files)),
                "integrity.strict-ssl"
            ),
            Some(Severity::High),
            "{host}"
        );
    }
}

#[test]
fn tls_fixes_clear_the_finding() {
    for files in [
        npm("strict-ssl=false\n").to_vec(),
        yarn("4.19.0", "enforceUnsafeHttp: true\nnodeLinker: pnpm\n"),
        uv("[tool.uv]\nallow-insecure-host = [\"pypi.corp\"]\n"),
    ] {
        let (body, after) = fix(&borrowed(&files), "integrity.strict-ssl");
        assert_eq!(after, None, "{body}");
    }
}

// ---- npm

#[test]
fn an_npm_exclude_list_may_name_packages_but_not_all_of_them() {
    let excludes = |list: &str| {
        let files = npm(&format!("min-release-age=1\n{list}"));
        severity(&audit("standard", &borrowed(&files)), "min-age.exclude-all")
    };
    assert_eq!(excludes("min-release-age-exclude[]=@corp/*\n"), None);
    // The star has to be found wherever it sits in the list.
    assert_eq!(
        excludes("min-release-age-exclude[]=*\nmin-release-age-exclude[]=@corp/*\n"),
        Some(Severity::High)
    );
    assert_eq!(
        excludes("min-release-age-exclude=*\n"),
        Some(Severity::High)
    );
    assert_eq!(excludes("# min-release-age-exclude=*\n"), None);
}

#[test]
fn npm_before_12_is_told_to_close_git_and_url_sources() {
    let files = |version: &str, npmrc: &'static str| {
        vec![
            (
                "package.json",
                format!(r#"{{"packageManager":"npm@{version}"}}"#),
            ),
            (NPM_LOCK.0, NPM_LOCK.1.to_string()),
            (".npmrc", npmrc.to_string()),
        ]
    };
    let found = |version, npmrc| {
        severity(
            &audit("standard", &borrowed(&files(version, npmrc))),
            "source.non-registry",
        )
    };
    assert_eq!(found("11.19.0", ""), Some(Severity::Moderate));
    assert_eq!(
        found("11.19.0", "allow-git=root\n"),
        Some(Severity::Moderate)
    );
    assert_eq!(
        found("11.19.0", "allow-git=root\nallow-remote=none\n"),
        None
    );
    assert_eq!(found("12.0.0", ""), None);
    assert_eq!(found("12.0.0", "allow-git=all\n"), Some(Severity::High));

    // `root` keeps the project's own git dependencies installable.
    let (body, after) = fix(
        &borrowed(&files("11.19.0", "allow-remote=none\n")),
        "source.non-registry",
    );
    assert_eq!(body, "allow-remote=none\nallow-git=root\n");
    assert_eq!(after, None);
}

// ---- pnpm

fn pnpm(workspace: &str) -> Vec<(&'static str, String)> {
    vec![
        (
            "package.json",
            r#"{"packageManager":"pnpm@12.30.1"}"#.into(),
        ),
        (PNPM_LOCK.0, PNPM_LOCK.1.into()),
        ("pnpm-workspace.yaml", workspace.into()),
    ]
}

#[test]
fn an_unset_trust_window_is_the_strictest_and_passes() {
    let found = |yaml: &str| {
        severity(
            &audit("strict", &borrowed(&pnpm(yaml))),
            "provenance.ignore-after",
        )
    };
    assert_eq!(found("trustPolicy: no-downgrade\n"), None);
    assert_eq!(found("trustPolicyIgnoreAfter: 129600\n"), None);
    assert_eq!(found("trustPolicyIgnoreAfter: 60\n"), Some(Severity::High));
}

#[test]
fn a_trust_exclusion_may_not_cover_everything() {
    let found = |yaml: &str| {
        severity(
            &audit("standard", &borrowed(&pnpm(yaml))),
            "provenance.exclude-all",
        )
    };
    assert_eq!(found("trustPolicyExclude:\n  - chokidar@4.0.3\n"), None);
    assert_eq!(
        found("trustPolicyExclude:\n  - \"*\"\n"),
        Some(Severity::High)
    );
}

#[test]
fn a_trusted_pnpm_lockfile_is_flagged_and_fixed() {
    let (body, after) = fix(
        &borrowed(&pnpm("trustLockfile: true\n")),
        "lockfile.trust-bypass",
    );
    assert_eq!(body, "trustLockfile: false\n");
    assert_eq!(after, None);
}

// ---- yarn

/// Read out of the published yarn bundles: the setting arrived in 4.10 set to
/// 0, and only 4.15 turned it on, at one day.
#[test]
fn yarn_gets_credit_for_an_age_default_only_from_4_15() {
    let found = |version: &str| {
        severity(
            &audit("standard", &borrowed(&yarn(version, ""))),
            "min-age.disabled",
        )
    };
    for version in ["4.9.4", "4.12.0", "4.14.1"] {
        assert_eq!(found(version), Some(Severity::High), "{version}");
    }
    assert_eq!(found("4.15.0"), None);
    assert_eq!(found("4.19.0"), None);
}

#[test]
fn a_policy_longer_than_yarns_one_day_default_needs_the_setting() {
    let tmp = tempfile::tempdir().unwrap();
    for (name, body) in yarn("4.19.0", "") {
        write(tmp.path(), name, &body);
    }
    // Strict asks for 14 days.
    assert_eq!(
        severity(&audit_dir(tmp.path(), "strict"), "min-age.disabled"),
        Some(Severity::High)
    );
}

/// yarn exits with "Unrecognized or legacy configuration settings" on any of
/// these keys, so the fix must not write one.
#[test]
fn the_yarn_audit_fix_removes_keys_yarn_does_not_know() {
    let files = yarn(
        "4.19.0",
        "audit: false\nenableNpmAudit: true\nnodeLinker: pnpm\nnpmAudit: false\n",
    );
    let (body, after) = fix(&borrowed(&files), "audit.disabled");
    assert_eq!(body, "nodeLinker: pnpm\n");
    assert_eq!(after, None);
}

// ---- bun

#[test]
fn bun_reads_its_allowlist_from_package_json() {
    let found = |manifest: &str, bunfig: &str| {
        severity(
            &audit(
                "standard",
                &[
                    ("package.json", manifest),
                    ("bun.lock", ""),
                    ("bunfig.toml", bunfig),
                ],
            ),
            "scripts.unrestricted",
        )
    };
    assert_eq!(found(r#"{"trustedDependencies":["esbuild"]}"#, ""), None);
    assert_eq!(found(r#"{"trustedDependencies":[]}"#, ""), None);
    // Bun ignores the key in bunfig.toml, so it leaves the default in place.
    assert_eq!(
        found("{}", "trustedDependencies = [\"esbuild\"]\n"),
        Some(Severity::Info)
    );
    assert_eq!(found("{}", "[install]\nignoreScripts = true\n"), None);
    // An allowlist does not excuse installing on the fly.
    assert_eq!(
        found(
            r#"{"trustedDependencies":[]}"#,
            "[install]\nauto = \"force\"\n"
        ),
        Some(Severity::High)
    );
}

#[test]
fn the_bun_auto_install_fix_clears_the_finding() {
    let (body, after) = fix(
        &[
            ("package.json", r#"{"trustedDependencies":[]}"#),
            ("bun.lock", ""),
            ("bunfig.toml", "[install]\nauto = \"force\"\n"),
        ],
        "scripts.unrestricted",
    );
    assert!(body.contains("auto = \"disable\""), "{body}");
    assert_eq!(after, None);
}

// ---- uv

#[test]
fn an_unsafe_uv_index_strategy_is_high_under_every_preset() {
    for strategy in ["unsafe-best-match", "unsafe-first-match"] {
        let files = uv(&format!("[tool.uv]\nindex-strategy = \"{strategy}\"\n"));
        for preset in ["relaxed", "standard", "strict"] {
            assert_eq!(
                severity(&audit(preset, &borrowed(&files)), "registry.unpinned"),
                Some(Severity::High),
                "{preset} {strategy}"
            );
        }
        let (body, after) = fix(&borrowed(&files), "registry.unpinned");
        assert!(body.contains("index-strategy = \"first-index\""), "{body}");
        assert_eq!(after, None);
    }
}

#[test]
fn uvs_safe_default_strategy_is_only_worth_pinning_with_a_second_index() {
    let found = |preset: &str, config: &str| {
        severity(&audit(preset, &borrowed(&uv(config))), "registry.unpinned")
    };
    let extra = "[tool.uv]\nextra-index-url = [\"https://pypi.corp/simple\"]\n";
    assert_eq!(found("strict", "[tool.uv]\n"), None);
    assert_eq!(found("standard", extra), None);
    assert_eq!(found("strict", extra), Some(Severity::Moderate));
}

// ---- composer

#[test]
fn composer_cooldown_has_to_be_long_enough_and_blocking() {
    let found = |cooldown: &str| {
        let files = composer(&format!(
            r#"{{"config":{{"policy":{{"cooldown":{cooldown}}}}}}}"#
        ));
        severity(&audit("standard", &borrowed(&files)), "min-age.disabled")
    };
    for good in [
        r#"{"period":"1 day"}"#,
        r#"{"period":"24 hours"}"#,
        r#"{"period":"1 week","block":true}"#,
        r#"{"period":86400}"#,
    ] {
        assert_eq!(found(good), None, "{good}");
    }
    for bad in [
        r#"{"period":"23 hours"}"#,
        r#"{"period":86399}"#,
        r#"{"period":null}"#,
        r#"{"period":"tomorrow"}"#,
        r#"{"period":"1 month"}"#,
        r#"{"period":"7 days","block":false}"#,
        "false",
        "{}",
    ] {
        assert_eq!(found(bad), Some(Severity::High), "{bad}");
    }
}

#[test]
fn the_composer_cooldown_fix_keeps_a_longer_period() {
    let files = composer(r#"{"config":{"policy":{"cooldown":{"period":"7 days","block":false}}}}"#);
    let (body, after) = fix(&borrowed(&files), "min-age.disabled");
    assert!(body.contains("\"7 days\""), "{body}");
    assert_eq!(after, None);

    let (body, after) = fix(&borrowed(&composer("{}")), "min-age.disabled");
    assert!(body.contains("\"period\": \"1 day\""), "{body}");
    assert_eq!(after, None);
}

#[test]
fn a_composer_cooldown_that_ignores_everything_is_no_cooldown() {
    for ignore in [r#"["*"]"#, r#"{"*":"because"}"#] {
        let files = composer(&format!(
            r#"{{"config":{{"policy":{{"cooldown":{{"period":"7 days","ignore":{ignore}}}}}}}}}"#
        ));
        assert_eq!(
            severity(&audit("standard", &borrowed(&files)), "min-age.exclude-all"),
            Some(Severity::High)
        );
    }
}

#[test]
fn switching_off_composer_blocking_is_flagged_and_fixed() {
    for (policy, code) in [
        ("advisories", "audit.blocking-disabled"),
        ("malware", "audit.malware-disabled"),
    ] {
        let files = composer(&format!(
            r#"{{"config":{{"policy":{{"{policy}":{{"block":false}}}}}}}}"#
        ));
        let (body, after) = fix(&borrowed(&files), code);
        assert_eq!(after, None, "{body}");
    }
}

// ---- audit exceptions

#[test]
fn audit_exceptions_are_listed_and_a_star_switches_the_audit_off() {
    type Case = fn(&str) -> Vec<(&'static str, String)>;
    let cases: [Case; 7] = [
        |id| {
            yarn(
                "4.19.0",
                &format!("npmAuditIgnoreAdvisories:\n  - \"{id}\"\n"),
            )
        },
        |id| {
            yarn(
                "4.19.0",
                &format!("npmAuditExcludePackages:\n  - \"{id}\"\n"),
            )
        },
        |id| {
            pnpm(&format!(
                "audit:\n  level: high\n  ignore:\n    - \"{id}\"\n"
            ))
        },
        |id| pnpm(&format!("auditConfig:\n  ignoreGhsas:\n    - \"{id}\"\n")),
        |id| {
            let mut files = pnpm("");
            files[0].1 = format!(
                r#"{{"packageManager":"pnpm@10.0.0","pnpm":{{"auditConfig":{{"ignoreCves":["{id}"]}}}}}}"#
            );
            files
        },
        |id| uv(&format!("[tool.uv.audit]\nignore = [\"{id}\"]\n")),
        |id| {
            composer(&format!(
                r#"{{"config":{{"policy":{{"advisories":{{"ignore-id":["{id}"]}}}}}}}}"#
            ))
        },
    ];
    for case in cases {
        let listed = audit("standard", &borrowed(&case("GHSA-1")));
        let finding = listed
            .iter()
            .find(|f| f.code == "audit.exceptions")
            .unwrap_or_else(|| panic!("{:?}", case("GHSA-1")));
        assert_eq!(finding.severity, Severity::Info);
        assert!(finding.message.contains("GHSA-1"));

        let blanket = audit("standard", &borrowed(&case("*")));
        assert_eq!(
            severity(&blanket, "audit.disabled"),
            Some(Severity::High),
            "{:?}",
            case("*")
        );
    }
}

// ---- bundler

#[test]
fn a_gemfile_cooldown_counts_unless_bundler_config_overrides_it() {
    let found = |gemfile: &str, config: &str| {
        severity(
            &audit(
                "standard",
                &[
                    ("Gemfile", gemfile),
                    ("Gemfile.lock", ""),
                    (".bundle/config", config),
                ],
            ),
            "min-age.disabled",
        )
    };
    let gated = "source 'https://rubygems.org', cooldown: 7\n";
    assert_eq!(found(gated, "---\n"), None);
    assert_eq!(
        found(gated, "---\nBUNDLE_COOLDOWN: \"0\"\n"),
        Some(Severity::High)
    );
    assert_eq!(
        found("source 'https://rubygems.org'\n", "---\n"),
        Some(Severity::High)
    );
}

// ---- swift

#[test]
fn a_committed_swift_command_that_only_warns_is_flagged_where_it_is() {
    let found = |file: &str, line: &str| {
        audit(
            "standard",
            &[
                ("Package.swift", "let package = Package(name: \"x\")\n"),
                (file, line),
            ],
        )
        .into_iter()
        .find(|f| f.code == "integrity.fingerprint-relaxed")
        .map(|f| f.path)
    };
    for (file, line) in [
        (
            ".github/workflows/ci.yml",
            "run: swift build --resolver-fingerprint-checking warn\n",
        ),
        (
            "Makefile",
            "\tswift build --resolver-signing-entity-checking=warn\n",
        ),
        (
            "ci_scripts/ci_post_clone.sh",
            "swift package resolve --resolver-fingerprint-checking \"warn\"\n",
        ),
    ] {
        let path = found(file, line).unwrap_or_else(|| panic!("{file}"));
        assert!(path.ends_with(file), "{path}");
    }
    assert_eq!(
        found(
            "Makefile",
            "\tswift build --resolver-fingerprint-checking strict\n"
        ),
        None
    );
    assert_eq!(
        found("Makefile", "# --resolver-fingerprint-checking warn\n"),
        None
    );
}

// ---- cocoapods

#[test]
fn only_pods_resolved_from_trunk_are_told_it_is_frozen() {
    let found = |podfile: &str| {
        severity(
            &audit(
                "strict",
                &[("Podfile", podfile), ("Podfile.lock", "PODS: []\n")],
            ),
            "registry.deprecated",
        )
    };
    assert_eq!(found("pod 'Alamofire'\n"), Some(Severity::Info));
    assert_eq!(
        found("source 'https://github.com/CocoaPods/Specs.git'\npod 'Alamofire'\n"),
        Some(Severity::Info)
    );
    assert_eq!(
        found("source 'https://specs.corp/pods.git'\npod 'Alamofire'\n"),
        None
    );
    assert_eq!(
        found("pod 'Kit', :git => 'https://git.corp/kit.git', :tag => '1.0'\n"),
        None
    );
}
