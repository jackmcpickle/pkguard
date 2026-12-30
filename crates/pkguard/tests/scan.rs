use assert_cmd::Command;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

const NPM_HIGH: &str = r#"{"auditReportVersion":2,"vulnerabilities":{"left-pad":{"name":"left-pad","severity":"high","fixAvailable":{"name":"left-pad","version":"1.3.0"},"via":[{"github_advisory_id":"GHSA-v7","severity":"high","title":"left-pad advisory","version":"1.0.0"}]}}}"#;

fn npm_repo(root: &Path, name: &str) {
    let dir = root.join(name);
    fs::create_dir_all(dir.join(".git")).unwrap();
    fs::write(dir.join("package.json"), "{}").unwrap();
    fs::write(dir.join("package-lock.json"), format!("lock-{name}")).unwrap();
}

/// The suggestion is only worth making when `--fix` would act on it.
#[test]
fn a_repair_fix_would_refuse_is_not_promised() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("app");
    fs::create_dir_all(dir.join(".git")).unwrap();
    fs::write(dir.join("package.json"), "{}").unwrap();
    fs::write(dir.join("pnpm-lock.yaml"), "x").unwrap();
    let run = |args: &[&str]| {
        let output = scan_cmd(tmp.path(), tmp.path())
            .arg("--no-audit")
            .args(args)
            .output()
            .unwrap();
        String::from_utf8_lossy(&output.stdout).into_owned()
    };
    assert!(run(&[]).contains("Next: --fix"));
    // A file `--fix` cannot parse.
    fs::write(dir.join("pnpm-workspace.yaml"), "a: [\n").unwrap();
    let text = run(&[]);
    assert!(!text.contains("Next:"), "{text}");
    // A project `--fix` leaves alone because its config is unusable.
    fs::write(dir.join("pnpm-workspace.yaml"), "").unwrap();
    fs::write(dir.join(".pkguard.toml"), "nope = 1\n").unwrap();
    for args in [&[][..], &["--fix", "--force"][..]] {
        let text = run(args);
        assert!(text.contains("config.invalid"), "{text}");
        assert!(!text.contains("Next:"), "{text}");
    }
}

/// A registry one manager uses is offered to the others, and scans end up in CI
/// logs. The file still gets the working URL.
#[test]
fn a_password_in_a_registry_url_is_written_but_never_shown() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("app");
    fs::create_dir_all(dir.join(".git")).unwrap();
    fs::write(dir.join("package.json"), "{}").unwrap();
    fs::write(dir.join("package-lock.json"), "{}").unwrap();
    fs::write(dir.join("pnpm-lock.yaml"), "x").unwrap();
    fs::write(
        dir.join(".npmrc"),
        "registry=https://user:s3cret@npm.corp/\n",
    )
    .unwrap();
    let run = |args: &[&str]| {
        let output = scan_cmd(tmp.path(), tmp.path())
            .arg("--no-audit")
            .args(args)
            .output()
            .unwrap();
        String::from_utf8_lossy(&output.stdout).into_owned()
    };
    for args in [
        &[][..],
        &["--format", "json"],
        &["--fix", "--dry-run"],
        &["--fix", "--force", "--format", "json"],
    ] {
        let shown = run(args);
        assert!(shown.contains("https://npm.corp/"), "{args:?}: {shown}");
        assert!(!shown.contains("s3cret"), "{args:?}: {shown}");
    }
    let written = fs::read_to_string(dir.join("pnpm-workspace.yaml")).unwrap();
    assert!(written.contains("user:s3cret@npm.corp"), "{written}");
}

/// `human` was the name of the old text format. Scripts that pass it get the
/// table rather than an error.
#[test]
fn human_is_still_accepted_as_a_name_for_the_table() {
    let tmp = tempfile::tempdir().unwrap();
    npm_repo(tmp.path(), "app");
    let bin = fake_npm(tmp.path(), NPM_HIGH);
    let run = |args: &[&str]| {
        let assert = scan_cmd(tmp.path(), &bin).args(args).assert().code(1);
        String::from_utf8_lossy(&assert.get_output().stdout).into_owned()
    };
    let default = run(&[]);
    assert!(default.contains("┌"), "{default}");
    assert_eq!(default, run(&["--format", "table"]));
    assert_eq!(default, run(&["--format", "human"]));
}

/// Installs a fake `npm` that prints the given audit JSON, returns the PATH dir.
fn fake_npm(root: &Path, audit_json: &str) -> std::path::PathBuf {
    let bin = root.join("fakebin");
    fs::create_dir_all(&bin).unwrap();
    let script = bin.join("npm");
    fs::write(
        &script,
        format!("#!/bin/sh\ncat <<'EOF'\n{audit_json}\nEOF\n"),
    )
    .unwrap();
    fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
    bin
}

fn scan_cmd(root: &Path, path_dir: &Path) -> Command {
    let mut cmd = Command::cargo_bin("pkguard").unwrap();
    // fakebin first so our npm wins; /usr/bin:/bin so the script's `cat` works
    cmd.arg("scan")
        .arg(root)
        .env("PATH", format!("{}:/usr/bin:/bin", path_dir.display()))
        .env("PKGUARD_CACHE_DIR", root.join(".cache"))
        .env("NO_COLOR", "1");
    cmd
}

#[test]
fn scan_reports_findings_and_exits_one_on_policy_failure() {
    let tmp = tempfile::tempdir().unwrap();
    npm_repo(tmp.path(), "app");
    let bin = fake_npm(tmp.path(), NPM_HIGH);

    let assert = scan_cmd(tmp.path(), &bin).assert().code(1);
    let output = String::from_utf8_lossy(&assert.get_output().stdout).into_owned();
    assert!(output.contains("GHSA-v7"), "stdout was: {output}");
    assert!(output.contains("left-pad"), "stdout was: {output}");
    assert!(output.contains("high"), "stdout was: {output}");
}

#[test]
fn scan_clean_repo_exits_zero() {
    let tmp = tempfile::tempdir().unwrap();
    npm_repo(tmp.path(), "app");
    // settings-compliant so no settings findings trip the gate
    let dir = tmp.path().join("app");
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
    let bin = fake_npm(
        tmp.path(),
        r#"{"auditReportVersion":2,"vulnerabilities":{}}"#,
    );
    scan_cmd(tmp.path(), &bin).assert().code(0);
}

#[test]
fn scan_empty_dir_exits_two() {
    let tmp = tempfile::tempdir().unwrap();
    let bin = fake_npm(tmp.path(), "{}");
    scan_cmd(tmp.path(), &bin).assert().code(2);
}

#[test]
fn scan_json_format_emits_machine_output() {
    let tmp = tempfile::tempdir().unwrap();
    npm_repo(tmp.path(), "app");
    let bin = fake_npm(tmp.path(), NPM_HIGH);

    let assert = scan_cmd(tmp.path(), &bin)
        .arg("--format")
        .arg("json")
        .assert()
        .code(1);
    let stdout = String::from_utf8_lossy(&assert.get_output().stdout).into_owned();
    let parsed: serde_json::Value = serde_json::from_str(&stdout).expect("valid JSON");
    assert_eq!(parsed["schemaVersion"], 2);
    assert_eq!(parsed["exitCode"], 1);
    let codes: Vec<&str> = parsed["projects"][0]["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|f| f["code"].as_str())
        .collect();
    assert!(codes.contains(&"GHSA-v7"), "codes: {codes:?}");
    assert!(codes.contains(&"scripts.unrestricted"), "codes: {codes:?}");
}

fn fake_pnpm(root: &Path, audit_json: &str) -> std::path::PathBuf {
    let bin = root.join("fakebin");
    fs::create_dir_all(&bin).unwrap();
    let script = bin.join("pnpm");
    fs::write(
        &script,
        format!("#!/bin/sh\ncat <<'EOF'\n{audit_json}\nEOF\n"),
    )
    .unwrap();
    fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
    bin
}

#[test]
fn scan_site_style_pnpm_config_exits_zero() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("app");
    fs::create_dir_all(dir.join(".git")).unwrap();
    fs::write(
        dir.join("package.json"),
        r#"{"packageManager": "pnpm@11.22.0"}"#,
    )
    .unwrap();
    fs::write(dir.join("pnpm-lock.yaml"), "lock-app").unwrap();
    fs::write(
        dir.join("pnpm-workspace.yaml"),
        "\
allowBuilds:
  esbuild: false
minimumReleaseAge: 1440
minimumReleaseAgeStrict: true
minimumReleaseAgeIgnoreMissingTime: false
blockExoticSubdeps: true
strictDepBuilds: true
audit:
  level: high
trustPolicy: no-downgrade
trustPolicyIgnoreAfter: 129600
verifyDepsBeforeRun: error
registry: https://registry.npmjs.org/
",
    )
    .unwrap();
    let bin = fake_pnpm(tmp.path(), r#"{"advisories":{}}"#);
    scan_cmd(tmp.path(), &bin).assert().code(0);
}

#[test]
fn scan_reports_pnpm_settings_and_advisories() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("app");
    fs::create_dir_all(dir.join(".git")).unwrap();
    fs::write(dir.join("package.json"), "{}").unwrap();
    fs::write(dir.join("pnpm-lock.yaml"), "lock-app").unwrap();
    let bin = fake_pnpm(
        tmp.path(),
        r#"{"advisories":{"1":{"findings":[{"version":"1.0.0"}],"github_advisory_id":"GHSA-pnpm","module_name":"left-pad","severity":"high","title":"pnpm high advisory"}}}"#,
    );

    let assert = scan_cmd(tmp.path(), &bin).assert().code(1);
    let output = String::from_utf8_lossy(&assert.get_output().stdout).into_owned();
    assert!(output.contains("GHSA-pnpm"), "stdout was: {output}");
    assert!(output.contains("audit.disabled"), "stdout was: {output}");
    assert!(
        output.contains("scripts.unrestricted"),
        "stdout was: {output}"
    );
}

fn fake_yarn(root: &Path, audit_json: &str) -> std::path::PathBuf {
    let bin = root.join("fakebin");
    fs::create_dir_all(&bin).unwrap();
    let script = bin.join("yarn");
    fs::write(
        &script,
        format!("#!/bin/sh\n[ \"$1\" = --version ] && echo 4.19.0 && exit 0\ncat <<'EOF'\n{audit_json}\nEOF\n"),
    )
    .unwrap();
    fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
    bin
}

#[test]
fn scan_reports_yarn_settings_and_advisories() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("app");
    fs::create_dir_all(dir.join(".git")).unwrap();
    fs::write(dir.join("package.json"), "{}").unwrap();
    fs::write(dir.join("yarn.lock"), "lock-app").unwrap();
    fs::write(dir.join(".yarnrc.yml"), "").unwrap();
    let bin = fake_yarn(
        tmp.path(),
        r#"{"value":"left-pad","children":{"ID":"GHSA-yarn","Severity":"high","Issue":"yarn high advisory"}}"#,
    );

    let assert = scan_cmd(tmp.path(), &bin).assert().code(1);
    let output = String::from_utf8_lossy(&assert.get_output().stdout).into_owned();
    assert!(output.contains("GHSA-yarn"), "stdout was: {output}");
    assert!(
        output.contains("source.git-unrestricted"),
        "stdout was: {output}"
    );
}

#[test]
fn version_flag_prints_version() {
    let mut cmd = Command::cargo_bin("pkguard").unwrap();
    let assert = cmd.arg("--version").assert().success();
    let stdout = String::from_utf8_lossy(&assert.get_output().stdout).into_owned();
    assert!(stdout.contains(env!("CARGO_PKG_VERSION")));
}

/// Settings that `--fix` can actually close: packageManager + registry are
/// already pinned so the only findings are rewriteable `.npmrc` keys.
fn fixable_npm_repo(root: &Path) -> std::path::PathBuf {
    let dir = root.join("app");
    fs::create_dir_all(dir.join(".git")).unwrap();
    fs::write(
        dir.join("package.json"),
        r#"{"packageManager": "npm@12.0.0"}"#,
    )
    .unwrap();
    fs::write(dir.join("package-lock.json"), "lock-app").unwrap();
    fs::write(
        dir.join(".npmrc"),
        "registry=https://registry.npmjs.org/\nignore-scripts=false\n",
    )
    .unwrap();
    dir
}

const fn clean_npm() -> &'static str {
    r#"{"auditReportVersion":2,"vulnerabilities":{}}"#
}

fn stdout_of(assert: &assert_cmd::assert::Assert) -> String {
    String::from_utf8_lossy(&assert.get_output().stdout).into_owned()
}

fn stderr_of(assert: &assert_cmd::assert::Assert) -> String {
    String::from_utf8_lossy(&assert.get_output().stderr).into_owned()
}

fn git_init(dir: &Path) {
    let status = std::process::Command::new("git")
        .args(["init"])
        .current_dir(dir)
        .status()
        .expect("git init");
    assert!(status.success(), "git init failed");
}

#[test]
fn audit_alias_matches_scan_stdout() {
    let tmp = tempfile::tempdir().unwrap();
    npm_repo(tmp.path(), "app");
    let bin = fake_npm(tmp.path(), NPM_HIGH);

    let scan = stdout_of(&scan_cmd(tmp.path(), &bin).assert().code(1));
    let mut audit = Command::cargo_bin("pkguard").unwrap();
    let audit = stdout_of(
        &audit
            .arg("audit")
            .arg(tmp.path())
            .env("PATH", format!("{}:/usr/bin:/bin", bin.display()))
            .env("PKGUARD_CACHE_DIR", tmp.path().join(".cache"))
            .env("NO_COLOR", "1")
            .assert()
            .code(1),
    );
    assert_eq!(audit, scan);
}

#[test]
fn scan_and_audit_help_mention_fix() {
    for sub in ["scan", "audit"] {
        let mut cmd = Command::cargo_bin("pkguard").unwrap();
        let stdout = stdout_of(&cmd.arg(sub).arg("--help").assert().success());
        assert!(
            stdout.contains("--fix"),
            "{sub} --help missing --fix: {stdout}"
        );
    }
}

#[test]
fn scan_fix_rewrites_npmrc_and_exits_zero_when_that_was_the_only_finding() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = fixable_npm_repo(tmp.path());
    let npmrc = dir.join(".npmrc");
    let before = fs::read(&npmrc).unwrap();
    let bin = fake_npm(tmp.path(), clean_npm());

    scan_cmd(tmp.path(), &bin).arg("--fix").assert().code(0);
    let after = fs::read(&npmrc).unwrap();
    assert_ne!(before, after, "--fix must rewrite .npmrc");
    let body = String::from_utf8(after).unwrap();
    assert!(body.contains("ignore-scripts=true"), "{body}");
}

/// `scan .` from inside the tree: every project root is then relative to the
/// working directory, which is how the CLI is normally run.
fn scan_here_cmd(cwd: &Path, path_dir: &Path) -> Command {
    let mut cmd = Command::cargo_bin("pkguard").unwrap();
    cmd.arg("scan")
        .arg(".")
        .current_dir(cwd)
        .env("PATH", format!("{}:/usr/bin:/bin", path_dir.display()))
        .env("PKGUARD_CACHE_DIR", cwd.join(".cache"))
        .env("NO_COLOR", "1");
    cmd
}

#[test]
fn scan_fix_from_a_relative_root_writes_inside_the_nested_project() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = fixable_npm_repo(tmp.path());
    let bin = fake_npm(tmp.path(), clean_npm());

    scan_here_cmd(tmp.path(), &bin)
        .arg("--fix")
        .assert()
        .code(0);

    let body = fs::read_to_string(dir.join(".npmrc")).unwrap();
    assert!(body.contains("ignore-scripts=true"), "{body}");
    assert!(
        !dir.join("app").exists(),
        "--fix joined the project path onto itself"
    );
}

/// A Cargo workspace with two members, as `cargo new` lays one out: the
/// lockfile sits at the workspace root only.
fn cargo_workspace(root: &Path) {
    fs::create_dir(root.join(".git")).unwrap();
    fs::write(
        root.join("Cargo.toml"),
        "[workspace]\nmembers = [\"crates/*\"]\nresolver = \"2\"\n",
    )
    .unwrap();
    fs::write(root.join("Cargo.lock"), "version = 4\n").unwrap();
    for name in ["a", "b"] {
        let member = root.join("crates").join(name);
        fs::create_dir_all(member.join("src")).unwrap();
        fs::write(
            member.join("Cargo.toml"),
            format!("[package]\nname = \"{name}\"\nversion = \"0.1.0\"\n"),
        )
        .unwrap();
        fs::write(member.join("src/lib.rs"), "").unwrap();
    }
}

/// Every `config.toml` under `root`, relative to it, outside `.git`.
fn cargo_configs(root: &Path) -> Vec<std::path::PathBuf> {
    fn walk(dir: &Path, root: &Path, found: &mut Vec<std::path::PathBuf>) {
        for entry in fs::read_dir(dir).unwrap().flatten() {
            let path = entry.path();
            if path.is_dir() {
                if entry.file_name() != ".git" {
                    walk(&path, root, found);
                }
            } else if entry.file_name() == "config.toml" {
                found.push(path.strip_prefix(root).unwrap().to_path_buf());
            }
        }
    }
    let mut found = Vec::new();
    walk(root, root, &mut found);
    found.sort();
    found
}

#[test]
fn scan_reports_a_cargo_workspace_as_one_project_covered_by_the_root_lockfile() {
    let tmp = tempfile::tempdir().unwrap();
    cargo_workspace(tmp.path());

    let stdout = stdout_of(
        &scan_here_cmd(tmp.path(), tmp.path())
            .arg("--no-audit")
            .assert()
            .code(1),
    );
    assert!(stdout.contains("  1 project, "), "stdout was: {stdout}");
    assert!(!stdout.contains("lockfile.missing"), "stdout was: {stdout}");
}

#[test]
fn scan_from_a_relative_root_folds_a_member_that_names_its_workspace() {
    let tmp = tempfile::tempdir().unwrap();
    cargo_workspace(tmp.path());
    fs::write(
        tmp.path().join("crates/a/Cargo.toml"),
        "[package]\nname = \"a\"\nversion = \"0.1.0\"\nworkspace = \"../..\"\n",
    )
    .unwrap();

    let stdout = stdout_of(
        &scan_here_cmd(tmp.path(), tmp.path())
            .arg("--no-audit")
            .assert()
            .code(1),
    );
    assert!(stdout.contains("  1 project, "), "stdout was: {stdout}");
    assert!(!stdout.contains("lockfile.missing"), "stdout was: {stdout}");
}

#[test]
fn scan_fix_writes_one_cargo_config_at_the_workspace_root() {
    let tmp = tempfile::tempdir().unwrap();
    cargo_workspace(tmp.path());

    let stdout = stdout_of(
        &scan_here_cmd(tmp.path(), tmp.path())
            .args(["--no-audit", "--fix"])
            .assert()
            .code(0),
    );
    assert_eq!(
        cargo_configs(tmp.path()),
        vec![std::path::PathBuf::from(".cargo/config.toml")]
    );
    assert!(
        stdout.contains("Changes written (1)"),
        "stdout was: {stdout}"
    );
}

#[test]
fn scan_fix_dry_run_creates_no_cargo_config_in_a_workspace() {
    let tmp = tempfile::tempdir().unwrap();
    cargo_workspace(tmp.path());

    scan_here_cmd(tmp.path(), tmp.path())
        .args(["--no-audit", "--fix", "--dry-run"])
        .assert()
        .code(1);
    assert_eq!(cargo_configs(tmp.path()), Vec::<std::path::PathBuf>::new());
}

#[test]
fn scan_reports_a_uv_workspace_as_one_uv_project() {
    let tmp = tempfile::tempdir().unwrap();
    fs::create_dir(tmp.path().join(".git")).unwrap();
    fs::write(
        tmp.path().join("pyproject.toml"),
        "[project]\nname = \"root\"\nversion = \"0.1.0\"\n\n[tool.uv.workspace]\nmembers = [\"packages/*\"]\n",
    )
    .unwrap();
    fs::write(tmp.path().join("uv.lock"), "version = 1\n").unwrap();
    let member = tmp.path().join("packages/lib");
    fs::create_dir_all(&member).unwrap();
    fs::write(
        member.join("pyproject.toml"),
        "[project]\nname = \"lib\"\nversion = \"0.1.0\"\n",
    )
    .unwrap();

    let stdout = stdout_of(
        &scan_here_cmd(tmp.path(), tmp.path())
            .arg("--no-audit")
            .assert()
            .code(1),
    );
    assert!(stdout.contains("  1 project, "), "stdout was: {stdout}");
    assert!(!stdout.contains("python.not-uv"), "stdout was: {stdout}");
}

#[test]
fn scan_without_fix_leaves_npmrc_byte_identical() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = fixable_npm_repo(tmp.path());
    let npmrc = dir.join(".npmrc");
    let before = fs::read(&npmrc).unwrap();
    let bin = fake_npm(tmp.path(), clean_npm());

    scan_cmd(tmp.path(), &bin).assert().code(1);
    assert_eq!(fs::read(&npmrc).unwrap(), before);
}

#[test]
fn scan_fix_dry_run_prints_changes_and_writes_nothing() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = fixable_npm_repo(tmp.path());
    let npmrc = dir.join(".npmrc");
    let before = fs::read(&npmrc).unwrap();
    let bin = fake_npm(tmp.path(), clean_npm());

    let stdout = stdout_of(
        &scan_cmd(tmp.path(), &bin)
            .arg("--fix")
            .arg("--dry-run")
            .assert()
            .code(1),
    );
    assert_eq!(fs::read(&npmrc).unwrap(), before);
    assert!(
        stdout.contains("Planned changes, nothing written"),
        "stdout was: {stdout}"
    );
    assert!(!stdout.contains("Changes written"), "stdout was: {stdout}");
}

#[test]
fn scan_force_without_fix_is_a_usage_error() {
    let mut cmd = Command::cargo_bin("pkguard").unwrap();
    let assert = cmd.arg("scan").arg("--force").assert().code(2);
    let err = format!("{}{}", stdout_of(&assert), stderr_of(&assert));
    assert!(
        err.to_lowercase().contains("usage") || err.contains("--fix"),
        "stderr/stdout was: {err}"
    );
}

#[test]
fn scan_dry_run_without_fix_is_a_usage_error() {
    let mut cmd = Command::cargo_bin("pkguard").unwrap();
    let assert = cmd.arg("scan").arg("--dry-run").assert().code(2);
    let err = format!("{}{}", stdout_of(&assert), stderr_of(&assert));
    assert!(
        err.to_lowercase().contains("usage") || err.contains("--fix"),
        "stderr/stdout was: {err}"
    );
}

#[test]
fn scan_no_audit_exits_zero_and_marks_audits_skipped() {
    let tmp = tempfile::tempdir().unwrap();
    npm_repo(tmp.path(), "app");
    let dir = tmp.path().join("app");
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
    let empty = tmp.path().join("emptybin");
    fs::create_dir_all(&empty).unwrap();

    let stdout = stdout_of(
        &scan_cmd(tmp.path(), &empty)
            .arg("--no-audit")
            .assert()
            .code(0),
    );
    assert!(stdout.contains("npm: skipped"), "stdout was: {stdout}");
}

#[test]
fn scan_fix_json_includes_schema_and_applied_block() {
    let tmp = tempfile::tempdir().unwrap();
    fixable_npm_repo(tmp.path());
    let bin = fake_npm(tmp.path(), clean_npm());

    let stdout = stdout_of(
        &scan_cmd(tmp.path(), &bin)
            .arg("--fix")
            .arg("--format")
            .arg("json")
            .assert()
            .code(0),
    );
    let parsed: serde_json::Value = serde_json::from_str(&stdout).expect("valid JSON");
    assert_eq!(parsed["schemaVersion"], 2);
    assert!(
        parsed["projects"][0]["applied"].is_object(),
        "applied block missing: {parsed}"
    );
}

#[test]
fn scan_fix_on_dirty_git_writes_nothing_and_names_force() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = fixable_npm_repo(tmp.path());
    fs::remove_dir_all(dir.join(".git")).unwrap();
    git_init(&dir);
    let npmrc = dir.join(".npmrc");
    let before = fs::read(&npmrc).unwrap();
    let bin = fake_npm(tmp.path(), clean_npm());
    let path = format!(
        "{}:{}",
        bin.display(),
        std::env::var("PATH").unwrap_or_else(|_| "/usr/bin:/bin".into())
    );

    let assert = scan_cmd(tmp.path(), &bin)
        .env("PATH", path)
        .arg("--fix")
        .assert()
        .code(1);
    assert_eq!(fs::read(&npmrc).unwrap(), before);
    let out = format!("{}{}", stdout_of(&assert), stderr_of(&assert));
    assert!(out.contains("--force"), "output was: {out}");
    // Nothing was written, so nothing is claimed as fixed.
    assert!(!out.contains("Changes written"), "output was: {out}");
}

const MAVEN_POM: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<project xmlns="http://maven.apache.org/POM/4.0.0">
  <modelVersion>4.0.0</modelVersion>
  <groupId>org.example</groupId>
  <artifactId>service</artifactId>
  <version>1.0.0-SNAPSHOT</version>
  <modules><module>core</module></modules>
  <dependencies>
    <dependency><groupId>org.apache.commons</groupId><artifactId>commons-text</artifactId><version>1.9</version></dependency>
  </dependencies>
</project>
"#;

const OSV_REPORT: &str = r#"{"results":[{"source":{"path":"pom.xml","type":"lockfile"},"packages":[{"package":{"name":"org.apache.commons:commons-text","version":"1.9","ecosystem":"Maven"},"vulnerabilities":[{"id":"GHSA-599f-7c49-w659","aliases":["CVE-2022-42889"],"summary":"Arbitrary code execution in Apache Commons Text","affected":[{"package":{"ecosystem":"Maven","name":"org.apache.commons:commons-text"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"1.5"},{"fixed":"1.10.0"}]}]}],"database_specific":{"severity":"CRITICAL"}},{"id":"CVE-2022-42889","aliases":["GHSA-599f-7c49-w659"]}],"groups":[{"ids":["CVE-2022-42889","GHSA-599f-7c49-w659"],"aliases":["CVE-2022-42889","GHSA-599f-7c49-w659"],"max_severity":"9.8"}]}]}]}"#;

/// A Maven reactor (root + one module) and a fake `osv-scanner` that prints
/// `report`; returns the repo dir and the PATH dir.
fn maven_repo(root: &Path, report: &str) -> (std::path::PathBuf, std::path::PathBuf) {
    let dir = root.join("service");
    fs::create_dir_all(dir.join(".git")).unwrap();
    fs::create_dir_all(dir.join("core")).unwrap();
    fs::write(dir.join("pom.xml"), MAVEN_POM).unwrap();
    fs::write(dir.join("core/pom.xml"), "<project/>").unwrap();
    let bin = root.join("fakebin");
    fs::create_dir_all(&bin).unwrap();
    let script = bin.join("osv-scanner");
    fs::write(
        &script,
        format!("#!/bin/sh\ncat <<'EOF'\n{report}\nEOF\nexit 1\n"),
    )
    .unwrap();
    fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
    (dir, bin)
}

#[test]
fn scan_reports_maven_settings_and_osv_advisories_once_per_reactor() {
    let tmp = tempfile::tempdir().unwrap();
    let (dir, bin) = maven_repo(tmp.path(), OSV_REPORT);

    let stdout = stdout_of(
        &scan_cmd(tmp.path(), &bin)
            .arg("--format")
            .arg("json")
            .assert()
            .code(1),
    );
    let parsed: serde_json::Value = serde_json::from_str(&stdout).expect("valid JSON");
    let projects = parsed["projects"].as_array().unwrap();
    // The `core` module belongs to the reactor; it is not a second project.
    assert_eq!(projects.len(), 1, "{parsed}");
    let findings = projects[0]["findings"].as_array().unwrap();
    let codes: Vec<&str> = findings.iter().filter_map(|f| f["code"].as_str()).collect();
    assert!(codes.contains(&"integrity.checksum-relaxed"), "{codes:?}");
    assert!(codes.contains(&"pm.unpinned"), "{codes:?}");
    // GHSA and its CVE twin are one vulnerability.
    assert_eq!(
        codes
            .iter()
            .filter(|c| **c == "GHSA-599f-7c49-w659")
            .count(),
        1,
        "{codes:?}"
    );
    assert!(!codes.contains(&"CVE-2022-42889"), "{codes:?}");
    // A plain scan never writes.
    assert!(!dir.join(".mvn").exists());
}

#[test]
fn scan_fix_adds_strict_checksums_to_maven_config() {
    let tmp = tempfile::tempdir().unwrap();
    let (dir, bin) = maven_repo(tmp.path(), r#"{"results":[]}"#);
    let pom_before = fs::read(dir.join("pom.xml")).unwrap();

    scan_cmd(tmp.path(), &bin).arg("--fix").assert().code(0);
    let config = fs::read_to_string(dir.join(".mvn/maven.config")).unwrap();
    assert_eq!(config, "--strict-checksums\n");
    // pom.xml is never rewritten.
    assert_eq!(fs::read(dir.join("pom.xml")).unwrap(), pom_before);
}

/// Installs a fake `osv-scanner` that records its argv and prints `json`.
fn fake_osv_scanner(root: &Path, json: &str) -> std::path::PathBuf {
    let bin = root.join("fakebin");
    fs::create_dir_all(&bin).unwrap();
    let script = bin.join("osv-scanner");
    let log = root.join("osv-argv.log");
    fs::write(
        &script,
        format!(
            "#!/bin/sh\necho \"$@\" >> '{}'\ncat <<'EOF'\n{json}\nEOF\nexit 1\n",
            log.display()
        ),
    )
    .unwrap();
    fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
    bin
}

const OSV_SWIFT_NIO: &str = r#"{"results":[{"source":{"path":"/x/Package.resolved","type":"lockfile"},"packages":[{"package":{"name":"github.com/apple/swift-nio","version":"2.40.0","ecosystem":"SwiftURL"},"vulnerabilities":[{"id":"GHSA-7fj7-39wj-c64f","aliases":["CVE-2022-3215"],"summary":"SwiftNIO vulnerable to CRLF injection in HTTP headers","affected":[{"package":{"ecosystem":"SwiftURL","name":"github.com/apple/swift-nio"},"ranges":[{"type":"SEMVER","events":[{"introduced":"2.40.0"},{"fixed":"2.42.0"}]}]}],"database_specific":{"severity":"MODERATE"}},{"id":"CVE-2022-3215","aliases":["GHSA-7fj7-39wj-c64f"]}],"groups":[{"ids":["CVE-2022-3215","GHSA-7fj7-39wj-c64f"],"max_severity":"5.3"}]}]}]}"#;

#[test]
fn scan_audits_an_xcode_app_and_a_package_with_osv_scanner_and_checks_pods() {
    let tmp = tempfile::tempdir().unwrap();
    // An Xcode app using SwiftPM through the project, plus CocoaPods.
    let app = tmp.path().join("ios-app");
    fs::create_dir_all(app.join(".git")).unwrap();
    let resolved_dir = app.join("App.xcworkspace/xcshareddata/swiftpm");
    fs::create_dir_all(&resolved_dir).unwrap();
    fs::create_dir_all(app.join("App.xcodeproj")).unwrap();
    fs::write(
        app.join("App.xcodeproj/project.pbxproj"),
        "isa = XCRemoteSwiftPackageReference;\nrepositoryURL = \"https://github.com/apple/swift-nio.git\";\nrequirement = {\nkind = upToNextMajorVersion;\nminimumVersion = 2.40.0;\n};\n",
    )
    .unwrap();
    fs::write(
        resolved_dir.join("Package.resolved"),
        r#"{"originHash":"x","pins":[{"identity":"swift-nio","kind":"remoteSourceControl","location":"https://github.com/apple/swift-nio.git","state":{"revision":"a","version":"2.40.0"}}],"version":3}"#,
    )
    .unwrap();
    fs::write(
        app.join("Podfile"),
        "target 'App' do\n  pod 'Edge', :git => 'https://github.com/o/edge.git'\nend\n",
    )
    .unwrap();
    fs::create_dir_all(app.join("Pods/Edge")).unwrap();
    fs::write(app.join("Pods/Edge/Package.swift"), "").unwrap();

    // A Swift package with a branch dependency and no Package.resolved.
    let pkg = tmp.path().join("kit");
    fs::create_dir_all(pkg.join(".git")).unwrap();
    fs::write(
        pkg.join("Package.swift"),
        "let package = Package(name: \"Kit\", dependencies: [\n  .package(url: \"https://github.com/o/dep.git\", branch: \"main\"),\n])\n",
    )
    .unwrap();

    let bin = fake_osv_scanner(tmp.path(), OSV_SWIFT_NIO);
    let assert = scan_cmd(tmp.path(), &bin)
        .arg("--format")
        .arg("json")
        .assert()
        // swift-nio is moderate; source.branch-ref is moderate; the Podfile's
        // missing lock is high and fails the standard gate.
        .code(1);
    let parsed: serde_json::Value = serde_json::from_str(&stdout_of(&assert)).expect("valid JSON");
    let projects = parsed["projects"].as_array().unwrap();
    assert_eq!(projects.len(), 2, "{parsed}");
    let codes_for = |suffix: &str| -> Vec<(String, String)> {
        let project = projects
            .iter()
            .find(|p| p["root"].as_str().unwrap().ends_with(suffix))
            .unwrap_or_else(|| panic!("no project {suffix}: {parsed}"));
        let mut codes: Vec<(String, String)> = project["findings"]
            .as_array()
            .unwrap()
            .iter()
            .map(|f| {
                (
                    f["manager"].as_str().unwrap_or("").to_string(),
                    f["code"].as_str().unwrap().to_string(),
                )
            })
            .collect();
        codes.sort();
        codes
    };
    let pair = |m: &str, c: &str| (m.to_string(), c.to_string());
    assert_eq!(
        codes_for("ios-app"),
        vec![
            pair("cocoapods", "lockfile.missing"),
            pair("cocoapods", "registry.unpinned"),
            pair("cocoapods", "source.branch-ref"),
            pair("swiftpm", "GHSA-7fj7-39wj-c64f"),
        ]
    );
    assert_eq!(
        codes_for("kit"),
        vec![
            pair("swiftpm", "lockfile.missing"),
            pair("swiftpm", "source.branch-ref"),
        ]
    );
    // The package with no lockfile was never handed to osv-scanner; the app
    // was, by its embedded lockfile path.
    // (`--version` is the run-wide version probe every audit binary gets.)
    let log = fs::read_to_string(tmp.path().join("osv-argv.log")).unwrap();
    let scans: Vec<&str> = log.lines().filter(|l| *l != "--version").collect();
    assert_eq!(scans.len(), 1, "{log}");
    assert!(
        scans[0].starts_with("scan source --format json --lockfile ")
            && scans[0].ends_with("App.xcworkspace/xcshareddata/swiftpm/Package.resolved"),
        "{log}"
    );
}
