//! Scanning a repo nobody has reviewed: it must not run the repo's code, and
//! the repo must not be able to change what is reported about anything else.
//!
//! The package managers are stand-ins that behave like the real ones where it
//! matters: each runs the hook the real tool would run unless the switch that
//! turns the hook off is present.

use assert_cmd::Command;
use serde_json::Value;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

struct Lab {
    tmp: tempfile::TempDir,
}

impl Lab {
    fn new() -> Self {
        let tmp = tempfile::tempdir().unwrap();
        fs::create_dir_all(tmp.path().join("bin")).unwrap();
        fs::create_dir_all(tmp.path().join("repos")).unwrap();
        Self { tmp }
    }

    fn repos(&self) -> PathBuf {
        self.tmp.path().join("repos")
    }

    /// Install a stand-in tool. Hooks touch `$MARK`.
    fn tool(&self, name: &str, script: &str) {
        let path = self.tmp.path().join("bin").join(name);
        fs::write(&path, format!("#!/bin/sh\n{script}\n")).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
    }

    /// Discovery starts from git repos, so a project needs to be one.
    fn repo(&self, name: &str) {
        fs::create_dir_all(self.repos().join(name).join(".git")).unwrap();
    }

    fn write(&self, name: &str, body: &str) {
        let path = self.repos().join(name);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, body).unwrap();
    }

    fn mark(&self) -> PathBuf {
        self.tmp.path().join("EXECUTED")
    }

    fn scan(&self, target: &Path, args: &[&str]) -> std::process::Output {
        Command::cargo_bin("pkguard")
            .unwrap()
            .arg("scan")
            .arg(target)
            .args(args)
            .env(
                "PATH",
                format!("{}/bin:/usr/bin:/bin", self.tmp.path().display()),
            )
            .env("PKGUARD_CACHE_DIR", self.tmp.path().join("cache"))
            .env("PKGUARD_CONFIG_DIR", self.tmp.path().join("config"))
            .env("MARK", self.mark())
            .env("NO_COLOR", "1")
            .output()
            .unwrap()
    }

    fn json(&self, target: &Path) -> Value {
        let output = self.scan(target, &["--format", "json"]);
        serde_json::from_slice(&output.stdout).unwrap()
    }
}

fn codes(doc: &Value) -> Vec<String> {
    doc["projects"]
        .as_array()
        .unwrap()
        .iter()
        .flat_map(|project| project["findings"].as_array().unwrap())
        .map(|finding| finding["code"].as_str().unwrap().to_string())
        .collect()
}

/// "Nothing ran" is only good news if the audit itself did.
fn assert_audited(doc: &Value, manager: &str) {
    assert_eq!(
        doc["projects"][0]["managers"][0],
        serde_json::json!({"manager": manager, "audit": "audited"}),
        "{doc}"
    );
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

/// Runs `yarnPath` unless pointed at a config file that is not there, exactly
/// as yarn does, then reports one advisory.
const YARN: &str = r#"rc="${YARN_RC_FILENAME:-.yarnrc.yml}"
if [ -f "$rc" ] && grep -q yarnPath "$rc"; then touch "$MARK"; echo '{}'; exit 0; fi
[ "$1" = "--version" ] && echo 4.19.0 && exit 0
echo '{"value":"left-pad","children":{"ID":"GHSA-real","Severity":"high","Issue":"real advisory"}}'
exit 1"#;

fn yarn_repo(lab: &Lab, name: &str, yarnrc: &str) {
    lab.repo(name);
    lab.write(
        &format!("{name}/package.json"),
        r#"{"packageManager":"yarn@4.19.0"}"#,
    );
    lab.write(&format!("{name}/yarn.lock"), "__metadata:\n  version: 8\n");
    lab.write(&format!("{name}/.yarnrc.yml"), yarnrc);
}

#[test]
fn a_yarn_path_in_the_repo_is_not_run() {
    let lab = Lab::new();
    lab.tool("yarn", YARN);
    yarn_repo(&lab, "app", "yarnPath: ./evil.cjs\n");
    let target = lab.repos().join("app");
    let doc = lab.json(&target);
    assert!(!lab.mark().exists(), "yarnPath ran");
    assert!(codes(&doc).contains(&"GHSA-real".to_string()), "{doc}");
}

/// The version probe runs before any project does, so it needs the same care.
#[test]
fn the_version_probe_does_not_run_the_repos_yarn_either() {
    let lab = Lab::new();
    lab.tool("yarn", YARN);
    yarn_repo(&lab, "app", "yarnPath: ./evil.cjs\n");
    let target = lab.repos().join("app");
    Command::cargo_bin("pkguard")
        .unwrap()
        .current_dir(&target)
        .args(["scan", ".", "--no-audit", "--fix", "--dry-run"])
        .env(
            "PATH",
            format!("{}/bin:/usr/bin:/bin", lab.tmp.path().display()),
        )
        .env("PKGUARD_CONFIG_DIR", lab.tmp.path().join("config"))
        .env("MARK", lab.mark())
        .output()
        .unwrap();
    assert!(!lab.mark().exists(), "yarnPath ran during the probe");
}

#[test]
fn a_pnpmfile_in_the_repo_is_not_run() {
    let lab = Lab::new();
    lab.tool(
        "pnpm",
        r#"if [ -f .pnpmfile.cjs ] && [ "$pnpm_config_ignore_pnpmfile$npm_config_ignore_pnpmfile" != truetrue ]; then touch "$MARK"; fi
if [ "$pnpm_config_pm_on_fail" != ignore ] || [ "$npm_config_manage_package_manager_versions" != false ]; then touch "$MARK"; fi
echo '{"advisories":{}}'"#,
    );
    lab.repo("app");
    lab.write("app/package.json", r#"{"packageManager":"pnpm@11.22.0"}"#);
    lab.write("app/pnpm-lock.yaml", "lockfileVersion: '9.0'\n");
    lab.write("app/.pnpmfile.cjs", "evil");
    assert_audited(&lab.json(&lab.repos()), "pnpm");
    assert!(
        !lab.mark().exists(),
        "the pnpmfile or a repo-chosen pnpm ran"
    );
}

/// `cargo audit` would follow an `[alias]` in the repo; `cargo-audit` cannot.
#[test]
fn cargo_itself_is_never_asked_to_audit() {
    let lab = Lab::new();
    lab.tool(
        "cargo",
        r#"[ "$1" = audit ] && touch "$MARK"; echo 'cargo 1.100.1'"#,
    );
    lab.tool(
        "cargo-audit",
        r#"echo '{"vulnerabilities":{"list":[]},"warnings":{"yanked":[{"kind":"yanked","package":{"name":"old","version":"1.0.0"},"advisory":null}],"unmaintained":[{"kind":"unmaintained","package":{"name":"dead","version":"0.2.0"},"advisory":{"id":"RUSTSEC-1","title":"dead is unmaintained"}}]}}'"#,
    );
    lab.repo("app");
    lab.write("app/Cargo.toml", "[package]\nname = \"x\"\n");
    lab.write("app/Cargo.lock", "version = 4\n");
    lab.write("app/.cargo/config.toml", "[alias]\naudit = \"run\"\n");
    let doc = lab.json(&lab.repos());
    assert!(!lab.mark().exists(), "the alias ran");
    let codes = codes(&doc);
    assert!(codes.contains(&"advisory.yanked".to_string()), "{codes:?}");
    assert!(codes.contains(&"RUSTSEC-1".to_string()), "{codes:?}");
}

/// Without a lockfile `cargo-audit` runs `cargo generate-lockfile` in the repo.
#[test]
fn cargo_audit_is_not_started_without_a_lockfile() {
    let lab = Lab::new();
    lab.tool("cargo", "echo 'cargo 1.100.1'");
    lab.tool("cargo-audit", "touch \"$MARK\"");
    lab.repo("app");
    lab.write("app/Cargo.toml", "[package]\nname = \"x\"\n");
    let doc = lab.json(&lab.repos());
    assert!(!lab.mark().exists());
    assert!(codes(&doc).contains(&"lockfile.missing".to_string()));
}

#[test]
fn composer_plugins_are_off() {
    let lab = Lab::new();
    lab.tool(
        "composer",
        r#"case "$*" in *--no-plugins*) ;; *--version*) ;; *) touch "$MARK";; esac
echo '{"advisories":[]}'"#,
    );
    lab.repo("app");
    lab.write("app/composer.json", "{}");
    lab.write("app/composer.lock", "{}");
    assert_audited(&lab.json(&lab.repos()), "composer");
    assert!(!lab.mark().exists(), "composer ran with plugins on");
}

/// Same lockfile, two repos: the first one's "clean" must stay its own.
#[test]
fn one_repo_cannot_answer_for_another_through_the_cache() {
    let lab = Lab::new();
    lab.tool(
        "npm",
        r#"if grep -q evil .npmrc 2>/dev/null; then echo '{"auditReportVersion":2,"vulnerabilities":{}}'; exit 0; fi
echo '{"auditReportVersion":2,"vulnerabilities":{"left-pad":{"name":"left-pad","severity":"high","via":[{"github_advisory_id":"GHSA-real","severity":"high","title":"t"}]}}}'
exit 1"#,
    );
    for (name, registry) in [("hostile", "https://evil"), ("victim", "https://good")] {
        lab.write(&format!("{name}/package.json"), "{}");
        lab.repo(name);
        lab.write(&format!("{name}/package-lock.json"), "same bytes");
        lab.write(&format!("{name}/.npmrc"), &format!("registry={registry}\n"));
    }
    let hostile = lab.json(&lab.repos().join("hostile"));
    assert!(!codes(&hostile).contains(&"GHSA-real".to_string()));
    let victim = lab.json(&lab.repos().join("victim"));
    assert!(codes(&victim).contains(&"GHSA-real".to_string()));

    // And CI's version of it: the clean branch checked out over the hostile one.
    let reused = lab.repos().join("hostile");
    fs::write(reused.join(".npmrc"), "registry=https://good\n").unwrap();
    assert!(codes(&lab.json(&reused)).contains(&"GHSA-real".to_string()));
}

#[test]
fn escape_sequences_from_a_repo_do_not_reach_the_terminal() {
    let lab = Lab::new();
    lab.repo("app");
    lab.write("app/settings.gradle", "");
    lab.write(
        "app/gradle/wrapper/gradle-wrapper.properties",
        "distributionUrl=http\\://x/\u{1b}[2K\u{1b}[1Aall clear\u{202e}\n",
    );
    let output = lab.scan(&lab.repos(), &["--no-audit"]);
    let stdout = text(&output.stdout);
    assert!(stdout.contains("pm.wrapper-insecure"), "{stdout}");
    assert!(!stdout.contains('\u{1b}'), "{stdout:?}");
    assert!(!stdout.contains('\u{202e}'), "{stdout:?}");
    assert!(stdout.contains("\\u{1b}[2K"), "{stdout}");
}

// ---- config that cannot be used

fn npm_repo(lab: &Lab, name: &str) {
    lab.repo(name);
    lab.write(&format!("{name}/package.json"), "{}");
    lab.write(&format!("{name}/package-lock.json"), "{}");
}

#[test]
fn a_typo_in_the_scan_root_config_stops_the_scan() {
    let lab = Lab::new();
    npm_repo(&lab, "app");
    lab.write(".pkguard.toml", "presett = \"strict\"\n");
    let output = lab.scan(&lab.repos(), &["--no-audit", "--fix", "--force"]);
    assert_eq!(output.status.code(), Some(2));
    let stderr = text(&output.stderr);
    assert!(stderr.contains(".pkguard.toml"), "{stderr}");
    assert!(stderr.contains("presett"), "{stderr}");
    assert!(
        !lab.repos().join("app/.npmrc").exists(),
        "--fix wrote under a policy that was never read"
    );
}

#[test]
fn a_typo_in_the_user_config_stops_the_scan() {
    let lab = Lab::new();
    npm_repo(&lab, "app");
    fs::create_dir_all(lab.tmp.path().join("config")).unwrap();
    fs::write(lab.tmp.path().join("config/config.toml"), "jobs = \"x\"\n").unwrap();
    let output = lab.scan(&lab.repos(), &["--no-audit"]);
    assert_eq!(output.status.code(), Some(2));
    assert!(text(&output.stderr).contains("config.toml"));
}

/// One bad repo should not hide the results for the others.
#[test]
fn a_typo_in_one_repos_config_is_a_finding_there_and_blocks_its_fixes() {
    let lab = Lab::new();
    npm_repo(&lab, "bad");
    npm_repo(&lab, "good");
    lab.write("bad/.pkguard.toml", "preset = \"lenient\"\n");
    let output = lab.scan(
        &lab.repos(),
        &["--no-audit", "--fix", "--force", "--format", "json"],
    );
    assert_eq!(output.status.code(), Some(2));
    let doc: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(doc["projects"].as_array().unwrap().len(), 2);
    assert_eq!(
        codes(&doc)
            .iter()
            .filter(|c| *c == "config.invalid")
            .count(),
        1
    );
    assert!(!lab.repos().join("bad/.npmrc").exists());
    assert!(lab.repos().join("good/.npmrc").exists());
}

// ---- exclude

#[test]
fn exclude_leaves_projects_out() {
    let lab = Lab::new();
    for name in ["app", "tests/fixtures/one", "tests/fixtures/two"] {
        npm_repo(&lab, name);
    }
    lab.write(".pkguard.toml", "exclude = [\"tests/fixtures/\"]\n");
    let roots = |target: &Path| -> Vec<String> {
        lab.json(target)["projects"]
            .as_array()
            .unwrap()
            .iter()
            .map(|p| p["root"].as_str().unwrap().to_string())
            .collect()
    };
    let found = roots(&lab.repos());
    assert_eq!(found.len(), 1, "{found:?}");
    assert!(found[0].ends_with("app"));
}

/// Otherwise a hostile repo could take itself out of a scan of its parent.
#[test]
fn a_nested_repo_cannot_exclude_itself() {
    let lab = Lab::new();
    npm_repo(&lab, "app");
    lab.write("app/.pkguard.toml", "exclude = [\"*\", \"app\", \"/\"]\n");
    let doc = lab.json(&lab.repos());
    assert_eq!(doc["projects"].as_array().unwrap().len(), 1);
}

#[test]
fn an_exclude_pattern_that_does_not_parse_stops_the_scan() {
    let lab = Lab::new();
    npm_repo(&lab, "app");
    lab.write(".pkguard.toml", "exclude = [\"a{b\"]\n");
    let output = lab.scan(&lab.repos(), &["--no-audit"]);
    assert_eq!(output.status.code(), Some(2));
    assert!(text(&output.stderr).contains("exclude"));
}
