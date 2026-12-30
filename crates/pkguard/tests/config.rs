//! `managers` and `jobs` in `.pkguard.toml`, through the real binary.

use assert_cmd::Command;
use serde_json::Value;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

/// One repo with npm and cargo in it, and one with only cargo.
fn repos(root: &Path) {
    for (name, files) in [
        (
            "both",
            &["package.json", "package-lock.json", "Cargo.toml"][..],
        ),
        ("rust", &["Cargo.toml"][..]),
    ] {
        fs::create_dir_all(root.join(name).join(".git")).unwrap();
        for file in files {
            fs::write(
                root.join(name).join(file),
                if file.ends_with("json") {
                    "{}"
                } else {
                    "[package]\nname = \"x\"\n"
                },
            )
            .unwrap();
        }
    }
}

fn scan(root: &Path, args: &[&str]) -> std::process::Output {
    Command::cargo_bin("pkguard")
        .unwrap()
        .arg("scan")
        .arg(root)
        .args(["--format", "json"])
        .args(args)
        .env(
            "PATH",
            format!("{}:/usr/bin:/bin", root.join("bin").display()),
        )
        .env("PKGUARD_CONFIG_DIR", root.join("none"))
        .env("PKGUARD_CACHE_DIR", root.join("cache"))
        .output()
        .unwrap()
}

/// `(project, managers)` for each project in the report.
fn found(root: &Path) -> Vec<(String, Vec<String>)> {
    let doc: Value = serde_json::from_slice(&scan(root, &["--no-audit"]).stdout).unwrap();
    let mut out: Vec<(String, Vec<String>)> = doc["projects"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| {
            let name = Path::new(p["root"].as_str().unwrap()).file_name().unwrap();
            let managers = p["managers"].as_array().unwrap();
            (
                name.to_string_lossy().into_owned(),
                managers
                    .iter()
                    .map(|m| m["manager"].as_str().unwrap().to_string())
                    .collect(),
            )
        })
        .collect();
    out.sort();
    out
}

fn expect(pairs: &[(&str, &[&str])]) -> Vec<(String, Vec<String>)> {
    pairs
        .iter()
        .map(|(p, ms)| {
            (
                (*p).to_string(),
                ms.iter().map(ToString::to_string).collect(),
            )
        })
        .collect()
}

#[test]
fn managers_limits_the_scan_and_drops_projects_with_none_left() {
    let tmp = tempfile::tempdir().unwrap();
    repos(tmp.path());
    assert_eq!(
        found(tmp.path()),
        expect(&[("both", &["npm", "cargo"]), ("rust", &["cargo"])])
    );
    fs::write(tmp.path().join(".pkguard.toml"), "managers = [\"npm\"]\n").unwrap();
    assert_eq!(found(tmp.path()), expect(&[("both", &["npm"])]));
}

#[test]
fn leaving_nothing_to_audit_is_not_a_pass() {
    let tmp = tempfile::tempdir().unwrap();
    repos(tmp.path());
    fs::write(tmp.path().join(".pkguard.toml"), "managers = [\"uv\"]\n").unwrap();
    assert_eq!(scan(tmp.path(), &["--no-audit"]).status.code(), Some(2));
}

#[test]
fn a_manager_name_pkguard_does_not_know_stops_the_scan() {
    let tmp = tempfile::tempdir().unwrap();
    repos(tmp.path());
    fs::write(tmp.path().join(".pkguard.toml"), "managers = [\"nmp\"]\n").unwrap();
    let output = scan(tmp.path(), &["--no-audit"]);
    assert_eq!(output.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    assert!(stderr.contains("unknown manager `nmp`"), "{stderr}");
}

/// Each audit announces itself, then waits for a second one to do the same.
/// With one job no second one can start, so every wait runs out. With four,
/// the first two release each other however slow the machine is.
#[test]
fn jobs_from_the_config_limits_concurrency() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    for name in ["a", "b", "c", "d"] {
        fs::create_dir_all(root.join(name).join(".git")).unwrap();
        fs::write(root.join(name).join("package.json"), "{}").unwrap();
        fs::write(root.join(name).join("package-lock.json"), name).unwrap();
    }
    fs::create_dir_all(root.join("bin")).unwrap();
    let running = root.join("running");
    let npm = root.join("bin/npm");
    // `tries` bounds the wait: short when none should come, long when one must.
    let install = |tries: u32| {
        fs::create_dir_all(&running).unwrap();
        fs::write(
            &npm,
            format!(
                "#!/bin/sh\n[ \"$1\" = audit ] || exit 0\ntouch '{0}'/$$\ni=0\nwhile [ $i -lt {tries} ]; do\n  [ \"$(ls '{0}' | wc -l)\" -gt 1 ] && touch '{1}/overlap' && break\n  sleep 0.05; i=$((i+1))\ndone\n[ -f '{1}/overlap' ] || rm '{0}'/$$\necho '{{\"auditReportVersion\":2,\"vulnerabilities\":{{}}}}'\n",
                running.display(),
                root.display()
            ),
        )
        .unwrap();
        fs::set_permissions(&npm, fs::Permissions::from_mode(0o755)).unwrap();
    };

    fs::write(root.join(".pkguard.toml"), "jobs = 1\n").unwrap();
    install(4);
    scan(root, &["--no-cache"]);
    assert!(!root.join("overlap").exists(), "jobs = 1 was not applied");
    // The flag wins, which also shows the check above can fail.
    install(200);
    scan(root, &["--no-cache", "--jobs", "4"]);
    assert!(
        root.join("overlap").exists(),
        "--jobs did not beat the config"
    );
}
