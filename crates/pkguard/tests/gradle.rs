//! Gradle end to end: discovery, the settings audit, and the osv-scanner
//! advisory audit, driven through the real binary with a fake `osv-scanner`.

use assert_cmd::Command;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

const WRAPPER: &str = "distributionBase=GRADLE_USER_HOME\n\
distributionPath=wrapper/dists\n\
distributionSha256Sum=0000000000000000000000000000000000000000000000000000000000000000\n\
distributionUrl=https\\://services.gradle.org/distributions/gradle-8.14-bin.zip\n\
zipStoreBase=GRADLE_USER_HOME\n\
zipStorePath=wrapper/dists\n";

const VERIFICATION: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<verification-metadata xmlns="https://schema.gradle.org/dependency-verification">
   <configuration>
      <verify-metadata>true</verify-metadata>
      <verify-signatures>true</verify-signatures>
   </configuration>
   <components/>
</verification-metadata>
"#;

const SETTINGS_KTS: &str = r#"rootProject.name = "app"
include("api", "worker")

dependencyResolutionManagement {
    // repositoriesMode.set(RepositoriesMode.PREFER_SETTINGS)
    repositoriesMode.set(RepositoriesMode.FAIL_ON_PROJECT_REPOS)
    repositories {
        mavenCentral()
    }
}
"#;

const BUILD_KTS: &str = r#"plugins {
    kotlin("jvm") version "2.0.0"
}

dependencies {
    implementation("org.apache.logging.log4j:log4j-core:2.14.1")
    // implementation("com.acme:experimental:1.+")
}

openApi {
    apiDocsUrl.set("http://localhost:8080/api-docs")
}
"#;

const OSV_VULN: &str = r#"{"results":[{"source":{"path":"/work/app/gradle.lockfile","type":"lockfile"},"packages":[{"package":{"name":"org.apache.logging.log4j:log4j-core","version":"2.14.1","ecosystem":"Maven"},"vulnerabilities":[{"id":"GHSA-jfh8-c2jp-5v3q","aliases":["CVE-2021-44228"],"summary":"Remote code injection in Log4j","affected":[{"package":{"ecosystem":"Maven","name":"org.apache.logging.log4j:log4j-core"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"2.13.0"},{"fixed":"2.15.0"}]}]}],"database_specific":{"severity":"CRITICAL"}}],"groups":[{"ids":["GHSA-jfh8-c2jp-5v3q"],"max_severity":"10.0"}]}]}]}"#;

const OSV_CLEAN: &str = r#"{"results":[]}"#;

fn write(root: &Path, rel: &str, contents: &str) {
    let path = root.join(rel);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, contents).unwrap();
}

/// A Kotlin DSL multi-project build that passes every Gradle settings check
/// under `standard`.
fn compliant_build(root: &Path) -> PathBuf {
    let dir = root.join("app");
    fs::create_dir_all(dir.join(".git")).unwrap();
    write(&dir, "settings.gradle.kts", SETTINGS_KTS);
    write(&dir, "build.gradle.kts", BUILD_KTS);
    write(&dir, "api/build.gradle.kts", "dependencies { }\n");
    write(&dir, "worker/build.gradle.kts", "dependencies { }\n");
    write(
        &dir,
        "gradle.lockfile",
        "org.apache.logging.log4j:log4j-core:2.14.1=runtimeClasspath\nempty=\n",
    );
    write(&dir, "gradle/verification-metadata.xml", VERIFICATION);
    write(&dir, "gradle/wrapper/gradle-wrapper.properties", WRAPPER);
    dir
}

/// Installs a fake `osv-scanner` that prints `report` and exits `code`.
fn fake_osv(root: &Path, report: &str, code: i32) -> PathBuf {
    let bin = root.join("fakebin");
    fs::create_dir_all(&bin).unwrap();
    let script = bin.join("osv-scanner");
    fs::write(
        &script,
        format!("#!/bin/sh\ncat <<'EOF'\n{report}\nEOF\nexit {code}\n"),
    )
    .unwrap();
    fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
    bin
}

fn scan_cmd(root: &Path, path_dir: &Path) -> Command {
    let mut cmd = Command::cargo_bin("pkguard").unwrap();
    cmd.arg("scan")
        .arg(root)
        .env("PATH", format!("{}:/usr/bin:/bin", path_dir.display()))
        .env("PKGUARD_CACHE_DIR", root.join(".cache"))
        .env("NO_COLOR", "1");
    cmd
}

fn stdout_of(assert: &assert_cmd::assert::Assert) -> String {
    String::from_utf8_lossy(&assert.get_output().stdout).into_owned()
}

#[test]
fn a_compliant_gradle_build_with_a_clean_audit_exits_zero() {
    let tmp = tempfile::tempdir().unwrap();
    compliant_build(tmp.path());
    let bin = fake_osv(tmp.path(), OSV_CLEAN, 0);
    let stdout = stdout_of(&scan_cmd(tmp.path(), &bin).assert().code(0));
    // subprojects are part of the root build, not projects of their own
    assert!(
        stdout.contains("PASS  1 project, 0 blocking, 0 advice"),
        "{stdout}"
    );
    let json = stdout_of(
        &scan_cmd(tmp.path(), &bin)
            .args(["--format", "json"])
            .assert()
            .code(0),
    );
    assert!(json.contains("\"gradle\""), "{json}");
}

#[test]
fn osv_scanner_advisories_fail_the_gate() {
    let tmp = tempfile::tempdir().unwrap();
    compliant_build(tmp.path());
    let bin = fake_osv(tmp.path(), OSV_VULN, 1);
    let stdout = stdout_of(&scan_cmd(tmp.path(), &bin).assert().code(1));
    assert!(stdout.contains("GHSA-jfh8-c2jp-5v3q"), "{stdout}");
    assert!(stdout.contains("critical"), "{stdout}");
    assert!(stdout.contains("2.15.0"), "{stdout}");
}

#[test]
fn an_unlocked_groovy_build_reports_settings_and_is_not_audited() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("legacy");
    fs::create_dir_all(dir.join(".git")).unwrap();
    write(&dir, "settings.gradle", "rootProject.name = 'legacy'\n");
    write(
        &dir,
        "build.gradle",
        "repositories {\n  mavenLocal()\n  jcenter()\n  maven { url 'http://repo.example/m2'; allowInsecureProtocol = true }\n}\n\
         dependencies { implementation 'com.acme:lib:1.+' }\n",
    );
    write(
        &dir,
        "gradle/wrapper/gradle-wrapper.properties",
        "distributionUrl=http\\://services.gradle.org/distributions/gradle-6.9-bin.zip\n",
    );
    // no osv-scanner on PATH at all: an unlocked build has nothing to audit,
    // so neither a missing binary nor an incomplete audit is reported
    let empty = tmp.path().join("emptybin");
    fs::create_dir_all(&empty).unwrap();
    let assert = scan_cmd(tmp.path(), &empty)
        .args(["--format", "json"])
        .assert()
        .code(1);
    let json: serde_json::Value = serde_json::from_str(&stdout_of(&assert)).unwrap();
    let text = json.to_string();
    for code in [
        "lockfile.missing",
        "version.range",
        "integrity.verification-missing",
        "pm.wrapper-insecure",
        "pm.wrapper-unverified",
        "registry.unpinned",
        "registry.deprecated",
        "source.non-registry",
    ] {
        assert!(
            text.contains(&format!("\"{code}\"")),
            "missing {code}: {text}"
        );
    }
    assert!(!text.contains("pm.missing-binary"), "{text}");
    assert!(
        !text.contains("\"fixable\":true"),
        "gradle findings must never claim a fix: {text}"
    );
}

#[test]
fn fix_never_rewrites_gradle_build_scripts() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("app");
    fs::create_dir_all(&dir).unwrap();
    write(&dir, "build.gradle", "repositories { mavenLocal() }\n");
    write(&dir, "gradle.lockfile", "empty=\n");
    let before = fs::read(dir.join("build.gradle")).unwrap();
    let bin = fake_osv(tmp.path(), OSV_CLEAN, 0);
    // Exit code is irrelevant (findings remain); only the files on disk matter.
    scan_cmd(tmp.path(), &bin).arg("--fix").output().unwrap();
    assert_eq!(fs::read(dir.join("build.gradle")).unwrap(), before);
    assert!(!dir.join("settings.gradle").exists());
    assert!(!dir.join("gradle/verification-metadata.xml").exists());
}
