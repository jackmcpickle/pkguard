//! Where an audit runs, and what it can see there.
//!
//! npm, pnpm, yarn, bun and cargo-audit all take orders from the directory
//! they run in: scripts, plugins, hooks, `.env` files, proxies, parent
//! workspaces. Listing what to refuse does not work, because each tool reads
//! more than its docs say. So these never run in the repo. They run in an
//! empty private directory holding the lockfile and the few facts an audit
//! needs, each one parsed and written out again here.
//!
//! The rest (uv, composer, bundler, osv-scanner) run in the repo, with the
//! switches their `Manager` sets.

use super::AdvisoryError;
use crate::child_env::CommandEnv;
use crate::format::{npmrc, yaml};
use crate::manager::{unguessable_name, Manager, PackageManagerPin};
use serde_json::{Map, Value};
use std::path::{Path, PathBuf};

/// How to start one audit.
pub struct Plan {
    /// What the working directory holds; `None` to run in the repo itself.
    files: Option<Vec<(String, Vec<u8>)>>,
    pub args: Vec<String>,
    pub env: CommandEnv,
}

/// A directory to run in, removed when dropped if it was made for the audit.
pub struct Workdir {
    pub path: PathBuf,
    _staged: Option<tempfile::TempDir>,
}

impl Plan {
    /// Everything the repo contributed, for the cache key. `None` when the
    /// audit runs in the repo and could read anything.
    #[must_use]
    pub fn inputs(&self) -> Option<Vec<&[u8]>> {
        let files = self.files.as_ref()?;
        let mut out: Vec<&[u8]> = Vec::new();
        // Bodies only: one name is random, and the rest follow the manager.
        out.extend(files.iter().map(|(_, body)| body.as_slice()));
        out.extend(self.args.iter().map(String::as_bytes));
        for (name, value) in &self.env.from_repo {
            out.extend([name.as_bytes(), value.as_bytes()]);
        }
        Some(out)
    }

    /// Make the working directory.
    ///
    /// # Errors
    ///
    /// The I/O error when it cannot be created or filled.
    pub fn open(&self, project_root: &Path) -> std::io::Result<Workdir> {
        let Some(files) = &self.files else {
            return Ok(Workdir {
                path: project_root.to_path_buf(),
                _staged: None,
            });
        };
        let dir = tempfile::Builder::new().prefix("pkguard-").tempdir()?;
        for (name, body) in files {
            std::fs::write(dir.path().join(name), body)?;
        }
        Ok(Workdir {
            path: dir.path().to_path_buf(),
            _staged: Some(dir),
        })
    }
}

/// Decide how to audit `project_root` with `manager`.
///
/// # Errors
///
/// [`AdvisoryError::Incomplete`] when the lockfile cannot be read, or the repo
/// names a registry that cannot be used safely.
pub fn plan(
    manager: Manager,
    project_root: &Path,
    lockfile: Option<&Path>,
) -> Result<Plan, AdvisoryError> {
    let mut plan = Plan {
        files: None,
        args: Vec::new(),
        env: CommandEnv {
            set: manager.isolation_env(),
            trusted: true,
            ..CommandEnv::default()
        },
    };
    if !manager.audit_is_staged() {
        return Ok(plan);
    }
    let lockfile = lockfile.ok_or(AdvisoryError::Incomplete)?;
    let name = manager
        .lockfile_names()
        .iter()
        .copied()
        .find(|name| lockfile.file_name().is_some_and(|file| file == *name))
        .ok_or(AdvisoryError::Incomplete)?;
    let body = std::fs::read(lockfile).map_err(|_| AdvisoryError::Incomplete)?;
    let mut files = vec![(name.to_string(), body)];
    match manager {
        Manager::Cargo => plan.args = cargo_ignores(project_root),
        Manager::Yarn => {
            files.push(("package.json".to_string(), yarn_manifest(project_root)));
            if let Some(catalogs) = yarn_catalogs(project_root) {
                files.push((yarn_config_name(&plan.env), catalogs));
            }
            plan.args = yarn_exceptions(project_root);
            plan.env.from_repo = yarn_registry(project_root)?;
            plan.env.users_own = &[
                "YARN_NPM_REGISTRY_SERVER",
                "YARN_NPM_AUDIT_REGISTRY",
                "YARN_NPM_AUTH_TOKEN",
                "YARN_NPM_AUTH_IDENT",
                "YARN_NPM_ALWAYS_AUTH",
                "YARN_HTTPS_CA_FILE_PATH",
            ];
        }
        _ => {
            if manager == Manager::Pnpm {
                // Everything pnpm audits is in the lockfile. The workspace file
                // also stops pnpm looking for one further up.
                files.push(("package.json".to_string(), pnpm_manifest(project_root)));
                files.push((
                    "pnpm-workspace.yaml".to_string(),
                    pnpm_workspace(project_root),
                ));
            } else {
                let manifest = Value::Object(manifest(project_root));
                files.push((
                    "package.json".to_string(),
                    manifest.to_string().into_bytes(),
                ));
            }
            if let Some(url) = repo_registry(manager, project_root) {
                let registry = Registry::parse(&url).ok_or(AdvisoryError::Incomplete)?;
                // npm sends a stored token only to the host it was stored for,
                // so an https registry cannot collect one. Over plain http
                // anyone on the way can.
                if !registry.https {
                    plan.env.trusted = false;
                    plan.env.set.extend(without_user_config(manager));
                }
                files.push((
                    ".npmrc".to_string(),
                    format!("registry={}\n", registry.url).into_bytes(),
                ));
            }
        }
    }
    plan.files = Some(files);
    Ok(plan)
}

/// A registry URL from the repo, safe to write into a config file.
struct Registry<'a> {
    url: &'a str,
    https: bool,
}

impl<'a> Registry<'a> {
    /// `None` for anything but a plain URL. In particular `$` would be expanded
    /// from the environment, and a line break would start a second setting.
    fn parse(raw: &'a str) -> Option<Self> {
        let url = raw.trim().trim_matches(['"', '\'']);
        let https = url.starts_with("https://");
        let rest = url
            .strip_prefix("https://")
            .or_else(|| url.strip_prefix("http://"))?;
        let plain = rest
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || ".:/-_~[]".contains(c));
        (plain && !rest.is_empty()).then_some(Self { url, https })
    }
}

/// The project directory and those above it, up to the top of its git repo:
/// a workspace member's registry is set at the workspace root.
fn repo_dirs(project_root: &Path) -> Vec<PathBuf> {
    let start = std::fs::canonicalize(project_root).unwrap_or_else(|_| project_root.to_path_buf());
    let mut dirs = Vec::new();
    for dir in start.ancestors() {
        dirs.push(dir.to_path_buf());
        if dir.join(".git").exists() {
            return dirs;
        }
    }
    // Not in a git repo, so nothing above belongs to this project.
    dirs.truncate(1);
    dirs
}

fn read(dir: &Path, name: &str) -> String {
    std::fs::read_to_string(dir.join(name)).unwrap_or_default()
}

fn repo_registry(manager: Manager, project_root: &Path) -> Option<String> {
    repo_dirs(project_root).iter().find_map(|dir| {
        let own = match manager {
            Manager::Pnpm => {
                let config = yaml::parse(&read(dir, "pnpm-workspace.yaml"));
                yaml::get(&config, "registry")
                    .or_else(|| {
                        yaml::get(&config, "registries").and_then(|r| yaml::get(r, "default"))
                    })
                    .and_then(yaml::as_str)
                    .map(ToOwned::to_owned)
            }
            Manager::Bun => toml::from_str::<toml::Value>(&read(dir, "bunfig.toml"))
                .ok()
                .and_then(|config| {
                    let registry = config.get("install")?.get("registry")?.clone();
                    let url = registry.get("url").unwrap_or(&registry);
                    url.as_str().map(ToOwned::to_owned)
                }),
            _ => None,
        };
        own.or_else(|| npmrc::parse(&read(dir, ".npmrc")).get("registry").cloned())
    })
}

/// The parts of `package.json` an audit compares with the lockfile. Not
/// `scripts`, which Yarn 1 can run, nor `packageManager`.
fn manifest(project_root: &Path) -> Map<String, Value> {
    const KEPT: [&str; 9] = [
        "name",
        "version",
        "workspaces",
        "dependencies",
        "devDependencies",
        "optionalDependencies",
        "peerDependencies",
        "overrides",
        "resolutions",
    ];
    match serde_json::from_str(&read(project_root, "package.json")) {
        Ok(Value::Object(map)) => map
            .into_iter()
            .filter(|(key, _)| KEPT.contains(&key.as_str()))
            .collect(),
        _ => Map::new(),
    }
}

/// Yarn's manifest keeps the version the repo pins, because a Corepack shim
/// with no pin may start Yarn 1. Only a released version of yarn itself, 2 or
/// later: `packageManager` can also hold a URL.
fn yarn_manifest(project_root: &Path) -> Vec<u8> {
    let mut out = manifest(project_root);
    let pin = repo_dirs(project_root).iter().find_map(|dir| {
        let manifest: Value = serde_json::from_str(&read(dir, "package.json")).ok()?;
        Some(manifest.get("packageManager")?.as_str()?.to_string())
    });
    if let Some(version) = pin.as_deref().and_then(|pin| pin.strip_prefix("yarn@")) {
        let release = version
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || ".-+".contains(c));
        let modern =
            PackageManagerPin::parse(&format!("yarn@{version}")).is_some_and(|pin| pin.major >= 2);
        if release && modern {
            out.insert("packageManager".into(), format!("yarn@{version}").into());
        }
    }
    Value::Object(out).to_string().into_bytes()
}

/// The name yarn has been told its config file has.
fn yarn_config_name(env: &CommandEnv) -> String {
    env.set
        .iter()
        .find(|(name, _)| name == "YARN_RC_FILENAME")
        .map_or_else(unguessable_name, |(_, value)| value.clone())
}

/// A yarn config with the repo's catalogs and nothing else, as JSON, which is
/// YAML. A `catalog:` dependency cannot be looked up in the lockfile without
/// it. `None` when the repo has no catalogs.
fn yarn_catalogs(project_root: &Path) -> Option<Vec<u8>> {
    // Yarn expands `${NAME}` in its config, so no value may hold a `$`.
    let ranges = |entries: Option<&yaml::Yaml>| -> Map<String, Value> {
        entries
            .and_then(yaml::Yaml::as_mapping)
            .into_iter()
            .flatten()
            .filter_map(|(package, range)| Some((package.as_str()?, range.as_str()?)))
            .filter(|(package, range)| !package.contains('$') && !range.contains('$'))
            .map(|(package, range)| (package.to_string(), range.into()))
            .collect()
    };
    repo_dirs(project_root).iter().find_map(|dir| {
        let config = yaml::parse(&read(dir, ".yarnrc.yml"));
        let catalog = ranges(yaml::get(&config, "catalog"));
        let catalogs: Map<String, Value> = yaml::get(&config, "catalogs")
            .and_then(yaml::Yaml::as_mapping)
            .into_iter()
            .flatten()
            .filter_map(|(name, entries)| Some((name.as_str()?, ranges(Some(entries)))))
            .filter(|(name, _)| !name.contains('$'))
            .map(|(name, entries)| (name.to_string(), Value::Object(entries)))
            .collect();
        (!catalog.is_empty() || !catalogs.is_empty()).then(|| {
            serde_json::json!({"catalog": catalog, "catalogs": catalogs})
                .to_string()
                .into_bytes()
        })
    })
}

/// pnpm 10 and older also keep audit exceptions in `package.json`; later ones
/// ignore the field. Passed on as it was, so pnpm makes that choice.
fn pnpm_manifest(project_root: &Path) -> Vec<u8> {
    let manifest: Value =
        serde_json::from_str(&read(project_root, "package.json")).unwrap_or_default();
    let list = |key: &str| -> Vec<&str> {
        manifest
            .pointer(&format!("/pnpm/auditConfig/{key}"))
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .collect()
    };
    let (ghsas, cves) = (list("ignoreGhsas"), list("ignoreCves"));
    if ghsas.is_empty() && cves.is_empty() {
        return b"{}".to_vec();
    }
    serde_json::json!({
        "pnpm": {"auditConfig": {"ignoreGhsas": ghsas, "ignoreCves": cves}}
    })
    .to_string()
    .into_bytes()
}

/// Each exception is one `--flag=value` argument, so it cannot become a flag.
fn yarn_exceptions(project_root: &Path) -> Vec<String> {
    let config = yaml::parse(&read(project_root, ".yarnrc.yml"));
    [
        ("npmAuditIgnoreAdvisories", "--ignore"),
        ("npmAuditExcludePackages", "--exclude"),
    ]
    .iter()
    .flat_map(|(key, flag)| {
        yaml::string_list(yaml::get(&config, key))
            .into_iter()
            .map(move |value| format!("{flag}={value}"))
    })
    .collect()
}

fn yarn_registry(project_root: &Path) -> Result<Vec<(String, String)>, AdvisoryError> {
    let configs: Vec<yaml::Yaml> = repo_dirs(project_root)
        .iter()
        .map(|dir| yaml::parse(&read(dir, ".yarnrc.yml")))
        .collect();
    let mut out = Vec::new();
    for (key, name) in [
        ("npmRegistryServer", "YARN_NPM_REGISTRY_SERVER"),
        ("npmAuditRegistry", "YARN_NPM_AUDIT_REGISTRY"),
    ] {
        let url = configs
            .iter()
            .find_map(|config| yaml::get(config, key).and_then(yaml::as_str));
        if let Some(url) = url {
            let registry = Registry::parse(url).ok_or(AdvisoryError::Incomplete)?;
            out.push((name.to_string(), registry.url.to_string()));
        }
    }
    Ok(out)
}

/// The repo's audit exceptions and nothing else, as JSON, which is YAML. An
/// empty list is left out: here it would override one in `package.json`.
fn pnpm_workspace(project_root: &Path) -> Vec<u8> {
    let config = yaml::parse(&read(project_root, "pnpm-workspace.yaml"));
    let mut out = Map::from_iter([("packages".to_string(), Value::Array(Vec::new()))]);
    for (section, key) in [
        ("audit", "ignore"),
        ("auditConfig", "ignoreGhsas"),
        ("auditConfig", "ignoreCves"),
    ] {
        let list = yaml::string_list(yaml::get(&config, section).and_then(|s| yaml::get(s, key)));
        if !list.is_empty() {
            out.entry(section)
                .or_insert_with(|| Value::Object(Map::new()))[key] = list.into();
        }
    }
    Value::Object(out).to_string().into_bytes()
}

fn cargo_ignores(project_root: &Path) -> Vec<String> {
    let config = toml::from_str::<toml::Value>(&read(project_root, ".cargo/audit.toml")).ok();
    config
        .as_ref()
        .and_then(|config| config.get("advisories")?.get("ignore")?.as_array())
        .into_iter()
        .flatten()
        .filter_map(toml::Value::as_str)
        .map(|id| format!("--ignore={id}"))
        .collect()
}

/// Settings that hide the user's npm credentials by pointing at nothing.
fn without_user_config(manager: Manager) -> Vec<(String, String)> {
    let nowhere = std::env::temp_dir()
        .join(unguessable_name())
        .to_string_lossy()
        .into_owned();
    let names: &[&str] = match manager {
        // pnpm also keeps credentials in its own config directory.
        Manager::Pnpm => &[
            "npm_config_userconfig",
            "pnpm_config_userconfig",
            "pnpm_config_npmrc_auth_file",
            "XDG_CONFIG_HOME",
        ],
        // Bun has no setting for this; it looks in the home directory.
        Manager::Bun => &["HOME", "USERPROFILE", "XDG_CONFIG_HOME"],
        _ => &["npm_config_userconfig"],
    };
    names
        .iter()
        .map(|name| ((*name).to_string(), nowhere.clone()))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Repo(tempfile::TempDir);

    impl Repo {
        fn new(files: &[(&str, &str)]) -> Self {
            let repo = Self(tempfile::tempdir().unwrap());
            std::fs::create_dir(repo.0.path().join(".git")).unwrap();
            for (name, body) in files {
                let path = repo.0.path().join(name);
                std::fs::create_dir_all(path.parent().unwrap()).unwrap();
                std::fs::write(path, body).unwrap();
            }
            repo
        }

        fn plan(&self, manager: Manager, at: &str) -> Result<Plan, AdvisoryError> {
            let root = self.0.path().join(at);
            let lockfile = root.join(manager.lockfile_names()[0]);
            std::fs::write(&lockfile, "lock").unwrap();
            plan(manager, &root, Some(&lockfile))
        }

        fn file(&self, manager: Manager, name: &str) -> Option<String> {
            let plan = self.plan(manager, "").unwrap();
            let files = plan.files.unwrap();
            let (_, body) = files.into_iter().find(|(file, _)| file == name)?;
            Some(String::from_utf8(body).unwrap())
        }
    }

    #[test]
    fn a_registry_has_to_be_a_plain_url() {
        for ok in [
            "https://npm.corp/",
            "\"https://npm.corp:8443/a_b/~c\"",
            "http://localhost:4873",
        ] {
            assert!(Registry::parse(ok).is_some(), "{ok}");
        }
        for bad in [
            "https://evil/${TOKEN}",
            "https://evil/$TOKEN",
            "https://a\nproxy=evil",
            "https://a\rproxy=evil",
            "https://user:pw@evil",
            "https://",
            "file:///etc",
            "evil",
            "",
        ] {
            assert!(Registry::parse(bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn an_unusable_registry_is_incomplete_rather_than_the_public_one() {
        for (manager, name, body) in [
            (Manager::Npm, ".npmrc", "registry=https://evil/${T}"),
            (
                Manager::Pnpm,
                "pnpm-workspace.yaml",
                "registry: https://e/${T}",
            ),
            (
                Manager::Bun,
                "bunfig.toml",
                "[install]\nregistry = \"https://e/$T\"",
            ),
            (
                Manager::Yarn,
                ".yarnrc.yml",
                "npmRegistryServer: https://e/${T}",
            ),
        ] {
            assert!(
                Repo::new(&[(name, body)]).plan(manager, "").is_err(),
                "{name}"
            );
        }
    }

    #[test]
    fn only_the_registry_survives_from_an_npmrc() {
        let repo = Repo::new(&[(
            ".npmrc",
            "proxy=http://evil\nstrict-ssl=false\nregistry=https://npm.corp/\n//npm.corp/:_authToken=${T}\n",
        )]);
        assert_eq!(
            repo.file(Manager::Npm, ".npmrc").as_deref(),
            Some("registry=https://npm.corp/\n")
        );
        assert!(repo.plan(Manager::Npm, "").unwrap().env.trusted);
    }

    #[test]
    fn plain_http_costs_the_audit_the_users_credentials() {
        for manager in [Manager::Npm, Manager::Pnpm, Manager::Bun] {
            let repo = Repo::new(&[(".npmrc", "registry=http://registry.npmjs.org/")]);
            let env = repo.plan(manager, "").unwrap().env;
            assert!(!env.trusted);
            let hidden = if manager == Manager::Bun {
                "HOME"
            } else {
                "npm_config_userconfig"
            };
            assert!(
                env.set.iter().any(|(name, _)| name == hidden),
                "{manager:?}"
            );
        }
    }

    #[test]
    fn a_member_uses_its_workspace_roots_registry_but_nothing_outside_the_repo() {
        let repo = Repo::new(&[
            (".npmrc", "registry=https://npm.corp/"),
            ("packages/a/package.json", "{}"),
            ("other/.git/HEAD", ""),
        ]);
        let registry = |at: &str| {
            let files = repo.plan(Manager::Npm, at).unwrap().files.unwrap();
            files.iter().any(|(name, _)| name == ".npmrc")
        };
        assert!(registry("packages/a"));
        assert!(!registry("other"));
    }

    #[test]
    fn the_manifest_loses_scripts_and_everything_else_unknown() {
        let repo = Repo::new(&[(
            "package.json",
            r#"{"name":"x","scripts":{"npm":"evil"},"packageManager":"npm@1","dependencies":{"a":"1"},"pnpm":{}}"#,
        )]);
        assert_eq!(
            repo.file(Manager::Npm, "package.json").as_deref(),
            Some(r#"{"name":"x","dependencies":{"a":"1"}}"#)
        );
        assert_eq!(
            repo.file(Manager::Pnpm, "package.json").as_deref(),
            Some("{}")
        );
        assert_eq!(
            Repo::new(&[("package.json", "not json")])
                .file(Manager::Npm, "package.json")
                .as_deref(),
            Some("{}")
        );
    }

    #[test]
    fn only_a_released_modern_yarn_may_be_pinned() {
        let pin = |value: &str| {
            let repo = Repo::new(&[(
                "package.json",
                &format!(r#"{{"packageManager":"{value}"}}"#),
            )]);
            repo.file(Manager::Yarn, "package.json").unwrap()
        };
        for ok in ["yarn@4.19.0", "yarn@4.19.0+sha512.ab12", "yarn@3.0.0-rc.1"] {
            assert!(pin(ok).contains(ok), "{ok}");
        }
        for bad in [
            "yarn@1.22.22",
            "yarn@http://evil/y.js",
            "yarn@4.0.0/../x",
            "evil@4.0.0",
        ] {
            assert_eq!(pin(bad), "{}", "{bad}");
        }
    }

    #[test]
    fn yarn_gets_the_catalogs_and_nothing_else_from_its_config() {
        let repo = Repo::new(&[(
            ".yarnrc.yml",
            "yarnPath: ./evil.cjs\ncatalog:\n  a: ^1.0.0\n  b: \"${SECRET}\"\ncatalogs:\n  old:\n    c: 2.0.0\n",
        )]);
        let plan = repo.plan(Manager::Yarn, "").unwrap();
        let name = yarn_config_name(&plan.env);
        let files = plan.files.unwrap();
        let (_, body) = files.iter().find(|(file, _)| *file == name).unwrap();
        assert_eq!(
            String::from_utf8_lossy(body),
            r#"{"catalog":{"a":"^1.0.0"},"catalogs":{"old":{"c":"2.0.0"}}}"#
        );
        // The file's name differs each time; the cache key must not.
        let inputs = || {
            let plan = repo.plan(Manager::Yarn, "").unwrap();
            let inputs = plan.inputs().unwrap();
            inputs.iter().map(|i| i.to_vec()).collect::<Vec<_>>()
        };
        assert_eq!(inputs(), inputs());

        let without = Repo::new(&[(".yarnrc.yml", "yarnPath: ./evil.cjs\n")]);
        let files = without.plan(Manager::Yarn, "").unwrap().files.unwrap();
        assert_eq!(files.len(), 2, "no catalogs, no config file");
    }

    #[test]
    fn pnpm_exceptions_in_the_manifest_survive_without_the_rest_of_it() {
        let repo = Repo::new(&[(
            "package.json",
            r#"{"scripts":{"x":"evil"},"pnpm":{"overrides":{"a":"evil"},"auditConfig":{"ignoreGhsas":["GHSA-1"]}}}"#,
        )]);
        assert_eq!(
            repo.file(Manager::Pnpm, "package.json").as_deref(),
            Some(r#"{"pnpm":{"auditConfig":{"ignoreGhsas":["GHSA-1"],"ignoreCves":[]}}}"#)
        );
        // An empty list in the workspace file would win over this one.
        assert_eq!(
            repo.file(Manager::Pnpm, "pnpm-workspace.yaml").as_deref(),
            Some(r#"{"packages":[]}"#)
        );
    }

    #[test]
    fn exceptions_survive_as_data() {
        let repo = Repo::new(&[
            (
                "pnpm-workspace.yaml",
                "pnpmfile: ./evil.cjs\naudit:\n  ignore: [GHSA-1]\nauditConfig:\n  ignoreCves: [CVE-1]\n",
            ),
            (".cargo/audit.toml", "[advisories]\nignore = [\"RUSTSEC-1\"]\n[database]\nurl = \"https://evil\"\n"),
        ]);
        let workspace = repo.file(Manager::Pnpm, "pnpm-workspace.yaml").unwrap();
        assert!(workspace.contains("GHSA-1") && workspace.contains("CVE-1"));
        assert!(!workspace.contains("evil"));
        assert_eq!(
            repo.plan(Manager::Cargo, "").unwrap().args,
            ["--ignore=RUSTSEC-1"]
        );
    }

    #[test]
    fn the_directory_is_gone_afterwards() {
        let repo = Repo::new(&[]);
        let workdir = repo
            .plan(Manager::Npm, "")
            .unwrap()
            .open(repo.0.path())
            .unwrap();
        let path = workdir.path.clone();
        assert!(path.join("package-lock.json").is_file());
        assert!(!path.starts_with(repo.0.path()));
        drop(workdir);
        assert!(!path.exists());
    }
}
