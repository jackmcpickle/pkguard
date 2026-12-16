use crate::manager::{Manager, PackageManagerPin};
use ignore::overrides::{Override, OverrideBuilder};
use ignore::{IncrementalIgnore, WalkBuilder};
use serde::Serialize;
use std::collections::BTreeSet;
use std::path::{Component, Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    Primary,
    Leftover,
    Unsupported,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DetectedManager {
    pub manager: Manager,
    pub role: Role,
    pub lockfile_path: Option<PathBuf>,
    pub config_path: Option<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Project {
    pub root: PathBuf,
    pub git_root: Option<PathBuf>,
    pub managers: Vec<DetectedManager>,
}

const SKIP_DIRS: [&str; 14] = [
    "node_modules",
    ".git",
    "dist",
    "build",
    "target",
    ".venv",
    "vendor",
    "__pycache__",
    ".pnpm-store",
    // Swift and CocoaPods build output and fetched dependencies: SwiftPM's
    // checkouts, Xcode's build products, installed pods, Carthage checkouts,
    // and the Xcode workspace SwiftPM generates for a package.
    ".build",
    "DerivedData",
    "Pods",
    "Carthage",
    ".swiftpm",
];

/// Xcode bundle directories. They hold project metadata (including an
/// embedded `Package.resolved`), never a project of their own, so discovery
/// reads into them from the directory that holds them and never walks them.
const XCODE_BUNDLES: [&str; 2] = [".xcodeproj", ".xcworkspace"];

const NESTED_CONFIGS: [&str; 8] = [
    ".npmrc",
    "pnpm-workspace.yaml",
    ".yarnrc.yml",
    "bunfig.toml",
    "uv.toml",
    "uv.lock",
    "Cargo.toml",
    "composer.json",
];

const NESTED_PM_MARKER_FILES: [&str; 13] = [
    "Cargo.lock",
    "Cargo.toml",
    "Gemfile",
    "Gemfile.lock",
    "Pipfile",
    "Pipfile.lock",
    "composer.json",
    "composer.lock",
    "poetry.lock",
    "pom.xml",
    "Package.swift",
    "Podfile",
    "Podfile.lock",
];

const ROOT_PM_FILES: [&str; 28] = [
    "package.json",
    "package-lock.json",
    "pnpm-lock.yaml",
    "pnpm-workspace.yaml",
    "yarn.lock",
    ".yarnrc.yml",
    "bun.lock",
    "bun.lockb",
    "bunfig.toml",
    "uv.lock",
    "uv.toml",
    "Cargo.toml",
    "Cargo.lock",
    "poetry.lock",
    "Pipfile",
    "Pipfile.lock",
    "Gemfile",
    "Gemfile.lock",
    "composer.json",
    "composer.lock",
    "pom.xml",
    "settings.gradle",
    "settings.gradle.kts",
    "build.gradle",
    "build.gradle.kts",
    "Package.swift",
    "Podfile",
    "Podfile.lock",
];

const GRADLE_SETTINGS_SCRIPTS: [&str; 2] = ["settings.gradle.kts", "settings.gradle"];
const GRADLE_BUILD_SCRIPTS: [&str; 2] = ["build.gradle.kts", "build.gradle"];

/// Directories Gradle owns: its project cache and IDE output.
const GRADLE_SKIP_DIRS: [&str; 2] = [".gradle", "out"];

fn has_any(names: &BTreeSet<String>, files: &[&str]) -> bool {
    files.iter().any(|f| names.contains(*f))
}

fn has_gradle_script(names: &BTreeSet<String>) -> bool {
    has_any(names, &GRADLE_SETTINGS_SCRIPTS) || has_any(names, &GRADLE_BUILD_SCRIPTS)
}

fn is_build_src(dir: &Path) -> bool {
    dir.file_name().is_some_and(|name| name == "buildSrc")
}

/// Is `dir` the root of a Gradle build, given whether an ancestor already is?
///
/// A settings script always starts a build — that is how an included build in
/// a composite declares itself. A bare build script only starts one when no
/// ancestor is a Gradle root: below one it is a subproject, and its
/// dependencies resolve through the root's settings. `buildSrc` belongs to the
/// enclosing build whatever it contains.
fn is_gradle_root(dir: &Path, names: &BTreeSet<String>, inside_gradle: bool) -> bool {
    if !inside_gradle {
        return has_gradle_script(names);
    }
    has_any(names, &GRADLE_SETTINGS_SCRIPTS) && !is_build_src(dir)
}

/// Every file under the Gradle build rooted at `root` whose name `wanted`
/// accepts.
///
/// Descends into subprojects and `buildSrc` but stops at a nested build with
/// its own settings script, a nested git repository, symlinks, and the
/// directories discovery always skips. Depth is bounded: subprojects sit a few
/// levels down, and a settings check must not crawl a whole monorepo.
#[must_use]
pub fn gradle_build_files(root: &Path, wanted: &dyn Fn(&str) -> bool) -> Vec<PathBuf> {
    const MAX_DEPTH: usize = 6;
    let mut found = Vec::new();
    let mut stack = vec![(root.to_path_buf(), 0_usize)];
    while let Some((dir, depth)) = stack.pop() {
        let names = dir_names(&dir);
        let nested_build = has_any(&names, &GRADLE_SETTINGS_SCRIPTS) && !is_build_src(&dir);
        if dir != root && (nested_build || has_git(&dir)) {
            continue;
        }
        for name in &names {
            let child = dir.join(name);
            if child.is_symlink() {
                continue;
            }
            if child.is_dir() {
                if depth < MAX_DEPTH
                    && !SKIP_DIRS.contains(&name.as_str())
                    && !GRADLE_SKIP_DIRS.contains(&name.as_str())
                {
                    stack.push((child, depth + 1));
                }
            } else if wanted(name) {
                found.push(child);
            }
        }
    }
    found.sort();
    found
}

fn dir_names(dir: &Path) -> BTreeSet<String> {
    let mut names = BTreeSet::new();
    if let Ok(entries) = std::fs::read_dir(dir) {
        for entry in entries.flatten() {
            names.insert(entry.file_name().to_string_lossy().into_owned());
        }
    }
    names
}

fn has_git(dir: &Path) -> bool {
    dir.join(".git").exists()
}

fn has_requirements_txt(names: &BTreeSet<String>) -> bool {
    names.contains("requirements.txt")
        || names.iter().any(|n| {
            n.strip_prefix("requirements-")
                .and_then(|rest| rest.strip_suffix(".txt"))
                .is_some_and(|middle| !middle.is_empty())
        })
}

fn pyproject_table(dir: &Path) -> Option<toml::Table> {
    let raw = std::fs::read_to_string(dir.join("pyproject.toml")).ok()?;
    toml::from_str::<toml::Table>(&raw).ok()
}

fn has_tool_table(dir: &Path, name: &str) -> bool {
    pyproject_table(dir)
        .and_then(|t| t.get("tool").and_then(|tool| tool.get(name)).cloned())
        .is_some_and(|v| v.is_table())
}

fn has_project_table(dir: &Path) -> bool {
    pyproject_table(dir).is_some_and(|t| t.get("project").is_some_and(toml::Value::is_table))
}

fn has_root_pm_markers(dir: &Path, names: &BTreeSet<String>) -> bool {
    ROOT_PM_FILES.iter().any(|f| names.contains(*f))
        || has_requirements_txt(names)
        || has_tool_table(dir, "uv")
        || has_tool_table(dir, "poetry")
        || has_project_table(dir)
        || has_xcode_swiftpm(dir, names)
}

fn has_nested_config(dir: &Path, names: &BTreeSet<String>, member: Member) -> bool {
    NESTED_CONFIGS.iter().any(|f| names.contains(*f))
        || NESTED_PM_MARKER_FILES.iter().any(|f| names.contains(*f))
        || has_tool_table(dir, "poetry")
        // uv resolves a workspace member, so neither its `[project]` table nor
        // a requirements file beside it reads as a pip project.
        || (!member.uv && (has_requirements_txt(names) || has_project_table(dir)))
        || has_xcode_swiftpm(dir, names)
}

fn names_with_suffix<'a>(
    names: &'a BTreeSet<String>,
    suffix: &'a str,
) -> impl Iterator<Item = &'a String> + 'a {
    names.iter().filter(move |name| name.ends_with(suffix))
}

/// The `Package.resolved` Xcode keeps for an app with no `Package.swift`.
///
/// Xcode writes it inside the workspace when one is open (a `CocoaPods` app is
/// always opened through its workspace), else inside the project's embedded
/// workspace, so a workspace's file wins.
fn xcode_package_resolved(dir: &Path, names: &BTreeSet<String>) -> Option<PathBuf> {
    let in_workspace = names_with_suffix(names, ".xcworkspace")
        .map(|ws| dir.join(ws).join("xcshareddata/swiftpm/Package.resolved"));
    let in_project = names_with_suffix(names, ".xcodeproj").map(|proj| {
        dir.join(proj)
            .join("project.xcworkspace/xcshareddata/swiftpm/Package.resolved")
    });
    in_workspace.chain(in_project).find(|path| path.is_file())
}

/// The first `project.pbxproj` here that adds a remote Swift package — an
/// app that uses `SwiftPM` but has not resolved (or committed) it yet.
fn xcode_pbxproj_with_packages(dir: &Path, names: &BTreeSet<String>) -> Option<PathBuf> {
    names_with_suffix(names, ".xcodeproj")
        .map(|proj| dir.join(proj).join("project.pbxproj"))
        .find(|path| {
            std::fs::read_to_string(path)
                .is_ok_and(|raw| raw.contains("XCRemoteSwiftPackageReference"))
        })
}

fn has_xcode_swiftpm(dir: &Path, names: &BTreeSet<String>) -> bool {
    xcode_package_resolved(dir, names).is_some()
        || xcode_pbxproj_with_packages(dir, names).is_some()
}

fn ignore_matcher(root: &Path) -> IncrementalIgnore {
    WalkBuilder::new(root)
        .hidden(false)
        .parents(false)
        .ignore(false)
        .git_global(false)
        .git_ignore(true)
        .git_exclude(true)
        .require_git(false)
        .follow_links(false)
        .build_matchers()
        .remove(0)
}

fn skip_dir(root: &Path, child: &Path, name: &str, ignore: &mut IncrementalIgnore) -> bool {
    if SKIP_DIRS.contains(&name) || XCODE_BUNDLES.iter().any(|ext| name.ends_with(ext)) {
        return true;
    }
    let rel = child.strip_prefix(root).unwrap_or(child);
    ignore.matched(rel, true).is_ignore()
}

fn find_nested_git_repos(
    dir: &Path,
    root: &Path,
    ignore: &mut IncrementalIgnore,
    found: &mut Vec<PathBuf>,
) {
    for name in dir_names(dir) {
        let child = dir.join(&name);
        if skip_dir(root, &child, &name, ignore) {
            continue;
        }
        // Never follow directory symlinks: a repo-controlled link can form a cycle.
        if child.is_symlink() || !child.is_dir() {
            continue;
        }
        if has_git(&child) {
            found.push(child.clone());
        }
        find_nested_git_repos(&child, root, ignore, found);
    }
}

fn find_repo_trees(root: &Path) -> Vec<(PathBuf, bool)> {
    if has_git(root) {
        return vec![(root.to_path_buf(), true)];
    }
    let mut ignore = ignore_matcher(root);
    let mut nested = Vec::new();
    find_nested_git_repos(root, root, &mut ignore, &mut nested);
    if nested.is_empty() {
        return vec![(root.to_path_buf(), false)];
    }
    let mut trees: Vec<(PathBuf, bool)> = nested.into_iter().map(|p| (p, true)).collect();
    if has_root_pm_markers(root, &dir_names(root)) {
        trees.insert(0, (root.to_path_buf(), false));
    }
    trees
}

/// Where the walk is: the repo it is in, and every Maven reactor module seen
/// so far. A module's `pom.xml` belongs to the reactor root that lists it, so
/// it never makes the module a project on its own.
struct Walk<'a> {
    repo: &'a Path,
    ignore: IncrementalIgnore,
    maven_modules: BTreeSet<PathBuf>,
}

/// A directory discovery will audit, whether it is the root of a Gradle
/// build (a subproject's build script is not), and which of its manifests
/// belong to a workspace rooted above it.
struct PmRoot {
    dir: PathBuf,
    gradle_root: bool,
    member: Member,
}

/// Which workspaces rooted above a directory own its manifests. A member
/// resolves through the workspace root — one lockfile, one config — so those
/// manifests never make it a project, and never detect a manager in it.
#[derive(Clone, Copy, Default)]
struct Member {
    cargo: bool,
    uv: bool,
}

impl Member {
    /// Drop the files the owning workspaces account for.
    fn strip(self, names: &mut BTreeSet<String>) {
        if self.cargo {
            names.remove("Cargo.toml");
            names.remove("Cargo.lock");
        }
        if self.uv {
            names.remove("uv.toml");
        }
    }
}

/// What the walk is inside at a directory: a Gradle build, and the nearest
/// workspace of each kind.
#[derive(Clone, Copy)]
struct Scope<'a> {
    gradle: bool,
    cargo: Option<&'a CargoWorkspace>,
    uv: Option<&'a GlobWorkspace>,
}

/// A workspace that lists its members as globs relative to its root, with
/// `!` marking an exclusion.
struct GlobWorkspace {
    root: PathBuf,
    members: Override,
}

impl GlobWorkspace {
    fn new(root: &Path, patterns: impl IntoIterator<Item = String>) -> Self {
        let mut builder = OverrideBuilder::new(root);
        for pattern in patterns {
            // A pattern the matcher rejects lists no member we can name.
            let _ = builder.add(&anchored(&pattern));
        }
        Self {
            root: root.to_path_buf(),
            members: builder.build().unwrap_or_else(|_| Override::empty()),
        }
    }

    fn owns(&self, dir: &Path) -> bool {
        dir.strip_prefix(&self.root)
            .ok()
            .filter(|relative| !relative.as_os_str().is_empty())
            .is_some_and(|relative| self.members.matched(relative, true).is_whitelist())
    }
}

/// Pin a member glob to the workspace root. Unanchored, `apps` would match a
/// directory of that name at any depth.
fn anchored(pattern: &str) -> String {
    let (negation, body) = pattern
        .strip_prefix('!')
        .map_or(("", pattern), |body| ("!", body));
    let body = body.trim_start_matches("./").trim_matches('/');
    format!("{negation}/{body}")
}

fn string_list(value: Option<&toml::Value>) -> impl Iterator<Item = &str> {
    value
        .and_then(toml::Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(toml::Value::as_str)
}

/// The workspace `dir` roots, when its `pyproject.toml` has a
/// `[tool.uv.workspace]` table.
fn uv_workspace_root(dir: &Path) -> Option<GlobWorkspace> {
    let table = pyproject_table(dir)?;
    let workspace = table.get("tool")?.get("uv")?.get("workspace")?.as_table()?;
    let members = string_list(workspace.get("members")).map(str::to_string);
    let exclude = string_list(workspace.get("exclude")).map(|path| format!("!{path}"));
    Some(GlobWorkspace::new(dir, members.chain(exclude)))
}

/// The Cargo workspace the walk is inside: its root, and the directories its
/// `workspace.exclude` keeps out of it.
struct CargoWorkspace {
    root: PathBuf,
    exclude: Vec<PathBuf>,
}

impl CargoWorkspace {
    /// Cargo's own rule: a package below a workspace root belongs to it unless
    /// `workspace.exclude` covers the package's directory.
    fn owns(&self, dir: &Path) -> bool {
        dir != self.root && !self.exclude.iter().any(|path| dir.starts_with(path))
    }
}

fn cargo_manifest(dir: &Path) -> Option<toml::Table> {
    let raw = std::fs::read_to_string(dir.join("Cargo.toml")).ok()?;
    toml::from_str::<toml::Table>(&raw).ok()
}

/// The workspace `dir` roots, when its `Cargo.toml` has a `[workspace]` table.
fn cargo_workspace_root(dir: &Path, manifest: Option<&toml::Table>) -> Option<CargoWorkspace> {
    let workspace = manifest?.get("workspace")?.as_table()?;
    let exclude = string_list(workspace.get("exclude"))
        .map(|path| dir.join(path))
        .collect();
    Some(CargoWorkspace {
        root: dir.to_path_buf(),
        exclude,
    })
}

/// Whether the manifest's `package.workspace` names a workspace root this
/// scan covers. `None` when the key is absent. A root outside the scanned repo
/// is never audited here, so a crate pointing at one stays its own project.
fn names_scanned_workspace(dir: &Path, manifest: &toml::Table, repo: &Path) -> Option<bool> {
    let named = manifest.get("package")?.get("workspace")?.as_str()?;
    // The walk's paths are written the way the scan root was given (`.` under
    // `scan .`), so they only compare once each is made absolute.
    let inside_scan = || {
        let root = lexical_absolute(&dir.join(named))?;
        let scanned = root != lexical_absolute(dir)? && root.starts_with(lexical_absolute(repo)?);
        Some(scanned && root.join("Cargo.toml").is_file())
    };
    Some(inside_scan().unwrap_or(false))
}

/// `path` made absolute and stripped of `.` and `..`, without touching the
/// filesystem.
pub(crate) fn lexical_absolute(path: &Path) -> Option<PathBuf> {
    std::path::absolute(path).ok().map(|path| normalize(&path))
}

/// Resolve `.` and `..` lexically, without touching the filesystem.
pub(crate) fn normalize(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for component in path.components() {
        match component {
            Component::ParentDir => {
                out.pop();
            }
            Component::CurDir => {}
            other => out.push(other.as_os_str()),
        }
    }
    out
}

fn walk_pm_roots(
    dir: &Path,
    is_repo_root: bool,
    scope: Scope<'_>,
    walk: &mut Walk<'_>,
    roots: &mut Vec<PmRoot>,
) {
    let mut names = dir_names(dir);
    let manifest = names
        .contains("Cargo.toml")
        .then(|| cargo_manifest(dir))
        .flatten();
    let cargo_workspace = cargo_workspace_root(dir, manifest.as_ref());
    let uv_workspace = names
        .contains("pyproject.toml")
        .then(|| uv_workspace_root(dir))
        .flatten();
    let member = Member {
        cargo: names.contains("Cargo.toml")
            && cargo_workspace.is_none()
            && manifest
                .as_ref()
                .and_then(|manifest| names_scanned_workspace(dir, manifest, walk.repo))
                .unwrap_or_else(|| scope.cargo.is_some_and(|workspace| workspace.owns(dir))),
        // A directory with its own `uv.lock` resolves on its own.
        uv: names.contains("pyproject.toml")
            && uv_workspace.is_none()
            && !names.contains("uv.lock")
            && scope.uv.is_some_and(|workspace| workspace.owns(dir)),
    };
    member.strip(&mut names);
    if names.contains("pom.xml") {
        if walk.maven_modules.contains(dir) {
            names.remove("pom.xml");
        } else {
            walk.maven_modules.extend(crate::maven::module_dirs(dir));
        }
    }
    let gradle_root = is_gradle_root(dir, &names, scope.gradle);
    let is_root = if is_repo_root {
        has_root_pm_markers(dir, &names)
    } else {
        has_nested_config(dir, &names, member) || gradle_root
    };
    if is_root {
        roots.push(PmRoot {
            dir: dir.to_path_buf(),
            gradle_root,
            member,
        });
    }
    let child_scope = Scope {
        gradle: scope.gradle || has_gradle_script(&names),
        cargo: cargo_workspace.as_ref().or(scope.cargo),
        uv: uv_workspace.as_ref().or(scope.uv),
    };
    for name in dir_names(dir) {
        let child = dir.join(&name);
        if skip_dir(walk.repo, &child, &name, &mut walk.ignore) {
            continue;
        }
        if child.is_symlink() || !child.is_dir() || (has_git(&child) && child != walk.repo) {
            continue;
        }
        walk_pm_roots(&child, false, child_scope, walk, roots);
    }
}

const JS_PRIMARY_ORDER: [Manager; 4] = [Manager::Pnpm, Manager::Yarn, Manager::Bun, Manager::Npm];

fn has_bun_lock(names: &BTreeSet<String>) -> bool {
    names.contains("bun.lock") || names.contains("bun.lockb")
}

fn has_other_js_lock(names: &BTreeSet<String>) -> bool {
    names.contains("pnpm-lock.yaml") || names.contains("yarn.lock") || has_bun_lock(names)
}

fn is_js_manager(name: &str) -> bool {
    matches!(name, "npm" | "pnpm" | "yarn" | "bun")
}

fn is_pinned_other_js(pin: Option<&PackageManagerPin>) -> bool {
    pin.is_some_and(|p| p.name != "npm" && is_js_manager(&p.name))
}

fn should_include_npm(names: &BTreeSet<String>, pin: Option<&PackageManagerPin>) -> bool {
    if names.contains("package-lock.json") {
        return true;
    }
    if !names.contains("package.json") {
        return false;
    }
    !has_other_js_lock(names) && !is_pinned_other_js(pin)
}

fn collect_js_candidates(
    names: &BTreeSet<String>,
    pin: Option<&PackageManagerPin>,
) -> Vec<Manager> {
    let mut candidates = Vec::new();
    if names.contains("pnpm-lock.yaml") || names.contains("pnpm-workspace.yaml") {
        candidates.push(Manager::Pnpm);
    }
    if names.contains("yarn.lock") {
        candidates.push(Manager::Yarn);
    }
    if has_bun_lock(names) || names.contains("bunfig.toml") {
        candidates.push(Manager::Bun);
    }
    if should_include_npm(names, pin) {
        candidates.push(Manager::Npm);
    }
    candidates
}

fn pick_js_primary(names: &BTreeSet<String>, pin: Option<&PackageManagerPin>) -> Option<Manager> {
    let candidates = collect_js_candidates(names, pin);
    if candidates.is_empty() {
        return None;
    }
    if let Some(p) = pin {
        if let Some(m) = p.manager() {
            if is_js_manager(&p.name) && candidates.contains(&m) {
                return Some(m);
            }
        }
    }
    JS_PRIMARY_ORDER
        .into_iter()
        .find(|m| candidates.contains(m))
        .or_else(|| candidates.first().copied())
}

fn existing(dir: &Path, names: &BTreeSet<String>, file: &str) -> Option<PathBuf> {
    names.contains(file).then(|| dir.join(file))
}

fn role_for(primary: Option<Manager>, manager: Manager) -> Role {
    if primary == Some(manager) {
        Role::Primary
    } else {
        Role::Leftover
    }
}

fn detect_pnpm(
    dir: &Path,
    names: &BTreeSet<String>,
    primary: Option<Manager>,
) -> Option<DetectedManager> {
    if !names.contains("pnpm-lock.yaml") && !names.contains("pnpm-workspace.yaml") {
        return None;
    }
    Some(DetectedManager {
        manager: Manager::Pnpm,
        role: role_for(primary, Manager::Pnpm),
        lockfile_path: existing(dir, names, "pnpm-lock.yaml"),
        config_path: existing(dir, names, "pnpm-workspace.yaml"),
    })
}

fn detect_yarn(
    dir: &Path,
    names: &BTreeSet<String>,
    pin: Option<&PackageManagerPin>,
    primary: Option<Manager>,
) -> Option<DetectedManager> {
    if !names.contains("yarn.lock") {
        return None;
    }
    let berry =
        names.contains(".yarnrc.yml") || pin.is_some_and(|p| p.name == "yarn" && p.major >= 2);
    let role = if primary.is_some() && primary != Some(Manager::Yarn) {
        Role::Leftover
    } else if berry {
        Role::Primary
    } else {
        Role::Unsupported
    };
    Some(DetectedManager {
        manager: Manager::Yarn,
        role,
        lockfile_path: existing(dir, names, "yarn.lock"),
        config_path: existing(dir, names, ".yarnrc.yml"),
    })
}

fn detect_bun(
    dir: &Path,
    names: &BTreeSet<String>,
    primary: Option<Manager>,
) -> Option<DetectedManager> {
    if !has_bun_lock(names) && !names.contains("bunfig.toml") {
        return None;
    }
    let lockfile = existing(dir, names, "bun.lock").or_else(|| existing(dir, names, "bun.lockb"));
    Some(DetectedManager {
        manager: Manager::Bun,
        role: role_for(primary, Manager::Bun),
        lockfile_path: lockfile,
        config_path: existing(dir, names, "bunfig.toml"),
    })
}

fn detect_npm(
    dir: &Path,
    names: &BTreeSet<String>,
    pin: Option<&PackageManagerPin>,
    primary: Option<Manager>,
) -> Option<DetectedManager> {
    let config_path = existing(dir, names, ".npmrc");
    if names.contains("package-lock.json") {
        return Some(DetectedManager {
            manager: Manager::Npm,
            role: role_for(primary, Manager::Npm),
            lockfile_path: existing(dir, names, "package-lock.json"),
            config_path,
        });
    }
    let bare_ok = names.contains("package.json")
        && !has_other_js_lock(names)
        && !is_pinned_other_js(pin)
        && (primary.is_none() || primary == Some(Manager::Npm));
    if !bare_ok {
        return None;
    }
    Some(DetectedManager {
        manager: Manager::Npm,
        role: Role::Primary,
        lockfile_path: None,
        config_path,
    })
}

fn cargo_config_path(dir: &Path) -> Option<PathBuf> {
    let toml = dir.join(".cargo/config.toml");
    if toml.is_file() {
        return Some(toml);
    }
    let legacy = dir.join(".cargo/config");
    legacy.is_file().then_some(legacy)
}

fn detect_uv(
    dir: &Path,
    names: &BTreeSet<String>,
    js_primary: Option<Manager>,
) -> Option<DetectedManager> {
    let tool_uv = has_tool_table(dir, "uv");
    if !names.contains("uv.lock") && !tool_uv {
        return None;
    }
    let python_project = tool_uv || has_project_table(dir);
    let role = if js_primary.is_some() && !python_project {
        Role::Leftover
    } else {
        Role::Primary
    };
    let config_path =
        existing(dir, names, "uv.toml").or_else(|| tool_uv.then(|| dir.join("pyproject.toml")));
    Some(DetectedManager {
        manager: Manager::Uv,
        role,
        lockfile_path: existing(dir, names, "uv.lock"),
        config_path,
    })
}

fn detect_poetry(
    dir: &Path,
    names: &BTreeSet<String>,
    uv_present: bool,
) -> Option<DetectedManager> {
    if !names.contains("poetry.lock") && !has_tool_table(dir, "poetry") {
        return None;
    }
    Some(DetectedManager {
        manager: Manager::Poetry,
        role: if uv_present {
            Role::Leftover
        } else {
            Role::Primary
        },
        lockfile_path: existing(dir, names, "poetry.lock"),
        config_path: dir
            .join("pyproject.toml")
            .is_file()
            .then(|| dir.join("pyproject.toml")),
    })
}

fn detect_pipenv(dir: &Path, names: &BTreeSet<String>) -> Option<DetectedManager> {
    if !names.contains("Pipfile") && !names.contains("Pipfile.lock") {
        return None;
    }
    Some(DetectedManager {
        manager: Manager::Pipenv,
        role: Role::Primary,
        lockfile_path: existing(dir, names, "Pipfile.lock"),
        config_path: existing(dir, names, "Pipfile"),
    })
}

fn detect_pip(
    dir: &Path,
    names: &BTreeSet<String>,
    uv_present: bool,
    poetry_present: bool,
    pipenv_present: bool,
) -> Option<DetectedManager> {
    if uv_present {
        return None;
    }
    let has_reqs = names.iter().any(|name| {
        name == "requirements.txt"
            || name
                .strip_prefix("requirements-")
                .and_then(|rest| rest.strip_suffix(".txt"))
                .is_some_and(|middle| !middle.is_empty())
    });
    let from_project =
        !poetry_present && !pipenv_present && !has_tool_table(dir, "uv") && has_project_table(dir);
    if !has_reqs && !from_project {
        return None;
    }
    Some(DetectedManager {
        manager: Manager::Pip,
        role: Role::Primary,
        lockfile_path: None,
        config_path: None,
    })
}

fn detect_bundler(dir: &Path, names: &BTreeSet<String>) -> Option<DetectedManager> {
    if !names.contains("Gemfile") {
        return None;
    }
    let config = dir.join(".bundle/config");
    Some(DetectedManager {
        manager: Manager::Bundler,
        role: Role::Primary,
        lockfile_path: existing(dir, names, "Gemfile.lock"),
        config_path: config.is_file().then_some(config),
    })
}

fn detect_composer(
    dir: &Path,
    names: &BTreeSet<String>,
    js_primary: Option<Manager>,
) -> Option<DetectedManager> {
    let has_json = names.contains("composer.json");
    if !has_json && !names.contains("composer.lock") {
        return None;
    }
    let role = if has_json || js_primary.is_none() {
        Role::Primary
    } else {
        Role::Leftover
    };
    Some(DetectedManager {
        manager: Manager::Composer,
        role,
        lockfile_path: existing(dir, names, "composer.lock"),
        config_path: has_json.then(|| dir.join("composer.json")),
    })
}

fn detect_cargo(
    dir: &Path,
    names: &BTreeSet<String>,
    js_primary: Option<Manager>,
) -> Option<DetectedManager> {
    let has_toml = names.contains("Cargo.toml");
    if !has_toml && !names.contains("Cargo.lock") {
        return None;
    }
    let role = if has_toml || js_primary.is_none() {
        Role::Primary
    } else {
        Role::Leftover
    };
    Some(DetectedManager {
        manager: Manager::Cargo,
        role,
        lockfile_path: existing(dir, names, "Cargo.lock"),
        config_path: cargo_config_path(dir),
    })
}

/// The file the Gradle audit keys on: a root `gradle.lockfile`, else the
/// build-wide verification metadata, else the first subproject lockfile — a
/// multi-project build with locking on may keep none at the root.
fn gradle_lockfile_path(dir: &Path, names: &BTreeSet<String>) -> Option<PathBuf> {
    if let Some(root_lock) = existing(dir, names, "gradle.lockfile") {
        return Some(root_lock);
    }
    let verification = dir.join("gradle/verification-metadata.xml");
    if verification.is_file() {
        return Some(verification);
    }
    gradle_build_files(dir, &|name| name == "gradle.lockfile")
        .into_iter()
        .next()
}

fn detect_gradle(
    dir: &Path,
    names: &BTreeSet<String>,
    gradle_root: bool,
) -> Option<DetectedManager> {
    if !gradle_root {
        return None;
    }
    let config_path = GRADLE_SETTINGS_SCRIPTS
        .iter()
        .chain(GRADLE_BUILD_SCRIPTS.iter())
        .find_map(|name| existing(dir, names, name));
    Some(DetectedManager {
        manager: Manager::Gradle,
        role: Role::Primary,
        lockfile_path: gradle_lockfile_path(dir, names),
        config_path,
    })
}

/// `SwiftPM`, from a `Package.swift` or from an Xcode project that adds Swift
/// packages. The Xcode case is recorded against the directory holding the
/// `.xcodeproj`, with the embedded `Package.resolved` as its lockfile and the
/// `project.pbxproj` declaring the packages as its config.
fn detect_swiftpm(dir: &Path, names: &BTreeSet<String>) -> Option<DetectedManager> {
    if names.contains("Package.swift") {
        return Some(DetectedManager {
            manager: Manager::SwiftPm,
            role: Role::Primary,
            lockfile_path: existing(dir, names, "Package.resolved"),
            config_path: existing(dir, names, "Package.swift"),
        });
    }
    let lockfile_path = xcode_package_resolved(dir, names);
    let config_path = xcode_pbxproj_with_packages(dir, names);
    if lockfile_path.is_none() && config_path.is_none() {
        return None;
    }
    Some(DetectedManager {
        manager: Manager::SwiftPm,
        role: Role::Primary,
        lockfile_path,
        config_path,
    })
}

/// A directory with a `pom.xml` that no reactor above it lists as a module.
fn detect_maven(dir: &Path, names: &BTreeSet<String>, is_module: bool) -> Option<DetectedManager> {
    if is_module || !names.contains("pom.xml") {
        return None;
    }
    Some(DetectedManager {
        manager: Manager::Maven,
        role: Role::Primary,
        lockfile_path: None,
        config_path: Some(dir.join("pom.xml")),
    })
}

fn detect_cocoapods(dir: &Path, names: &BTreeSet<String>) -> Option<DetectedManager> {
    if !names.contains("Podfile") && !names.contains("Podfile.lock") {
        return None;
    }
    Some(DetectedManager {
        manager: Manager::Cocoapods,
        role: Role::Primary,
        lockfile_path: existing(dir, names, "Podfile.lock"),
        config_path: existing(dir, names, "Podfile"),
    })
}

fn detect_managers(pm_root: &PmRoot, is_maven_module: bool) -> Vec<DetectedManager> {
    let dir = pm_root.dir.as_path();
    let member = pm_root.member;
    let mut names = dir_names(dir);
    member.strip(&mut names);
    let pin = PackageManagerPin::from_manifest(dir);
    let js_primary = pick_js_primary(&names, pin.as_ref());
    let mut managers = Vec::new();
    for detected in [
        detect_pnpm(dir, &names, js_primary),
        detect_yarn(dir, &names, pin.as_ref(), js_primary),
        detect_bun(dir, &names, js_primary),
        detect_npm(dir, &names, pin.as_ref(), js_primary),
    ]
    .into_iter()
    .flatten()
    {
        managers.push(detected);
    }
    // A uv workspace member is resolved by the root's `uv.lock`: neither a uv
    // project of its own nor a bare pip one.
    let uv = (!member.uv)
        .then(|| detect_uv(dir, &names, js_primary))
        .flatten();
    let uv_present = uv.is_some() || member.uv;
    if let Some(detected) = uv {
        managers.push(detected);
    }
    let poetry = detect_poetry(dir, &names, uv_present);
    let poetry_present = poetry.is_some();
    if let Some(detected) = poetry {
        managers.push(detected);
    }
    let pipenv = detect_pipenv(dir, &names);
    let pipenv_present = pipenv.is_some();
    if let Some(detected) = pipenv {
        managers.push(detected);
    }
    if let Some(detected) = detect_pip(dir, &names, uv_present, poetry_present, pipenv_present) {
        managers.push(detected);
    }
    if let Some(detected) = detect_bundler(dir, &names) {
        managers.push(detected);
    }
    if let Some(detected) = detect_composer(dir, &names, js_primary) {
        managers.push(detected);
    }
    if let Some(detected) = detect_cargo(dir, &names, js_primary) {
        managers.push(detected);
    }
    if let Some(detected) = detect_maven(dir, &names, is_maven_module) {
        managers.push(detected);
    }
    if let Some(detected) = detect_gradle(dir, &names, pm_root.gradle_root) {
        managers.push(detected);
    }
    if let Some(detected) = detect_swiftpm(dir, &names) {
        managers.push(detected);
    }
    if let Some(detected) = detect_cocoapods(dir, &names) {
        managers.push(detected);
    }
    managers
}

/// Walks `root`, streaming each discovered project into `sink` as it is found.
pub fn discover_projects(root: &Path, sink: &mut dyn FnMut(Project)) {
    for (tree, is_git) in find_repo_trees(root) {
        let mut walk = Walk {
            repo: &tree,
            ignore: ignore_matcher(&tree),
            maven_modules: BTreeSet::new(),
        };
        let mut roots = Vec::new();
        let scope = Scope {
            gradle: false,
            cargo: None,
            uv: None,
        };
        walk_pm_roots(&tree, true, scope, &mut walk, &mut roots);
        for pm_root in roots {
            let is_maven_module = walk.maven_modules.contains(&pm_root.dir);
            sink(Project {
                managers: detect_managers(&pm_root, is_maven_module),
                git_root: is_git.then(|| tree.clone()),
                root: pm_root.dir,
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::manager::Manager;
    use std::fs;
    use std::path::Path;

    fn write(root: &Path, rel: &str, contents: &str) {
        let path = root.join(rel);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, contents).unwrap();
    }

    fn discover(root: &Path) -> Vec<Project> {
        let mut projects = Vec::new();
        discover_projects(root, &mut |p| projects.push(p));
        projects.sort_by(|a, b| a.root.cmp(&b.root));
        projects
    }

    #[test]
    fn git_repo_with_package_lock_is_single_npm_project() {
        let tmp = tempfile::tempdir().unwrap();
        fs::create_dir(tmp.path().join(".git")).unwrap();
        write(tmp.path(), "package.json", "{}");
        write(tmp.path(), "package-lock.json", "{}");

        let projects = discover(tmp.path());
        assert_eq!(projects.len(), 1);
        let p = &projects[0];
        assert_eq!(p.root, tmp.path());
        assert_eq!(p.git_root.as_deref(), Some(tmp.path()));
        assert_eq!(p.managers.len(), 1);
        let m = &p.managers[0];
        assert_eq!(m.manager, Manager::Npm);
        assert_eq!(m.role, Role::Primary);
        assert_eq!(
            m.lockfile_path.as_deref(),
            Some(tmp.path().join("package-lock.json").as_path())
        );
    }

    #[test]
    fn folder_of_repos_finds_nested_git_repos() {
        let tmp = tempfile::tempdir().unwrap();
        fs::create_dir_all(tmp.path().join("a/.git")).unwrap();
        write(tmp.path(), "a/package.json", "{}");
        fs::create_dir_all(tmp.path().join("b/.git")).unwrap();
        write(tmp.path(), "b/package.json", "{}");
        write(tmp.path(), "b/yarn.lock", "");
        write(tmp.path(), "b/.yarnrc.yml", "");

        let projects = discover(tmp.path());
        assert_eq!(projects.len(), 2);
        assert_eq!(projects[0].root, tmp.path().join("a"));
        assert_eq!(projects[1].root, tmp.path().join("b"));
        assert_eq!(projects[1].managers[0].manager, Manager::Yarn);
        assert_eq!(projects[1].managers[0].role, Role::Primary);
    }

    fn project_roots(root: &Path) -> Vec<PathBuf> {
        discover(root).into_iter().map(|p| p.root).collect()
    }

    #[test]
    fn gitignore_skips_ignored_branches_folder() {
        let tmp = tempfile::tempdir().unwrap();
        fs::create_dir(tmp.path().join(".git")).unwrap();
        write(tmp.path(), ".gitignore", "branches/\n");
        write(tmp.path(), "package.json", "{}");
        write(tmp.path(), "package-lock.json", "{}");
        write(tmp.path(), "branches/worktree/package.json", "{}");
        write(tmp.path(), "branches/worktree/.npmrc", "");
        write(tmp.path(), "apps/api/package.json", "{}");
        write(tmp.path(), "apps/api/.npmrc", "");

        assert_eq!(
            project_roots(tmp.path()),
            vec![tmp.path().to_path_buf(), tmp.path().join("apps/api")]
        );
    }

    #[test]
    fn gitignore_skips_ignored_nested_git_repos() {
        let tmp = tempfile::tempdir().unwrap();
        write(tmp.path(), ".gitignore", "branches/\n");
        fs::create_dir_all(tmp.path().join("app/.git")).unwrap();
        write(tmp.path(), "app/package.json", "{}");
        fs::create_dir_all(tmp.path().join("branches/other/.git")).unwrap();
        write(tmp.path(), "branches/other/package.json", "{}");

        assert_eq!(project_roots(tmp.path()), vec![tmp.path().join("app")]);
    }

    #[test]
    fn branches_folder_is_scanned_when_not_gitignored() {
        let tmp = tempfile::tempdir().unwrap();
        fs::create_dir(tmp.path().join(".git")).unwrap();
        write(tmp.path(), "package.json", "{}");
        write(tmp.path(), "branches/worktree/package.json", "{}");
        write(tmp.path(), "branches/worktree/.npmrc", "");

        assert_eq!(
            project_roots(tmp.path()),
            vec![
                tmp.path().to_path_buf(),
                tmp.path().join("branches/worktree")
            ]
        );
    }

    #[test]
    fn skips_node_modules_but_finds_nested_config_roots() {
        let tmp = tempfile::tempdir().unwrap();
        fs::create_dir(tmp.path().join(".git")).unwrap();
        write(tmp.path(), "package.json", "{}");
        write(tmp.path(), "node_modules/dep/package.json", "{}");
        write(tmp.path(), "services/api/.npmrc", "");
        write(tmp.path(), "services/api/package.json", "{}");

        let projects = discover(tmp.path());
        let roots: Vec<_> = projects.iter().map(|p| p.root.clone()).collect();
        assert_eq!(
            roots,
            vec![tmp.path().to_path_buf(), tmp.path().join("services/api")]
        );
        // both belong to the same git tree
        assert_eq!(projects[1].git_root.as_deref(), Some(tmp.path()));
    }

    #[test]
    fn pnpm_pin_makes_pnpm_primary_and_yarn_leftover() {
        let tmp = tempfile::tempdir().unwrap();
        fs::create_dir(tmp.path().join(".git")).unwrap();
        write(
            tmp.path(),
            "package.json",
            r#"{"packageManager": "pnpm@9.0.0"}"#,
        );
        write(tmp.path(), "pnpm-lock.yaml", "");
        write(tmp.path(), "yarn.lock", "");

        let projects = discover(tmp.path());
        let by_manager: Vec<_> = projects[0]
            .managers
            .iter()
            .map(|m| (m.manager, m.role))
            .collect();
        assert!(by_manager.contains(&(Manager::Pnpm, Role::Primary)));
        assert!(by_manager.contains(&(Manager::Yarn, Role::Leftover)));
        assert!(!by_manager.iter().any(|(m, _)| *m == Manager::Npm));
    }

    #[test]
    fn bare_package_json_is_npm_primary_without_lockfile() {
        let tmp = tempfile::tempdir().unwrap();
        fs::create_dir(tmp.path().join(".git")).unwrap();
        write(tmp.path(), "package.json", "{}");

        let projects = discover(tmp.path());
        let m = &projects[0].managers[0];
        assert_eq!(m.manager, Manager::Npm);
        assert_eq!(m.role, Role::Primary);
        assert_eq!(m.lockfile_path, None);
    }

    #[cfg(unix)]
    #[test]
    fn symlink_cycles_do_not_break_discovery() {
        let tmp = tempfile::tempdir().unwrap();
        fs::create_dir_all(tmp.path().join("a/.git")).unwrap();
        write(tmp.path(), "a/package.json", "{}");
        // cycle back to the repo itself and to the scan root
        std::os::unix::fs::symlink(tmp.path().join("a"), tmp.path().join("a/self")).unwrap();
        std::os::unix::fs::symlink(tmp.path(), tmp.path().join("a/up")).unwrap();

        let projects = discover(tmp.path());
        assert_eq!(projects.len(), 1);
        assert_eq!(projects[0].root, tmp.path().join("a"));
    }

    #[test]
    fn yarn_classic_is_unsupported() {
        let tmp = tempfile::tempdir().unwrap();
        fs::create_dir(tmp.path().join(".git")).unwrap();
        write(
            tmp.path(),
            "package.json",
            r#"{"packageManager": "yarn@1.22.0"}"#,
        );
        write(tmp.path(), "yarn.lock", "");

        let projects = discover(tmp.path());
        let m = &projects[0].managers[0];
        assert_eq!(m.manager, Manager::Yarn);
        assert_eq!(m.role, Role::Unsupported);
    }

    fn roles(projects: &[Project]) -> Vec<(Manager, Role)> {
        projects[0]
            .managers
            .iter()
            .map(|m| (m.manager, m.role))
            .collect()
    }

    #[test]
    fn cargo_toml_is_cargo_primary() {
        let tmp = tempfile::tempdir().unwrap();
        fs::create_dir(tmp.path().join(".git")).unwrap();
        write(tmp.path(), "Cargo.toml", "[package]\nname=\"x\"\n");
        write(tmp.path(), "Cargo.lock", "");
        let found = roles(&discover(tmp.path()));
        assert!(found.contains(&(Manager::Cargo, Role::Primary)));
    }

    const CARGO_WORKSPACE: &str = "[workspace]\nresolver = \"2\"\nmembers = [\"crates/*\"]\n";
    const CARGO_PACKAGE: &str = "[package]\nname = \"pkguard\"\nversion = \"0.1.0\"\n";

    #[test]
    fn cargo_workspace_members_belong_to_the_workspace_root() {
        let tmp = tempfile::tempdir().unwrap();
        fs::create_dir(tmp.path().join(".git")).unwrap();
        write(tmp.path(), "Cargo.toml", CARGO_WORKSPACE);
        write(tmp.path(), "Cargo.lock", "");
        write(tmp.path(), "crates/pkguard/Cargo.toml", CARGO_PACKAGE);

        let projects = discover(tmp.path());
        assert_eq!(projects.len(), 1);
        assert_eq!(projects[0].root, tmp.path());

        let root = &projects[0].managers[0];
        assert_eq!(root.manager, Manager::Cargo);
        assert_eq!(root.role, Role::Primary);
        assert_eq!(
            root.lockfile_path.as_deref(),
            Some(tmp.path().join("Cargo.lock").as_path())
        );
    }

    #[test]
    fn a_crate_the_workspace_excludes_stays_its_own_project() {
        let tmp = tempfile::tempdir().unwrap();
        fs::create_dir(tmp.path().join(".git")).unwrap();
        write(
            tmp.path(),
            "Cargo.toml",
            "[workspace]\nmembers = [\"crates/*\"]\nexclude = [\"tools/fuzz\"]\n",
        );
        write(tmp.path(), "Cargo.lock", "");
        write(tmp.path(), "crates/pkguard/Cargo.toml", CARGO_PACKAGE);
        write(tmp.path(), "tools/fuzz/Cargo.toml", CARGO_PACKAGE);
        write(tmp.path(), "tools/fuzz/Cargo.lock", "");

        let projects = discover(tmp.path());
        assert_eq!(
            projects.iter().map(|p| p.root.clone()).collect::<Vec<_>>(),
            vec![tmp.path().to_path_buf(), tmp.path().join("tools/fuzz")]
        );
        let fuzz = &projects[1].managers[0];
        assert_eq!(fuzz.manager, Manager::Cargo);
        assert_eq!(
            fuzz.lockfile_path.as_deref(),
            Some(tmp.path().join("tools/fuzz/Cargo.lock").as_path())
        );
    }

    #[test]
    fn a_crate_naming_its_workspace_belongs_to_that_workspace() {
        let tmp = tempfile::tempdir().unwrap();
        fs::create_dir(tmp.path().join(".git")).unwrap();
        write(
            tmp.path(),
            "ws/Cargo.toml",
            "[workspace]\nmembers = [\"../sibling\"]\n",
        );
        write(tmp.path(), "ws/Cargo.lock", "");
        write(
            tmp.path(),
            "sibling/Cargo.toml",
            "[package]\nname = \"sibling\"\nversion = \"0.1.0\"\nworkspace = \"../ws\"\n",
        );

        assert_eq!(project_roots(tmp.path()), vec![tmp.path().join("ws")]);
    }

    #[test]
    fn a_crate_naming_a_workspace_outside_the_scan_stays_its_own_project() {
        let tmp = tempfile::tempdir().unwrap();
        let repo = tmp.path().join("repo");
        fs::create_dir_all(repo.join(".git")).unwrap();
        write(tmp.path(), "ws/Cargo.toml", "[workspace]\n");
        write(
            &repo,
            "Cargo.toml",
            "[package]\nname = \"app\"\nversion = \"0.1.0\"\nworkspace = \"../ws\"\n",
        );

        assert_eq!(project_roots(&repo), vec![repo.clone()]);
    }

    #[test]
    fn a_crate_naming_a_workspace_with_no_manifest_stays_its_own_project() {
        let tmp = tempfile::tempdir().unwrap();
        fs::create_dir(tmp.path().join(".git")).unwrap();
        fs::create_dir(tmp.path().join("ws")).unwrap();
        write(
            tmp.path(),
            "app/Cargo.toml",
            "[package]\nname = \"app\"\nversion = \"0.1.0\"\nworkspace = \"../ws\"\n",
        );

        assert_eq!(project_roots(tmp.path()), vec![tmp.path().join("app")]);
    }

    #[test]
    fn a_workspace_member_with_its_own_npm_project_is_audited_for_npm_only() {
        let tmp = tempfile::tempdir().unwrap();
        fs::create_dir(tmp.path().join(".git")).unwrap();
        write(tmp.path(), "Cargo.toml", CARGO_WORKSPACE);
        write(tmp.path(), "Cargo.lock", "");
        write(tmp.path(), "crates/wasm/Cargo.toml", CARGO_PACKAGE);
        write(tmp.path(), "crates/wasm/package.json", "{}");
        write(tmp.path(), "crates/wasm/package-lock.json", "{}");
        write(tmp.path(), "crates/wasm/.npmrc", "");

        let projects = discover(tmp.path());
        assert_eq!(projects.len(), 2);
        assert_eq!(projects[1].root, tmp.path().join("crates/wasm"));
        let managers: Vec<Manager> = projects[1].managers.iter().map(|m| m.manager).collect();
        assert_eq!(managers, vec![Manager::Npm]);
    }

    #[test]
    fn a_nested_workspace_is_its_own_project_and_owns_its_members() {
        let tmp = tempfile::tempdir().unwrap();
        fs::create_dir(tmp.path().join(".git")).unwrap();
        write(
            tmp.path(),
            "Cargo.toml",
            "[workspace]\nmembers = [\"crates/*\"]\n",
        );
        write(
            tmp.path(),
            "tools/Cargo.toml",
            "[workspace]\nmembers = [\"gen\"]\n",
        );
        write(tmp.path(), "tools/gen/Cargo.toml", CARGO_PACKAGE);

        assert_eq!(
            project_roots(tmp.path()),
            vec![tmp.path().to_path_buf(), tmp.path().join("tools")]
        );
    }

    #[test]
    fn a_crate_below_a_plain_package_stays_its_own_project() {
        let tmp = tempfile::tempdir().unwrap();
        fs::create_dir(tmp.path().join(".git")).unwrap();
        write(tmp.path(), "Cargo.toml", CARGO_PACKAGE);
        write(tmp.path(), "examples/demo/Cargo.toml", CARGO_PACKAGE);

        assert_eq!(
            project_roots(tmp.path()),
            vec![tmp.path().to_path_buf(), tmp.path().join("examples/demo")]
        );
    }

    const UV_WORKSPACE: &str = "[project]\nname = \"root\"\nversion = \"0.1.0\"\n\n[tool.uv.workspace]\nmembers = [\"packages/*\"]\nexclude = [\"packages/legacy\"]\n";
    const PY_PROJECT: &str = "[project]\nname = \"lib\"\nversion = \"0.1.0\"\n";

    #[test]
    fn uv_workspace_members_belong_to_the_workspace_root() {
        let tmp = tempfile::tempdir().unwrap();
        fs::create_dir(tmp.path().join(".git")).unwrap();
        write(tmp.path(), "pyproject.toml", UV_WORKSPACE);
        write(tmp.path(), "uv.lock", "");
        write(tmp.path(), "packages/lib/pyproject.toml", PY_PROJECT);

        let projects = discover(tmp.path());
        assert_eq!(projects.len(), 1);
        assert_eq!(projects[0].root, tmp.path());
        assert_eq!(projects[0].managers[0].manager, Manager::Uv);
        assert_eq!(
            projects[0].managers[0].lockfile_path.as_deref(),
            Some(tmp.path().join("uv.lock").as_path())
        );
    }

    #[test]
    fn a_python_project_the_uv_workspace_does_not_list_stays_its_own_project() {
        let tmp = tempfile::tempdir().unwrap();
        fs::create_dir(tmp.path().join(".git")).unwrap();
        write(tmp.path(), "pyproject.toml", UV_WORKSPACE);
        write(tmp.path(), "uv.lock", "");
        // Excluded by name, outside the member glob, and below a member.
        write(tmp.path(), "packages/legacy/pyproject.toml", PY_PROJECT);
        write(tmp.path(), "scripts/tool/pyproject.toml", PY_PROJECT);
        write(tmp.path(), "packages/lib/pyproject.toml", PY_PROJECT);
        write(
            tmp.path(),
            "packages/lib/vendored/pyproject.toml",
            PY_PROJECT,
        );

        let projects = discover(tmp.path());
        assert_eq!(
            projects.iter().map(|p| p.root.clone()).collect::<Vec<_>>(),
            vec![
                tmp.path().to_path_buf(),
                tmp.path().join("packages/legacy"),
                tmp.path().join("packages/lib/vendored"),
                tmp.path().join("scripts/tool"),
            ]
        );
        assert_eq!(projects[1].managers[0].manager, Manager::Pip);
    }

    #[test]
    fn uv_member_globs_are_anchored_to_the_workspace_root() {
        let tmp = tempfile::tempdir().unwrap();
        fs::create_dir(tmp.path().join(".git")).unwrap();
        write(
            tmp.path(),
            "pyproject.toml",
            "[tool.uv.workspace]\nmembers = [\"./lib/\"]\n",
        );
        write(tmp.path(), "uv.lock", "");
        write(tmp.path(), "lib/pyproject.toml", PY_PROJECT);
        write(tmp.path(), "vendor-src/lib/pyproject.toml", PY_PROJECT);

        assert_eq!(
            project_roots(tmp.path()),
            vec![tmp.path().to_path_buf(), tmp.path().join("vendor-src/lib")]
        );
    }

    #[test]
    fn a_uv_workspace_member_with_its_own_npm_config_is_audited_for_npm_only() {
        let tmp = tempfile::tempdir().unwrap();
        fs::create_dir(tmp.path().join(".git")).unwrap();
        write(tmp.path(), "pyproject.toml", UV_WORKSPACE);
        write(tmp.path(), "uv.lock", "");
        write(tmp.path(), "packages/lib/pyproject.toml", PY_PROJECT);
        write(tmp.path(), "packages/lib/uv.toml", "");
        write(tmp.path(), "packages/lib/package.json", "{}");
        write(tmp.path(), "packages/lib/.npmrc", "");

        let projects = discover(tmp.path());
        assert_eq!(projects.len(), 2);
        let managers: Vec<Manager> = projects[1].managers.iter().map(|m| m.manager).collect();
        assert_eq!(managers, vec![Manager::Npm]);
    }

    #[test]
    fn a_uv_workspace_member_with_its_own_lockfile_stays_its_own_project() {
        let tmp = tempfile::tempdir().unwrap();
        fs::create_dir(tmp.path().join(".git")).unwrap();
        write(tmp.path(), "pyproject.toml", UV_WORKSPACE);
        write(tmp.path(), "uv.lock", "");
        write(tmp.path(), "packages/lib/pyproject.toml", PY_PROJECT);
        write(tmp.path(), "packages/lib/uv.lock", "");

        let projects = discover(tmp.path());
        assert_eq!(projects.len(), 2);
        assert_eq!(projects[1].root, tmp.path().join("packages/lib"));
        assert_eq!(projects[1].managers[0].manager, Manager::Uv);
    }

    #[test]
    fn a_uv_workspace_member_with_requirements_is_not_a_pip_project() {
        let tmp = tempfile::tempdir().unwrap();
        fs::create_dir(tmp.path().join(".git")).unwrap();
        write(tmp.path(), "pyproject.toml", UV_WORKSPACE);
        write(tmp.path(), "uv.lock", "");
        write(tmp.path(), "packages/lib/pyproject.toml", PY_PROJECT);
        write(tmp.path(), "packages/lib/requirements.txt", "requests\n");

        assert_eq!(project_roots(tmp.path()), vec![tmp.path().to_path_buf()]);
    }

    #[test]
    fn uv_lock_is_uv_primary_and_poetry_is_leftover() {
        let tmp = tempfile::tempdir().unwrap();
        fs::create_dir(tmp.path().join(".git")).unwrap();
        write(tmp.path(), "uv.lock", "");
        write(
            tmp.path(),
            "pyproject.toml",
            "[tool.uv]\n\n[tool.poetry]\nname=\"x\"\n",
        );
        write(tmp.path(), "poetry.lock", "");
        let found = roles(&discover(tmp.path()));
        assert!(found.contains(&(Manager::Uv, Role::Primary)));
        assert!(found.contains(&(Manager::Poetry, Role::Leftover)));
    }

    #[test]
    fn bun_lock_is_bun_primary_over_a_bare_package_json() {
        let tmp = tempfile::tempdir().unwrap();
        fs::create_dir(tmp.path().join(".git")).unwrap();
        write(tmp.path(), "package.json", "{}");
        write(tmp.path(), "bun.lock", "");

        let projects = discover(tmp.path());
        let found = roles(&projects);
        assert_eq!(found, vec![(Manager::Bun, Role::Primary)]);
        assert_eq!(
            projects[0].managers[0].lockfile_path.as_deref(),
            Some(tmp.path().join("bun.lock").as_path())
        );
    }

    #[test]
    fn legacy_bun_lockb_and_bunfig_are_still_bun() {
        let tmp = tempfile::tempdir().unwrap();
        fs::create_dir(tmp.path().join(".git")).unwrap();
        write(tmp.path(), "package.json", "{}");
        write(tmp.path(), "bun.lockb", "");
        write(tmp.path(), "bunfig.toml", "");

        let projects = discover(tmp.path());
        let m = &projects[0].managers[0];
        assert_eq!(m.manager, Manager::Bun);
        assert_eq!(m.role, Role::Primary);
        assert_eq!(
            m.lockfile_path.as_deref(),
            Some(tmp.path().join("bun.lockb").as_path())
        );
        assert_eq!(
            m.config_path.as_deref(),
            Some(tmp.path().join("bunfig.toml").as_path())
        );
    }

    #[test]
    fn pipfile_is_pipenv_primary() {
        let tmp = tempfile::tempdir().unwrap();
        fs::create_dir(tmp.path().join(".git")).unwrap();
        write(tmp.path(), "Pipfile", "[packages]\n");
        write(tmp.path(), "Pipfile.lock", "{}");

        let projects = discover(tmp.path());
        let m = &projects[0].managers[0];
        assert_eq!(m.manager, Manager::Pipenv);
        assert_eq!(m.role, Role::Primary);
        assert_eq!(
            m.lockfile_path.as_deref(),
            Some(tmp.path().join("Pipfile.lock").as_path())
        );
    }

    #[test]
    fn poetry_alone_is_poetry_primary() {
        let tmp = tempfile::tempdir().unwrap();
        fs::create_dir(tmp.path().join(".git")).unwrap();
        write(tmp.path(), "pyproject.toml", "[tool.poetry]\nname=\"x\"\n");
        write(tmp.path(), "poetry.lock", "");

        let found = roles(&discover(tmp.path()));
        assert!(found.contains(&(Manager::Poetry, Role::Primary)));
        assert!(!found.iter().any(|(m, _)| *m == Manager::Pip));
    }

    #[test]
    fn composer_and_bundler_and_pip_are_detected() {
        let tmp = tempfile::tempdir().unwrap();
        fs::create_dir(tmp.path().join(".git")).unwrap();
        write(tmp.path(), "composer.json", "{}");
        write(tmp.path(), "Gemfile", "source 'https://rubygems.org'");
        write(tmp.path(), "requirements.txt", "requests\n");
        let found = roles(&discover(tmp.path()));
        assert!(found.contains(&(Manager::Composer, Role::Primary)));
        assert!(found.contains(&(Manager::Bundler, Role::Primary)));
        assert!(found.contains(&(Manager::Pip, Role::Primary)));
    }

    // --- monorepos -------------------------------------------------------
    //
    // A JS workspace resolves and audits from the repo root, so members that
    // carry nothing but a `package.json` must not become their own projects.
    // A member that ships its own manager config is a separate settings
    // surface and does get its own project.

    fn workspace_members(root: &Path) {
        write(root, "packages/app/package.json", r#"{"name":"app"}"#);
        write(root, "packages/ui/package.json", r#"{"name":"ui"}"#);
    }

    #[test]
    fn npm_workspace_members_are_not_separate_projects() {
        let tmp = tempfile::tempdir().unwrap();
        fs::create_dir(tmp.path().join(".git")).unwrap();
        write(
            tmp.path(),
            "package.json",
            r#"{"workspaces":["packages/*"]}"#,
        );
        write(tmp.path(), "package-lock.json", "{}");
        workspace_members(tmp.path());

        assert_eq!(project_roots(tmp.path()), vec![tmp.path().to_path_buf()]);
        assert_eq!(
            roles(&discover(tmp.path())),
            vec![(Manager::Npm, Role::Primary)]
        );
    }

    #[test]
    fn pnpm_workspace_members_are_not_separate_projects() {
        let tmp = tempfile::tempdir().unwrap();
        fs::create_dir(tmp.path().join(".git")).unwrap();
        write(tmp.path(), "package.json", "{}");
        write(tmp.path(), "pnpm-lock.yaml", "");
        write(
            tmp.path(),
            "pnpm-workspace.yaml",
            "packages:\n  - packages/*\n",
        );
        workspace_members(tmp.path());

        let projects = discover(tmp.path());
        assert_eq!(
            projects.iter().map(|p| p.root.clone()).collect::<Vec<_>>(),
            vec![tmp.path().to_path_buf()]
        );
        let m = &projects[0].managers[0];
        assert_eq!(m.manager, Manager::Pnpm);
        assert_eq!(m.role, Role::Primary);
        assert_eq!(
            m.config_path.as_deref(),
            Some(tmp.path().join("pnpm-workspace.yaml").as_path())
        );
    }

    #[test]
    fn yarn_berry_workspace_members_are_not_separate_projects() {
        let tmp = tempfile::tempdir().unwrap();
        fs::create_dir(tmp.path().join(".git")).unwrap();
        write(
            tmp.path(),
            "package.json",
            r#"{"packageManager":"yarn@4.1.0","workspaces":["packages/*"]}"#,
        );
        write(tmp.path(), "yarn.lock", "");
        write(tmp.path(), ".yarnrc.yml", "nodeLinker: node-modules\n");
        workspace_members(tmp.path());

        assert_eq!(project_roots(tmp.path()), vec![tmp.path().to_path_buf()]);
        assert_eq!(
            roles(&discover(tmp.path())),
            vec![(Manager::Yarn, Role::Primary)]
        );
    }

    #[test]
    fn bun_workspace_members_are_not_separate_projects() {
        let tmp = tempfile::tempdir().unwrap();
        fs::create_dir(tmp.path().join(".git")).unwrap();
        write(
            tmp.path(),
            "package.json",
            r#"{"workspaces":["packages/*"]}"#,
        );
        write(tmp.path(), "bun.lock", "");
        workspace_members(tmp.path());

        assert_eq!(project_roots(tmp.path()), vec![tmp.path().to_path_buf()]);
        assert_eq!(
            roles(&discover(tmp.path())),
            vec![(Manager::Bun, Role::Primary)]
        );
    }

    #[test]
    fn a_workspace_member_with_its_own_npmrc_is_its_own_project() {
        let tmp = tempfile::tempdir().unwrap();
        fs::create_dir(tmp.path().join(".git")).unwrap();
        write(tmp.path(), "package.json", "{}");
        write(tmp.path(), "pnpm-lock.yaml", "");
        write(
            tmp.path(),
            "pnpm-workspace.yaml",
            "packages:\n  - packages/*\n",
        );
        workspace_members(tmp.path());
        write(
            tmp.path(),
            "packages/ui/.npmrc",
            "registry=https://example.com\n",
        );

        assert_eq!(
            project_roots(tmp.path()),
            vec![tmp.path().to_path_buf(), tmp.path().join("packages/ui")]
        );
    }

    #[test]
    fn a_nested_manager_inside_a_js_monorepo_gets_its_own_project() {
        let tmp = tempfile::tempdir().unwrap();
        fs::create_dir(tmp.path().join(".git")).unwrap();
        write(tmp.path(), "package.json", "{}");
        write(tmp.path(), "pnpm-lock.yaml", "");
        write(
            tmp.path(),
            "pnpm-workspace.yaml",
            "packages:\n  - packages/*\n",
        );
        write(
            tmp.path(),
            "packages/api/pyproject.toml",
            "[project]\nname=\"api\"\n",
        );
        write(tmp.path(), "packages/api/uv.lock", "");
        write(
            tmp.path(),
            "packages/cli/Cargo.toml",
            "[package]\nname=\"cli\"\n",
        );

        let projects = discover(tmp.path());
        assert_eq!(
            projects.iter().map(|p| p.root.clone()).collect::<Vec<_>>(),
            vec![
                tmp.path().to_path_buf(),
                tmp.path().join("packages/api"),
                tmp.path().join("packages/cli"),
            ]
        );
        assert_eq!(projects[1].managers[0].manager, Manager::Uv);
        assert_eq!(projects[1].managers[0].role, Role::Primary);
        assert_eq!(projects[2].managers[0].manager, Manager::Cargo);
        assert_eq!(projects[2].managers[0].role, Role::Primary);
    }

    #[test]
    fn composer_path_packages_are_separate_projects() {
        let tmp = tempfile::tempdir().unwrap();
        fs::create_dir(tmp.path().join(".git")).unwrap();
        write(tmp.path(), "composer.json", r#"{"name":"acme/root"}"#);
        write(tmp.path(), "composer.lock", "{}");
        write(
            tmp.path(),
            "packages/core/composer.json",
            r#"{"name":"acme/core"}"#,
        );

        let projects = discover(tmp.path());
        assert_eq!(
            projects.iter().map(|p| p.root.clone()).collect::<Vec<_>>(),
            vec![tmp.path().to_path_buf(), tmp.path().join("packages/core")]
        );
        assert_eq!(projects[0].managers[0].manager, Manager::Composer);
        assert_eq!(projects[1].managers[0].manager, Manager::Composer);
        assert_eq!(projects[1].managers[0].role, Role::Primary);
    }

    const REACTOR_POM: &str = "<project><modelVersion>4.0.0</modelVersion>\
        <groupId>org.example</groupId><artifactId>root</artifactId><version>1.0.0</version>\
        <packaging>pom</packaging><modules><module>core</module><module>web</module></modules></project>";

    #[test]
    fn a_pom_xml_is_maven_primary_with_no_lockfile() {
        let tmp = tempfile::tempdir().unwrap();
        fs::create_dir(tmp.path().join(".git")).unwrap();
        write(tmp.path(), "pom.xml", "<project/>");

        let projects = discover(tmp.path());
        assert_eq!(roles(&projects), vec![(Manager::Maven, Role::Primary)]);
        let m = &projects[0].managers[0];
        assert_eq!(m.lockfile_path, None);
        assert_eq!(
            m.config_path.as_deref(),
            Some(tmp.path().join("pom.xml").as_path())
        );
    }

    #[test]
    fn maven_reactor_modules_belong_to_the_root() {
        let tmp = tempfile::tempdir().unwrap();
        fs::create_dir(tmp.path().join(".git")).unwrap();
        write(tmp.path(), "pom.xml", REACTOR_POM);
        write(
            tmp.path(),
            "core/pom.xml",
            "<project><modules><module>inner</module></modules></project>",
        );
        write(tmp.path(), "core/inner/pom.xml", "<project/>");
        write(tmp.path(), "web/pom.xml", "<project/>");

        assert_eq!(project_roots(tmp.path()), vec![tmp.path().to_path_buf()]);
    }

    #[test]
    fn a_maven_module_with_another_manager_is_still_a_project_but_not_maven() {
        let tmp = tempfile::tempdir().unwrap();
        fs::create_dir(tmp.path().join(".git")).unwrap();
        write(tmp.path(), "pom.xml", REACTOR_POM);
        write(tmp.path(), "core/pom.xml", "<project/>");
        write(tmp.path(), "web/pom.xml", "<project/>");
        write(tmp.path(), "web/Cargo.toml", "[package]\nname = \"web\"\n");

        let projects = discover(tmp.path());
        assert_eq!(
            projects.iter().map(|p| p.root.clone()).collect::<Vec<_>>(),
            vec![tmp.path().to_path_buf(), tmp.path().join("web")]
        );
        assert_eq!(roles(&projects[1..]), vec![(Manager::Cargo, Role::Primary)]);
    }

    #[test]
    fn a_pom_no_reactor_lists_is_its_own_maven_project() {
        let tmp = tempfile::tempdir().unwrap();
        fs::create_dir(tmp.path().join(".git")).unwrap();
        write(tmp.path(), "package.json", "{}");
        write(tmp.path(), "package-lock.json", "{}");
        write(tmp.path(), "services/billing/pom.xml", "<project/>");

        let projects = discover(tmp.path());
        assert_eq!(
            projects.iter().map(|p| p.root.clone()).collect::<Vec<_>>(),
            vec![
                tmp.path().to_path_buf(),
                tmp.path().join("services/billing")
            ]
        );
        assert_eq!(projects[1].managers[0].manager, Manager::Maven);
    }

    #[test]
    fn package_swift_is_swiftpm_with_its_resolved_file() {
        let tmp = tempfile::tempdir().unwrap();
        fs::create_dir(tmp.path().join(".git")).unwrap();
        write(tmp.path(), "Package.swift", "// swift-tools-version:5.9\n");
        write(tmp.path(), "Package.resolved", "{}");
        // SwiftPM's own build tree carries dependency manifests; never walk it.
        write(tmp.path(), ".build/checkouts/dep/Package.swift", "");
        write(
            tmp.path(),
            ".swiftpm/xcode/package.xcworkspace/contents.xcworkspacedata",
            "",
        );

        let projects = discover(tmp.path());
        assert_eq!(project_roots(tmp.path()), vec![tmp.path().to_path_buf()]);
        let m = &projects[0].managers[0];
        assert_eq!(m.manager, Manager::SwiftPm);
        assert_eq!(m.role, Role::Primary);
        assert_eq!(
            m.lockfile_path.as_deref(),
            Some(tmp.path().join("Package.resolved").as_path())
        );
        assert_eq!(
            m.config_path.as_deref(),
            Some(tmp.path().join("Package.swift").as_path())
        );
    }

    const PBX_WITH_PACKAGE: &str =
        "isa = XCRemoteSwiftPackageReference;\nrepositoryURL = \"https://github.com/a/b\";\n";

    #[test]
    fn an_xcode_project_with_an_embedded_resolved_file_is_swiftpm() {
        let tmp = tempfile::tempdir().unwrap();
        fs::create_dir(tmp.path().join(".git")).unwrap();
        write(
            tmp.path(),
            "App.xcodeproj/project.pbxproj",
            PBX_WITH_PACKAGE,
        );
        write(
            tmp.path(),
            "App.xcodeproj/project.xcworkspace/xcshareddata/swiftpm/Package.resolved",
            "{}",
        );

        let projects = discover(tmp.path());
        assert_eq!(project_roots(tmp.path()), vec![tmp.path().to_path_buf()]);
        let m = &projects[0].managers[0];
        assert_eq!(m.manager, Manager::SwiftPm);
        assert_eq!(
            m.lockfile_path.as_deref(),
            Some(
                tmp.path()
                    .join("App.xcodeproj/project.xcworkspace/xcshareddata/swiftpm/Package.resolved")
                    .as_path()
            )
        );
        assert_eq!(
            m.config_path.as_deref(),
            Some(tmp.path().join("App.xcodeproj/project.pbxproj").as_path())
        );
    }

    #[test]
    fn a_workspace_resolved_file_wins_over_the_projects() {
        let tmp = tempfile::tempdir().unwrap();
        fs::create_dir(tmp.path().join(".git")).unwrap();
        write(
            tmp.path(),
            "ios/App.xcodeproj/project.pbxproj",
            PBX_WITH_PACKAGE,
        );
        write(
            tmp.path(),
            "ios/App.xcodeproj/project.xcworkspace/xcshareddata/swiftpm/Package.resolved",
            "{}",
        );
        write(
            tmp.path(),
            "ios/App.xcworkspace/xcshareddata/swiftpm/Package.resolved",
            "{}",
        );
        write(
            tmp.path(),
            "ios/Podfile",
            "source 'https://cdn.cocoapods.org/'\n",
        );
        write(tmp.path(), "ios/Podfile.lock", "COCOAPODS: 1.15.2\n");
        write(tmp.path(), "ios/Pods/Manifest.lock", "");
        write(tmp.path(), "ios/Pods/Dep/Package.swift", "");

        let projects = discover(tmp.path());
        assert_eq!(project_roots(tmp.path()), vec![tmp.path().join("ios")]);
        let found = roles(&projects);
        assert_eq!(
            found,
            vec![
                (Manager::SwiftPm, Role::Primary),
                (Manager::Cocoapods, Role::Primary)
            ]
        );
        assert_eq!(
            projects[0].managers[0].lockfile_path.as_deref(),
            Some(
                tmp.path()
                    .join("ios/App.xcworkspace/xcshareddata/swiftpm/Package.resolved")
                    .as_path()
            )
        );
        assert_eq!(
            projects[0].managers[1].lockfile_path.as_deref(),
            Some(tmp.path().join("ios/Podfile.lock").as_path())
        );
    }

    #[test]
    fn an_xcode_project_without_packages_is_not_a_project() {
        let tmp = tempfile::tempdir().unwrap();
        fs::create_dir(tmp.path().join(".git")).unwrap();
        write(tmp.path(), "package.json", "{}");
        write(tmp.path(), "package-lock.json", "{}");
        write(
            tmp.path(),
            "ios/App.xcodeproj/project.pbxproj",
            "isa = PBXProject;\n",
        );

        assert_eq!(project_roots(tmp.path()), vec![tmp.path().to_path_buf()]);
        assert_eq!(
            roles(&discover(tmp.path())),
            vec![(Manager::Npm, Role::Primary)]
        );
    }

    #[test]
    fn an_xcode_project_that_adds_packages_but_never_resolved_is_swiftpm() {
        let tmp = tempfile::tempdir().unwrap();
        fs::create_dir(tmp.path().join(".git")).unwrap();
        write(
            tmp.path(),
            "App.xcodeproj/project.pbxproj",
            PBX_WITH_PACKAGE,
        );

        let projects = discover(tmp.path());
        let m = &projects[0].managers[0];
        assert_eq!(m.manager, Manager::SwiftPm);
        assert_eq!(m.lockfile_path, None);
    }

    #[test]
    fn a_react_native_ios_folder_is_a_cocoapods_project() {
        let tmp = tempfile::tempdir().unwrap();
        fs::create_dir(tmp.path().join(".git")).unwrap();
        write(tmp.path(), "package.json", "{}");
        write(tmp.path(), "package-lock.json", "{}");
        write(tmp.path(), "ios/Podfile", "platform :ios, '15.0'\n");
        write(tmp.path(), "node_modules/dep/ios/Podfile", "");

        let projects = discover(tmp.path());
        assert_eq!(
            projects.iter().map(|p| p.root.clone()).collect::<Vec<_>>(),
            vec![tmp.path().to_path_buf(), tmp.path().join("ios")]
        );
        let m = &projects[1].managers[0];
        assert_eq!(m.manager, Manager::Cocoapods);
        assert_eq!(m.lockfile_path, None);
        assert_eq!(
            m.config_path.as_deref(),
            Some(tmp.path().join("ios/Podfile").as_path())
        );
    }

    #[test]
    fn a_bundler_gemfile_beside_a_js_monorepo_is_its_own_project() {
        let tmp = tempfile::tempdir().unwrap();
        fs::create_dir(tmp.path().join(".git")).unwrap();
        write(tmp.path(), "package.json", "{}");
        write(tmp.path(), "package-lock.json", "{}");
        write(
            tmp.path(),
            "apps/site/Gemfile",
            "source 'https://rubygems.org'",
        );
        write(tmp.path(), "apps/site/Gemfile.lock", "");

        let projects = discover(tmp.path());
        assert_eq!(
            projects.iter().map(|p| p.root.clone()).collect::<Vec<_>>(),
            vec![tmp.path().to_path_buf(), tmp.path().join("apps/site")]
        );
        assert_eq!(projects[1].managers[0].manager, Manager::Bundler);
    }

    // --- gradle ----------------------------------------------------------

    #[test]
    fn a_groovy_settings_script_is_a_gradle_project() {
        let tmp = tempfile::tempdir().unwrap();
        fs::create_dir(tmp.path().join(".git")).unwrap();
        write(tmp.path(), "settings.gradle", "rootProject.name = 'x'\n");
        write(tmp.path(), "build.gradle", "");
        write(tmp.path(), "gradle.lockfile", "empty=\n");

        let projects = discover(tmp.path());
        assert_eq!(roles(&projects), vec![(Manager::Gradle, Role::Primary)]);
        let m = &projects[0].managers[0];
        assert_eq!(
            m.config_path.as_deref(),
            Some(tmp.path().join("settings.gradle").as_path())
        );
        assert_eq!(
            m.lockfile_path.as_deref(),
            Some(tmp.path().join("gradle.lockfile").as_path())
        );
    }

    #[test]
    fn a_kotlin_build_script_alone_is_a_gradle_project() {
        let tmp = tempfile::tempdir().unwrap();
        fs::create_dir(tmp.path().join(".git")).unwrap();
        write(tmp.path(), "build.gradle.kts", "");

        let projects = discover(tmp.path());
        let m = &projects[0].managers[0];
        assert_eq!(m.manager, Manager::Gradle);
        assert_eq!(
            m.config_path.as_deref(),
            Some(tmp.path().join("build.gradle.kts").as_path())
        );
        assert_eq!(m.lockfile_path, None);
    }

    #[test]
    fn gradle_subprojects_belong_to_the_root_build() {
        let tmp = tempfile::tempdir().unwrap();
        fs::create_dir(tmp.path().join(".git")).unwrap();
        write(
            tmp.path(),
            "settings.gradle.kts",
            "include(\"api\", \"lib:core\")\n",
        );
        write(tmp.path(), "build.gradle.kts", "");
        write(tmp.path(), "api/build.gradle.kts", "");
        write(tmp.path(), "lib/core/build.gradle", "");
        write(tmp.path(), "buildSrc/settings.gradle.kts", "");
        write(tmp.path(), "buildSrc/build.gradle.kts", "");

        assert_eq!(project_roots(tmp.path()), vec![tmp.path().to_path_buf()]);
    }

    #[test]
    fn an_included_build_with_its_own_settings_is_its_own_project() {
        let tmp = tempfile::tempdir().unwrap();
        fs::create_dir(tmp.path().join(".git")).unwrap();
        write(tmp.path(), "settings.gradle", "includeBuild('plugins')\n");
        write(tmp.path(), "plugins/settings.gradle", "");
        write(tmp.path(), "plugins/build.gradle", "");

        let projects = discover(tmp.path());
        assert_eq!(
            projects.iter().map(|p| p.root.clone()).collect::<Vec<_>>(),
            vec![tmp.path().to_path_buf(), tmp.path().join("plugins")]
        );
        assert_eq!(projects[1].managers[0].manager, Manager::Gradle);
    }

    #[test]
    fn a_gradle_subproject_with_its_own_npm_config_is_npm_only() {
        let tmp = tempfile::tempdir().unwrap();
        fs::create_dir(tmp.path().join(".git")).unwrap();
        write(tmp.path(), "settings.gradle", "include 'web'\n");
        write(tmp.path(), "web/build.gradle", "");
        write(tmp.path(), "web/package.json", "{}");
        write(tmp.path(), "web/package-lock.json", "{}");
        // An npm config makes the subproject a project for npm; its Gradle
        // build script still belongs to the root build.
        write(tmp.path(), "web/.npmrc", "ignore-scripts=true\n");

        let projects = discover(tmp.path());
        assert_eq!(projects.len(), 2);
        assert_eq!(roles(&projects[1..]), vec![(Manager::Npm, Role::Primary)]);
    }

    #[test]
    fn verification_metadata_stands_in_for_a_root_lockfile() {
        let tmp = tempfile::tempdir().unwrap();
        fs::create_dir(tmp.path().join(".git")).unwrap();
        write(tmp.path(), "settings.gradle", "");
        write(tmp.path(), "gradle/verification-metadata.xml", "<x/>");

        let projects = discover(tmp.path());
        assert_eq!(
            projects[0].managers[0].lockfile_path.as_deref(),
            Some(
                tmp.path()
                    .join("gradle/verification-metadata.xml")
                    .as_path()
            )
        );
    }

    #[test]
    fn a_subproject_lockfile_counts_when_the_root_has_none() {
        let tmp = tempfile::tempdir().unwrap();
        fs::create_dir(tmp.path().join(".git")).unwrap();
        write(tmp.path(), "settings.gradle.kts", "include(\"app\")\n");
        write(tmp.path(), "app/build.gradle.kts", "");
        write(tmp.path(), "app/gradle.lockfile", "empty=\n");
        // a separate build's lockfile is not this build's
        write(tmp.path(), "other/settings.gradle", "");
        write(tmp.path(), "other/gradle.lockfile", "empty=\n");

        let projects = discover(tmp.path());
        assert_eq!(
            projects[0].managers[0].lockfile_path.as_deref(),
            Some(tmp.path().join("app/gradle.lockfile").as_path())
        );
    }

    #[test]
    fn gradle_build_files_skip_caches_output_and_nested_builds() {
        let tmp = tempfile::tempdir().unwrap();
        write(tmp.path(), "build.gradle", "");
        write(tmp.path(), "dependencies.gradle", "");
        write(tmp.path(), "app/build.gradle.kts", "");
        write(tmp.path(), "buildSrc/build.gradle.kts", "");
        write(tmp.path(), "build/tmp/x.gradle", "");
        write(tmp.path(), ".gradle/8.14/y.gradle", "");
        write(tmp.path(), "nested/settings.gradle", "");
        write(tmp.path(), "nested/build.gradle", "");

        let found = gradle_build_files(tmp.path(), &|name| {
            Path::new(name).extension().is_some_and(|e| e == "gradle")
                || name.ends_with(".gradle.kts")
        });
        let rel: Vec<_> = found
            .iter()
            .map(|p| p.strip_prefix(tmp.path()).unwrap().to_path_buf())
            .collect();
        assert_eq!(
            rel,
            vec![
                PathBuf::from("app/build.gradle.kts"),
                PathBuf::from("build.gradle"),
                PathBuf::from("buildSrc/build.gradle.kts"),
                PathBuf::from("dependencies.gradle"),
            ]
        );
    }
}
