//! What pkguard reads from a Maven project.
//!
//! That is the reactor's `pom.xml` files, `.mvn/maven.config`, the wrapper's
//! properties, and a project-local `settings.xml`. Read-only, file-only — nothing here resolves a parent POM
//! or touches the network, so anything inherited from outside the project is
//! simply unknown.
//!
//! `~/.m2/settings.xml` is deliberately never read: it is outside the project.

use crate::format::maven_config;
use roxmltree::{Document, Node};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Component, Path, PathBuf};

/// Deepest `<modules>` nesting followed. Real reactors are a few levels deep;
/// the cap only exists so a module cycle cannot recurse forever.
const MAX_MODULE_DEPTH: usize = 16;

pub const WRAPPER_PROPERTIES: &str = ".mvn/wrapper/maven-wrapper.properties";
pub const MAVEN_CONFIG: &str = ".mvn/maven.config";
const SETTINGS_CANDIDATES: [&str; 2] = ["settings.xml", ".mvn/settings.xml"];

/// A `<repository>`, `<pluginRepository>`, or `<mirror>` declaration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Repository {
    pub id: String,
    pub url: String,
    /// `<checksumPolicy>` from `<releases>` and `<snapshots>`, lowercased.
    pub checksum_policies: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mirror {
    pub id: String,
    pub mirror_of: String,
    pub url: String,
}

impl Mirror {
    /// Does this mirror capture every repository (bar listed exclusions)?
    /// `*` and `external:*` both do; a named list does not.
    #[must_use]
    pub fn catches_all(&self) -> bool {
        self.mirror_of
            .split(',')
            .map(str::trim)
            .any(|part| part == "*" || part == "external:*")
    }
}

/// A dependency or plugin coordinate as written, before interpolation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Coordinate {
    pub group_id: Option<String>,
    pub artifact_id: String,
    pub version: Option<String>,
}

impl Coordinate {
    /// `groupId:artifactId`, defaulting a plugin's group the way Maven does.
    #[must_use]
    pub fn key(&self, default_group: &str) -> String {
        format!(
            "{}:{}",
            self.group_id.as_deref().unwrap_or(default_group),
            self.artifact_id
        )
    }
}

pub const PLUGIN_GROUP: &str = "org.apache.maven.plugins";

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Pom {
    pub path: PathBuf,
    pub version: Option<String>,
    pub parent_version: Option<String>,
    pub has_parent: bool,
    pub modules: Vec<String>,
    pub properties: BTreeMap<String, String>,
    pub repositories: Vec<Repository>,
    pub dependencies: Vec<Coordinate>,
    pub plugins: Vec<Coordinate>,
    pub managed_plugins: Vec<Coordinate>,
}

fn named<'a, 'input>(node: Node<'a, 'input>, name: &str) -> Option<Node<'a, 'input>> {
    node.children()
        .find(|child| child.is_element() && child.tag_name().name() == name)
}

fn all_named<'a, 'input>(node: Node<'a, 'input>, name: &str) -> Vec<Node<'a, 'input>> {
    node.children()
        .filter(|child| child.is_element() && child.tag_name().name() == name)
        .collect()
}

fn text(node: Node<'_, '_>, name: &str) -> Option<String> {
    named(node, name)
        .and_then(|n| n.text())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
}

/// `<parent><child>…</child></parent>` lists: `path` walks single elements,
/// the last name is the repeated one.
fn list<'a, 'input>(node: Node<'a, 'input>, path: &[&str], item: &str) -> Vec<Node<'a, 'input>> {
    let mut current = Some(node);
    for step in path {
        current = current.and_then(|n| named(n, step));
    }
    current.map_or_else(Vec::new, |n| all_named(n, item))
}

fn repository(node: Node<'_, '_>) -> Option<Repository> {
    let url = text(node, "url")?;
    let checksum_policies = ["releases", "snapshots"]
        .iter()
        .filter_map(|section| named(node, section))
        .filter_map(|section| text(section, "checksumPolicy"))
        .map(|p| p.to_lowercase())
        .collect();
    Some(Repository {
        id: text(node, "id").unwrap_or_default(),
        url,
        checksum_policies,
    })
}

fn coordinate(node: Node<'_, '_>) -> Option<Coordinate> {
    Some(Coordinate {
        group_id: text(node, "groupId"),
        artifact_id: text(node, "artifactId")?,
        version: text(node, "version"),
    })
}

/// The parts of `<project>` that a `<profile>` can also carry.
fn read_model_base(node: Node<'_, '_>, pom: &mut Pom, is_profile: bool) {
    pom.modules.extend(
        list(node, &["modules"], "module")
            .into_iter()
            .filter_map(|m| m.text().map(str::trim).map(ToOwned::to_owned))
            .filter(|m| !m.is_empty()),
    );
    for property in list(node, &[], "properties")
        .into_iter()
        .flat_map(|p| p.children().filter(Node::is_element))
    {
        let value = property.text().unwrap_or("").trim().to_string();
        let key = property.tag_name().name().to_string();
        // A profile's property only applies when the profile is active, so it
        // never overrides the project's own value.
        if is_profile {
            pom.properties.entry(key).or_insert(value);
        } else {
            pom.properties.insert(key, value);
        }
    }
    for (section, item) in [
        ("repositories", "repository"),
        ("pluginRepositories", "pluginRepository"),
    ] {
        pom.repositories.extend(
            list(node, &[section], item)
                .into_iter()
                .filter_map(repository),
        );
    }
    for path in [
        &["dependencies"][..],
        &["dependencyManagement", "dependencies"][..],
    ] {
        pom.dependencies.extend(
            list(node, path, "dependency")
                .into_iter()
                .filter_map(coordinate),
        );
    }
    let plugins = list(node, &["build", "plugins"], "plugin")
        .into_iter()
        .chain(list(node, &["reporting", "plugins"], "plugin"));
    let managed = list(node, &["build", "pluginManagement", "plugins"], "plugin");
    for plugin in plugins.clone().chain(managed.iter().copied()) {
        pom.dependencies.extend(
            list(plugin, &["dependencies"], "dependency")
                .into_iter()
                .filter_map(coordinate),
        );
    }
    pom.plugins.extend(plugins.filter_map(coordinate));
    pom.managed_plugins
        .extend(managed.into_iter().filter_map(coordinate));
}

impl Pom {
    /// `None` when `raw` is not a POM pkguard can read (including any file
    /// with a DTD, which `roxmltree` refuses rather than expand).
    #[must_use]
    pub fn parse(raw: &str, path: &Path) -> Option<Self> {
        let doc = Document::parse(raw).ok()?;
        let project = doc.root_element();
        if project.tag_name().name() != "project" {
            return None;
        }
        let parent = named(project, "parent");
        let mut pom = Self {
            path: path.to_path_buf(),
            version: text(project, "version"),
            parent_version: parent.and_then(|p| text(p, "version")),
            has_parent: parent.is_some(),
            ..Self::default()
        };
        read_model_base(project, &mut pom, false);
        for profile in list(project, &["profiles"], "profile") {
            read_model_base(profile, &mut pom, true);
        }
        Some(pom)
    }

    #[must_use]
    pub fn read(path: &Path) -> Option<Self> {
        Self::parse(&std::fs::read_to_string(path).ok()?, path)
    }

    /// The project's own version, inherited from `<parent>` when omitted.
    #[must_use]
    pub fn project_version(&self) -> Option<String> {
        self.version
            .as_deref()
            .or(self.parent_version.as_deref())
            .map(|v| self.interpolate(v))
    }

    fn lookup(&self, key: &str) -> Option<String> {
        match key {
            "project.version" | "pom.version" | "version" => {
                self.version.clone().or_else(|| self.parent_version.clone())
            }
            "project.parent.version" | "parent.version" => self.parent_version.clone(),
            other => self.properties.get(other).cloned(),
        }
    }

    /// Expand `${…}` from this POM's properties. Anything defined outside the
    /// file (a parent's property, a `-D` flag) is left as written.
    #[must_use]
    pub fn interpolate(&self, value: &str) -> String {
        let mut out = value.to_string();
        for _ in 0..10 {
            let Some(start) = out.find("${") else {
                break;
            };
            let Some(len) = out[start..].find('}') else {
                break;
            };
            let key = &out[start + 2..start + len];
            let Some(replacement) = self.lookup(key) else {
                break;
            };
            out.replace_range(start..=start + len, &replacement);
        }
        out
    }
}

/// A module path that stays inside the module's own directory tree. `..`
/// and absolute paths are refused: pkguard reads the project, never beyond it.
fn module_pom(dir: &Path, module: &str) -> Option<PathBuf> {
    let rel = Path::new(module);
    if rel
        .components()
        .any(|c| !matches!(c, Component::Normal(_) | Component::CurDir))
    {
        return None;
    }
    let target = dir.join(rel);
    let pom = if Path::new(module)
        .extension()
        .is_some_and(|e| e.eq_ignore_ascii_case("xml"))
    {
        target
    } else {
        target.join("pom.xml")
    };
    pom.is_file().then_some(pom)
}

/// The root POM and every module POM it aggregates, depth first. A module
/// that cannot be read is skipped, not fatal.
#[must_use]
pub fn reactor(project_root: &Path) -> Vec<Pom> {
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    collect(&project_root.join("pom.xml"), 0, &mut seen, &mut out);
    out
}

fn collect(path: &Path, depth: usize, seen: &mut BTreeSet<PathBuf>, out: &mut Vec<Pom>) {
    if depth > MAX_MODULE_DEPTH || !seen.insert(path.to_path_buf()) {
        return;
    }
    let Some(pom) = Pom::read(path) else {
        return;
    };
    let dir = path.parent().unwrap_or(path).to_path_buf();
    let modules: Vec<PathBuf> = pom
        .modules
        .iter()
        .filter_map(|m| module_pom(&dir, m))
        .collect();
    out.push(pom);
    for module in modules {
        collect(&module, depth + 1, seen, out);
    }
}

/// Directories of every module the POM in `dir` aggregates, recursively.
/// Discovery uses this to keep reactor members out of the project list.
#[must_use]
pub fn module_dirs(dir: &Path) -> Vec<PathBuf> {
    reactor(dir)
        .into_iter()
        .skip(1)
        .filter_map(|pom| pom.path.parent().map(Path::to_path_buf))
        .filter(|module| module != dir)
        .collect()
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Settings {
    pub path: PathBuf,
    /// True when `.mvn/maven.config` passes this file with `-s`, so every
    /// `mvn` run uses it. Otherwise it is a file the team passes by hand or
    /// from CI.
    pub referenced: bool,
    pub mirrors: Vec<Mirror>,
    pub repositories: Vec<Repository>,
}

impl Settings {
    /// Reads mirrors and profile repositories only. `<servers>` holds
    /// credentials and is never read.
    #[must_use]
    pub fn parse(raw: &str, path: &Path, referenced: bool) -> Option<Self> {
        let doc = Document::parse(raw).ok()?;
        let root = doc.root_element();
        if root.tag_name().name() != "settings" {
            return None;
        }
        let mirrors = list(root, &["mirrors"], "mirror")
            .into_iter()
            .filter_map(|m| {
                Some(Mirror {
                    id: text(m, "id").unwrap_or_default(),
                    mirror_of: text(m, "mirrorOf")?,
                    url: text(m, "url")?,
                })
            })
            .collect();
        let mut repositories = Vec::new();
        for profile in list(root, &["profiles"], "profile") {
            for (section, item) in [
                ("repositories", "repository"),
                ("pluginRepositories", "pluginRepository"),
            ] {
                repositories.extend(
                    list(profile, &[section], item)
                        .into_iter()
                        .filter_map(repository),
                );
            }
        }
        Some(Self {
            path: path.to_path_buf(),
            referenced,
            mirrors,
            repositories,
        })
    }
}

/// The `-s`/`--settings` value from maven.config, made relative to the
/// project root. `None` for anything pointing outside the project.
fn settings_argument(args: &[String]) -> Option<String> {
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        let value = match arg.as_str() {
            "-s" | "--settings" => iter.next().cloned(),
            other => other.strip_prefix("--settings=").map(ToOwned::to_owned),
        };
        if value.is_some() {
            return value;
        }
    }
    None
}

fn project_relative(value: &str) -> Option<PathBuf> {
    let stripped = [
        "${maven.multiModuleProjectDirectory}/",
        "${session.rootDirectory}/",
    ]
    .iter()
    .find_map(|prefix| value.strip_prefix(prefix))
    .unwrap_or(value);
    let rel = Path::new(stripped);
    let inside = !stripped.contains("${")
        && rel
            .components()
            .all(|c| matches!(c, Component::Normal(_) | Component::CurDir));
    inside.then(|| rel.to_path_buf())
}

/// Parse `key=value` / `key: value` Java properties lines. Enough for the
/// wrapper's file, which never uses continuations.
#[must_use]
pub fn properties(raw: &str) -> BTreeMap<String, String> {
    raw.lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#') && !line.starts_with('!'))
        .filter_map(|line| {
            let at = line.find(['=', ':'])?;
            Some((
                line[..at].trim().to_string(),
                line[at + 1..].trim().replace("\\:", ":"),
            ))
        })
        .collect()
}

/// Everything the Maven settings audit reads, gathered once.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MavenProject {
    pub reactor: Vec<Pom>,
    pub config_args: Vec<String>,
    pub wrapper: Option<BTreeMap<String, String>>,
    pub settings: Option<Settings>,
}

impl MavenProject {
    #[must_use]
    pub fn read(project_root: &Path) -> Self {
        let config_args = std::fs::read_to_string(project_root.join(MAVEN_CONFIG))
            .map_or_else(|_| Vec::new(), |raw| maven_config::arguments(&raw));
        let wrapper = std::fs::read_to_string(project_root.join(WRAPPER_PROPERTIES))
            .ok()
            .map(|raw| properties(&raw));
        let referenced = settings_argument(&config_args)
            .and_then(|value| project_relative(&value))
            .map(|rel| project_root.join(rel))
            .filter(|path| path.is_file());
        let settings = referenced
            .map(|path| (path, true))
            .or_else(|| {
                SETTINGS_CANDIDATES
                    .iter()
                    .map(|rel| project_root.join(rel))
                    .find(|path| path.is_file())
                    .map(|path| (path, false))
            })
            .and_then(|(path, referenced)| {
                Settings::parse(&std::fs::read_to_string(&path).ok()?, &path, referenced)
            });
        Self {
            reactor: reactor(project_root),
            config_args,
            wrapper,
            settings,
        }
    }

    #[must_use]
    pub fn has_arg(&self, names: &[&str]) -> bool {
        self.config_args.iter().any(|a| names.contains(&a.as_str()))
    }

    /// The value of a `-Dkey=value` system property in maven.config.
    #[must_use]
    pub fn system_property(&self, key: &str) -> Option<&str> {
        self.config_args.iter().find_map(|arg| {
            arg.strip_prefix("-D")
                .and_then(|rest| rest.strip_prefix(key))
                .and_then(|rest| rest.strip_prefix('='))
        })
    }
}

/// Drop `user:password@` from a URL before it goes into a message.
#[must_use]
pub fn redact_url(url: &str) -> String {
    let Some(scheme_end) = url.find("://") else {
        return url.to_string();
    };
    let rest = &url[scheme_end + 3..];
    let host_end = rest.find('/').unwrap_or(rest.len());
    match rest[..host_end].rfind('@') {
        Some(at) => format!("{}{}", &url[..scheme_end + 3], &rest[at + 1..]),
        None => url.to_string(),
    }
}

/// How a version string behaves at resolution time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VersionKind {
    /// One fixed version, including the hard pin `[1.2.3]`.
    Pinned,
    /// `[1.0,2.0)`, `(,1.0]`, `[1.0,)`: whatever is newest in the range.
    Range,
    /// `LATEST` or `RELEASE`: whatever is newest, full stop.
    Dynamic,
    /// `-SNAPSHOT`: rebuilt and republished under the same version.
    Snapshot,
    /// Still contains `${…}`, defined somewhere pkguard cannot see.
    Unresolved,
}

#[must_use]
pub fn classify(version: &str) -> VersionKind {
    let v = version.trim();
    if v.contains("${") {
        return VersionKind::Unresolved;
    }
    if v.eq_ignore_ascii_case("LATEST") || v.eq_ignore_ascii_case("RELEASE") {
        return VersionKind::Dynamic;
    }
    if v.starts_with('[') || v.starts_with('(') {
        let exact = v.starts_with('[') && v.ends_with(']') && !v.contains(',');
        return if exact {
            VersionKind::Pinned
        } else {
            VersionKind::Range
        };
    }
    if v.ends_with("-SNAPSHOT") {
        return VersionKind::Snapshot;
    }
    VersionKind::Pinned
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    const POM: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<project xmlns="http://maven.apache.org/POM/4.0.0">
  <modelVersion>4.0.0</modelVersion>
  <parent>
    <groupId>org.example</groupId>
    <artifactId>parent</artifactId>
    <version>3.1.0</version>
  </parent>
  <artifactId>app</artifactId>
  <version>1.0.0</version>
  <modules><module>core</module><module>web</module></modules>
  <properties><lib.version>[1.0,2.0)</lib.version><plain>2.3</plain></properties>
  <repositories>
    <repository><id>corp</id><url>https://repo.example.com/maven</url>
      <releases><checksumPolicy>WARN</checksumPolicy></releases></repository>
  </repositories>
  <dependencies>
    <dependency><groupId>g</groupId><artifactId>a</artifactId><version>${lib.version}</version></dependency>
    <dependency><groupId>g</groupId><artifactId>b</artifactId></dependency>
  </dependencies>
  <build>
    <plugins><plugin><artifactId>maven-jar-plugin</artifactId></plugin></plugins>
    <pluginManagement><plugins>
      <plugin><artifactId>maven-surefire-plugin</artifactId><version>3.2.5</version></plugin>
    </plugins></pluginManagement>
  </build>
  <profiles><profile><id>p</id>
    <properties><plain>9.9</plain><only.in.profile>x</only.in.profile></properties>
    <pluginRepositories><pluginRepository><id>old</id><url>http://plugins.example.com</url></pluginRepository></pluginRepositories>
  </profile></profiles>
</project>"#;

    #[test]
    fn reads_the_parts_of_a_pom_the_checks_need() {
        let pom = Pom::parse(POM, Path::new("/p/pom.xml")).unwrap();
        assert!(pom.has_parent);
        assert_eq!(pom.project_version().as_deref(), Some("1.0.0"));
        assert_eq!(pom.modules, vec!["core", "web"]);
        assert_eq!(pom.repositories.len(), 2);
        assert_eq!(pom.repositories[0].checksum_policies, vec!["warn"]);
        assert_eq!(pom.repositories[1].url, "http://plugins.example.com");
        assert_eq!(pom.dependencies.len(), 2);
        assert_eq!(pom.interpolate("${lib.version}"), "[1.0,2.0)");
        // A profile property never overrides the project's own.
        assert_eq!(pom.properties["plain"], "2.3");
        assert_eq!(pom.properties["only.in.profile"], "x");
        assert_eq!(
            pom.plugins[0].key(PLUGIN_GROUP),
            "org.apache.maven.plugins:maven-jar-plugin"
        );
        assert_eq!(pom.managed_plugins[0].version.as_deref(), Some("3.2.5"));
    }

    #[test]
    fn a_pom_with_a_dtd_or_another_root_is_unreadable() {
        let dtd = r#"<?xml version="1.0"?><!DOCTYPE project [<!ENTITY x SYSTEM "file:///etc/passwd">]><project>&x;</project>"#;
        assert_eq!(Pom::parse(dtd, Path::new("/p/pom.xml")), None);
        assert_eq!(Pom::parse("<settings/>", Path::new("/p/pom.xml")), None);
    }

    #[test]
    fn unresolvable_properties_are_left_as_written() {
        let pom = Pom::parse("<project><version>1</version></project>", Path::new("/p")).unwrap();
        assert_eq!(pom.interpolate("${from.parent}"), "${from.parent}");
        assert_eq!(pom.interpolate("${project.version}"), "1");
    }

    #[test]
    fn version_kinds() {
        assert_eq!(classify("1.2.3"), VersionKind::Pinned);
        assert_eq!(classify("[1.2.3]"), VersionKind::Pinned);
        assert_eq!(classify("[1.0,2.0)"), VersionKind::Range);
        assert_eq!(classify("[1.0,)"), VersionKind::Range);
        assert_eq!(classify("(,1.0]"), VersionKind::Range);
        assert_eq!(classify("LATEST"), VersionKind::Dynamic);
        assert_eq!(classify("RELEASE"), VersionKind::Dynamic);
        assert_eq!(classify("1.0-SNAPSHOT"), VersionKind::Snapshot);
        assert_eq!(classify("${x}"), VersionKind::Unresolved);
    }

    #[test]
    fn reactor_follows_modules_but_never_leaves_the_project() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        fs::write(
            root.join("pom.xml"),
            "<project><modules><module>core</module><module>../escape</module><module>alt/custom-pom.xml</module></modules></project>",
        )
        .unwrap();
        fs::create_dir_all(root.join("core/inner")).unwrap();
        fs::write(
            root.join("core/pom.xml"),
            "<project><modules><module>inner</module><module>.</module></modules></project>",
        )
        .unwrap();
        fs::write(root.join("core/inner/pom.xml"), "<project/>").unwrap();
        fs::create_dir_all(root.join("alt")).unwrap();
        fs::write(root.join("alt/custom-pom.xml"), "<project/>").unwrap();

        let paths: Vec<PathBuf> = reactor(root).into_iter().map(|p| p.path).collect();
        assert_eq!(
            paths,
            vec![
                root.join("pom.xml"),
                root.join("core/pom.xml"),
                root.join("core/inner/pom.xml"),
                root.join("alt/custom-pom.xml"),
            ]
        );
        assert_eq!(
            module_dirs(root),
            vec![root.join("core"), root.join("core/inner"), root.join("alt")]
        );
    }

    #[test]
    fn settings_reads_mirrors_and_profile_repositories_but_not_servers() {
        let raw = r"<settings>
          <servers><server><id>corp</id><username>u</username><password>secret</password></server></servers>
          <mirrors><mirror><id>m</id><mirrorOf>*,!snap</mirrorOf><url>https://nexus.example.com/all</url></mirror></mirrors>
          <profiles><profile><repositories><repository><id>r</id><url>http://r.example.com</url>
            <snapshots><checksumPolicy>ignore</checksumPolicy></snapshots></repository></repositories></profile></profiles>
        </settings>";
        let s = Settings::parse(raw, Path::new("/p/settings.xml"), false).unwrap();
        assert!(s.mirrors[0].catches_all());
        assert_eq!(s.repositories[0].checksum_policies, vec!["ignore"]);
        assert!(!format!("{s:?}").contains("secret"));
    }

    #[test]
    fn named_mirror_lists_do_not_catch_everything() {
        let mirror = |of: &str| Mirror {
            id: String::new(),
            mirror_of: of.into(),
            url: String::new(),
        };
        assert!(mirror("external:*").catches_all());
        assert!(!mirror("central").catches_all());
        assert!(!mirror("external:http:*").catches_all());
    }

    #[test]
    fn maven_config_settings_argument_must_stay_in_the_project() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        fs::create_dir_all(root.join(".mvn")).unwrap();
        fs::write(root.join(".mvn/ci-settings.xml"), "<settings/>").unwrap();
        fs::write(root.join("settings.xml"), "<settings/>").unwrap();

        fs::write(
            root.join(MAVEN_CONFIG),
            "--settings\n${maven.multiModuleProjectDirectory}/.mvn/ci-settings.xml\n",
        )
        .unwrap();
        let project = MavenProject::read(root);
        let settings = project.settings.unwrap();
        assert_eq!(settings.path, root.join(".mvn/ci-settings.xml"));
        assert!(settings.referenced);

        fs::write(
            root.join(MAVEN_CONFIG),
            "-s\n/home/someone/.m2/settings.xml\n",
        )
        .unwrap();
        let settings = MavenProject::read(root).settings.unwrap();
        assert_eq!(settings.path, root.join("settings.xml"));
        assert!(!settings.referenced);
    }

    #[test]
    fn wrapper_properties_and_url_redaction() {
        let props =
            properties("# c\ndistributionUrl=https\\://repo/x.zip\nwrapperVersion: 3.3.2\n");
        assert_eq!(props["distributionUrl"], "https://repo/x.zip");
        assert_eq!(props["wrapperVersion"], "3.3.2");
        assert_eq!(
            redact_url("https://user:pw@host.example/repo"),
            "https://host.example/repo"
        );
        assert_eq!(redact_url("http://host/a@b"), "http://host/a@b");
    }

    #[test]
    fn system_properties_and_flags_from_maven_config() {
        let project = MavenProject {
            config_args: vec!["-C".into(), "-Daether.checksums.checksumPolicy=fail".into()],
            ..MavenProject::default()
        };
        assert!(project.has_arg(&["-C", "--strict-checksums"]));
        assert_eq!(
            project.system_property("aether.checksums.checksumPolicy"),
            Some("fail")
        );
        assert_eq!(project.system_property("aether.checksums"), None);
    }
}
