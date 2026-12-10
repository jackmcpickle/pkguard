//! `CocoaPods`: `source` and `pod` lines from a `Podfile` (Ruby DSL, read line
//! by line), and the dependency list from `Podfile.lock` (YAML).

use super::first_quoted;
use std::collections::BTreeSet;

/// One `pod` line.
#[expect(
    clippy::struct_excessive_bools,
    reason = "each bool is whether one Podfile option is present; they are \
              independent and mirror the DSL"
)]
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Pod {
    pub name: String,
    pub git: Option<String>,
    pub tag: bool,
    pub commit: bool,
    pub branch: bool,
    pub path: bool,
    pub podspec: Option<String>,
}

impl Pod {
    /// A git pod with neither `:tag` nor `:commit` follows a branch — the one
    /// named, or the repository's default.
    #[must_use]
    pub const fn follows_branch(&self) -> bool {
        self.git.is_some() && !self.tag && !self.commit
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Podfile {
    pub sources: Vec<String>,
    pub pods: Vec<Pod>,
}

/// `line` up to a `#` comment that is not inside a string.
fn strip_comment(line: &str) -> &str {
    let mut quote: Option<char> = None;
    for (at, c) in line.char_indices() {
        match (quote, c) {
            (None, '\'' | '"') => quote = Some(c),
            (Some(q), _) if c == q => quote = None,
            (None, '#') => return &line[..at],
            _ => {}
        }
    }
    line
}

/// Where `key`'s value starts: after `:key =>` (hash-rocket) or `key:` (Ruby
/// 1.9 hash syntax). `None` when the option is absent.
fn option_rest<'a>(args: &'a str, key: &str) -> Option<&'a str> {
    let rocket = format!(":{key}");
    for (at, _) in args.match_indices(&rocket) {
        let rest = args[at + rocket.len()..].trim_start();
        if let Some(value) = rest.strip_prefix("=>") {
            return Some(value);
        }
    }
    let modern = format!("{key}:");
    for (at, _) in args.match_indices(&modern) {
        let boundary = args[..at]
            .chars()
            .next_back()
            .is_none_or(|c| c.is_whitespace() || c == ',' || c == '(' || c == '{');
        if boundary {
            return Some(&args[at + modern.len()..]);
        }
    }
    None
}

/// The option's string value, or an empty string when it is present but not
/// a literal (a constant, an interpolated variable).
fn option(args: &str, key: &str) -> Option<String> {
    let rest = option_rest(args, key)?.trim_start();
    if rest.starts_with(['"', '\'']) {
        Some(first_quoted(rest).map_or(String::new(), |(v, _)| v.to_string()))
    } else {
        Some(String::new())
    }
}

fn parse_pod(args: &str) -> Option<Pod> {
    let (name, rest) = first_quoted(args)?;
    Some(Pod {
        name: name.to_string(),
        git: option(rest, "git"),
        tag: option(rest, "tag").is_some(),
        commit: option(rest, "commit").is_some(),
        branch: option(rest, "branch").is_some(),
        path: option(rest, "path").is_some(),
        podspec: option(rest, "podspec"),
    })
}

/// The `source` and `pod` lines of a Podfile. Anything else — targets,
/// hooks, Ruby logic — is ignored, so a pod declared through a variable or a
/// loop is not seen.
#[must_use]
pub fn parse_podfile(src: &str) -> Podfile {
    let mut podfile = Podfile::default();
    for raw in src.lines() {
        let line = strip_comment(raw).trim();
        if let Some(args) = line
            .strip_prefix("source")
            .filter(|a| a.starts_with([' ', '\t', '(']))
        {
            if let Some((url, _)) = first_quoted(args) {
                podfile.sources.push(url.to_string());
            }
        } else if let Some(args) = line
            .strip_prefix("pod")
            .filter(|a| a.starts_with([' ', '\t', '(']))
        {
            if let Some(pod) = parse_pod(args) {
                podfile.pods.push(pod);
            }
        }
    }
    podfile
}

/// What `Podfile.lock` records.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PodfileLock {
    /// Pod names from `DEPENDENCIES`: what the Podfile asked for when the lock
    /// was last written, subspecs included (`Firebase/Analytics`).
    pub dependencies: BTreeSet<String>,
}

/// `Alamofire (~> 5.6)` -> `Alamofire`.
fn dependency_name(entry: &str) -> &str {
    entry
        .split(" (")
        .next()
        .unwrap_or(entry)
        .trim()
        .trim_matches('"')
}

/// `None` when the file is not a readable Podfile.lock.
#[must_use]
pub fn parse_podfile_lock(src: &str) -> Option<PodfileLock> {
    let doc: serde_yaml::Value = serde_yaml::from_str(src).ok()?;
    let deps = doc.get("DEPENDENCIES")?.as_sequence()?;
    Some(PodfileLock {
        dependencies: deps
            .iter()
            .filter_map(serde_yaml::Value::as_str)
            .map(|entry| dependency_name(entry).to_string())
            .collect(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const PODFILE: &str = r##"# Uncomment the next line to define a global platform
platform :ios, '15.0'
source 'https://cdn.cocoapods.org/'
source "http://specs.internal.example/Specs.git" # private mirror

target 'App' do
  use_frameworks!
  pod 'Alamofire', '~> 5.8'
  pod 'Firebase/Analytics'
  pod 'Edge', :git => 'https://github.com/org/edge.git', :branch => 'main'
  pod 'Head', git: 'https://github.com/org/head.git'
  pod 'Tagged', :git => 'https://github.com/org/tagged.git', :tag => '1.2.0'
  pod 'Committed', :git => 'https://github.com/org/c.git', :commit => 'abc123'
  pod 'Local', :path => '../Local'
  pod 'Spec', :podspec => 'http://example.com/Spec.podspec'
  # pod 'Disabled', :git => 'https://github.com/org/off.git'

  target 'AppTests' do
    inherit! :search_paths
  end
end

post_install do |installer|
  installer.pods_project.targets.each do |t|
    puts "#{t.name} # not a comment"
  end
end
"##;

    #[test]
    fn podfile_sources_and_pods() {
        let podfile = parse_podfile(PODFILE);
        assert_eq!(
            podfile.sources,
            vec![
                "https://cdn.cocoapods.org/".to_string(),
                "http://specs.internal.example/Specs.git".to_string()
            ]
        );
        let names: Vec<&str> = podfile.pods.iter().map(|p| p.name.as_str()).collect();
        assert_eq!(
            names,
            vec![
                "Alamofire",
                "Firebase/Analytics",
                "Edge",
                "Head",
                "Tagged",
                "Committed",
                "Local",
                "Spec"
            ]
        );
        let follows: Vec<&str> = podfile
            .pods
            .iter()
            .filter(|p| p.follows_branch())
            .map(|p| p.name.as_str())
            .collect();
        assert_eq!(follows, vec!["Edge", "Head"]);
        let edge = &podfile.pods[2];
        assert!(edge.branch);
        assert_eq!(edge.git.as_deref(), Some("https://github.com/org/edge.git"));
        assert!(podfile.pods[6].path);
        assert_eq!(
            podfile.pods[7].podspec.as_deref(),
            Some("http://example.com/Spec.podspec")
        );
    }

    #[test]
    fn a_non_literal_option_still_counts_as_present() {
        let podfile = parse_podfile("pod 'X', :git => REPO, :commit => SHA\n");
        assert_eq!(podfile.pods[0].git.as_deref(), Some(""));
        assert!(podfile.pods[0].commit);
        assert!(!podfile.pods[0].follows_branch());
    }

    #[test]
    fn keyword_prefixes_and_option_lookalikes_are_not_misread() {
        let podfile = parse_podfile(
            "podspec :path => 'Local.podspec'\n\
             source_files = 'http://not-a-source.example'\n\
             pods_project = nil\n\
             pod('Paren', :git => 'https://github.com/org/p.git', :tag => '1.0')\n\
             pod 'Lookalike', :git_branch => 'x', :tagged => 'y'\n\
             pod 'Spaced',  :git  =>  'https://github.com/org/s.git'\n",
        );
        assert!(podfile.sources.is_empty(), "{:?}", podfile.sources);
        let names: Vec<&str> = podfile.pods.iter().map(|p| p.name.as_str()).collect();
        assert_eq!(names, vec!["Paren", "Lookalike", "Spaced"]);

        let paren = &podfile.pods[0];
        assert!(paren.tag);
        assert!(!paren.follows_branch());

        let lookalike = &podfile.pods[1];
        assert_eq!(lookalike.git, None);
        assert!(!lookalike.tag);
        assert!(!lookalike.follows_branch());

        let spaced = &podfile.pods[2];
        assert_eq!(spaced.git.as_deref(), Some("https://github.com/org/s.git"));
        assert!(spaced.follows_branch());
    }

    const PODFILE_LOCK: &str = r#"PODS:
  - Alamofire (5.8.1)
  - Firebase/Analytics (10.20.0):
    - Firebase/Core
  - Edge (0.1.0)

DEPENDENCIES:
  - Alamofire (~> 5.8)
  - Firebase/Analytics
  - "Edge (from `https://github.com/org/edge.git`, branch `main`)"

SPEC REPOS:
  trunk:
    - Alamofire
    - Firebase

EXTERNAL SOURCES:
  Edge:
    :branch: main
    :git: https://github.com/org/edge.git

CHECKOUT OPTIONS:
  Edge:
    :commit: abc123
    :git: https://github.com/org/edge.git

SPEC CHECKSUMS:
  Alamofire: 3ca42e259043ee0dc5c0cdd76c4bc568b8e42af7

PODFILE CHECKSUM: 0000000000000000000000000000000000000000

COCOAPODS: 1.15.2
"#;

    #[test]
    fn podfile_lock_dependency_names() {
        let lock = parse_podfile_lock(PODFILE_LOCK).unwrap();
        assert_eq!(
            lock.dependencies.into_iter().collect::<Vec<_>>(),
            vec!["Alamofire", "Edge", "Firebase/Analytics"]
        );
        assert_eq!(parse_podfile_lock("not: [valid"), None);
        assert_eq!(parse_podfile_lock("COCOAPODS: 1.15.2\n"), None);
    }
}
