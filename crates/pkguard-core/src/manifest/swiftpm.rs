//! Swift Package Manager: dependency declarations from `Package.swift` or an
//! Xcode `project.pbxproj`, and pins from `Package.resolved` (versions 1, 2
//! and 3).

use super::{first_quoted, repo_name};
use serde_json::Value;
use std::path::Path;

/// How a declared dependency chooses its revision.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Requirement {
    /// A version or version range (`from:`, `exact:`, `.upToNextMajor`, a
    /// registry `id:`). Resolution and advisory matching both work.
    Version,
    /// Follows a branch: whatever is on it at the next resolve.
    Branch,
    /// Pinned to one commit.
    Revision,
    /// A local path; nothing is fetched.
    Local,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Dependency {
    pub name: String,
    pub url: Option<String>,
    pub requirement: Requirement,
}

/// One pin in `Package.resolved`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pin {
    pub identity: String,
    pub location: String,
    pub version: Option<String>,
    pub branch: Option<String>,
    pub revision: Option<String>,
}

/// Dependencies declared by the manifest at `path`, whichever kind it is.
#[must_use]
pub fn read_dependencies(path: &Path) -> Vec<Dependency> {
    let Ok(raw) = std::fs::read_to_string(path) else {
        return Vec::new();
    };
    if path.extension().is_some_and(|ext| ext == "pbxproj") {
        parse_pbxproj(&raw)
    } else {
        parse_package_swift(&raw)
    }
}

/// `src` with `//` and `/* */` comments blanked out. String literals are kept
/// intact, so the `//` in `https://` survives.
fn strip_comments(src: &str) -> String {
    let mut out = String::with_capacity(src.len());
    let mut chars = src.chars().peekable();
    let mut in_string = false;
    while let Some(c) = chars.next() {
        if in_string {
            out.push(c);
            if c == '\\' {
                if let Some(escaped) = chars.next() {
                    out.push(escaped);
                }
            } else if c == '"' {
                in_string = false;
            }
            continue;
        }
        match (c, chars.peek()) {
            ('"', _) => {
                in_string = true;
                out.push(c);
            }
            ('/', Some('/')) => {
                for skipped in chars.by_ref() {
                    if skipped == '\n' {
                        out.push('\n');
                        break;
                    }
                }
            }
            ('/', Some('*')) => {
                chars.next();
                let mut prev = ' ';
                for skipped in chars.by_ref() {
                    if prev == '*' && skipped == '/' {
                        break;
                    }
                    prev = skipped;
                }
                out.push(' ');
            }
            _ => out.push(c),
        }
    }
    out
}

/// The argument list of a call whose opening `(` is at the start of `text`,
/// up to the matching `)`. Parentheses inside strings are ignored.
fn balanced_args(text: &str) -> &str {
    let mut depth = 0usize;
    let mut in_string = false;
    let mut escaped = false;
    for (at, c) in text.char_indices() {
        if in_string {
            if escaped {
                escaped = false;
            } else if c == '\\' {
                escaped = true;
            } else if c == '"' {
                in_string = false;
            }
            continue;
        }
        match c {
            '"' => in_string = true,
            '(' => depth += 1,
            ')' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return &text[1..at];
                }
            }
            _ => {}
        }
    }
    text.get(1..).unwrap_or("")
}

/// The string literal following `label:` in a Swift argument list.
fn labelled_string<'a>(args: &'a str, label: &str) -> Option<&'a str> {
    let needle = format!("{label}:");
    let mut search = args;
    while let Some(at) = search.find(&needle) {
        let before = search[..at].chars().next_back();
        let rest = &search[at + needle.len()..];
        if before.is_none_or(|c| !c.is_alphanumeric() && c != '_') {
            let value = rest.trim_start();
            if value.starts_with('"') {
                return first_quoted(value).map(|(s, _)| s);
            }
        }
        search = rest;
    }
    None
}

fn has_label(args: &str, label: &str) -> bool {
    let needle = format!("{label}:");
    args.match_indices(&needle).any(|(at, _)| {
        args[..at]
            .chars()
            .next_back()
            .is_none_or(|c| !c.is_alphanumeric() && c != '_')
    })
}

fn swift_requirement(args: &str) -> Requirement {
    if has_label(args, "path") {
        Requirement::Local
    } else if has_label(args, "branch") || args.contains(".branch(") {
        Requirement::Branch
    } else if has_label(args, "revision") || args.contains(".revision(") {
        Requirement::Revision
    } else {
        Requirement::Version
    }
}

/// Every `.package(...)` in a `Package.swift`. A call this cannot read (no
/// url, path, or id) is skipped rather than guessed at.
#[must_use]
pub fn parse_package_swift(src: &str) -> Vec<Dependency> {
    let code = strip_comments(src);
    let mut deps = Vec::new();
    let mut search = code.as_str();
    while let Some(at) = search.find(".package(") {
        let call = &search[at + ".package".len()..];
        let args = balanced_args(call);
        let url = labelled_string(args, "url").map(ToOwned::to_owned);
        let name = labelled_string(args, "name")
            .map(ToOwned::to_owned)
            .or_else(|| url.as_deref().map(repo_name))
            .or_else(|| labelled_string(args, "path").map(repo_name))
            .or_else(|| labelled_string(args, "id").map(ToOwned::to_owned));
        if let Some(name) = name {
            deps.push(Dependency {
                name,
                url,
                requirement: swift_requirement(args),
            });
        }
        search = &call[args.len().min(call.len())..];
    }
    deps
}

/// The value of `key = value;` in a pbxproj object body, unquoted.
fn pbx_value<'a>(body: &'a str, key: &str) -> Option<&'a str> {
    body.lines().find_map(|line| {
        let line = line.trim();
        let rest = line.strip_prefix(key)?.trim_start().strip_prefix('=')?;
        let value = rest.trim().trim_end_matches(';').trim();
        Some(value.trim_matches('"'))
    })
}

/// Every `XCRemoteSwiftPackageReference` in an Xcode project file — the
/// packages an app adds through Xcode's UI rather than a `Package.swift`.
#[must_use]
pub fn parse_pbxproj(src: &str) -> Vec<Dependency> {
    const ISA: &str = "isa = XCRemoteSwiftPackageReference;";
    let mut deps = Vec::new();
    for (at, _) in src.match_indices(ISA) {
        let tail = &src[at + ISA.len()..];
        // The object ends at the next object's `isa`, or the file's end.
        let body = tail.find("isa = ").map_or(tail, |end| &tail[..end]);
        let Some(url) = pbx_value(body, "repositoryURL") else {
            continue;
        };
        let requirement = match pbx_value(body, "kind") {
            Some("branch") => Requirement::Branch,
            Some("revision") => Requirement::Revision,
            _ => Requirement::Version,
        };
        deps.push(Dependency {
            name: repo_name(url),
            url: Some(url.to_string()),
            requirement,
        });
    }
    deps
}

fn state_str(state: Option<&Value>, key: &str) -> Option<String> {
    state
        .and_then(|s| s.get(key))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
}

fn pin_from(pin: &Value) -> Option<Pin> {
    // v2/v3 spell it identity/location; v1 spelled it package/repositoryURL.
    let identity = pin
        .get("identity")
        .or_else(|| pin.get("package"))
        .and_then(Value::as_str)?
        .to_string();
    let location = pin
        .get("location")
        .or_else(|| pin.get("repositoryURL"))
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    let state = pin.get("state");
    Some(Pin {
        identity,
        location,
        version: state_str(state, "version"),
        branch: state_str(state, "branch"),
        revision: state_str(state, "revision"),
    })
}

/// Pins from a `Package.resolved` of any version. `None` when the file is not
/// a readable resolved file at all.
///
/// - v1: `{"object": {"pins": [{"package", "repositoryURL", "state"}]}, "version": 1}`
/// - v2: `{"pins": [{"identity", "kind", "location", "state"}], "version": 2}`
/// - v3: v2 plus a top-level `originHash`.
#[must_use]
pub fn parse_package_resolved(src: &str) -> Option<Vec<Pin>> {
    let doc: Value = serde_json::from_str(src).ok()?;
    let pins = doc
        .get("pins")
        .or_else(|| doc.get("object").and_then(|o| o.get("pins")))?
        .as_array()?;
    Some(pins.iter().filter_map(pin_from).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    const PACKAGE_SWIFT: &str = r#"// swift-tools-version:5.9
// .package(url: "https://github.com/commented/out.git", branch: "main"),
import PackageDescription

let package = Package(
    name: "Demo",
    dependencies: [
        .package(url: "https://github.com/apple/swift-nio.git", from: "2.40.0"),
        .package(url: "https://github.com/pointfreeco/swift-snapshot-testing", branch: "main"),
        .package(url: "http://git.example.com/legacy/Thing.git", revision: "0123abcd"),
        /* .package(url: "https://github.com/gone/old.git", .branch("dev")), */
        .package(name: "Custom", url: "https://github.com/a/custom-repo.git", .exact("1.0.0")),
        .package(url: "https://github.com/a/old-style.git", .branch("develop")),
        .package(path: "../LocalKit"),
        .package(id: "mona.LinkedList", from: "1.0.0"),
    ],
    targets: [
        .target(name: "Demo", dependencies: [
            .product(name: "NIO", package: "swift-nio"),
        ]),
    ]
)
"#;

    #[test]
    fn package_swift_dependencies_and_their_requirements() {
        let deps = parse_package_swift(PACKAGE_SWIFT);
        let summary: Vec<(&str, Requirement)> = deps
            .iter()
            .map(|d| (d.name.as_str(), d.requirement))
            .collect();
        assert_eq!(
            summary,
            vec![
                ("swift-nio", Requirement::Version),
                ("swift-snapshot-testing", Requirement::Branch),
                ("Thing", Requirement::Revision),
                ("Custom", Requirement::Version),
                ("old-style", Requirement::Branch),
                ("LocalKit", Requirement::Local),
                ("mona.LinkedList", Requirement::Version),
            ]
        );
        assert_eq!(
            deps[2].url.as_deref(),
            Some("http://git.example.com/legacy/Thing.git")
        );
    }

    #[test]
    fn ssh_urls_with_exact_versions_are_versioned_and_not_plaintext() {
        let deps = parse_package_swift(
            "dependencies: [\n    .package(url: \"git@github.com:org/design-system-ios.git\", exact: \"16.1.0\"),\n    .package(url: \"https://github.com/nalexn/ViewInspector\", exact: \"0.10.5\"),\n]",
        );
        assert_eq!(deps.len(), 2);
        assert_eq!(deps[0].name, "design-system-ios");
        assert!(deps.iter().all(|d| d.requirement == Requirement::Version));
        assert!(!deps
            .iter()
            .any(|d| super::super::is_plaintext_url(d.url.as_deref().unwrap())));
    }

    #[test]
    fn unreadable_package_swift_yields_nothing() {
        assert_eq!(parse_package_swift("let x = .package("), Vec::new());
        assert_eq!(parse_package_swift(""), Vec::new());
    }

    const PBXPROJ: &str = r#"
/* Begin XCRemoteSwiftPackageReference section */
		0A1B2C3D4E5F600100000001 /* XCRemoteSwiftPackageReference "Alamofire" */ = {
			isa = XCRemoteSwiftPackageReference;
			repositoryURL = "https://github.com/Alamofire/Alamofire.git";
			requirement = {
				kind = upToNextMajorVersion;
				minimumVersion = 5.8.0;
			};
		};
		0A1B2C3D4E5F600100000002 /* XCRemoteSwiftPackageReference "Lottie" */ = {
			isa = XCRemoteSwiftPackageReference;
			repositoryURL = "http://github.com/airbnb/lottie-spm";
			requirement = {
				branch = main;
				kind = branch;
			};
		};
		0A1B2C3D4E5F600100000003 /* XCRemoteSwiftPackageReference "Pinned" */ = {
			isa = XCRemoteSwiftPackageReference;
			repositoryURL = "https://github.com/org/pinned.git";
			requirement = {
				kind = revision;
				revision = 0123456789abcdef0123456789abcdef01234567;
			};
		};
/* End XCRemoteSwiftPackageReference section */
"#;

    #[test]
    fn pbxproj_package_references_and_their_requirements() {
        let deps = parse_pbxproj(PBXPROJ);
        let summary: Vec<(&str, Requirement)> = deps
            .iter()
            .map(|d| (d.name.as_str(), d.requirement))
            .collect();
        assert_eq!(
            summary,
            vec![
                ("Alamofire", Requirement::Version),
                ("lottie-spm", Requirement::Branch),
                ("pinned", Requirement::Revision),
            ]
        );
        assert_eq!(
            deps[1].url.as_deref(),
            Some("http://github.com/airbnb/lottie-spm")
        );
    }

    #[test]
    fn package_resolved_v1() {
        let pins = parse_package_resolved(
            r#"{"object":{"pins":[
                {"package":"Alamofire","repositoryURL":"https://github.com/Alamofire/Alamofire.git",
                 "state":{"branch":null,"revision":"abc","version":"5.4.0"}},
                {"package":"Edge","repositoryURL":"https://github.com/o/edge.git",
                 "state":{"branch":"main","revision":"def","version":null}}
            ]},"version":1}"#,
        )
        .unwrap();
        assert_eq!(pins.len(), 2);
        assert_eq!(pins[0].identity, "Alamofire");
        assert_eq!(pins[0].version.as_deref(), Some("5.4.0"));
        assert_eq!(pins[1].version, None);
        assert_eq!(pins[1].branch.as_deref(), Some("main"));
    }

    #[test]
    fn package_resolved_v2_and_v3() {
        let v2 = r#"{"pins":[{"identity":"swift-nio","kind":"remoteSourceControl",
            "location":"https://github.com/apple/swift-nio.git",
            "state":{"revision":"abc","version":"2.40.0"}}],"version":2}"#;
        let v3 = r#"{"originHash":"f00","pins":[{"identity":"pinned","kind":"remoteSourceControl",
            "location":"https://github.com/o/pinned.git","state":{"revision":"abc"}}],"version":3}"#;
        let pins = parse_package_resolved(v2).unwrap();
        assert_eq!(pins[0].identity, "swift-nio");
        assert_eq!(pins[0].location, "https://github.com/apple/swift-nio.git");
        assert_eq!(pins[0].version.as_deref(), Some("2.40.0"));
        let pins = parse_package_resolved(v3).unwrap();
        assert_eq!(pins[0].version, None);
        assert_eq!(pins[0].revision.as_deref(), Some("abc"));
        assert_eq!(parse_package_resolved("not json"), None);
        assert_eq!(parse_package_resolved("{}"), None);
    }
}
