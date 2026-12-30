//! Read-only parsers for manifests that are code rather than config:
//! `Package.swift` (Swift), `project.pbxproj` (Xcode), and `Podfile` (Ruby
//! DSL), plus their lockfiles.
//!
//! None of these can be evaluated without the toolchain, so the parsers are
//! deliberately text-level and tolerant: they recognise the common literal
//! spellings, skip anything they cannot read, and never fail. A check built on
//! them can miss a dynamically built dependency, but it cannot crash a scan.

pub mod cocoapods;
pub mod gemfile;
pub mod swiftpm;

/// A URL fetched without transport security. `git://` is the unauthenticated
/// git daemon protocol, which is no better than plain HTTP.
#[must_use]
pub fn is_plaintext_url(url: &str) -> bool {
    let lower = url.trim().to_ascii_lowercase();
    lower.starts_with("http://") || lower.starts_with("git://")
}

/// The first quoted string (single or double quotes) in `text`, and the
/// remainder after its closing quote.
fn first_quoted(text: &str) -> Option<(&str, &str)> {
    let start = text.find(['"', '\''])?;
    let quote = text[start..].chars().next()?;
    let body = &text[start + 1..];
    let end = body.find(quote)?;
    Some((&body[..end], &body[end + 1..]))
}

/// The last path segment of a repository URL, without `.git`: the name a
/// human would use for the dependency.
fn repo_name(url: &str) -> String {
    let trimmed = url.trim().trim_end_matches('/');
    let last = trimmed.rsplit(['/', ':']).next().unwrap_or(trimmed);
    last.trim_end_matches(".git").to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plaintext_urls_are_http_and_git_protocol() {
        assert!(is_plaintext_url("http://github.com/a/b.git"));
        assert!(is_plaintext_url("HTTP://github.com/a/b.git"));
        assert!(is_plaintext_url("git://github.com/a/b.git"));
        assert!(!is_plaintext_url("https://github.com/a/b.git"));
        assert!(!is_plaintext_url("git@github.com:a/b.git"));
        assert!(!is_plaintext_url("ssh://git@github.com/a/b.git"));
    }

    #[test]
    fn repo_name_drops_the_host_and_git_suffix() {
        assert_eq!(
            repo_name("https://github.com/apple/swift-nio.git"),
            "swift-nio"
        );
        assert_eq!(repo_name("git@github.com:org/Thing.git"), "Thing");
        assert_eq!(repo_name("https://github.com/org/thing/"), "thing");
    }

    #[test]
    fn first_quoted_accepts_either_quote() {
        assert_eq!(first_quoted("pod 'A', '1'"), Some(("A", ", '1'")));
        assert_eq!(first_quoted("pod \"B\""), Some(("B", "")));
        assert_eq!(first_quoted("pod A"), None);
    }
}
