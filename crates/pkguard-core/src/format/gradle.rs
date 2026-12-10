//! Read-only views of Gradle's files: build scripts (Groovy or Kotlin DSL),
//! Java `.properties` files, and `gradle/verification-metadata.xml`.
//!
//! Build scripts are programs, so nothing here evaluates them. A script is
//! lexed just far enough to separate code from string literals and to drop
//! comments, which is what keeps a commented-out `mavenLocal()` or a URL
//! inside a string (`"https://…"` contains `//`) from being misread. The
//! checks then look for plain tokens. Nothing in this module writes: Gradle
//! has no `ConfigFormat`.

use std::collections::BTreeMap;

/// One run of a build script: code outside any literal, or a literal's body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Segment {
    Code(String),
    Str(String),
}

/// A build script with comments removed and string literals isolated.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Script {
    pub segments: Vec<Segment>,
}

fn push_code(segments: &mut Vec<Segment>, text: &str) {
    if let Some(Segment::Code(code)) = segments.last_mut() {
        code.push_str(text);
    } else {
        segments.push(Segment::Code(text.to_string()));
    }
}

/// Length of the literal starting at `start` (which holds the opening quote)
/// and its body. An unterminated literal runs to the end of the input.
fn literal_at(chars: &[char], start: usize) -> (usize, String) {
    let quote = chars[start];
    let triple = chars.get(start + 1) == Some(&quote) && chars.get(start + 2) == Some(&quote);
    let open = if triple { 3 } else { 1 };
    let mut i = start + open;
    let mut body = String::new();
    while i < chars.len() {
        let c = chars[i];
        if !triple && c == '\\' {
            if let Some(&next) = chars.get(i + 1) {
                body.push(next);
            }
            i += 2;
            continue;
        }
        if c == quote
            && (!triple || (chars.get(i + 1) == Some(&quote) && chars.get(i + 2) == Some(&quote)))
        {
            return (i + open - start, body);
        }
        if !triple && c == '\n' {
            // Single-quoted literals cannot span lines; stop rather than
            // swallowing the rest of the script after a stray quote.
            return (i - start, body);
        }
        body.push(c);
        i += 1;
    }
    (chars.len() - start, body)
}

impl Script {
    /// Lex `src`, tolerating both DSLs. `//` and `/* */` comments become a
    /// single space (or the newlines they spanned) so tokens either side
    /// never fuse.
    #[must_use]
    pub fn parse(src: &str) -> Self {
        let chars: Vec<char> = src.chars().collect();
        let mut segments = Vec::new();
        let mut i = 0;
        while i < chars.len() {
            let c = chars[i];
            let next = chars.get(i + 1).copied();
            if c == '/' && next == Some('/') {
                while i < chars.len() && chars[i] != '\n' {
                    i += 1;
                }
                push_code(&mut segments, " ");
                continue;
            }
            if c == '/' && next == Some('*') {
                i += 2;
                let mut newlines = String::from(" ");
                while i < chars.len() && !(chars[i] == '*' && chars.get(i + 1) == Some(&'/')) {
                    if chars[i] == '\n' {
                        newlines.push('\n');
                    }
                    i += 1;
                }
                i = (i + 2).min(chars.len());
                push_code(&mut segments, &newlines);
                continue;
            }
            if c == '"' || c == '\'' {
                let (len, body) = literal_at(&chars, i);
                segments.push(Segment::Str(body));
                i += len.max(1);
                continue;
            }
            let mut buf = [0_u8; 4];
            push_code(&mut segments, c.encode_utf8(&mut buf));
            i += 1;
        }
        Self { segments }
    }

    /// The code with every literal collapsed to `""`, for token searches that
    /// must not match inside strings.
    #[must_use]
    pub fn code(&self) -> String {
        let mut out = String::new();
        for segment in &self.segments {
            match segment {
                Segment::Code(code) => out.push_str(code),
                Segment::Str(_) => out.push_str("\"\""),
            }
        }
        out
    }

    /// Every string literal with the code immediately before it.
    pub fn literals(&self) -> impl Iterator<Item = (&str, &str)> {
        self.segments
            .iter()
            .enumerate()
            .filter_map(|(at, segment)| {
                let Segment::Str(body) = segment else {
                    return None;
                };
                let before = match at.checked_sub(1).map(|prev| &self.segments[prev]) {
                    Some(Segment::Code(code)) => code.as_str(),
                    _ => "",
                };
                Some((before, body.as_str()))
            })
    }
}

const fn is_ident_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_'
}

/// True when `code` contains `ident` as a whole word.
#[must_use]
pub fn has_word(code: &str, ident: &str) -> bool {
    word_positions(code, ident).next().is_some()
}

/// Byte offsets where `ident` occurs as a whole word in `code`.
pub fn word_positions<'a>(code: &'a str, ident: &'a str) -> impl Iterator<Item = usize> + 'a {
    code.match_indices(ident).filter_map(move |(at, _)| {
        let before_ok = code[..at]
            .chars()
            .next_back()
            .is_none_or(|c| !is_ident_char(c));
        let after_ok = code[at + ident.len()..]
            .chars()
            .next()
            .is_none_or(|c| !is_ident_char(c));
        (before_ok && after_ok).then_some(at)
    })
}

/// True when `code` ends with the word `ident`, ignoring trailing whitespace.
#[must_use]
pub fn ends_with_word(code: &str, ident: &str) -> bool {
    let trimmed = code.trim_end();
    trimmed.ends_with(ident)
        && trimmed[..trimmed.len() - ident.len()]
            .chars()
            .next_back()
            .is_none_or(|c| !is_ident_char(c))
}

fn unescape_properties(value: &str) -> String {
    let mut out = String::new();
    let mut chars = value.chars();
    while let Some(c) = chars.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        match chars.next() {
            Some('n') => out.push('\n'),
            Some('t') => out.push('\t'),
            Some('r') => out.push('\r'),
            Some(other) => out.push(other),
            None => {}
        }
    }
    out
}

fn key_value_split(line: &str) -> (&str, &str) {
    let mut escaped = false;
    for (at, c) in line.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match c {
            '\\' => escaped = true,
            '=' | ':' => return (&line[..at], &line[at + 1..]),
            c if c.is_whitespace() => {
                let rest = line[at..].trim_start();
                let rest = rest
                    .strip_prefix('=')
                    .or_else(|| rest.strip_prefix(':'))
                    .unwrap_or(rest);
                return (&line[..at], rest);
            }
            _ => {}
        }
    }
    (line, "")
}

/// A Java `.properties` file as key → value, escapes resolved. Handles `#`
/// and `!` comments, `=`, `:` or whitespace separators, and backslash line
/// continuations — `gradle-wrapper.properties` writes `https\://`.
#[must_use]
pub fn parse_properties(raw: &str) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    let mut logical = String::new();
    for line in raw.lines() {
        let piece = if logical.is_empty() {
            line.trim_start()
        } else {
            line.trim()
        };
        if logical.is_empty() && (piece.is_empty() || piece.starts_with(['#', '!'])) {
            continue;
        }
        let trailing_slashes = piece.chars().rev().take_while(|c| *c == '\\').count();
        if trailing_slashes % 2 == 1 {
            logical.push_str(&piece[..piece.len() - 1]);
            continue;
        }
        logical.push_str(piece);
        let (key, value) = key_value_split(&logical);
        out.insert(
            unescape_properties(key.trim()),
            unescape_properties(value.trim_start()),
        );
        logical.clear();
    }
    out
}

/// The `<configuration>` switches of `gradle/verification-metadata.xml`.
/// `None` means the element is absent, and Gradle's default applies:
/// metadata is verified, signatures are not.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct VerificationConfig {
    pub verify_metadata: Option<bool>,
    pub verify_signatures: Option<bool>,
}

fn strip_xml_comments(raw: &str) -> String {
    let mut out = String::new();
    let mut rest = raw;
    while let Some(start) = rest.find("<!--") {
        out.push_str(&rest[..start]);
        rest = rest[start..]
            .find("-->")
            .map_or("", |end| &rest[start + end + 3..]);
    }
    out.push_str(rest);
    out
}

fn xml_bool(xml: &str, element: &str) -> Option<bool> {
    let open = format!("<{element}>");
    let start = xml.find(&open)? + open.len();
    let end = xml[start..].find('<')? + start;
    match xml[start..end].trim() {
        "true" => Some(true),
        "false" => Some(false),
        _ => None,
    }
}

#[must_use]
pub fn verification_config(raw: &str) -> VerificationConfig {
    let xml = strip_xml_comments(raw);
    VerificationConfig {
        verify_metadata: xml_bool(&xml, "verify-metadata"),
        verify_signatures: xml_bool(&xml, "verify-signatures"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn literals(src: &str) -> Vec<String> {
        Script::parse(src)
            .literals()
            .map(|(_, s)| s.to_string())
            .collect()
    }

    #[test]
    fn line_and_block_comments_are_dropped() {
        let script = Script::parse("mavenCentral() // mavenLocal()\n/* jcenter()\n */google()");
        let code = script.code();
        assert!(has_word(&code, "mavenCentral"));
        assert!(has_word(&code, "google"));
        assert!(!has_word(&code, "mavenLocal"));
        assert!(!has_word(&code, "jcenter"));
    }

    #[test]
    fn a_url_inside_a_string_is_not_a_comment() {
        assert_eq!(
            literals(r#"maven { url = "https://repo.example/m2" }"#),
            vec!["https://repo.example/m2"]
        );
    }

    #[test]
    fn single_double_and_triple_quoted_literals_are_read() {
        assert_eq!(
            literals("a 'x' \"y\" \"\"\"z\n\"q\"\"\"\"\" "),
            vec!["x", "y", "z\n\"q", ""]
        );
    }

    #[test]
    fn escaped_quotes_stay_inside_the_literal() {
        assert_eq!(literals(r#"x("a\"b") y"#), vec!["a\"b"]);
    }

    #[test]
    fn literals_know_the_code_before_them() {
        let script = Script::parse(r#"maven("https://a") ; url = uri('http://b')"#);
        let pairs: Vec<(String, String)> = script
            .literals()
            .map(|(before, lit)| (before.trim().to_string(), lit.to_string()))
            .collect();
        assert_eq!(pairs[0], ("maven(".into(), "https://a".into()));
        assert_eq!(pairs[1], (") ; url = uri(".into(), "http://b".into()));
    }

    #[test]
    fn words_respect_identifier_boundaries() {
        assert!(has_word("mavenLocal()", "mavenLocal"));
        assert!(!has_word("myMavenLocal()", "MavenLocal"));
        assert!(!has_word("mavenLocalX()", "mavenLocal"));
        assert!(ends_with_word("  url = ", "url ="));
        assert!(ends_with_word("x.url", "url"));
        assert!(!ends_with_word("apiDocsUrl", "Url"));
    }

    #[test]
    fn properties_resolve_escapes_and_separators() {
        let props = parse_properties(
            "# comment\n! also\ndistributionUrl=https\\://services.gradle.org/x.zip\n\
             a : b\nc d\nlong=one\\\n   two\nempty=\n",
        );
        assert_eq!(
            props.get("distributionUrl").map(String::as_str),
            Some("https://services.gradle.org/x.zip")
        );
        assert_eq!(props.get("a").map(String::as_str), Some("b"));
        assert_eq!(props.get("c").map(String::as_str), Some("d"));
        assert_eq!(props.get("long").map(String::as_str), Some("onetwo"));
        assert_eq!(props.get("empty").map(String::as_str), Some(""));
        assert_eq!(props.len(), 5);
    }

    #[test]
    fn verification_switches_are_read_outside_comments() {
        let xml = r#"<?xml version="1.0"?>
<verification-metadata>
  <configuration>
    <!-- <verify-metadata>false</verify-metadata> -->
    <verify-metadata>true</verify-metadata>
    <verify-signatures> false </verify-signatures>
  </configuration>
</verification-metadata>"#;
        assert_eq!(
            verification_config(xml),
            VerificationConfig {
                verify_metadata: Some(true),
                verify_signatures: Some(false),
            }
        );
        assert_eq!(
            verification_config("<verification-metadata/>"),
            VerificationConfig::default()
        );
    }
}
