//! `.mvn/maven.config`: extra Maven command-line arguments.
//!
//! They apply to every `mvn` run in the project. Since Maven 3.9.0 each line is exactly one
//! argument; since 3.9.3 a line starting with `#` is a comment (older Maven
//! fails on it, so this writer never adds one).
//!
//! An edit's key is the argument itself:
//!
//! - `set(flag, true)` ensures a `flag` line exists.
//! - `set(flag, false)` and `unset(flag)` remove `flag` and `flag=…` lines.
//! - `set(option, "value")` writes a single `option=value` line.
//!
//! Every other line is kept byte for byte, in order.

use crate::fix::{ConfigEdit, ConfigValue};
use std::collections::BTreeMap;

/// Split a line into whitespace-separated arguments. Maven before 3.9 read
/// the whole file that way, so reading stays tolerant of both layouts.
#[must_use]
pub fn arguments(raw: &str) -> Vec<String> {
    raw.lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .flat_map(str::split_whitespace)
        .map(ToOwned::to_owned)
        .collect()
}

/// Argument -> value: a bare flag reads as `"true"`, `opt=value` as `value`.
/// Used to show what a planned change replaces.
#[must_use]
pub fn parse(raw: &str) -> BTreeMap<String, String> {
    arguments(raw)
        .into_iter()
        .map(|arg| match arg.split_once('=') {
            Some((key, value)) => (key.to_string(), value.to_string()),
            None => (arg, "true".to_string()),
        })
        .collect()
}

fn line_matches(line: &str, key: &str) -> bool {
    let trimmed = line.trim();
    trimmed == key
        || trimmed
            .strip_prefix(key)
            .is_some_and(|rest| rest.starts_with('='))
}

/// What a line for `key` should read after the edit, or `None` to drop it.
fn rendered(key: &str, value: &ConfigValue) -> Option<String> {
    match value {
        ConfigValue::Bool(true) => Some(key.to_string()),
        // `false` drops the flag. No Maven argument takes a table; nothing
        // emits one for this format.
        ConfigValue::Bool(false) | ConfigValue::Table(_) => None,
        ConfigValue::Str(s) => Some(format!("{key}={s}")),
        ConfigValue::Int(n) => Some(format!("{key}={n}")),
        ConfigValue::List(items) => Some(format!("{key}={}", items.join(","))),
    }
}

#[must_use]
pub fn edit(raw: &str, edits: &[ConfigEdit]) -> String {
    let mut lines: Vec<String> = raw.lines().map(ToOwned::to_owned).collect();
    for edit in edits {
        let key = edit.key();
        let wanted = match edit {
            ConfigEdit::Set { value, .. } => rendered(key, value),
            ConfigEdit::Unset { .. } => None,
        };
        let first = lines.iter().position(|line| line_matches(line, key));
        lines.retain(|line| !line_matches(line, key));
        if let Some(line) = wanted {
            let at = first.unwrap_or(lines.len()).min(lines.len());
            lines.insert(at, line);
        }
    }
    while lines.last().is_some_and(|line| line.trim().is_empty()) {
        lines.pop();
    }
    if lines.is_empty() {
        return String::new();
    }
    let mut out = lines.join("\n");
    out.push('\n');
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn adds_a_flag_once() {
        let once = edit("", &[ConfigEdit::set("--strict-checksums", true)]);
        assert_eq!(once, "--strict-checksums\n");
        let twice = edit(&once, &[ConfigEdit::set("--strict-checksums", true)]);
        assert_eq!(twice, once);
    }

    #[test]
    fn keeps_other_lines_and_their_order() {
        let raw = "-T3\n# keep me\n--fail-at-end\n";
        assert_eq!(
            edit(raw, &[ConfigEdit::set("--strict-checksums", true)]),
            "-T3\n# keep me\n--fail-at-end\n--strict-checksums\n"
        );
    }

    #[test]
    fn unset_removes_bare_and_valued_forms_only() {
        let raw = "--lax-checksums\n-Daether.checksums.checksumPolicy=warn\n-Dother=1\n";
        let out = edit(
            raw,
            &[
                ConfigEdit::unset("--lax-checksums"),
                ConfigEdit::unset("-Daether.checksums.checksumPolicy"),
            ],
        );
        assert_eq!(out, "-Dother=1\n");
    }

    #[test]
    fn a_valued_option_is_replaced_in_place() {
        let raw = "-T3\n-Dx=1\n-U\n";
        assert_eq!(
            edit(raw, &[ConfigEdit::set("-Dx", "2")]),
            "-T3\n-Dx=2\n-U\n"
        );
    }

    #[test]
    fn a_prefix_of_another_flag_is_not_matched() {
        // `-C` must not swallow `-Cfoo`-style arguments it merely prefixes.
        let raw = "-Cfoo\n";
        assert_eq!(edit(raw, &[ConfigEdit::unset("-C")]), "-Cfoo\n");
    }

    #[test]
    fn reads_both_one_per_line_and_legacy_space_separated_layouts() {
        assert_eq!(
            arguments("-C -U\n# c\n--settings=s.xml\n"),
            vec!["-C", "-U", "--settings=s.xml"]
        );
        let parsed = parse("-C\n-Dk=v\n");
        assert_eq!(parsed.get("-C").map(String::as_str), Some("true"));
        assert_eq!(parsed.get("-Dk").map(String::as_str), Some("v"));
    }
}
