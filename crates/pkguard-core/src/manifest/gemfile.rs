//! `Gemfile`: the per-source `cooldown:` keyword. The file is Ruby, so it is
//! read line by line, and a source declared through logic is not seen.

use super::first_quoted;

/// The shortest cooldown, in days, across the Gemfile's sources.
///
/// `None` when any `source` has no literal `cooldown:`, or when there is no
/// `source` at all: gems from that source would install with no wait.
#[must_use]
pub fn cooldown_days(src: &str) -> Option<f64> {
    let mut shortest: Option<f64> = None;
    for line in src.lines().map(str::trim) {
        let Some(args) = line
            .strip_prefix("source")
            .filter(|args| args.starts_with([' ', '\t', '(']))
        else {
            continue;
        };
        let (_, options) = first_quoted(args)?;
        let options = options.split('#').next().unwrap_or_default();
        let (_, value) = options.split_once("cooldown:")?;
        let digits: String = value
            .trim_start()
            .chars()
            .take_while(char::is_ascii_digit)
            .collect();
        let days: f64 = digits.parse().ok()?;
        shortest = Some(shortest.map_or(days, |current| current.min(days)));
    }
    shortest
}

#[cfg(test)]
mod tests {
    use super::cooldown_days;

    #[test]
    fn the_shortest_source_decides() {
        assert_eq!(
            cooldown_days(
                "source \"https://rubygems.org\", cooldown: 7\nsource('https://gems.corp', cooldown: 2) do\n  gem 'x'\nend\n"
            ),
            Some(2.0)
        );
    }

    #[test]
    fn a_source_without_a_cooldown_leaves_no_gate() {
        assert_eq!(cooldown_days("source 'https://rubygems.org'\n"), None);
        assert_eq!(
            cooldown_days("source 'https://a', cooldown: 7\nsource 'https://b'\n"),
            None
        );
        assert_eq!(cooldown_days("gem 'rails'\n"), None);
        assert_eq!(cooldown_days(""), None);
    }

    #[test]
    fn a_comment_or_a_variable_is_not_a_cooldown() {
        assert_eq!(cooldown_days("source 'https://a' # cooldown: 7\n"), None);
        assert_eq!(cooldown_days("source 'https://a', cooldown: DAYS\n"), None);
        assert_eq!(cooldown_days("# source 'https://a', cooldown: 7\n"), None);
    }
}
