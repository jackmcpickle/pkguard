//! A bordered table that wraps to a width.

use owo_colors::{OwoColorize, Style};
use unicode_width::{UnicodeWidthChar, UnicodeWidthStr};

/// No column is squeezed below this to make a table fit.
const MIN_COLUMN: usize = 8;

/// Cell text, which may hold line breaks, and how to colour it.
pub struct Cell {
    text: String,
    style: Option<Style>,
}

impl Cell {
    pub fn styled(text: impl Into<String>, style: Style) -> Self {
        Self {
            text: text.into(),
            style: Some(style),
        }
    }
}

impl<T: Into<String>> From<T> for Cell {
    fn from(text: T) -> Self {
        Self {
            text: text.into(),
            style: None,
        }
    }
}

/// Render `rows` under `headers`.
///
/// `width` is the terminal's. `None` means the output is not a terminal: every
/// cell stays on one line, so a row can be found with `grep` and read whole.
pub fn render(headers: &[&str], rows: &[Vec<Cell>], width: Option<usize>, color: bool) -> String {
    let widths = column_widths(headers, rows, width);
    let wrapped: Vec<Vec<Vec<String>>> = rows
        .iter()
        .map(|row| {
            row.iter()
                .zip(&widths)
                .map(|(cell, w)| match width {
                    Some(_) => wrap(&cell.text, *w),
                    None => vec![one_line(&cell.text)],
                })
                .collect()
        })
        .collect();
    // Rows that span lines need a rule between them to be told apart.
    let ruled = wrapped.iter().flatten().any(|lines| lines.len() > 1);

    let rule = |left: &str, mid: &str, right: &str| {
        let parts: Vec<String> = widths.iter().map(|w| "─".repeat(w + 2)).collect();
        format!("{left}{}{right}\n", parts.join(mid))
    };
    let bold = Style::new().bold();
    let mut out = rule("┌", "┬", "┐");
    let heading: Vec<Vec<String>> = headers.iter().map(|h| vec![(*h).to_string()]).collect();
    push_row(&mut out, &heading, &widths, |_| color.then_some(bold));
    out.push_str(&rule("├", "┼", "┤"));
    for (index, (lines, row)) in wrapped.iter().zip(rows).enumerate() {
        if ruled && index > 0 {
            out.push_str(&rule("├", "┼", "┤"));
        }
        push_row(&mut out, lines, &widths, |column| {
            row[column].style.filter(|_| color)
        });
    }
    out.push_str(&rule("└", "┴", "┘"));
    out
}

fn push_row(
    out: &mut String,
    cells: &[Vec<String>],
    widths: &[usize],
    style: impl Fn(usize) -> Option<Style>,
) {
    let height = cells.iter().map(Vec::len).max().unwrap_or(0);
    for line in 0..height {
        for (column, (cell, width)) in cells.iter().zip(widths).enumerate() {
            let text = cell.get(line).map_or("", String::as_str);
            let pad = " ".repeat(width.saturating_sub(text.width()));
            out.push_str("│ ");
            match style(column) {
                Some(style) => out.push_str(&text.style(style).to_string()),
                None => out.push_str(text),
            }
            out.push_str(&pad);
            out.push(' ');
        }
        out.push_str("│\n");
    }
}

fn one_line(text: &str) -> String {
    text.split('\n').collect::<Vec<_>>().join("; ")
}

/// Each column as wide as its content, then the widest squeezed one step at a
/// time until the table fits.
fn column_widths(headers: &[&str], rows: &[Vec<Cell>], width: Option<usize>) -> Vec<usize> {
    let mut widths: Vec<usize> = headers
        .iter()
        .enumerate()
        .map(|(column, header)| {
            rows.iter()
                .map(|row| match width {
                    Some(_) => row[column]
                        .text
                        .split('\n')
                        .map(UnicodeWidthStr::width)
                        .max()
                        .unwrap_or(0),
                    None => one_line(&row[column].text).width(),
                })
                .chain([header.width()])
                .max()
                .unwrap_or(0)
        })
        .collect();
    let Some(limit) = width else {
        return widths;
    };
    // Two spaces of padding and one border per column, and the last border.
    let content = limit.saturating_sub(widths.len() * 3 + 1);
    // Squeeze down to whole words first, so codes and paths stay in one piece
    // to copy. Only a table that still does not fit gets words broken.
    let whole_words: Vec<usize> = (0..widths.len())
        .map(|column| {
            rows.iter()
                .flat_map(|row| row[column].text.split([' ', '\n']))
                .map(UnicodeWidthStr::width)
                .chain([headers[column].width()])
                .max()
                .unwrap_or(0)
        })
        .collect();
    let minimum: Vec<usize> = headers.iter().map(|h| h.width().max(MIN_COLUMN)).collect();
    squeeze(&mut widths, &whole_words, content);
    squeeze(&mut widths, &minimum, content);
    widths
}

/// Narrow the widest column still above its floor until the total fits.
fn squeeze(widths: &mut [usize], floors: &[usize], content: usize) {
    while widths.iter().sum::<usize>() > content {
        let Some(widest) = (0..widths.len())
            .filter(|column| widths[*column] > floors[*column])
            .max_by_key(|column| widths[*column])
        else {
            return;
        };
        widths[widest] -= 1;
    }
}

/// Break `text` at spaces to fit `width`, and inside a word only when the word
/// alone is too long.
fn wrap(text: &str, width: usize) -> Vec<String> {
    let mut lines = Vec::new();
    for paragraph in text.split('\n') {
        let mut line = String::new();
        for word in paragraph.split(' ') {
            if !line.is_empty() {
                if line.width() + 1 + word.width() <= width {
                    line.push(' ');
                } else {
                    lines.push(std::mem::take(&mut line));
                }
            }
            for c in word.chars() {
                if !line.is_empty() && line.width() + c.width().unwrap_or(0) > width {
                    lines.push(std::mem::take(&mut line));
                }
                line.push(c);
            }
        }
        lines.push(line);
    }
    lines
}

#[cfg(test)]
mod tests {
    use super::*;

    fn table(rows: &[[&str; 2]], width: Option<usize>) -> String {
        let rows: Vec<Vec<Cell>> = rows
            .iter()
            .map(|row| row.iter().map(|text| Cell::from(*text)).collect())
            .collect();
        render(&["CODE", "PROBLEM"], &rows, width, false)
    }

    #[test]
    fn columns_line_up() {
        assert_eq!(
            table(&[["a.b", "short"], ["long.code", "x"]], None),
            "\
┌───────────┬─────────┐
│ CODE      │ PROBLEM │
├───────────┼─────────┤
│ a.b       │ short   │
│ long.code │ x       │
└───────────┴─────────┘
"
        );
    }

    #[test]
    fn a_terminal_gets_wrapped_cells_with_rules_between_rows() {
        assert_eq!(
            table(&[["a.b", "one two three four"], ["c.d", "five"]], Some(24)),
            "\
┌──────┬───────────────┐
│ CODE │ PROBLEM       │
├──────┼───────────────┤
│ a.b  │ one two three │
│      │ four          │
├──────┼───────────────┤
│ c.d  │ five          │
└──────┴───────────────┘
"
        );
    }

    #[test]
    fn every_line_fits_the_terminal() {
        let long = "word ".repeat(40) + &"x".repeat(90);
        for width in [40, 60, 80, 200] {
            let out = table(&[["GHSA-aaaa-bbbb-cccc", &long]], Some(width));
            for line in out.lines() {
                assert!(line.width() <= width, "{width}: {line}");
            }
        }
    }

    #[test]
    fn a_code_is_not_broken_while_prose_can_still_wrap() {
        let out = table(
            &[["integrity.verification-missing", &"word ".repeat(30)]],
            Some(60),
        );
        assert!(out.contains("integrity.verification-missing"), "{out}");
    }

    #[test]
    fn wrapping_loses_nothing() {
        let text = "alpha beta-gamma https://example.com/a/very/long/path end";
        let joined: String = wrap(text, 9).concat();
        assert_eq!(joined.replace(' ', ""), text.replace(' ', ""));
    }

    #[test]
    fn piped_output_keeps_a_row_on_one_line() {
        let out = table(&[["a.b", &format!("first\n{}", "long ".repeat(60))]], None);
        assert_eq!(out.lines().count(), 5, "{out}");
        assert!(out.contains("first; long"));
    }

    /// CJK text takes two cells per character.
    #[test]
    fn wide_characters_do_not_break_the_border() {
        let out = table(&[["漢字", "x"], ["ab", "y"]], None);
        let widths: Vec<usize> = out.lines().map(UnicodeWidthStr::width).collect();
        assert!(widths.windows(2).all(|w| w[0] == w[1]), "{out}");
    }

    #[test]
    fn colour_does_not_change_the_layout() {
        let row = || vec![vec![Cell::styled("high", Style::new().red()), "x".into()]];
        let plain = render(&["S", "P"], &row(), Some(40), false);
        let colored = render(&["S", "P"], &row(), Some(40), true);
        assert!(!plain.contains('\u{1b}'));
        assert!(colored.contains('\u{1b}'));
        assert_eq!(console::strip_ansi_codes(&colored), plain);
    }
}
