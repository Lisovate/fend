//! Printing. Host names, paths and the like can be chosen by a sandboxed
//! program, so nothing of them may reach the terminal as a control sequence.

use std::io::{self, Write};

use serde::Serialize;

/// Tell the user something that is not the result of the command.
pub fn tell(message: &str) {
    let lines: Vec<String> = message.lines().map(printable).collect();
    // Not `eprintln!`, which panics if nobody can read it.
    let _ = writeln!(io::stderr(), "fend: {}", lines.join("\n"));
}

/// Print the result of a command. A reader that has seen enough, such as
/// `head`, is not an error.
pub fn print(text: &str) -> io::Result<()> {
    let mut stdout = io::stdout().lock();
    let result = stdout
        .write_all(text.as_bytes())
        .and_then(|()| stdout.flush());
    match result {
        Err(error) if error.kind() == io::ErrorKind::BrokenPipe => Ok(()),
        result => result,
    }
}

pub fn print_json(value: &impl Serialize) -> io::Result<()> {
    print(&format!("{}\n", json(value)?))
}

/// ASCII only: other characters can manipulate a terminal or reorder its text.
/// They only occur in strings, where an escape sequence means the same.
fn json(value: &impl Serialize) -> serde_json::Result<String> {
    let mut escaped = String::new();
    for c in serde_json::to_string_pretty(value)?.chars() {
        if c.is_ascii() && c != '\u{7f}' {
            escaped.push(c);
        } else {
            for unit in c.encode_utf16(&mut [0; 2]) {
                escaped.push_str(&format!("\\u{unit:04x}"));
            }
        }
    }
    Ok(escaped)
}

/// Escape line breaks, control characters and those that reorder text.
pub fn printable(text: &str) -> String {
    let mut safe = String::with_capacity(text.len());
    for c in text.chars() {
        let is_unsafe = c.is_control()
            || matches!(
                c,
                '\u{61c}'
                    | '\u{200e}'
                    | '\u{200f}'
                    | '\u{2028}'..='\u{202e}'
                    | '\u{2066}'..='\u{2069}'
            );
        if is_unsafe {
            safe.extend(c.escape_unicode());
        } else {
            safe.push(c);
        }
    }
    safe
}

/// Rows with aligned columns, each cell being [`printable`].
pub fn table(rows: &[Vec<String>]) -> String {
    let rows: Vec<Vec<String>> = rows
        .iter()
        .map(|row| row.iter().map(|cell| printable(cell)).collect())
        .collect();
    let mut widths = Vec::new();
    for row in &rows {
        widths.resize(widths.len().max(row.len()), 0);
        for (width, cell) in widths.iter_mut().zip(row) {
            *width = cell.chars().count().max(*width);
        }
    }
    let mut text = String::new();
    for row in &rows {
        let cells = widths.iter().zip(row);
        let line: String = cells
            .map(|(width, cell)| format!("{cell:<width$}  "))
            .collect();
        text.push_str(line.trim_end());
        text.push('\n');
    }
    text
}

pub fn duration(seconds: u64) -> String {
    let (hours, minutes, seconds) = (seconds / 3600, seconds / 60 % 60, seconds % 60);
    match (hours, minutes) {
        (0, 0) => format!("{seconds}s"),
        (0, _) => format!("{minutes}m{seconds:02}s"),
        _ => format!("{hours}h{minutes:02}m"),
    }
}

pub fn bytes(count: u64) -> String {
    const KIB: f64 = 1024.0;
    let kib = count as f64 / KIB;
    if count < 1024 {
        format!("{count} B")
    } else if kib < KIB {
        format!("{kib:.1} KiB")
    } else {
        format!("{:.1} MiB", kib / KIB)
    }
}

/// "1 VM", "2 VMs".
pub fn plural(count: usize, noun: &str) -> String {
    let ending = if count == 1 { "" } else { "s" };
    format!("{count} {noun}{ending}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn control_sequences_are_escaped() {
        assert_eq!(printable("a\u{1b}[2J\nb\u{202e}ü"), {
            "a\\u{1b}[2J\\u{a}b\\u{202e}ü"
        });
        let text = json(&["\u{9b}2J\u{202e}\u{7f}", "a\n"]).unwrap();
        assert!(text.is_ascii() && !text.contains('\u{7f}'), "{text}");
        let parsed: Vec<String> = serde_json::from_str(&text).unwrap();
        assert_eq!(parsed, ["\u{9b}2J\u{202e}\u{7f}", "a\n"]);
    }

    #[test]
    fn table_columns_are_aligned() {
        let row = |cells: &[&str]| cells.iter().map(ToString::to_string).collect();
        assert_eq!(
            table(&[row(&["VM", "PROJECT"]), row(&["vm-1", "/a\n"]), row(&[])]),
            "VM    PROJECT\nvm-1  /a\\u{a}\n\n"
        );
        assert_eq!(table(&[]), "");
    }

    #[test]
    fn quantities() {
        assert_eq!(duration(59), "59s");
        assert_eq!(duration(61), "1m01s");
        assert_eq!(duration(3 * 3600 + 5 * 60 + 7), "3h05m");
        assert_eq!(bytes(1023), "1023 B");
        assert_eq!(bytes(1536), "1.5 KiB");
        assert_eq!(bytes(3 * 1024 * 1024), "3.0 MiB");
        assert_eq!(plural(1, "VM"), "1 VM");
        assert_eq!(plural(0, "VM"), "0 VMs");
    }
}
