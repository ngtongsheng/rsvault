//! Interactive console helpers: cliclack prompts, pickers, spinners and the status table.

use std::io::{self, IsTerminal};
use std::path::{Path, PathBuf};

use zeroize::Zeroizing;

use crate::{cli, registry};

/// Whether prompts are allowed: stdin is a terminal and `--json` is not set.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Interactive(bool);

impl Interactive {
    pub fn detect(json: bool) -> Self {
        Self(io::stdin().is_terminal() && !json)
    }

    pub fn is_interactive(self) -> bool {
        self.0
    }
}

/// Reads one password line from stdin, stripping trailing CR/LF.
pub fn read_password_stdin() -> io::Result<Zeroizing<String>> {
    let mut line = Zeroizing::new(String::new());
    io::stdin().read_line(&mut line)?;
    while line.ends_with('\n') || line.ends_with('\r') {
        line.pop();
    }
    Ok(line)
}

pub fn intro(title: &str) -> io::Result<()> {
    cliclack::intro(title)
}

pub fn prompt_name() -> io::Result<String> {
    cliclack::input("Vault name")
        .validate(|input: &String| {
            registry::validate_name(input).map_err(|error| error.to_string())
        })
        .interact()
}

pub fn prompt_size() -> io::Result<u64> {
    let answer: String = cliclack::input("Size (e.g. 64M, 1G)")
        .default_input("1G")
        .validate(|input: &String| cli::parse_size(input).map(|_| ()))
        .interact()?;
    cli::parse_size(&answer).map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))
}

pub fn prompt_folder(default: &Path) -> io::Result<PathBuf> {
    let default_text = default.display().to_string();
    let answer: String = cliclack::input("Folder")
        .default_input(&default_text)
        .interact()?;
    Ok(PathBuf::from(answer))
}

pub fn prompt_password(prompt: &str) -> io::Result<Zeroizing<String>> {
    let password = cliclack::password(prompt).mask('*').interact()?;
    Ok(Zeroizing::new(password))
}

pub fn prompt_new_password() -> io::Result<Zeroizing<String>> {
    let password = Zeroizing::new(
        cliclack::password("New vault password")
            .mask('*')
            .allow_empty()
            .validate(|input: &String| {
                if input.is_empty() {
                    Err("password must not be empty")
                } else {
                    Ok(())
                }
            })
            .interact()?,
    );
    let expected = password.clone();
    let _repeat = Zeroizing::new(
        cliclack::password("Repeat password")
            .mask('*')
            .allow_empty()
            .validate(move |input: &String| {
                if input.is_empty() {
                    Err("password must not be empty")
                } else if input.as_str() != expected.as_str() {
                    Err("passwords do not match")
                } else {
                    Ok(())
                }
            })
            .interact()?,
    );
    Ok(password)
}

/// Shows a cliclack select prompt and returns the chosen zero-based index.
pub fn select(title: &str, labels: &[String]) -> io::Result<usize> {
    let mut select = cliclack::select(title);
    for (index, label) in labels.iter().enumerate() {
        select = select.item(index, label, "");
    }
    select.interact()
}

/// Runs `run` under a cliclack spinner, stopping it on both success and error.
pub fn spin<T, E>(message: &str, run: impl FnOnce() -> Result<T, E>) -> Result<T, E> {
    let spinner = cliclack::spinner();
    spinner.start(message);
    let result = run();
    if result.is_ok() {
        spinner.stop("");
    } else {
        spinner.cancel("");
    }
    result
}

fn column_widths(headers: &[&str], rows: &[Vec<String>]) -> Vec<usize> {
    let mut widths: Vec<usize> = headers.iter().map(|header| header.len()).collect();
    for row in rows {
        for (index, cell) in row.iter().enumerate() {
            widths[index] = widths[index].max(cell.len());
        }
    }
    widths
}

fn write_row(out: &mut String, cells: &[(&str, usize)], widths: &[usize]) {
    for (index, (rendered, width)) in cells.iter().enumerate() {
        out.push_str(rendered);
        if index + 1 != cells.len() {
            for _ in 0..widths[index].saturating_sub(*width) {
                out.push(' ');
            }
            out.push_str("  ");
        }
    }
    out.push('\n');
}

pub fn table(headers: &[&str], rows: &[Vec<String>]) -> String {
    let widths = column_widths(headers, rows);
    let mut out = String::new();
    let header_cells: Vec<(&str, usize)> = headers
        .iter()
        .map(|header| (*header, header.len()))
        .collect();
    write_row(&mut out, &header_cells, &widths);
    for row in rows {
        let cells: Vec<(&str, usize)> =
            row.iter().map(|cell| (cell.as_str(), cell.len())).collect();
        write_row(&mut out, &cells, &widths);
    }
    out
}

pub fn styled_status_table(headers: &[&str], rows: &[Vec<String>]) -> String {
    const BOLD: &str = "\x1b[1m";
    const GREEN: &str = "\x1b[32m";
    const DIM: &str = "\x1b[2m";
    const YELLOW: &str = "\x1b[33m";
    const RESET: &str = "\x1b[0m";

    let widths = column_widths(headers, rows);
    let mut out = String::new();
    let header_cells: Vec<(String, usize)> = headers
        .iter()
        .map(|header| (format!("{BOLD}{header}{RESET}"), header.len()))
        .collect();
    let header_refs: Vec<(&str, usize)> = header_cells
        .iter()
        .map(|(rendered, width)| (rendered.as_str(), *width))
        .collect();
    write_row(&mut out, &header_refs, &widths);
    for row in rows {
        let cells: Vec<(String, usize)> = row
            .iter()
            .enumerate()
            .map(|(index, cell)| {
                let style = if index == 1 {
                    match cell.as_str() {
                        "on" => GREEN,
                        "off" => DIM,
                        state if state.starts_with("unknown") => YELLOW,
                        _ => "",
                    }
                } else {
                    ""
                };
                if style.is_empty() {
                    (cell.clone(), cell.len())
                } else {
                    (format!("{style}{cell}{RESET}"), cell.len())
                }
            })
            .collect();
        let cell_refs: Vec<(&str, usize)> = cells
            .iter()
            .map(|(rendered, width)| (rendered.as_str(), *width))
            .collect();
        write_row(&mut out, &cell_refs, &widths);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pads_columns_to_the_widest_cell() {
        let text = table(
            &["NAME", "STATE"],
            &[
                vec!["trial".into(), "on".into()],
                vec!["a".into(), "off".into()],
            ],
        );
        assert_eq!(text, "NAME   STATE\ntrial  on\na      off\n");
    }

    #[test]
    fn styled_table_matches_plain_table_without_escapes() {
        let headers = ["NAME", "STATE", "FREE"];
        let rows = vec![
            vec!["trial".into(), "on".into(), "1.0 MiB".into()],
            vec!["a".into(), "off".into(), "-".into()],
        ];
        let strip_escapes = |text: &str| {
            let mut out = String::new();
            let mut chars = text.chars();
            while let Some(ch) = chars.next() {
                if ch == '\u{1b}' {
                    for next in chars.by_ref() {
                        if next.is_ascii_alphabetic() {
                            break;
                        }
                    }
                } else {
                    out.push(ch);
                }
            }
            out
        };
        assert_eq!(
            strip_escapes(&styled_status_table(&headers, &rows)),
            table(&headers, &rows)
        );
    }
}
