/// Formats a table in Python `tabulate(..., tablefmt="simple")` style:
///
/// Header1    Header2
/// ---------  ---------
/// val1       val2
pub fn format_simple_table(headers: &[&str], rows: &[Vec<String>]) -> String {
    let col_count = headers.len();
    let mut widths: Vec<usize> = headers.iter().map(|h| h.len()).collect();

    for row in rows {
        for (i, cell) in row.iter().enumerate().take(col_count) {
            if cell.len() > widths[i] {
                widths[i] = cell.len();
            }
        }
    }

    let mut lines = Vec::with_capacity(rows.len() + 2);

    // Header row
    let header_line: Vec<String> = headers
        .iter()
        .enumerate()
        .map(|(i, h)| {
            if i + 1 == col_count {
                h.to_string()
            } else {
                format!("{:<width$}", h, width = widths[i])
            }
        })
        .collect();
    lines.push(header_line.join("  "));

    // Separator row
    let sep_line: Vec<String> = widths.iter().map(|&w| "-".repeat(w.max(1))).collect();
    lines.push(sep_line.join("  "));

    // Data rows
    for row in rows {
        let formatted: Vec<String> = (0..col_count)
            .map(|i| {
                let cell = row.get(i).map(|s| s.as_str()).unwrap_or("");
                if i + 1 == col_count {
                    cell.to_string()
                } else {
                    format!("{:<width$}", cell, width = widths[i])
                }
            })
            .collect();
        lines.push(formatted.join("  "));
    }

    lines.join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_simple_table() {
        let out = format_simple_table(
            &["Country", "Code"],
            &[
                vec!["Germany".into(), "DE".into()],
                vec!["United States".into(), "US".into()],
            ],
        );
        let expected = "\
Country        Code
-------------  ----
Germany        DE
United States  US";
        assert_eq!(out, expected);
    }
}
