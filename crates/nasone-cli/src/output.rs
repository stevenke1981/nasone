//! Envelope output: exactly one JSON document in `--json` mode, otherwise a
//! compact human rendering (data/plan on stdout, errors and warnings on
//! stderr).

use std::io::{self, Write};

use nasone_core::envelope::Envelope;

use crate::json::{Json, envelope_to_json};

/// Writes the envelope as a single line of JSON.
pub fn write_json(env: &Envelope, out: &mut dyn Write) -> io::Result<()> {
    writeln!(out, "{}", envelope_to_json(env))
}

fn scalar(v: &Json) -> String {
    match v {
        Json::Null => "-".to_owned(),
        Json::String(s) => s.clone(),
        Json::Array(items) if items.iter().all(|i| !i.is_object() && !i.is_array()) => {
            items.iter().map(scalar).collect::<Vec<_>>().join(", ")
        }
        other => other.to_string(),
    }
}

fn is_table(items: &[Json]) -> bool {
    !items.is_empty() && items.iter().all(Json::is_object)
}

fn table(items: &[Json], indent: &str, out: &mut String) {
    let mut cols: Vec<String> = Vec::new();
    for item in items {
        if let Json::Object(m) = item {
            for k in m.keys() {
                if !cols.contains(k) {
                    cols.push(k.clone());
                }
            }
        }
    }
    let rows: Vec<Vec<String>> = items
        .iter()
        .map(|item| cols.iter().map(|c| scalar(&item[c.as_str()])).collect())
        .collect();
    let widths: Vec<usize> = cols
        .iter()
        .enumerate()
        .map(|(i, c)| {
            rows.iter()
                .map(|r| r[i].chars().count())
                .chain([c.chars().count()])
                .max()
                .unwrap_or(0)
        })
        .collect();
    let line = |cells: &[String], out: &mut String| {
        let parts: Vec<String> = cells
            .iter()
            .zip(&widths)
            .map(|(c, w)| format!("{c:<w$}"))
            .collect();
        out.push_str(indent);
        out.push_str(parts.join("  ").trim_end());
        out.push('\n');
    };
    let header: Vec<String> = cols.iter().map(|c| c.to_uppercase()).collect();
    line(&header, out);
    for r in &rows {
        line(r, out);
    }
}

fn render(v: &Json, indent: &str, out: &mut String) {
    match v {
        Json::Object(m) => {
            let width = m.keys().map(|k| k.chars().count()).max().unwrap_or(0);
            for (k, x) in m {
                match x {
                    Json::Object(inner) if !inner.is_empty() => {
                        out.push_str(&format!("{indent}{k}:\n"));
                        render(x, &format!("{indent}  "), out);
                    }
                    Json::Array(items) if is_table(items) => {
                        out.push_str(&format!("{indent}{k}:\n"));
                        table(items, &format!("{indent}  "), out);
                    }
                    Json::Array(items) if items.is_empty() => {
                        out.push_str(&format!("{indent}{k:<width$}  (none)\n"));
                    }
                    _ => out.push_str(&format!("{indent}{k:<width$}  {}\n", scalar(x))),
                }
            }
        }
        Json::Array(items) if is_table(items) => table(items, indent, out),
        other => {
            out.push_str(indent);
            out.push_str(&scalar(other));
            out.push('\n');
        }
    }
}

/// Human rendering of a JSON value (key/value lines, tables for arrays of
/// objects).
pub fn render_value(v: &Json) -> String {
    let mut out = String::new();
    render(v, "", &mut out);
    out
}

/// Writes the human rendering of an envelope.
pub fn write_human(env: &Envelope, out: &mut dyn Write, err: &mut dyn Write) -> io::Result<()> {
    for w in &env.warnings {
        writeln!(err, "warning[{}]: {}", w.code, w.message)?;
    }
    if let Some(e) = &env.error {
        writeln!(err, "error[{}]: {}", e.code, e.message)?;
        if let Json::Object(m) = &e.details
            && !m.is_empty()
        {
            let mut text = String::new();
            render(&e.details, "  ", &mut text);
            err.write_all(text.as_bytes())?;
        }
        if let Some(h) = &e.hint {
            writeln!(err, "hint: {h}")?;
        }
        return Ok(());
    }
    if let Some(p) = &env.plan {
        writeln!(out, "dry-run: nothing was changed; plan:")?;
        for (i, s) in p.steps.iter().enumerate() {
            writeln!(
                out,
                "  {}. {} {} {}: {}",
                i + 1,
                s.action,
                s.target.kind,
                s.target.id,
                s.description
            )?;
        }
        writeln!(
            out,
            "data_loss: {:?}  reversible: {}",
            p.data_loss, p.reversible
        )?;
        if let Some(c) = &p.confirmation {
            writeln!(out, "confirmation (plan.confirmation):")?;
            writeln!(out, "  token:       {}", c.token)?;
            writeln!(out, "  expires_at:  {}", c.expires_at)?;
            writeln!(out, "  approve:     {}", c.approve_command)?;
            writeln!(
                out,
                "a person runs the approve command at a terminal; then run this command                  with --confirm-token <token>"
            )?;
        }
        return Ok(());
    }
    if let Some(d) = &env.data {
        out.write_all(render_value(d).as_bytes())?;
    }
    if env.meta.simulated {
        writeln!(err, "note: simulated backend `{}`", env.meta.backend)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::json::parse;

    #[test]
    fn renders_key_values_and_tables() {
        let v = parse(
            r#"{"version":"1","shares":[{"name":"a","volume":"v1"},{"name":"bb","volume":"v2","description":null}],"tags":["x","y"],"none":[]}"#,
        )
        .unwrap();
        let text = render_value(&v);
        assert!(text.contains("version  1\n"), "{text}");
        assert!(
            text.contains(
                "shares:\n  NAME  VOLUME  DESCRIPTION\n  a     v1      -\n  bb    v2      -\n"
            ),
            "{text}"
        );
        assert!(text.contains("tags     x, y\n"), "{text}");
        assert!(text.contains("none     (none)\n"), "{text}");
    }
}
