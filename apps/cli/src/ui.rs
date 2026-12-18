mod view;
use clap::{Args, ValueEnum};
use serde_json::Value;
use std::{
    io::{self, IsTerminal, Write},
    sync::mpsc,
    thread,
    time::{Duration, Instant},
};
use terminal_size::{Height, Width, terminal_size};
use unicode_width::UnicodeWidthStr;

#[derive(Clone, Copy, ValueEnum)]
enum Color {
    Auto,
    Always,
    Never,
}

#[derive(Args)]
pub struct Output {
    /// Emit a single JSON result and disable interaction
    #[arg(long, global = true)]
    pub json: bool,
    /// Suppress colors, symbols and animation
    #[arg(long, global = true)]
    plain: bool,
    /// Never read input
    #[arg(long, global = true)]
    no_input: bool,
    #[arg(long, global = true)]
    pub(crate) no_motion: bool,
    #[arg(long, global = true)]
    no_progress: bool,
    #[arg(long, global = true, conflicts_with = "verbose")]
    pub quiet: bool,
    /// Expand diagnostic fields and show stage timings
    #[arg(long, global = true)]
    verbose: bool,
    #[arg(long, global = true, value_enum, default_value = "auto")]
    color: Color,
}

fn terminal() -> bool {
    io::stdin().is_terminal()
        && io::stdout().is_terminal()
        && io::stderr().is_terminal()
        && std::env::var_os("CI").is_none()
}

fn wide() -> bool {
    matches!(terminal_size(), Some((Width(60..), Height(8..))))
}

impl Output {
    pub fn interactive(&self) -> bool {
        !self.no_input && !self.json && terminal()
    }
    pub(crate) fn decorated(&self) -> bool {
        !self.plain && terminal() && std::env::var("TERM").as_deref() != Ok("dumb")
    }
    pub fn run<T>(&self, stage: Option<&'static str>, work: impl FnOnce() -> T) -> T {
        let Some(label) = stage.filter(|_| !self.quiet && !self.json && !self.no_progress) else {
            return work();
        };
        let start = Instant::now();
        if self.verbose || self.no_motion || !self.decorated() || !wide() {
            if self.verbose || terminal() {
                eprintln!("... {label}")
            }
            let result = work();
            if self.verbose {
                eprintln!("    {label}  {:.2}s", start.elapsed().as_secs_f32())
            }
            return result;
        }
        thread::scope(|scope| {
            let (tx, rx) = mpsc::channel::<()>();
            scope.spawn(move || {
                let mut delay = Duration::from_millis(200);
                let mut drew = false;
                for frame in ['⠋', '⠙', '⠹', '⠸', '⠼', '⠴', '⠦', '⠧', '⠇', '⠏']
                    .into_iter()
                    .cycle()
                {
                    if rx.recv_timeout(delay) != Err(mpsc::RecvTimeoutError::Timeout) || !wide() {
                        break;
                    }
                    let _ = write!(
                        io::stderr(),
                        "\r{frame}  {label}  {:.1}s",
                        start.elapsed().as_secs_f32()
                    );
                    drew = true;
                    delay = Duration::from_millis(100);
                }
                if drew {
                    let _ = write!(io::stderr(), "\r\x1b[2K");
                }
            });
            let result = work();
            drop(tx);
            result
        })
    }
    pub fn accent(&self, s: &str) -> String {
        paint(s, self.colors(), 36)
    }
    fn colors(&self) -> bool {
        self.decorated()
            && match self.color {
                Color::Never => false,
                Color::Always => true,
                Color::Auto => std::env::var_os("NO_COLOR").is_none_or(|s| s.is_empty()),
            }
    }
    pub fn render(&self, command: &str, alias: Option<&str>, data: &Value, status: &str) -> String {
        if !self.verbose
            && let Some(text) = view::Screen::new(
                self.decorated(),
                self.colors(),
                terminal_size().map_or(80, |(w, _)| w.0 as usize),
            )
            .summary(command, alias, data, status)
        {
            return text;
        }
        let fancy = self.decorated();
        let color = self.colors();
        let mut lines = Vec::new();
        if fancy {
            let (icon, tint) = match status {
                "ok" => ("✓", 32),
                "review" => ("◇", 36),
                "partial" => ("!", 33),
                _ => ("×", 31),
            };
            lines.push(paint(&format!("{icon}  hobo  {status}"), color, tint));
        }
        if !self.verbose
            && let Some(targets) = data.get("targets").and_then(Value::as_array)
        {
            let mut changed = 0;
            let mut skipped = 0;
            let mut failed = 0;
            for row in targets {
                let name = scalar(&row["target"]);
                let (tint, summary) = if let Some(e) = row.get("error") {
                    failed += 1;
                    (31, format!("failed  {}\n    hobo doctor {name}", scalar(e)))
                } else if let Some(reason) = row.get("skipped") {
                    skipped += 1;
                    (33, format!("skipped  {}", scalar(reason)))
                } else {
                    let n = row["changes"].as_array().map_or(0, Vec::len);
                    if n == 0 {
                        (2, "current".to_owned())
                    } else {
                        changed += 1;
                        (36, format!("{}  {n} files", scalar(&row["mode"])))
                    }
                };
                lines.push(format!("  {name}  {}", paint(&summary, color, tint)));
                for item in ["login_fingerprint", "retiring_logins", "signer"] {
                    if row
                        .get(item)
                        .is_some_and(|v| !v.is_null() && !v.as_array().is_some_and(Vec::is_empty))
                    {
                        lines.push(format!("    {item}  {}", scalar(&row[item])));
                    }
                }
            }
            let current = targets.len() - changed - skipped - failed;
            lines.push(format!(
                "{changed} with changes   {current} current   {skipped} skipped   {failed} failed"
            ));
        } else if !self.verbose
            && fancy
            && let Some(machines) = data.get("machines").and_then(Value::as_array)
            && !machines.is_empty()
            && machines.iter().all(|m| m.get("state").is_some())
        {
            lines.push(paint(
                "  Target  ·  SSH  ·  Proxy  ·  Session  ·  Configuration",
                color,
                36,
            ));
            for m in machines {
                let name = scalar(&m["alias"]);
                let ssh = m["ssh"].as_str().unwrap_or("unchecked");
                let proxy = if m["proxy"].is_null() {
                    "off"
                } else if m["loopback_owned"] == true && m["tcp"] == true {
                    "TCP open"
                } else if m["tcp"] == false {
                    "closed"
                } else if m["supervised"] == true {
                    "supervised"
                } else {
                    "unchecked"
                };
                let auth = match (m["ssh_forward"] == true, m["gpg_forward"] == true) {
                    (true, true) => "SSH + GPG",
                    (true, false) => "SSH",
                    (false, true) => "GPG",
                    _ => "none",
                };
                let config = m["configuration"]
                    .as_str()
                    .or(m["state"].as_str())
                    .unwrap_or("unknown");
                lines.push(format!(
                    "  {name}  ·  {ssh}  ·  {proxy}  ·  {auth}  ·  {config}"
                ));
                if let Some(error) = m.get("error") {
                    lines.push(format!("    {}", scalar(error)))
                }
            }
        } else {
            rows(data, 0, color, &mut lines);
        }
        lines.join("\n")
    }
}
fn paint(s: &str, color: bool, tint: u8) -> String {
    if color {
        format!("\x1b[{tint}m{s}\x1b[0m")
    } else {
        s.to_owned()
    }
}
pub fn clean(s: &str) -> String {
    let stripped = console::strip_ansi_codes(s);
    let lower = stripped.to_ascii_lowercase();
    if [
        "private key",
        "authorization:",
        "github_pat_",
        "ghp_",
        "ghs_",
        "token=",
        "password=",
        "bearer ",
    ]
    .iter()
    .any(|token| lower.contains(token))
        || stripped.split_whitespace().any(|s| {
            s.split_once("://")
                .is_some_and(|(_, host)| host.split('/').next().is_some_and(|v| v.contains('@')))
        })
    {
        return "[redacted]".to_owned();
    }
    stripped.replace(
        |c: char| c.is_control() || matches!(c,'\u{202a}'..='\u{202e}'|'\u{2066}'..='\u{2069}'),
        " ",
    )
}
pub fn sanitize(v: &mut Value) {
    match v {
        Value::String(s) => *s = clean(s),
        Value::Array(a) => a.iter_mut().for_each(sanitize),
        Value::Object(map) => {
            let fields = std::mem::take(map);
            for (key, mut value) in fields {
                sanitize(&mut value);
                map.insert(clean(&key), value);
            }
        }
        _ => {}
    }
}
fn rows(v: &Value, depth: usize, color: bool, lines: &mut Vec<String>) {
    let indent = "  ".repeat(depth);
    match v {
        Value::Object(map) => {
            let width = map.keys().map(|k| k.width()).max().unwrap_or(0);
            for (k, val) in map.iter().filter(|(_, v)| !v.is_null()) {
                if k == "changes"
                    && let Some(items) = val.as_array()
                {
                    lines.push(format!("{indent}{}", paint("files", color, 36)));
                    if items.is_empty() {
                        lines.push(format!("{indent}  No changes"))
                    }
                    for name in items {
                        let name = scalar(name);
                        let (sign, tint) = match map
                            .get("files")
                            .and_then(|m| m.get(&name))
                            .and_then(Value::as_str)
                        {
                            Some("add") => ("+", 32),
                            Some("remove") => ("-", 31),
                            _ => ("~", 33),
                        };
                        lines.push(format!("{indent}  {} {name}", paint(sign, color, tint)))
                    }
                    continue;
                }
                if k == "files" && map.contains_key("changes") {
                    continue;
                }
                let key = paint(&clean(k), color, if k == "error" { 31 } else { 36 });
                if val.is_object() || val.is_array() {
                    lines.push(format!("{indent}{key}"));
                    rows(val, depth + 1, color, lines);
                } else {
                    let pad = " ".repeat(width - k.width() + 2);
                    lines.push(format!("{indent}{key}{pad}{}", scalar(val)));
                }
            }
        }
        Value::Array(a) if a.is_empty() => lines.push(format!("{indent}(none)")),
        Value::Array(a) => {
            for (i, item) in a.iter().enumerate() {
                if i != 0 && item.is_object() {
                    lines.push(String::new())
                }
                rows(item, depth, color, lines)
            }
        }
        _ => lines.push(format!("{indent}- {}", scalar(v))),
    }
}
fn scalar(v: &Value) -> String {
    v.as_str().map(clean).unwrap_or_else(|| v.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn scrub_untrusted_fields() {
        let mut v = serde_json::json!({"\u{1b}[31mtest":"\u{1b}[2Jhello\r\n","token":"Authorization: Bearer fixture","url":"https://demo:fixture@example.org","nested":["ghp_fixture"]});
        sanitize(&mut v);
        let result = v.to_string();
        assert!(!result.contains("fixture") && !result.contains("001b"));
        assert_eq!(v["test"], "hello  ");
    }
}
