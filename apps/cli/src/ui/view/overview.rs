use super::*;

fn state(value: &str) -> &str {
    match value {
        "pending_removal" => "Removal pending",
        "paused" => "Paused",
        "active" => "Active",
        "current" => "Current",
        "changes" => "Changes",
        "check required" => "Check required",
        _ => "Unknown",
    }
}
fn connection(d: &Value) -> String {
    let Some(port) = d["proxy"].as_u64() else {
        return "Off".into();
    };
    let proxy = match (d["tcp"].as_bool(), d["loopback_owned"].as_bool()) {
        (Some(false), _) => "Closed",
        (Some(true), Some(false)) => "Unsafe",
        (Some(true), Some(true)) => "TCP open",
        _ if d["supervised"] == true => "Supervised",
        _ => "",
    };
    format!("{port} {proxy}").trim_end().into()
}

impl Screen {
    fn empty(&mut self) {
        self.title(Info, "No machines registered");
        self.next("hobo add <ssh-alias>");
    }
    pub(super) fn machines(&mut self, rows: &[Value]) {
        if rows.is_empty() {
            self.empty();
            return;
        }
        let live = rows.iter().any(|d| d.get("ssh").is_some());
        let heading = if live { "Live checks" } else { "Local status" };
        self.title(
            Info,
            &format!("{heading}  /  {}", count(rows.len(), "machine")),
        );
        let mut labels = vec!["Target", "State", "Proxy", "Forwarding"];
        if live {
            labels.insert(1, "SSH");
            labels[2] = "Config";
        }
        let mut widths = labels.iter().map(|s| s.width()).collect::<Vec<_>>();
        let mut records = vec![];
        for d in rows {
            let name = field(d, "alias");
            let ssh = match d["ssh"].as_str() {
                Some("online") => "Online",
                Some("unavailable") => "Unavailable",
                _ => "Unchecked",
            };
            let config = if live && d["state"] == "active" {
                state(d["configuration"].as_str().unwrap_or(""))
            } else {
                state(d["state"].as_str().unwrap_or(""))
            };
            let proxy = connection(d);
            let mut values = vec![
                (name, 1),
                (
                    config.to_owned(),
                    match config {
                        "Current" => 32,
                        "Changes" | "Check required" | "Removal pending" => 33,
                        "Paused" => 2,
                        _ => 0,
                    },
                ),
                (
                    proxy,
                    if d["tcp"] == false || d["loopback_owned"] == false {
                        33
                    } else {
                        0
                    },
                ),
                (
                    session(d).unwrap_or("None").into(),
                    if session(d).is_some() { 36 } else { 2 },
                ),
            ];
            if live {
                values.insert(1, (ssh.to_owned(), if ssh == "Online" { 32 } else { 31 }));
            }
            for (w, (text, _)) in widths.iter_mut().zip(&values) {
                *w = (*w).max(text.width());
            }
            records.push(values);
        }
        let table =
            self.width >= 60 && widths.iter().sum::<usize>() + 2 * widths.len() + 2 <= self.width;
        let color = self.color;
        let line = |cells: &[(String, u8)]| {
            cells
                .iter()
                .zip(&widths)
                .enumerate()
                .map(|(i, ((val, tint), w))| {
                    let text = paint(val, color && *tint != 0, *tint);
                    let pad = if i + 1 == cells.len() {
                        0
                    } else {
                        w - val.width()
                    };
                    format!("{text}{}", " ".repeat(pad))
                })
                .collect::<Vec<_>>()
                .join("  ")
        };
        if table {
            self.note(&line(
                &labels
                    .iter()
                    .map(|s| (s.to_string(), 36))
                    .collect::<Vec<_>>(),
            ));
        }
        for (values, d) in records.into_iter().zip(rows) {
            if table {
                self.note(&line(&values));
            } else {
                self.note(&self.text(&values[0].0, 1));
                for (key, (val, _)) in labels.iter().zip(values).skip(1) {
                    self.row(key, &val);
                }
            }
            if let Some(error) = d["error"].as_str() {
                self.warn(error);
            }
        }
        if !live {
            self.next("hobo status --live");
        } else if rows.len() == 1 {
            let d = &rows[0];
            let name = field(d, "alias");
            if d["error"].is_string()
                || d["configuration"] == "check required"
                || d["loopback_owned"] == false
                || d["tcp"] == false
            {
                self.next(&format!("hobo doctor {name}"));
            } else if d["configuration"] == "changes" {
                self.next(&format!("hobo diff {name}"));
            }
        }
    }

    pub(super) fn sync_rows(&mut self, rows: &[Value]) {
        if rows.is_empty() {
            self.empty();
            return;
        }
        let failed = rows.iter().filter(|row| row.get("error").is_some()).count();
        let skipped = rows
            .iter()
            .filter(|row| row.get("skipped").is_some())
            .count();
        let changed = rows
            .iter()
            .filter(|row| !list(row, "changes").is_empty())
            .count();
        let current = rows.len() - failed - skipped - changed;
        let applied = rows.iter().any(|row| row["mode"] == "applied");
        let verb = if applied { "updated" } else { "pending" };
        let summary = [
            (failed, "failed"),
            (skipped, "skipped"),
            (changed, verb),
            (current, "current"),
        ]
        .into_iter()
        .filter(|(n, _)| *n != 0)
        .map(|(n, label)| format!("{n} {label}"))
        .collect::<Vec<_>>()
        .join("  /  ");
        let mark = if failed + skipped > 0 {
            Warn
        } else if !applied && changed > 0 {
            Plan
        } else {
            Done
        };
        self.title(mark, &format!("Sync  /  {summary}"));
        for row in rows {
            let name = field(row, "target");
            let n = list(row, "changes").len();
            let (icon, msg) = if let Some(e) = row["error"].as_str() {
                (Fail, format!("Failed  {e}"))
            } else if let Some(reason) = row["skipped"].as_str() {
                (Warn, format!("Skipped  /  {}", state(reason)))
            } else if n == 0 {
                (Done, "Current".into())
            } else if applied {
                (Done, format!("Updated {}", count(n, "file")))
            } else {
                (Plan, format!("Preview  /  {}", count(n, "file")))
            };
            self.note(&format!(
                "{}  {}  {msg}",
                self.icon(icon),
                self.text(&name, 1)
            ));
            if matches!(icon, Fail) {
                self.note(&self.text(&format!("   hobo doctor {name}"), 36));
            }
            self.conflicts(row);
            if matches!(icon, Plan) {
                self.access(row);
            }
        }
    }
}
