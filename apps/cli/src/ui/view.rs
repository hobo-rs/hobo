//! Human-readable results. Machine output never passes through these views.
mod overview;
mod results;
use super::{clean, paint};
use serde_json::Value;
use unicode_width::UnicodeWidthStr;

#[derive(Clone, Copy)]
enum Mark {
    Done,
    Plan,
    Warn,
    Fail,
    Info,
}
use Mark::*;

pub(super) struct Screen {
    fancy: bool,
    color: bool,
    width: usize,
    lines: Vec<String>,
}

fn field(data: &Value, key: &str) -> String {
    clean(data[key].as_str().unwrap_or_default())
}
fn list<'a>(data: &'a Value, key: &str) -> &'a [Value] {
    data[key].as_array().map_or(&[], Vec::as_slice)
}
fn count(n: usize, word: &str) -> String {
    format!("{n} {word}{}", if n == 1 { "" } else { "s" })
}
fn endpoint(kind: &Value, port: &Value) -> String {
    let protocol = kind.as_str().unwrap_or("http").to_ascii_uppercase();
    format!("{protocol} 127.0.0.1:{port}")
}
fn identity(name: &str, email: &str) -> String {
    format!("{name} <{email}>")
}

impl Screen {
    pub(super) fn new(fancy: bool, color: bool, width: usize) -> Self {
        Self {
            fancy,
            color: color && fancy,
            width,
            lines: vec![],
        }
    }
    fn text(&self, s: &str, tint: u8) -> String {
        paint(s, self.color, tint)
    }
    fn icon(&self, mark: Mark) -> String {
        let (glyph, word, tint) = match mark {
            Done => ("✓", "[OK]", 32),
            Plan => ("◇", "[PLAN]", 36),
            Warn => ("!", "[WARN]", 33),
            Fail => ("✗", "[FAIL]", 31),
            Info => ("•", "[INFO]", 36),
        };
        self.text(if self.fancy { glyph } else { word }, tint)
    }
    fn title(&mut self, mark: Mark, text: &str) {
        self.lines
            .push(format!("{}  {}", self.icon(mark), self.text(text, 1)));
    }
    fn guide(&self) -> String {
        self.text(if self.fancy { "│  " } else { "   " }, 2)
    }
    fn finish(mut self) -> String {
        if self.fancy {
            let guide = self.guide();
            let end = self.text("└  ", 2);
            if let Some(last) = self.lines.last_mut()
                && let Some(tail) = last.strip_prefix(&guide)
            {
                *last = format!("{end}{tail}");
            }
        }
        self.lines.join("\n")
    }
    fn row(&mut self, key: &str, value: &str) {
        let pad = if self.width < 60 {
            1
        } else {
            10usize.saturating_sub(key.width()).max(1)
        };
        self.lines.push(format!(
            "{}{}{}{value}",
            self.guide(),
            self.text(key, 36),
            " ".repeat(pad)
        ));
    }
    fn note(&mut self, text: &str) {
        self.lines.push(format!("{}{text}", self.guide()));
    }
    fn warn(&mut self, text: &str) {
        self.lines
            .push(format!("{}{}  {text}", self.guide(), self.icon(Warn)));
    }
    fn next(&mut self, cmd: &str) {
        let lead = if self.fancy { "└  " } else { "Next  " };
        self.lines
            .push(format!("{}{}", self.text(lead, 2), self.text(cmd, 36)));
    }
    pub(super) fn summary(
        mut self,
        cmd: &str,
        alias: Option<&str>,
        d: &Value,
        status: &str,
    ) -> Option<String> {
        if let Some(error) = d["error"].as_str() {
            let topic = alias.map_or_else(|| cmd.to_owned(), |name| format!("{cmd} {name}"));
            if status == "cancelled" {
                self.title(Warn, &format!("{topic} cancelled"));
            } else {
                self.title(Fail, &format!("{topic} failed"));
                self.note(&clean(error));
                if error == "unknown machine" {
                    self.next("hobo status");
                } else if let Some(name) = alias
                    && matches!(
                        cmd,
                        "connect" | "deploy" | "sync" | "diff" | "restore" | "clean" | "remove"
                    )
                {
                    self.next(&format!("hobo doctor {name}"));
                }
            }
        } else if d["registered"].is_string() {
            self.probe(&d["probe"], &field(d, "registered"), true);
        } else if cmd == "test" {
            let ok = d["failed"] == 0;
            let label = if ok {
                "Checks passed"
            } else {
                "Check required"
            };
            self.title(
                if ok { Done } else { Warn },
                &format!("{}  /  {label}", field(d, "target")),
            );
            self.checks(&d["checks"]);
        } else if cmd == "doctor" {
            self.probe(d, alias.unwrap_or_default(), false);
        } else if d.get("unsynced").is_some() {
            self.profile(d);
        } else if d["changes"].is_array() {
            self.plan(cmd, alias, d, status == "review");
        } else if cmd == "status" {
            self.machines(list(d, "machines"));
        } else if cmd == "sync" {
            if d["skipped"].is_string() {
                self.sync_rows(std::slice::from_ref(d));
            } else {
                self.sync_rows(list(d, "targets"));
            }
        } else if !self.result(cmd, d) {
            return None;
        }
        Some(self.finish())
    }

    fn checks(&mut self, d: &Value) {
        for (key, label, success, help) in [
            (
                "ssh",
                "SSH",
                "Profile key available",
                "Check SSH_AUTH_SOCK and the selected key",
            ),
            (
                "gpg",
                "GPG",
                "Agent responding",
                "Check the GPG extra socket and GNUPGHOME",
            ),
            (
                "github",
                "GitHub",
                "Authenticated",
                "Check the host key, account access and network",
            ),
            (
                "commit",
                "Commit",
                "Signed and verified",
                "Check signing settings, deployed key and local unlock",
            ),
            (
                "tag",
                "Tag",
                "Signed and verified",
                "Check tag.gpgSign and local unlock",
            ),
        ] {
            match d[key].as_str() {
                Some("verified") => self.row(label, &format!("{}  {success}", self.icon(Done))),
                Some("failed") => self.row(label, &format!("{}  {help}", self.icon(Fail))),
                Some("skipped") if matches!(key, "commit" | "tag") && d["mode"] == "signing" => {
                    self.row(label, "Skipped")
                }
                _ => {}
            }
        }
        if d["commit"] == "verified" || d["tag"] == "verified" {
            self.row("GPG key", &field(d, "fingerprint"));
            self.note("Signature matches the profile key. Local owner trust is separate.");
        }
    }
    fn signing_probe(&mut self, d: &Value) {
        self.row(
            "Git GPG",
            &format!(
                "Wrapper {} / Git config {}",
                field(d, "wrapper"),
                field(d, "git_config")
            ),
        );
        let mut home = field(d, "home");
        if d["default_keyboxd"] == "enabled" {
            home.push_str(" / default home uses keyboxd");
        }
        self.row("GPG home", &home);
        let source = match d["source"].as_str() {
            Some("external") => "~/.ssh/dev-gpg.sock",
            Some("session") => "Hobo session",
            _ => "Multiple sessions",
        };
        self.row("Forward", &format!("{source} / {}", field(d, "socket")));
        let mut agent = field(d, "agent");
        for (label, key) in [("agent", "agent_version"), ("client", "client_version")] {
            let version = field(d, key);
            if !version.is_empty() {
                agent.push_str(&format!(" / {label} {version}"));
            }
        }
        self.row("Agent", &agent);
        self.row("Mapping", &field(d, "mapping"));
        self.row(
            "Keys",
            &format!(
                "Public {} / signing {}",
                field(d, "public_key"),
                field(d, "signing_key")
            ),
        );
        if d["agent"] == "verified" && d["mapping"] == "missing" && d["wrapper"] == "current" {
            self.note("The next Git signing request will create the missing link.");
        } else if d["socket"] == "missing" && d["source"] == "external" {
            self.note("No active GPG forward for ordinary SSH or IDE sessions.");
        }
    }
    fn probe(&mut self, d: &Value, name: &str, added: bool) {
        let host = field(d, "target");
        let user = field(d, "user");
        let account = if host.contains('@') || user.is_empty() {
            host
        } else {
            format!("{user}@{host}")
        };
        let issues = list(d, "issues");
        let label = if added {
            "Registered"
        } else if issues.is_empty() {
            "SSH connected"
        } else {
            "Check required"
        };
        let mark = if !issues.is_empty() || d["tcp"] == false || d["loopback_owned"] == false {
            Warn
        } else {
            Done
        };
        self.title(mark, &format!("{account}  /  {label}"));
        if d["target"] != name {
            self.row("Alias", name);
        }
        let os = format!(
            "{} {}  /  {}",
            field(d, "system"),
            field(d, "arch"),
            field(d, "shell")
        );
        self.row("System", &os);
        if d["proxy"].is_number() {
            let addr = endpoint(&d["proxy_kind"], &d["proxy"]);
            let (state, tint) = if d["tcp"] == false {
                ("No listener", 33)
            } else if d["loopback_owned"] == false {
                ("Unsafe listener", 31)
            } else if d["https"] == true {
                ("HTTPS verified", 32)
            } else if d["https"] == false {
                ("HTTPS failed", 31)
            } else {
                ("TCP reachable", 36)
            };
            self.row("Proxy", &format!("{addr}  {}", self.text(state, tint)));
        }
        if added {
            if d["login_key"] == true {
                self.warn("Login key selected for deployment. No access changed.");
            }
            if d["share_route"] == true {
                self.note("Direct SSH route included in the local profile.");
            }
            let missing = d["tools"]
                .as_object()
                .into_iter()
                .flatten()
                .filter(|(_, v)| **v == false)
                .map(|(k, _)| clean(k))
                .collect::<Vec<_>>();
            if !missing.is_empty() {
                self.warn(&format!("Missing tools  {}", missing.join(", ")));
            }
        } else {
            if d["supervised"] == true {
                self.row("Tunnel", "Supervised by Hobo");
            }
            if d["signing_profile"] == false {
                self.row("Signing", "No Hobo signing key deployed");
            } else if d["signing"].is_null()
                && d["gpg_forward"] != true
                && d["checks"]["gpg"] != "verified"
            {
                self.row("Signing", "Public key present, no Hobo GPG session");
            }
            if d["signing"].is_object() {
                self.signing_probe(&d["signing"]);
            }
            if let Some(session) = session(d) {
                self.row("Session", session);
            }
            if d["checks"]["mode"] == "agents" {
                self.note("Separate temporary forwarding test");
            }
            self.checks(&d["checks"]);
        }
        let mut hint = None;
        let mut missing = vec![];
        for issue in issues {
            match issue["code"].as_str() {
                Some("SSH_AGENT_FAILED" | "GPG_AGENT_FAILED") => {}
                Some("AGENT_SESSION_FAILED") => self.warn(&format!(
                    "Temporary forwarding test failed. {}",
                    field(issue, "error")
                )),
                Some(code) if code.starts_with("GPG_") => {
                    let stage = match issue["stage"].as_str() {
                        Some("agent") => "Agent",
                        Some("public_key") => "Public key",
                        Some("signing_key") => "Signing key",
                        _ => "GPG",
                    };
                    let reason = match code {
                        "GPG_CHECK_TIMEOUT" => "timed out",
                        "GPG_TOOL_UNAVAILABLE" => "tool unavailable",
                        "GPG_AGENT_REJECTED" => "request rejected",
                        "GPG_CHECK_FAILED" => "command failed",
                        "GPG_AGENT_PROTOCOL" => "unexpected reply",
                        _ => "",
                    };
                    let next = field(issue, "next");
                    if reason.is_empty() {
                        self.warn(&next);
                    } else {
                        self.warn(&format!("{stage} / {reason}. {next}"));
                    }
                }
                Some("MISSING_TOOL") => missing.push(field(issue, "tool")),
                Some("UNSAFE_LISTENER") => self
                    .warn("Check the listener owner and SSH GatewayPorts before using this port."),
                Some("NO_LISTENER" | "PROXY_OFFLINE") => {
                    let parts = list(issue, "next")
                        .iter()
                        .filter_map(Value::as_str)
                        .collect::<Vec<_>>();
                    if !parts.is_empty() {
                        hint = Some(parts.join(" "));
                    }
                }
                _ => self.warn(&field(issue, "code")),
            }
        }
        if !missing.is_empty() {
            self.warn(&format!("Install on {name}  {}", missing.join(", ")));
        }
        if let Some(cmd) = hint {
            self.next(&cmd);
        } else if issues.is_empty() {
            if added && matches!(mark, Warn) {
                self.next(&format!("hobo doctor {name}"));
            } else if d["tcp"] == true && d["https"].is_null() && d["loopback_owned"] == true {
                self.next(&format!("hobo doctor {name} --check-proxy"));
            } else if added || d["signing_profile"] == false {
                self.next(&format!("hobo diff {name}"));
            }
        }
    }

    pub(super) fn snapshot(
        mut self,
        profile: &hobo_core::Profile,
        ssh: Option<&str>,
        ssh_backup: bool,
        gpg_backup: bool,
    ) -> String {
        let id = &profile.identity;
        self.title(Info, "Vault snapshot");
        self.row("Git", &identity(&clean(&id.name), &clean(&id.email)));
        for (label, fp, backup) in [
            ("SSH", ssh, ssh_backup),
            (
                "GPG",
                id.signing.as_ref().map(|s| s.fingerprint.as_str()),
                gpg_backup,
            ),
        ] {
            if let Some(fp) = fp {
                self.row(label, &clean(fp));
            }
            if backup {
                self.warn(&format!(
                    "{label} secret key included in the encrypted backup."
                ));
            }
        }
        if !ssh_backup && !gpg_backup {
            self.note("Public settings only. No secret keys included.");
        }
        for (alias, m) in &profile.machines {
            let mut parts = vec![clean(alias)];
            if m.host != *alias {
                parts.push(clean(&m.host));
            }
            if let Some(port) = m.proxy {
                parts.push(format!(
                    "{} :{port}",
                    m.proxy_kind.scheme().to_ascii_uppercase()
                ));
            }
            if m.authorize {
                parts.push("Login key selected".into());
            }
            self.row("Target", &parts.join("  /  "));
            if let Some(route) = &m.route {
                self.row(
                    "Route",
                    &format!(
                        "{}@{}  port {}",
                        clean(&route.user),
                        clean(&route.hostname),
                        route.port
                    ),
                );
            }
        }
        self.finish()
    }

    fn profile(&mut self, d: &Value) {
        let (mark, label) = match d["unsynced"].as_bool() {
            Some(true) => (Warn, "Local changes pending"),
            Some(false) => (Done, "Profile matches last sync"),
            None => (Info, "Local profile  /  No vault linked"),
        };
        self.title(mark, label);
        self.row("Git", &identity(&field(d, "git"), &field(d, "email")));
        for (key, label) in [("ssh_key", "SSH"), ("fingerprint", "GPG")] {
            if let Some(fp) = d[key].as_str() {
                self.row(label, fp);
            }
        }
        let names = list(d, "machines")
            .iter()
            .filter_map(Value::as_str)
            .collect::<Vec<_>>();
        if !names.is_empty() {
            self.row("Machines", &names.join(", "));
        }
        if d["unsynced"] == true {
            self.next("hobo push");
        } else if d["unsynced"].is_null() {
            self.next("hobo init");
        } else if names.is_empty() {
            self.next("hobo add <ssh-alias>");
        }
    }

    fn conflicts(&mut self, d: &Value) {
        for issue in list(d, "conflicts").iter().filter_map(Value::as_str) {
            self.warn(issue);
        }
    }
    fn access(&mut self, d: &Value) {
        if d["login_change"] == true {
            if let Some(fp) = d["login_fingerprint"].as_str() {
                self.row("SSH key", fp);
            }
            for fp in list(d, "retiring_logins").iter().filter_map(Value::as_str) {
                self.row("Revoke", fp);
            }
        }
        if d["signing_change"] == true {
            if let Some(fp) = d["signer"].as_str() {
                self.row("Signing", "Commits and tags (public key only)");
                self.row("GPG key", fp);
            } else {
                self.warn("Remove the managed signing key and Git signing settings.");
            }
        }
    }
    fn plan(&mut self, cmd: &str, alias: Option<&str>, d: &Value, review: bool) {
        let files = list(d, "changes");
        let host = field(d, "target");
        let name = alias.unwrap_or(&host);
        let target = if name == host {
            host.clone()
        } else {
            format!("{name} ({host})")
        };
        let applied = d["mode"] == "applied";
        let op = match cmd {
            "diff" => "deploy",
            other => other,
        };
        let action = match op {
            "clean" => "Cleanup",
            "restore" => "Restore",
            "remove" => "Removal",
            "sync" => "Sync",
            "setup" => "Setup",
            _ => "Deployment",
        };
        if files.is_empty() && !matches!(op, "remove" | "clean" | "restore") {
            if !list(d, "conflicts").is_empty() {
                self.title(Warn, &format!("{target}  /  Check unmanaged settings"));
                self.conflicts(d);
            } else {
                self.title(Done, &format!("{target}  /  No changes"));
            }
            return;
        }
        let summary = if files.is_empty() {
            "No file changes".into()
        } else {
            count(files.len(), "file")
        };
        if applied {
            self.title(
                Done,
                &format!("{target}  /  {action} complete  /  {summary}"),
            );
        } else {
            self.title(
                Plan,
                &format!("{target}  /  {action} preview  /  {summary}"),
            );
        }
        self.conflicts(d);
        let changed = |path: &str| files.iter().any(|v| v == path);
        if !applied && changed(".gitconfig") && d["git"].is_object() {
            self.row(
                "Git",
                &identity(&field(&d["git"], "name"), &field(&d["git"], "email")),
            );
            if let Some(branch) = d["git"]["branch"].as_str() {
                self.row("Branch", branch);
            }
        }
        if !applied && changed(".bashrc") && d["proxy"].is_number() {
            self.row("Proxy", &endpoint(&d["proxy_kind"], &d["proxy"]));
        }
        if !applied {
            self.access(d);
            if !files.is_empty() {
                if self.fancy {
                    self.lines.push(self.text("│", 2));
                }
                for path in files.iter().filter_map(Value::as_str) {
                    let (sign, tint) = match d["files"][path].as_str() {
                        Some("add") => ("+", 32),
                        Some("remove") => ("-", 31),
                        _ => ("~", 34),
                    };
                    self.note(&format!("{}  {path}", self.text(sign, tint)));
                }
            }
        }
        if d["startup"].is_object() {
            self.row("Startup", &field(&d["startup"], "entry"));
        }
        if op == "remove" {
            if applied {
                self.note("Registration removed.");
            } else {
                self.warn("Stop supervision and remove this registration after cleanup.");
            }
        } else if matches!(op, "clean" | "restore") {
            self.note(if applied {
                "Sync paused."
            } else {
                "Sync will pause after this operation."
            });
        }
        if applied && d["signing_change"] == true && d["signer"].is_string() {
            self.note("Commit and tag signing configured. Connect a GPG session to sign.");
        }
        if !applied && d["login_change"] == true {
            if d["login_fingerprint"].is_string() {
                self.warn("This SSH key grants login access to the target account.");
            }
            if !list(d, "retiring_logins").is_empty() {
                self.warn("Verify another login before retiring access.");
            }
        }
        if !applied && !list(d, "conflicts").is_empty() {
            self.note("Review these settings first. Hobo preserves unmanaged lines.");
        } else if !review && !applied && alias.is_some() && list(d, "retiring_logins").is_empty() {
            self.next(&format!("hobo {op} {name} --apply"));
        }
    }
}
fn session(d: &Value) -> Option<&'static str> {
    match (d["ssh_forward"] == true, d["gpg_forward"] == true) {
        (true, true) => Some("SSH + GPG"),
        (true, false) => Some("SSH"),
        (false, true) => Some("GPG"),
        _ => None,
    }
}

#[cfg(test)]
mod tests;
