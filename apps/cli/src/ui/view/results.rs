use super::*;

impl Screen {
    pub(super) fn result(&mut self, cmd: &str, d: &Value) -> bool {
        match cmd {
            "update" => {
                let current = field(d, "current");
                let target = field(d, "target");
                match field(d, "outcome").as_str() {
                    "updated" => {
                        self.title(Done, &format!("Hobo updated  /  {current} -> {target}"))
                    }
                    "verified" => self.title(Done, &format!("Hobo {current} verified")),
                    "available" => {
                        self.title(
                            Info,
                            &format!("Hobo {target} available  /  installed {current}"),
                        );
                        self.next("hobo update");
                    }
                    "current" => self.title(Done, &format!("Hobo {current} is already installed")),
                    "ahead" => self.title(Info, &format!("Hobo {current} is newer than {target}")),
                    _ => return false,
                }
            }
            "init" | "push" | "pull" | "passwd" => {
                let label = match cmd {
                    "init" => "Vault linked",
                    "push" => "Snapshot uploaded",
                    "pull" => "Profile synchronized",
                    _ => "Vault password changed",
                };
                self.title(Done, &format!("{label}  /  {}", field(d, "vault")));
                self.row(
                    "Password",
                    match d["storage"].as_str() {
                        Some("system") => "System keychain",
                        Some("process") => "This process only",
                        _ => "Ask on each use",
                    },
                );
                if cmd == "init" {
                    self.next("hobo diff");
                }
            }
            "recover" => {
                self.title(Done, "Recovery files saved");
                self.row("Directory", &field(d, "recovered"));
            }
            "lock" => self.title(Done, "Saved vault password cleared"),
            "connect" => self.title(Done, &format!("Session closed  /  {}", field(d, "closed"))),
            "export" => {
                self.title(
                    Done,
                    &format!("{}  /  Public bundle exported", field(d, "exported")),
                );
                self.row("File", &field(d, "file"));
            }
            "collect" => {
                self.title(Done, "Local profile saved");
                let mut fields = vec!["Git identity"];
                if d["ssh"] == true {
                    fields.push("SSH public key");
                }
                if d["signing"] == true {
                    fields.push("GPG public key");
                }
                self.row("Included", &fields.join(", "));
                self.ports(d);
                self.next("hobo diff");
            }
            "proxy" if d["verified_port"].is_number() => {
                self.title(Done, "HTTPS verified through local proxy");
                self.row("Proxy", &endpoint(&d["kind"], &d["verified_port"]));
            }
            "proxy" => {
                if list(d, "local_proxies").is_empty() {
                    self.title(Info, "No local proxy detected");
                    self.note("Check the system proxy or specify a port with --local-port when starting a tunnel.");
                } else {
                    self.title(Info, "Local proxies  /  Not tested");
                    self.ports(d);
                    self.next("hobo proxy --check");
                }
            }
            "service" if d["supervised"].is_string() => {
                self.title(
                    Done,
                    &format!("{}  /  Supervisor started", field(d, "supervised")),
                );
                self.row("Upstream", &format!("127.0.0.1:{}", d["local_port"]));
                self.next(&field(d, "check"));
            }
            "service" if d["stopped"].is_boolean() => {
                let (mark, action) = if d["stopped"] == true {
                    (Done, "Supervisor stopped")
                } else {
                    (Info, "No supervisor running")
                };
                self.title(mark, &format!("{}  /  {action}", field(d, "target")));
            }
            "service" => {
                let preview = d["mode"] == "preview";
                let action = match (d["operation"] == "install", preview) {
                    (true, true) => "Enable login startup",
                    (false, true) => "Remove login startup",
                    (true, false) => "Login startup enabled",
                    (false, false) => "Login startup removed",
                };
                if preview {
                    self.title(Plan, &format!("Preview  /  {action}"));
                } else {
                    self.title(Done, action);
                }
                self.row("Entry", &field(d, "entry"));
                if d["local_port"].is_number() {
                    self.row("Binary", &field(d, "binary"));
                    self.row("Upstream", &format!("127.0.0.1:{}", d["local_port"]));
                }
                self.note("Takes effect at next login.");
                if preview {
                    self.note("Run again with --apply to confirm.");
                }
            }
            "daemon" => {
                let names = list(d, "stopped")
                    .iter()
                    .filter_map(Value::as_str)
                    .collect::<Vec<_>>();
                self.title(
                    Done,
                    &format!("Supervision stopped  /  {}", names.join(", ")),
                );
            }
            _ => return false,
        }
        true
    }
    fn ports(&mut self, d: &Value) {
        for proxy in list(d, "local_proxies") {
            self.row("Proxy", &endpoint(&proxy["kind"], &proxy["port"]));
        }
    }
}
