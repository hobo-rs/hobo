mod choose;
mod identity;
mod service;
mod ui;
use anyhow::{Context, Result, ensure};
use clap::{Args, CommandFactory, FromArgMatches, Parser, Subcommand};
use hobo_core::ProxyKind;
use hobo_core::{Deployment, Lifecycle, Machine, Profile, slug, valid_host};
use hobo_platform::{local, proxy, target, tunnels};
use serde_json::{Value, json};
use std::{
    io::Write,
    path::{Path, PathBuf},
};

#[derive(Parser)]
#[command(
    name = "hobo",
    version,
    about = "Manage a portable development identity over SSH"
)]
struct Cli {
    #[command(flatten)]
    output: ui::Output,
    #[command(subcommand)]
    command: Action,
}
#[derive(Args, Default)]
struct Changes {
    /// Write after a fresh preview. Without this flag only plan.
    #[arg(long)]
    apply: bool,
    /// Approve changes to authorized_keys
    #[arg(long, requires = "apply")]
    authorize: bool,
    /// Confirm a working alternative login before removing managed access
    #[arg(long)]
    alternate_login: bool,
    /// Approve changes to the signing identity
    #[arg(long, requires = "apply")]
    accept_signing: bool,
    /// Keep the reviewed unmanaged settings even if they overlap
    #[arg(long, requires = "apply")]
    accept_conflicts: bool,
}
#[derive(Subcommand)]
enum Action {
    /// Start or stop a user proxy and manage login startup
    Service(service::Service),
    /// Open an interactive SSH session; forwarding is opt-in
    Connect {
        name: String,
        /// Skip the menu and connect without agent forwarding
        #[arg(long, conflicts_with_all = ["agent","gpg"])]
        no_forward: bool,
        /// Forward SSH authentication for this session
        #[arg(long)]
        agent: bool,
        /// Forward the restricted GPG socket (default: detect with gpgconf)
        #[arg(long, num_args=0..=1, default_missing_value="auto")]
        gpg: Option<String>,
        #[arg(long)]
        ssh: Option<PathBuf>,
        /// Close the SSH connection after this many seconds
        #[arg(long,value_parser=clap::value_parser!(u64).range(1..))]
        ttl: Option<u64>,
    },
    /// List local proxy ports without saving them
    Proxy {
        /// Filter by http, https or socks5
        #[arg(long)]
        kind: Option<ProxyKind>,
        /// Verify a single candidate via HTTPS to github.com
        #[arg(long)]
        check: bool,
    },
    /// Supervise selected proxy tunnels until interrupted
    Daemon {
        #[arg(required = true)]
        names: Vec<String>,
        #[arg(long, required_unless_present = "auto")]
        local_port: Option<u16>,
        /// Discover and check the configured proxy via HTTPS to github.com
        #[arg(long, conflicts_with = "local_port")]
        auto: bool,
    },
    #[command(flatten)]
    Identity(identity::IdentityCmd),
    /// Collect Git settings and public keys into a local profile
    Collect {
        #[arg(long)]
        ssh_public: Option<PathBuf>,
    },
    /// Register a trusted SSH destination without modifying the server
    Add {
        host: String,
        #[arg(long)]
        name: Option<String>,
        #[arg(long)]
        proxy: Option<u16>,
        /// Protocol spoken by this proxy (http, https or socks5)
        #[arg(long, requires = "proxy")]
        proxy_kind: Option<ProxyKind>,
        #[arg(long)]
        login_key: bool,
        /// Include this SSH alias's direct HostName, User and Port in the encrypted profile
        #[arg(long)]
        share_route: bool,
    },
    /// Export the filtered public target bundle
    Export {
        name: String,
        #[arg(short, long)]
        output: PathBuf,
    },
    /// Preview or apply a local Linux target bundle
    Setup {
        file: PathBuf,
        #[command(flatten)]
        changes: Changes,
    },
    /// Inspect a target or the local candidate
    Diff { name: Option<String> },
    /// Preview or apply a target
    Deploy {
        name: String,
        #[command(flatten)]
        changes: Changes,
    },
    /// Sync one or all registered targets
    Sync {
        #[arg(required_unless_present = "all", conflicts_with = "all")]
        name: Option<String>,
        #[arg(long)]
        all: bool,
        #[command(flatten)]
        changes: Changes,
    },
    /// Remove only managed blocks and files
    Clean {
        name: String,
        #[command(flatten)]
        changes: Changes,
    },
    /// Restore the original state of managed settings
    Restore {
        name: String,
        #[command(flatten)]
        changes: Changes,
    },
    /// Queue removal and forget only after successful cleanup
    Remove {
        name: String,
        #[command(flatten)]
        changes: Changes,
    },
    /// List registered targets
    Status {
        /// Probe each registered machine over SSH and compare its configuration
        #[arg(long)]
        live: bool,
    },
    /// Test agent forwarding and automatic Git signing in a temporary repository
    Test {
        name: String,
        /// Also authenticate to github.com using a known host key
        #[arg(long)]
        github: bool,
        /// Allow forwarding and two test signatures without prompting
        #[arg(long)]
        approve: bool,
    },
    /// Check SSH, dependencies, the existing Git signing environment and proxy
    Doctor {
        name: String,
        /// Test HTTPS to github.com through the remote loopback proxy
        #[arg(long)]
        check_proxy: bool,
        /// Temporarily forward the configured agents to this trusted target
        #[arg(long)]
        check_agents: bool,
    },
}
fn lookup<'a>(p: &'a Profile, alias: &str) -> Result<&'a Machine> {
    p.machines.get(alias).context("unknown machine")
}
fn collect(out: &ui::Output, selected: Option<PathBuf>) -> Result<hobo_core::Identity> {
    let mut path = selected;
    if path.is_none() && out.interactive() {
        let root = local::home()?.join(".ssh");
        let mut keys = std::fs::read_dir(&root)
            .into_iter()
            .flatten()
            .flatten()
            .map(|e| e.path())
            .filter(|p| {
                p.extension().is_some_and(|e| e == "pub")
                    && p.is_file()
                    && !p.is_symlink()
                    && !p.to_string_lossy().ends_with("-cert.pub")
            })
            .collect::<Vec<_>>();
        keys.sort();
        if keys.len() > 1 {
            let options = keys
                .iter()
                .map(|p| p.display().to_string())
                .collect::<Vec<_>>();
            path = Some(keys[out.select("Select the SSH public key", &options, 0)?].clone());
        } else if let Some(key) = keys.pop() {
            eprintln!("Using {}", ui::clean(&key.display().to_string()));
            path = Some(key);
        }
    }
    out.run(Some("Collecting public settings"), || {
        local::collect(path.as_deref())
    })
}
fn profile_file() -> Result<PathBuf> {
    Ok(local::dir()?.join("profile.json"))
}
fn profile() -> Result<Profile> {
    let p: Profile = local::read(&profile_file()?).context("run hobo collect first")?;
    p.validate()?;
    Ok(p)
}
fn apply(
    out: &ui::Output,
    host: Option<&str>,
    action: &str,
    p: Option<&Deployment>,
    flags: &Changes,
) -> Result<Value> {
    let target_name = host.unwrap_or("local");
    let mut report = out.run(Some(&format!("Checking files on {target_name}")), || {
        target::execute(host, action, p, None, false, flags.alternate_login)
    })?;
    let plan = report["plan"].take();
    report.as_object_mut().unwrap().remove("plan");
    report["mode"] = json!(if flags.apply { "applied" } else { "preview" });
    report["target"] = json!(host.unwrap_or("local"));
    report["operation"] = json!(action);
    if let Some(d) = p {
        report["git"] =
            json!({"name":d.identity.name,"email":d.identity.email,"branch":d.identity.branch});
        report["signer"] = json!(d.identity.signing.as_ref().map(|s| &s.fingerprint));
        report["proxy"] = json!(d.proxy);
        if d.proxy.is_some() {
            report["proxy_kind"] = json!(d.proxy_kind);
        }
    }
    if flags.apply
        && !report["changes"]
            .as_array()
            .context("invalid plan")?
            .is_empty()
    {
        let mut authorized = flags.authorize;
        let mut signing = flags.accept_signing;
        let mut reviewed = flags.accept_conflicts;
        let conflicts = report["conflicts"]
            .as_array()
            .is_some_and(|v| !v.is_empty());
        if out.interactive() {
            report["mode"] = json!("preview");
            let mut preview = report.clone();
            ui::sanitize(&mut preview);
            eprintln!("{}", out.render(action, host, &preview, "review"));
            if conflicts && !reviewed {
                ensure!(
                    out.confirm("Keep overlapping settings and deploy anyway?")?,
                    "cancelled"
                );
                reviewed = true;
            }
            if report["login_change"] == true && !authorized {
                ensure!(
                    out.confirm("Change SSH login access for this account?")?,
                    "cancelled"
                );
                authorized = true;
            }
            if report["signing_change"] == true && !signing {
                let prompt = if report["signer"].is_string() {
                    "Use this key to sign commits and tags?"
                } else {
                    "Remove Hobo signing settings?"
                };
                ensure!(out.confirm(prompt)?, "cancelled");
                signing = true;
            }
        }
        ensure!(
            !conflicts || reviewed,
            "review unmanaged settings in the preview before using --accept-conflicts"
        );
        ensure!(
            report["login_change"] != true || authorized,
            "review SSH changes first, then pass --authorize"
        );
        ensure!(
            report["signing_change"] != true || signing,
            "review the signing key first, then pass --accept-signing"
        );
        out.run(Some(&format!("Applying changes on {target_name}")), || {
            target::execute(
                host,
                action,
                p,
                plan.as_str(),
                authorized,
                flags.alternate_login,
            )
        })?;
        report["mode"] = json!("applied");
    }
    Ok(report)
}
fn deploy(out: &ui::Output, p: &Profile, name: &str, flags: &Changes) -> Result<Value> {
    let m = lookup(p, name)?;
    apply(out, Some(&m.host), "deploy", Some(&p.target(m)?), flags)
}
fn sync(out: &ui::Output, p: &Profile, name: &str, flags: &Changes) -> Result<Value> {
    let machine = lookup(p, name)?;
    if !machine.state.active() {
        return Ok(json!({"target":name,"skipped":machine.state}));
    }
    deploy(out, p, name, flags)
}
fn export(p: &Profile, name: &str, path: &Path) -> Result<Value> {
    let data = p.target(lookup(p, name)?)?;
    let mut f = std::fs::File::create_new(path)?;
    f.write_all(&serde_json::to_vec_pretty(&data)?)?;
    Ok(json!({"exported":name,"file":path}))
}
fn discover(out: &ui::Output, choices: &[(ProxyKind, u16)]) -> Result<(ProxyKind, u16)> {
    ensure!(
        !choices.is_empty(),
        "no compatible loopback proxy found; specify --local-port"
    );
    let index = if choices.len() > 1 {
        ensure!(
            out.interactive(),
            "multiple proxies found; specify --local-port"
        );
        let labels = choices
            .iter()
            .map(|(kind, port)| format!("{}://127.0.0.1:{port}", kind.scheme()))
            .collect::<Vec<_>>();
        out.select("Select a proxy", &labels, 0)?
    } else {
        0
    };
    let (kind, port) = choices[index];
    ensure!(
        out.run(Some("Checking proxy"), || proxy::usable(kind, port)),
        "HTTPS request through proxy failed"
    );
    Ok((kind, port))
}
fn signing_issues(d: &Value, issues: &mut Vec<Value>) {
    if !d.is_object() {
        return;
    }
    // No grant is normal outside an authorized session. A broken grant is not.
    for (key, value, code, next) in [
        (
            "wrapper",
            "outdated",
            "GPG_WRAPPER_OUTDATED",
            "Review and deploy the updated Git wrapper",
        ),
        (
            "git_config",
            "mismatch",
            "GPG_CONFIG_MISMATCH",
            "Check the Git signing program, fingerprint and signing defaults",
        ),
        (
            "source",
            "ambiguous",
            "GPG_MULTIPLE_SESSIONS",
            "Keep one GPG session open or sign inside the intended session",
        ),
        (
            "socket",
            "invalid",
            "GPG_SOCKET_INVALID",
            "Inspect the existing dev-gpg.sock",
        ),
        (
            "agent",
            "failed",
            "GPG_FORWARD_BROKEN",
            "Check the controller's extra socket and reconnect the forwarding session",
        ),
        (
            "mapping",
            "conflict",
            "GPG_SOCKET_CONFLICT",
            "Inspect the foreign socket in the isolated GPG home",
        ),
        (
            "mapping",
            "unsafe",
            "GPG_SOCKET_UNSAFE",
            "Check the isolated GPG runtime directory",
        ),
        (
            "public_key",
            "failed",
            "GPG_PUBLIC_KEY_MISSING",
            "Check the deployed signing.gpg and profile fingerprint",
        ),
        (
            "signing_key",
            "failed",
            "GPG_SIGNING_KEY_MISSING",
            "Check the signing key on the forwarding controller",
        ),
    ] {
        if d[key] == value {
            issues.push(json!({"code":code,"next":next}));
        }
    }
    if d["home"] == "invalid" && d["source"] != "ambiguous" && d["wrapper"] == "current" {
        issues.push(json!({"code":"GPG_HOME_INVALID","next":"Check the isolated GPG directory, permissions and configuration"}));
    }
}

fn execute(action: Action, out: &ui::Output) -> Result<Value> {
    let interactive = out.interactive();
    let quiet = out.quiet;
    use Action::*;
    match action {
        Service(s) => service::run(s),
        Connect {
            name,
            no_forward,
            mut agent,
            mut gpg,
            ssh,
            ttl,
        } => {
            ensure!(interactive, "connect requires an interactive terminal");
            let p = profile()?;
            let machine = lookup(&p, &name)?;
            ensure!(
                machine.state.active(),
                "target is paused or pending removal"
            );
            if !no_forward && !agent && gpg.is_none() {
                let choice = out.select(
                    &format!("Forward to {} for this session?", machine.host),
                    &[
                        "None (shell only)".into(),
                        "SSH authentication + GPG signing".into(),
                        "SSH authentication only".into(),
                        "GPG signing only".into(),
                    ],
                    0,
                )?;
                agent = matches!(choice, 1 | 2);
                if matches!(choice, 1 | 3) {
                    gpg = Some("auto".into());
                }
            }
            if agent || gpg.is_some() {
                eprintln!(
                    "!  {} can request authentication or signing during this session.",
                    machine.host
                );
            }
            let forward = hobo_platform::agents::Forward::prepare(&p.identity, agent, gpg, ssh)?;
            tunnels::connect(&name, machine, &forward, ttl)?;
            Ok(json!({"closed":name}))
        }
        Proxy { check, kind } => {
            let ports = proxy::candidates()
                .into_iter()
                .filter(|(k, _)| kind.is_none_or(|v| v == *k))
                .collect::<Vec<_>>();
            if check {
                let (kind, port) = discover(out, &ports)?;
                Ok(json!({"kind":kind,"verified_port":port}))
            } else {
                Ok(
                    json!({"local_proxies":ports.iter().map(|(k,p)|json!({"kind":k,"port":p})).collect::<Vec<_>>()}),
                )
            }
        }
        Daemon {
            names, local_port, ..
        } => {
            use std::sync::{
                Arc,
                atomic::{AtomicBool, Ordering},
            };
            let running = Arc::new(AtomicBool::new(true));
            let signal = running.clone();
            ctrlc::set_handler(move || signal.store(false, Ordering::Relaxed))?;
            let p = profile()?;
            let mut tasks = Vec::new();
            let mut selected = std::collections::BTreeMap::new();
            for name in &names {
                let m = lookup(&p, name)?;
                let port = match local_port {
                    Some(value) => value,
                    None if selected.contains_key(&m.proxy_kind) => selected[&m.proxy_kind],
                    None => {
                        let ports = proxy::candidates()
                            .into_iter()
                            .filter(|(k, _)| *k == m.proxy_kind)
                            .collect::<Vec<_>>();
                        let (_, value) = discover(out, &ports)?;
                        selected.insert(m.proxy_kind, value);
                        value
                    }
                };
                tasks.push(tunnels::Tunnel::new(name, m, port)?)
            }
            for t in &tasks {
                service::clear_stop(&t.alias)?;
            }
            while running.load(Ordering::Relaxed) && !tasks.is_empty() {
                tasks.retain(|t| matches!(service::stopping(&t.alias), Ok(false)));
                for t in &mut tasks {
                    if let Some(event) = t.tick()?
                        && !quiet
                    {
                        eprintln!("{}  {event}", t.alias)
                    }
                }
                std::thread::sleep(std::time::Duration::from_millis(350));
            }
            Ok(json!({"stopped":names}))
        }
        Identity(cmd) => identity::run(cmd, out),
        Collect { ssh_public } => {
            let file = profile_file()?;
            let identity = collect(out, ssh_public)?;
            let machines = if file.exists() {
                profile()?.machines
            } else {
                Default::default()
            };
            let data = Profile {
                schema: 1,
                identity,
                machines,
            };
            local::save(&file, &data)?;
            Ok(
                json!({"profile":file,"ssh":data.identity.ssh_public.is_some(),"signing":data.identity.signing.is_some(),"local_proxies":proxy::candidates().into_iter().map(|(kind,port)|json!({"kind":kind,"port":port})).collect::<Vec<_>>()}),
            )
        }
        Add {
            host,
            name,
            proxy,
            proxy_kind,
            login_key,
            share_route,
        } => {
            let mut p = profile()?;
            ensure!(valid_host(&host), "invalid host");
            let alias = name.unwrap_or_else(|| host.split('@').next_back().unwrap().to_owned());
            ensure!(
                slug(&alias)
                    && !p.machines.contains_key(&alias)
                    && !p.machines.values().any(|m| m.host == host),
                "invalid or duplicate machine"
            );
            let machine = Machine {
                route: if share_route {
                    Some(hobo_platform::routes::read(&host)?)
                } else {
                    None
                },
                host,
                proxy,
                proxy_kind: proxy_kind.unwrap_or_default(),
                authorize: login_key,
                state: Lifecycle::Active,
            };
            p.target(&machine)?;
            let mut probe = out.run(Some(&format!("Checking SSH on {}", machine.host)), || {
                target::probe(&machine.host, proxy, None)
            })?;
            if !out.json {
                probe["proxy"] = json!(machine.proxy);
                probe["proxy_kind"] = json!(machine.proxy_kind);
                probe["login_key"] = json!(login_key);
                probe["share_route"] = json!(share_route);
            }
            p.machines.insert(alias.clone(), machine);
            local::save(&profile_file()?, &p)?;
            Ok(json!({"registered":alias,"probe":probe}))
        }
        Export { name, output } => export(&profile()?, &name, &output),
        Setup { file, changes } => apply(out, None, "deploy", Some(&local::read(&file)?), &changes),
        Deploy { name, changes } => {
            let mut p = profile()?;
            let result = deploy(out, &p, &name, &changes)?;
            if changes.apply && lookup(&p, &name)?.state == Lifecycle::Paused {
                p.machines.get_mut(&name).unwrap().state = Lifecycle::Active;
                local::save(&profile_file()?, &p)?;
            }
            Ok(result)
        }
        Diff { name: Some(name) } => deploy(out, &profile()?, &name, &Changes::default()),
        Diff { name: None } => {
            let p = profile()?;
            let mut result = json!({"unsynced":identity::dirty()?,"git":p.identity.name,"email":p.identity.email,"machines":p.machines.keys().collect::<Vec<_>>(),"fingerprint":p.identity.signing.as_ref().map(|s|&s.fingerprint)});
            if !out.json {
                result["ssh_key"] = json!(hobo_platform::controller::fingerprint(&p.identity)?);
            }
            Ok(result)
        }
        Sync {
            name,
            all: _,
            changes,
        } => {
            let p = profile()?;
            if let Some(n) = name {
                return sync(out, &p, &n, &changes);
            }
            let mut rows = vec![];
            for name in p.machines.keys() {
                rows.push(match sync(out, &p, name, &changes) {
                    Ok(r) => r,
                    Err(e) if e.to_string() == "cancelled" => {
                        if !rows.is_empty() && !out.json {
                            let mut previous = json!({"targets":rows});
                            ui::sanitize(&mut previous);
                            eprintln!("{}", out.render("sync", None, &previous, "partial"));
                        }
                        return Err(e);
                    }
                    Err(e) => {
                        json!({"target":name,"error":e.to_string(),"next":["hobo","doctor",name]})
                    }
                })
            }
            Ok(
                json!({"targets":rows,"failed":rows.iter().filter(|r|r.get("error").is_some()).count()}),
            )
        }
        a @ (Clean { .. } | Restore { .. } | Remove { .. }) => {
            let forget = matches!(a, Remove { .. });
            let op = if matches!(a, Restore { .. }) {
                "restore"
            } else {
                "clean"
            };
            let (name, flags) = match a {
                Clean { name, changes } | Restore { name, changes } | Remove { name, changes } => {
                    (name, changes)
                }
                _ => unreachable!(),
            };
            let mut p = profile()?;
            let m = lookup(&p, &name)?;
            ensure!(
                forget || m.state != Lifecycle::PendingRemoval,
                "retry remove to finish pending removal"
            );
            if flags.apply {
                ensure!(
                    tunnels::sessions(&name)? == (false, false),
                    "close authorized sessions before cleanup"
                );
                if forget {
                    service::stop(&name)?;
                }
                ensure!(
                    !tunnels::active(&name)?,
                    "stop the proxy daemon before cleanup"
                );
                if forget {
                    p.machines.get_mut(&name).unwrap().state = Lifecycle::PendingRemoval;
                    local::save(&profile_file()?, &p)?;
                }
            }
            let startup = if forget {
                service::unregister_managed(&name, flags.apply).map_err(|e| {
                    if flags.apply {
                        anyhow::anyhow!("removal pending; check startup registration: {e}")
                    } else {
                        e
                    }
                })?
            } else {
                None
            };
            let mut report =
                apply(out, Some(&lookup(&p, &name)?.host), op, None, &flags).map_err(|e| {
                    if forget && flags.apply {
                        anyhow::anyhow!("removal pending; retry remove after resolving: {e}")
                    } else {
                        e
                    }
                })?;
            if let Some(entry) = startup {
                report["startup"] = entry;
            }
            if forget && flags.apply {
                p.machines.remove(&name);
                local::save(&profile_file()?, &p)?;
                report["removed"] = json!(name);
            } else if flags.apply {
                p.machines.get_mut(&name).unwrap().state = Lifecycle::Paused;
                local::save(&profile_file()?, &p)?;
                report["paused"] = json!(name);
            }
            Ok(report)
        }
        Status { live } => {
            let mut rows = vec![];
            let p = profile()?;
            for (alias, m) in &p.machines {
                let (ssh, gpg) = tunnels::sessions(alias)?;
                let mut row = json!({"alias":alias,"host":m.host,"state":m.state,"proxy":m.proxy,"supervised":tunnels::active(alias)?,"ssh_forward":ssh,"gpg_forward":gpg});
                if live {
                    match target::probe(&m.host, m.proxy, None) {
                        Ok(probe) => {
                            row["ssh"] = json!("online");
                            row["tcp"] = probe["tcp"].clone();
                            row["loopback_owned"] = probe["loopback_owned"].clone();
                            if m.state.active() {
                                row["configuration"] = match p.target(m).and_then(|d| {
                                    target::execute(
                                        Some(&m.host),
                                        "deploy",
                                        Some(&d),
                                        None,
                                        false,
                                        false,
                                    )
                                }) {
                                    Ok(v) if v["conflicts"].is_array() => json!("check required"),
                                    Ok(v) if v["changes"].as_array().is_some_and(Vec::is_empty) => {
                                        json!("current")
                                    }
                                    Ok(_) => json!("changes"),
                                    Err(_) => json!("check required"),
                                }
                            }
                        }
                        Err(e) => {
                            row["ssh"] = json!("unavailable");
                            row["error"] = json!(e.to_string());
                        }
                    }
                }
                rows.push(row)
            }
            Ok(json!({"machines":rows}))
        }
        Test {
            name,
            mut github,
            approve,
        } => {
            let p = profile()?;
            let m = lookup(&p, &name)?;
            if !approve {
                ensure!(
                    out.interactive(),
                    "test requires approval to forward agents and sign a temporary commit and tag; use --approve for trusted targets"
                );
                let prompt = format!(
                    "Forward agents to {} and sign a temporary commit and tag?",
                    m.host
                );
                if github {
                    ensure!(
                        out.confirm(&format!("{prompt} Also authenticate to github.com?"))?,
                        "cancelled"
                    );
                } else {
                    let choice = out.select(
                        &prompt,
                        &[
                            "Cancel".into(),
                            "Test SSH and GPG signing".into(),
                            "Also authenticate to github.com".into(),
                        ],
                        0,
                    )?;
                    ensure!(choice != 0, "cancelled");
                    github = choice == 2;
                }
            }
            let checks = out.run(
                Some(&format!("Testing {name} / unlock GPG locally if prompted")),
                || tunnels::check(&name, m, &p.identity, tunnels::Check::Signing { github }),
            )?;
            let failed = ["ssh", "gpg", "commit", "tag", "github"]
                .iter()
                .filter(|&&k| (k != "github" || github) && checks[k] != "verified")
                .count();
            Ok(json!({"target":name,"checks":checks,"failed":failed}))
        }
        Doctor {
            name,
            check_proxy,
            check_agents,
        } => {
            let p = profile()?;
            let m = lookup(&p, &name)?;
            let mut probe = target::doctor(
                &m.host,
                m.proxy,
                check_proxy.then_some(m.proxy_kind),
                p.identity.signing.as_ref().map(|s| s.fingerprint.as_str()),
            )?;
            if !out.json {
                probe["proxy"] = json!(m.proxy);
                probe["proxy_kind"] = json!(m.proxy_kind);
            }
            probe["supervised"] = json!(tunnels::active(&name)?);
            let (ssh, gpg) = tunnels::sessions(&name)?;
            probe["ssh_forward"] = json!(ssh);
            probe["gpg_forward"] = json!(gpg);
            if m.proxy.is_none() {
                probe["tcp"] = Value::Null
            }
            probe["target"] = json!(m.host);
            let mut issues = Vec::new();
            signing_issues(&probe["signing"], &mut issues);
            if check_agents {
                match tunnels::check(&name, m, &p.identity, tunnels::Check::Agents) {
                    Ok(checks) => {
                        for (k, code) in [("ssh", "SSH_AGENT_FAILED"), ("gpg", "GPG_AGENT_FAILED")]
                        {
                            if checks[k] == "failed" {
                                issues.push(json!({"code":code}));
                            }
                        }
                        probe["checks"] = checks;
                    }
                    Err(e) => {
                        issues.push(json!({"code":"AGENT_SESSION_FAILED","error":e.to_string()}))
                    }
                }
            }
            for (tool, value) in probe["tools"].as_object().context("invalid probe")? {
                if value == false
                    && (p.identity.signing.is_some() || !matches!(tool.as_str(), "gpg" | "gpgconf"))
                {
                    issues.push(json!({"code":"MISSING_TOOL","tool":tool,"next":"Install the missing tool on the target"}));
                }
            }
            if probe["tcp"] == false {
                issues.push(json!({"code":"NO_LISTENER","next":["hobo","daemon",name,"--auto"]}));
            } else if probe["loopback_owned"] == false {
                issues.push(json!({"code":"UNSAFE_LISTENER","next":"Check the owner and GatewayPorts policy"}));
            } else if probe["https"] == false {
                issues.push(json!({"code":"PROXY_OFFLINE","next":["hobo","proxy","--check"]}));
            }
            if !issues.is_empty() {
                probe["failed"] = json!(issues.len());
                probe["issues"] = json!(issues);
            }
            Ok(probe)
        }
    }
}

fn main() -> std::process::ExitCode {
    let mut matches=Cli::command().try_get_matches().unwrap_or_else(|e| {
        if e.exit_code()==2 && std::env::args_os().skip(1).take_while(|s|s!="--").any(|s|s=="--json") {
            println!("{}",json!({"schema":1,"status":"error","exitCode":2,"result":{"error":"invalid arguments","kind":format!("{:?}",e.kind())}}));
            std::process::exit(2)
        }
        e.exit()
    });
    let command = matches.subcommand_name().unwrap_or("hobo").to_owned();
    let cli = Cli::from_arg_matches_mut(&mut matches).unwrap_or_else(|e| e.exit());
    let out = cli.output;
    // Keep the registered name for guidance even when SSH uses a different host.
    let alias = match &cli.command {
        Action::Connect { name, .. }
        | Action::Test { name, .. }
        | Action::Doctor { name, .. }
        | Action::Deploy { name, .. }
        | Action::Clean { name, .. }
        | Action::Restore { name, .. }
        | Action::Remove { name, .. }
        | Action::Export { name, .. }
        | Action::Diff { name: Some(name) }
        | Action::Sync {
            name: Some(name), ..
        } => Some(name.clone()),
        _ => None,
    }
    .filter(|s| slug(s));
    let stage = match &cli.command {
        Action::Doctor { name, .. } => Some(format!("Checking {name}")),
        Action::Status { live: true } => Some("Checking targets".to_owned()),
        _ => None,
    };
    let (status, mut data, code) = match out.run(stage.as_deref(), || execute(cli.command, &out)) {
        Ok(v) if v["failed"].as_u64().unwrap_or(0) > 0 => ("partial", v, 3),
        Ok(v) => ("ok", v, 0),
        Err(e) if e.to_string() == "cancelled" => ("cancelled", json!({"error":"cancelled"}), 130),
        Err(e) => ("error", json!({"error":e.to_string()}), 1),
    };
    ui::sanitize(&mut data);
    if out.json {
        println!(
            "{}",
            json!({"schema":1,"command":command,"status":status,"exitCode":code,"result":data})
        )
    } else if code == 1 || code == 130 {
        eprintln!("{}", out.render(&command, alias.as_deref(), &data, status))
    } else {
        println!("{}", out.render(&command, alias.as_deref(), &data, status))
    }
    code.into()
}
