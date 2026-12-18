use super::{profile, profile_file};
use anyhow::{Context, Result, bail, ensure};
use clap::Subcommand;
use hobo_platform::{
    controller, local,
    vault::{self, Snapshot, Store},
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    io::{self, Write},
    path::PathBuf,
};
use zeroize::Zeroizing;

#[derive(Subcommand)]
pub enum IdentityCmd {
    /// Link gh:owner/private-repo or file:/absolute/path.age. Creation requires --create
    Init {
        source: Option<String>,
        #[arg(long)]
        create: bool,
        #[arg(long, requires = "create")]
        ssh_backup: Option<PathBuf>,
        #[arg(long, requires = "create")]
        gpg_backup: Option<PathBuf>,
    },
    /// Encrypt and upload this controller profile; preserve previous backups by default
    Push {
        #[arg(long)]
        ssh_backup: Option<PathBuf>,
        #[arg(long)]
        gpg_backup: Option<PathBuf>,
    },
    /// Apply the latest verified snapshot to the local Hobo profile
    Pull,
    /// Forget the stored vault password for this device
    Lock,
    /// Change the vault password for the current snapshot
    Passwd,
    /// Restore explicitly backed-up files into a new private directory
    Recover { directory: PathBuf },
}
#[derive(Serialize, Deserialize, PartialEq, Clone)]
struct Link {
    source: String,
    revision: String,
    baseline: String,
    preference: String,
}
fn link_file() -> Result<PathBuf> {
    Ok(local::dir()?.join("link.json"))
}
pub fn dirty() -> Result<Option<bool>> {
    if !link_file()?.exists() {
        return Ok(None);
    }
    let link: Link = local::read(&link_file()?)?;
    Ok(Some(link.baseline != vault::fingerprint(&profile()?)?))
}
fn question(msg: &str) -> Result<String> {
    eprint!("{msg} ");
    io::stderr().flush()?;
    let mut s = String::new();
    io::stdin().read_line(&mut s)?;
    Ok(s.trim().to_owned())
}
fn confirm(msg: &str) -> Result<()> {
    ensure!(
        question(&format!("{msg} [y/N]"))?.eq_ignore_ascii_case("y"),
        "cancelled"
    );
    Ok(())
}
fn approve(msg: &str) -> Result<bool> {
    Ok(question(&format!("{msg} [y/N]"))?.eq_ignore_ascii_case("y"))
}
fn describe(data: &Snapshot) -> Result<()> {
    let id = &data.profile.identity;
    eprintln!(
        "Git {} <{}> · {} machines",
        id.name,
        id.email,
        data.profile.machines.len()
    );
    if let Some(fp) = controller::fingerprint(id)? {
        eprintln!("SSH {fp} · private backup {}", data.ssh_backup.is_some());
    }
    if let Some(key) = &id.signing {
        eprintln!(
            "GPG {} · private backup {}",
            key.fingerprint,
            data.gpg_backup.is_some()
        );
    }
    for (alias, m) in &data.profile.machines {
        eprintln!(
            "  {alias} → {}  login key {}  proxy {:?}",
            m.host, m.authorize, m.proxy
        );
        if let Some(r) = &m.route {
            eprintln!("    direct SSH  {}@{}  port {}", r.user, r.hostname, r.port);
        }
    }
    Ok(())
}
fn apply_controller(data: &Snapshot) -> Result<()> {
    let id = &data.profile.identity;
    for m in data.profile.machines.values() {
        if let Some(r) = &m.route
            && m.state.active()
        {
            match hobo_platform::routes::plan(&m.host, r) {
                Ok(Some(plan)) => {
                    if approve(&format!(
                        "Append direct SSH alias {} for {}@{} port {} to ~/.ssh/config?",
                        m.host, r.user, r.hostname, r.port
                    ))? {
                        plan.apply()?;
                    }
                }
                Ok(None) => {}
                Err(e) => eprintln!("Skipping SSH alias {}. {e}", m.host),
            }
        }
    }
    if data.ssh_backup.is_some()
        && approve("Restore the selected SSH key beside existing keys in ~/.ssh/hobo?")?
    {
        let root = local::home()?.join(".ssh").join("hobo");
        let path = controller::install_ssh(data, &root)?;
        eprintln!("SSH identity saved in {}", path.display());
        if approve("Unlock this key and add it to the local SSH agent now?")? {
            controller::load_ssh(&path, id)?;
        }
    }
    if data.gpg_backup.is_some()
        && approve("Import the matching secret key into the local GPG keyring?")?
    {
        controller::import_gpg(data)?;
    }
    let changes = controller::git_changes(id);
    if !changes.is_empty() {
        for (k, before, after) in &changes {
            eprintln!("  {k}  {before:?} → {after:?}");
        }
        if approve("Apply these global Git settings on this controller?")? {
            for (key, old, value) in changes {
                controller::set_git(key, &old, &value)?;
            }
        }
    }
    Ok(())
}
fn secret(prompt: &str) -> Result<Zeroizing<String>> {
    Ok(Zeroizing::new(rpassword::prompt_password(prompt)?))
}
fn create_pass() -> Result<Zeroizing<String>> {
    loop {
        let p = secret("New vault password (blank cancels): ")?;
        ensure!(!p.is_empty(), "cancelled");
        if p.chars().count() < 12 {
            eprintln!("Use at least 12 characters.");
            continue;
        }
        if p == secret("Repeat password: ")? {
            return Ok(p);
        }
        eprintln!("Passwords did not match. Try again.");
    }
}
fn credential(source: &str) -> Result<keyring::Entry> {
    Ok(keyring::Entry::new(
        "hobo-vault",
        &vault::hash(source.as_bytes()),
    )?)
}
fn forget(link: &mut Link) -> Result<()> {
    if link.preference == "system" {
        match credential(&link.source)?.delete_credential() {
            Ok(()) | Err(keyring::Error::NoEntry) => (),
            Err(e) => return Err(e.into()),
        }
    }
    link.preference.clear();
    Ok(())
}
fn choose(out: &crate::ui::Output, link: &mut Link, pass: &str) -> Result<()> {
    if !link.preference.is_empty() {
        return Ok(());
    }
    let choice = out
        .select(
            "How should this controller remember the vault password?",
            &[
                "System keychain".into(),
                "Only for this process".into(),
                "Always ask".into(),
            ],
            1,
        )
        .unwrap_or_else(|_| {
            eprintln!("Snapshot synchronized. No password was saved.");
            1
        });
    link.preference = match choice {
        0 => match credential(&link.source).and_then(|e| Ok(e.set_password(pass)?)) {
            Ok(()) => "system",
            Err(_) => {
                eprintln!("System storage unavailable; password retained only for this process.");
                "process"
            }
        },
        2 => "ask",
        _ => "process",
    }
    .into();
    Ok(())
}
fn open(link: &mut Link, bytes: &[u8]) -> Result<(Snapshot, Zeroizing<String>)> {
    if link.preference == "system" {
        if let Ok(pass) = credential(&link.source).and_then(|e| Ok(e.get_password()?)) {
            let pass = Zeroizing::new(pass);
            if let Ok(s) = Snapshot::open(bytes, &pass) {
                return Ok((s, pass));
            }
        }
        eprintln!("Stored credential unavailable or expired. Unlock manually.");
    }
    let p = secret("Vault password: ")?;
    let snap = Snapshot::open(bytes, &p)?;
    if link.preference == "system" {
        forget(link)?
    }
    Ok((snap, p))
}
fn checked_write(
    store: &Store,
    revision: Option<&str>,
    data: &Snapshot,
    pass: &str,
) -> Result<String> {
    controller::validate(data)?;
    let bytes = data.seal(pass)?;
    let check = Snapshot::open(&bytes, pass)?;
    ensure!(
        check.profile == data.profile
            && check.ssh_backup == data.ssh_backup
            && check.gpg_backup == data.gpg_backup,
        "vault roundtrip mismatch"
    );
    store.put(revision, &bytes)
}
pub fn run(cmd: IdentityCmd, out: &crate::ui::Output) -> Result<Value> {
    let interactive = out.interactive();
    use IdentityCmd::*;
    let file = link_file()?;
    let mut link: Link = if let Init { source, .. } = &cmd {
        ensure!(!file.try_exists()?, "already linked; use pull or push");
        Link {
            source: match source {
                Some(s) => s.clone(),
                None if interactive => crate::choose::input(
                    "Vault (gh:owner/private-repo or file:/absolute/path.age)",
                )?,
                None => bail!("missing vault source"),
            },
            revision: String::new(),
            baseline: String::new(),
            preference: String::new(),
        }
    } else {
        local::read(&file).context("initialize a vault first")?
    };
    let original = link.clone();
    if matches!(cmd, Lock) {
        forget(&mut link)?;
        local::save(&file, &link)?;
        return Ok(json!({"locked":true}));
    }
    ensure!(
        interactive,
        "vault operations require a private interactive terminal"
    );
    let token = if link.source.starts_with("gh:") {
        secret("GitHub token (private repository only): ")?
    } else {
        Zeroizing::new(String::new())
    };
    let store = Store::new(&link.source, token)?;
    let remote = out.run(Some("Reading encrypted snapshot"), || store.read())?;
    let mut cmd = cmd;
    if let Init {
        create,
        source: None,
        ..
    } = &mut cmd
        && !*create
        && remote.is_none()
    {
        ensure!(
            out.confirm("No identity found. Initialize this vault?")?,
            "cancelled"
        );
        *create = true;
    }
    if let Init {
        create: true,
        ssh_backup,
        gpg_backup,
        ..
    } = &cmd
    {
        ensure!(remote.is_none(), "vault already exists; omit --create");
        let p = if profile_file()?.exists() {
            profile()?
        } else {
            hobo_core::Profile {
                schema: 1,
                identity: super::collect(out, None)?,
                machines: Default::default(),
            }
        };
        let mut data = Snapshot::new(p);
        if ssh_backup.is_some() || gpg_backup.is_some() {
            confirm("Include the explicitly selected private files in this encrypted vault?")?;
        }
        if let Some(path) = ssh_backup {
            data.attach(path, false)?
        }
        if let Some(path) = gpg_backup {
            data.attach(path, true)?
        }
        describe(&data)?;
        eprintln!("Keep a separate recovery copy. A lost password cannot be reset.");
        confirm("Create encrypted vault?")?;
        let pass = create_pass()?;
        link.revision = checked_write(&store, None, &data, &pass)?;
        link.baseline = vault::fingerprint(&data.profile)?;
        local::save(&profile_file()?, &data.profile)?;
        choose(out, &mut link, &pass)?;
    } else {
        let (rev, bytes) =
            remote.context("vault not found; only use init --create for a new repository")?;
        if matches!(cmd, Push { .. } | Passwd) {
            ensure!(
                rev == link.revision,
                "remote changed; compare and pull first"
            )
        }
        let (mut data, mut pass) = open(&mut link, &bytes)?;
        controller::validate(&data)?;
        match cmd {
            Recover { directory } => {
                confirm("Extract private backup files to a new directory on this controller?")?;
                data.recover(&directory)?;
                return Ok(json!({"recovered":directory}));
            }
            Init { .. } | Pull => {
                let baseline = vault::fingerprint(&data.profile)?;
                describe(&data)?;
                let mut changed = true;
                if profile_file()?.exists() {
                    let local = profile()?;
                    let current = vault::fingerprint(&local)?;
                    if current != baseline {
                        ensure!(
                            link.baseline.is_empty() || current == link.baseline,
                            "unsynced local changes; preserve the candidate before pulling"
                        );
                        eprintln!(
                            "Current SSH {:?} · current GPG {:?}",
                            controller::fingerprint(&local.identity)?,
                            local.identity.signing.as_ref().map(|s| &s.fingerprint)
                        );
                        if local.identity.ssh_public != data.profile.identity.ssh_public {
                            eprintln!(
                                "SSH identity changed. The current SSH key files will not be replaced."
                            )
                        }
                        confirm("Replace the local Hobo profile?")?;
                    } else {
                        changed = false;
                    }
                } else {
                    confirm("Use this profile on this controller?")?;
                }
                if changed
                    || rev != link.revision
                    || matches!(cmd, Pull) && approve("Review local key and Git settings again?")?
                {
                    apply_controller(&data)?;
                }
                if changed {
                    local::save(&profile_file()?, &data.profile)?;
                }
                link.revision = rev;
                link.baseline = baseline;
            }
            Push {
                ssh_backup,
                gpg_backup,
            } => {
                let p = profile()?;
                if data.ssh_backup.is_some()
                    && data.profile.identity.ssh_public != p.identity.ssh_public
                {
                    ensure!(
                        ssh_backup.is_some(),
                        "supply the updated SSH backup explicitly"
                    )
                }
                if data.gpg_backup.is_some() && data.profile.identity.signing != p.identity.signing
                {
                    ensure!(
                        gpg_backup.is_some(),
                        "supply the updated GPG backup explicitly"
                    )
                }
                data.profile = p;
                if ssh_backup.is_some() || gpg_backup.is_some() {
                    confirm(
                        "Include explicitly selected private backup files in the encrypted vault?",
                    )?;
                }
                if let Some(path) = ssh_backup {
                    data.attach(&path, false)?
                }
                if let Some(path) = gpg_backup {
                    data.attach(&path, true)?
                }
                describe(&data)?;
                confirm("Publish this encrypted snapshot?")?;
                link.revision = checked_write(&store, Some(&rev), &data, &pass)?;
                link.baseline = vault::fingerprint(&data.profile)?;
            }
            Passwd => {
                eprintln!("Previous Git revisions will remain decryptable with the old password.");
                pass = create_pass()?;
                link.revision = checked_write(&store, Some(&rev), &data, &pass)?;
                forget(&mut link)?;
            }
            Lock => bail!("unexpected lock"),
        }
        choose(out, &mut link, &pass)?;
    }
    if original != link {
        local::save(&file, &link)?;
    }
    Ok(json!({"vault":link.source,"revision":link.revision,"storage":link.preference}))
}
