//! Controller-only key checks and explicit, non-destructive installation.
use crate::{local, vault::Snapshot};
use anyhow::{Context, Result, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use hobo_core::Identity;
use ssh_key::{HashAlg, PrivateKey, PublicKey};
use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
    process::{Command, Stdio},
};
use zeroize::Zeroizing;

fn expected(id: &Identity) -> Result<PublicKey> {
    PublicKey::from_openssh(
        id.ssh_public
            .as_deref()
            .context("select an SSH public key before attaching a backup")?,
    )
    .context("invalid SSH public key")
}
pub fn fingerprint(id: &Identity) -> Result<Option<String>> {
    id.ssh_public
        .as_ref()
        .map(|_| expected(id).map(|k| k.fingerprint(HashAlg::Sha256).to_string()))
        .transpose()
}
fn check_ssh(id: &Identity, bytes: &[u8]) -> Result<()> {
    let key = PrivateKey::from_openssh(bytes).context("cannot parse OpenSSH backup")?;
    ensure!(
        key.public_key().key_data() == expected(id)?.key_data(),
        "SSH backup does not match the selected public key"
    );
    Ok(())
}

fn gpg(cmd: &mut Command, bytes: &[u8]) -> Result<Vec<u8>> {
    let mut child = cmd
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    let mut input = child.stdin.take().context("GPG pipe")?;
    let out = std::thread::scope(|s| -> Result<_> {
        let writer = s.spawn(move || input.write_all(bytes));
        let out = child.wait_with_output()?;
        writer
            .join()
            .map_err(|_| anyhow::anyhow!("GPG writer failed"))?
            .context("GPG input failed")?;
        Ok(out)
    })?;
    ensure!(
        out.status.success(),
        "GPG failed; check key format and agent availability"
    );
    Ok(out.stdout)
}
fn check_gpg(id: &Identity, bytes: &[u8], secret: bool) -> Result<()> {
    let fp = &id
        .signing
        .as_ref()
        .context("no signing fingerprint")?
        .fingerprint;
    let tmp = tempfile::tempdir()?;
    let info = gpg(
        Command::new("gpg")
            .args(["--no-options", "--homedir"])
            .arg(tmp.path())
            .args(["--batch", "--no-autostart", "--with-colons", "--show-keys"]),
        bytes,
    )?;
    let output = String::from_utf8_lossy(&info);
    let mut primary = 0;
    let mut matched = false;
    let mut next = false;
    for line in output.lines() {
        match line.split(':').next() {
            Some(kind @ ("sec" | "pub")) => {
                ensure!((kind == "sec") == secret, "unexpected OpenPGP key type");
                primary += 1;
                next = true;
            }
            Some("ssb" | "sub") => next = false,
            Some("fpr") if next => {
                matched = line
                    .split(':')
                    .nth(9)
                    .is_some_and(|s| s.eq_ignore_ascii_case(fp));
                next = false;
            }
            _ => {}
        }
    }
    ensure!(
        primary == 1 && matched,
        "expected one matching primary GPG fingerprint"
    );
    Ok(())
}

fn decode(s: &str) -> Result<Zeroizing<Vec<u8>>> {
    Ok(Zeroizing::new(STANDARD.decode(s)?))
}

pub fn validate(snapshot: &Snapshot) -> Result<()> {
    let id = &snapshot.profile.identity;
    id.validate()?;
    fingerprint(id)?;
    if let Some(s) = &snapshot.ssh_backup {
        check_ssh(id, &decode(s)?)?;
    }
    if let Some(signing) = &id.signing {
        check_gpg(id, signing.public.as_bytes(), false)?;
    }
    if let Some(s) = &snapshot.gpg_backup {
        check_gpg(id, &decode(s)?, true)?;
    }
    Ok(())
}

fn create_only(path: &Path, bytes: &[u8]) -> Result<bool> {
    if path.try_exists()? {
        ensure!(
            path.is_file()
                && !path.is_symlink()
                && path.metadata()?.len() == bytes.len() as u64
                && Zeroizing::new(fs::read(path)?).as_slice() == bytes,
            "conflicting controller file; existing key preserved"
        );
        return Ok(false);
    }
    let mut options = fs::OpenOptions::new();
    options.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut f = options.open(path)?;
    f.write_all(bytes)?;
    f.sync_all()?;
    Ok(true)
}

/// Preserve all existing identities. A changed key always gets a separate path.
pub fn install_ssh(snapshot: &Snapshot, root: &Path) -> Result<PathBuf> {
    let key = decode(snapshot.ssh_backup.as_deref().context("no SSH backup")?)?;
    let id = &snapshot.profile.identity;
    check_ssh(id, &key)?;
    let name = crate::vault::hash(&expected(id)?.to_bytes()?);
    let mut builder = fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    ensure!(
        !root.parent().is_some_and(Path::is_symlink),
        "refusing redirected SSH directory"
    );
    builder.recursive(true).create(root)?;
    ensure!(!root.is_symlink(), "refusing redirected key directory");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        ensure!(
            root.metadata()?.permissions().mode() & 0o077 == 0,
            "key directory must be private"
        );
    }
    let path = root.join(name);
    let public = path.with_extension("pub");
    let line = format!("{}\n", id.ssh_public.as_deref().unwrap());
    create_only(&public, line.as_bytes())?;
    create_only(&path, &key)?;
    Ok(path)
}
pub fn load_ssh(path: &Path, id: &Identity) -> Result<()> {
    let output = Command::new("ssh-keygen")
        .arg("-y")
        .arg("-f")
        .arg(path)
        .stdin(Stdio::inherit())
        .stderr(Stdio::inherit())
        .output()?;
    ensure!(
        output.status.success()
            && PublicKey::from_openssh(std::str::from_utf8(&output.stdout)?.trim())?.key_data()
                == expected(id)?.key_data(),
        "could not verify SSH private key"
    );
    ensure!(
        Command::new("ssh-add").arg(path).status()?.success(),
        "ssh-add failed; start a local agent and retry"
    );
    Ok(())
}
pub fn import_gpg(snapshot: &Snapshot) -> Result<()> {
    let key = decode(snapshot.gpg_backup.as_deref().context("no GPG backup")?)?;
    check_gpg(&snapshot.profile.identity, &key, true)?;
    gpg(Command::new("gpg").args(["--batch", "--import"]), &key)?;
    let fp = &snapshot
        .profile
        .identity
        .signing
        .as_ref()
        .unwrap()
        .fingerprint;
    let result = Command::new("gpg")
        .args(["--batch", "--with-colons", "--list-secret-keys", fp])
        .output()?;
    ensure!(
        result.status.success()
            && String::from_utf8_lossy(&result.stdout)
                .lines()
                .any(|l| l.starts_with("fpr:")
                    && l.split(':')
                        .nth(9)
                        .is_some_and(|s| s.eq_ignore_ascii_case(fp))),
        "GPG secret key unavailable after import"
    );
    Ok(())
}

pub fn git_changes(id: &Identity) -> Vec<(&'static str, Option<String>, String)> {
    let mut fields = vec![
        ("user.name", id.name.as_str()),
        ("user.email", id.email.as_str()),
    ];
    if let Some(branch) = &id.branch {
        fields.push(("init.defaultBranch", branch));
    }
    if let Some(key) = &id.signing {
        fields.extend([
            ("user.signingkey", key.fingerprint.as_str()),
            ("gpg.format", "openpgp"),
            ("commit.gpgsign", "true"),
            ("tag.gpgsign", "true"),
        ]);
    }
    fields
        .into_iter()
        .filter_map(|(k, v)| {
            let old = local::git(k);
            (old.as_deref() != Some(v)).then(|| (k, old, v.to_owned()))
        })
        .collect()
}
pub fn set_git(key: &str, old: &Option<String>, value: &str) -> Result<()> {
    ensure!(local::git(key) == *old, "Git setting changed since preview");
    ensure!(
        Command::new("git")
            .args(["config", "--global", "--", key, value])
            .status()?
            .success()
            && local::git(key).as_deref() == Some(value),
        "could not update Git setting {key}"
    );
    Ok(())
}
