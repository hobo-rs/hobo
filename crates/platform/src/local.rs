use anyhow::{Context, Result, ensure};
use hobo_core::{Identity, Signing};
use std::{
    env, fs,
    io::Write,
    path::{Path, PathBuf},
    process::Command,
};
pub fn home() -> Result<PathBuf> {
    env::home_dir().context("home directory unavailable")
}
pub fn dir() -> Result<PathBuf> {
    Ok(match env::var_os("HOBO_HOME") {
        Some(v) => PathBuf::from(v),
        None => home()?.join(".hobo"),
    })
}
pub fn read<T: serde::de::DeserializeOwned>(p: &Path) -> Result<T> {
    ensure!(fs::metadata(p)?.len() <= 4 * 1024 * 1024, "oversized file");
    Ok(serde_json::from_slice(&fs::read(p)?)?)
}
pub fn write(p: &Path, data: &[u8]) -> Result<()> {
    let parent = p
        .parent()
        .filter(|d| !d.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    fs::create_dir_all(parent)?;
    let mut tmp = tempfile::NamedTempFile::new_in(parent)?;
    tmp.write_all(data)?;
    tmp.as_file().sync_all()?;
    tmp.persist(p)?;
    Ok(())
}
pub fn save(p: &Path, data: &impl serde::Serialize) -> Result<()> {
    write(p, &serde_json::to_vec_pretty(data)?)
}
pub(crate) fn git(key: &str) -> Option<String> {
    let o = Command::new("git")
        .args(["config", "--global", "--get", key])
        .output()
        .ok()?;
    if !o.status.success() {
        return None;
    }
    Some(String::from_utf8(o.stdout).ok()?.trim().to_string())
}
pub fn collect(ssh_file: Option<&Path>) -> Result<Identity> {
    let path = ssh_file
        .map(Path::to_path_buf)
        .unwrap_or(home()?.join(".ssh/id_ed25519.pub"));
    let ssh_public = if ssh_file.is_some() || path.is_file() {
        ensure!(
            path.extension().is_some_and(|e| e == "pub"),
            "select a .pub file"
        );
        Some(
            fs::read_to_string(path)?
                .split_whitespace()
                .take(2)
                .collect::<Vec<_>>()
                .join(" "),
        )
    } else {
        None
    };
    let signing = if let Some(fingerprint) = git("user.signingkey") {
        ensure!(
            matches!(fingerprint.len(), 40 | 64)
                && fingerprint.bytes().all(|b| b.is_ascii_hexdigit()),
            "configure a full OpenPGP signing fingerprint"
        );
        let out = Command::new("gpg")
            .args(["--batch", "--armor", "--export", &fingerprint])
            .output()?;
        ensure!(
            out.status.success() && !out.stdout.is_empty(),
            "cannot export GPG public key"
        );
        Some(Signing {
            fingerprint,
            public: String::from_utf8(out.stdout)?,
        })
    } else {
        None
    };
    let i = Identity {
        name: git("user.name").context("missing global user.name")?,
        email: git("user.email").context("missing global user.email")?,
        branch: git("init.defaultBranch"),
        ssh_public,
        signing,
    };
    i.validate()?;
    Ok(i)
}
