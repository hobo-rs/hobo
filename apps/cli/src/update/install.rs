//! Use the installer shipped inside the running binary. Never execute a
//! downloaded installer or interpolate paths into shell source.
use super::current;
use anyhow::{Context, Result, ensure};
use semver::Version;
use std::{
    fs,
    io::{Read, Seek, SeekFrom, Write},
    path::Path,
    process::{Command, Stdio},
};

#[cfg(windows)]
const INSTALLER: &str = include_str!("../../../../install.ps1");
#[cfg(unix)]
const INSTALLER: &str = include_str!("../../../../install.sh");

pub(super) fn managed_dir<'a>(exe: &'a Path, version: &Version) -> Result<&'a Path> {
    let dir = exe.parent().context("missing installation directory")?;
    let receipt = dir.join(".hobo-install");
    let name = if cfg!(windows) { "hobo.exe" } else { "hobo" };
    ensure!(
        exe.file_name().is_some_and(|n| n == name)
            && !exe.is_symlink()
            && !receipt.is_symlink()
            && receipt
                .metadata()
                .is_ok_and(|m| m.is_file() && m.len() < 512),
        "unmanaged installation; use the official Hobo installer"
    );
    let text = fs::read_to_string(receipt)?;
    ensure!(
        text.split_once(' ')
            .is_some_and(|(v, _)| v == format!("v{version}")),
        "installation receipt does not match the running version"
    );
    Ok(dir)
}

// A crash can leave the running image newer than its receipt. Only the installer
// may resolve this, under the same lock used by standalone installations.
pub(super) fn recover(exe: &Path, version: &Version) -> Result<()> {
    let dir = exe.parent().context("missing installation directory")?;
    if !dir.join(".hobo-transaction").try_exists()? {
        return Ok(());
    }
    ensure!(
        exe.file_name()
            .is_some_and(|n| n == if cfg!(windows) { "hobo.exe" } else { "hobo" })
            && !exe.is_symlink(),
        "unmanaged installation"
    );
    let script = INSTALLER.replace("@HOBO_TAG@", &format!("v{version}"));
    run(command(dir, false, false, true)?, &script)?;
    anyhow::bail!("interrupted update recovered; restart Hobo and retry")
}

pub(super) fn apply(dir: &Path, target: &Version, downgrade: bool, verify: bool) -> Result<()> {
    // Both entry points acquire the writer lock in the installer itself.
    let tag = format!("v{target}");
    let script = INSTALLER.replace("@HOBO_TAG@", &tag);
    let cmd = command(dir, downgrade, verify, false)?;
    run(cmd, &script)
}

#[cfg(unix)]
fn command(dir: &Path, downgrade: bool, verify: bool, recover: bool) -> Result<Command> {
    let mut cmd = Command::new("/bin/sh");
    cmd.args(["-s", "--", "--no-path", "--dir"])
        .arg(dir)
        .arg("--from-version")
        .arg(format!("v{}", current()));
    if recover {
        cmd.arg("--recover-only");
    }
    if downgrade {
        cmd.arg("--allow-downgrade");
    }
    if verify {
        cmd.arg("--verify");
    }
    Ok(cmd)
}

#[cfg(windows)]
fn command(dir: &Path, downgrade: bool, verify: bool, recover: bool) -> Result<Command> {
    let system = std::env::var_os("SystemRoot").context("missing SystemRoot")?;
    let mut cmd =
        Command::new(Path::new(&system).join(r"System32\WindowsPowerShell\v1.0\powershell.exe"));
    cmd.env_remove("PSModulePath")
        .env("HOBO_UPDATE_DIR", dir)
        .env("HOBO_UPDATE_FROM", format!("v{}", current()))
        .env("HOBO_UPDATE_DOWN", downgrade.to_string())
        .env("HOBO_UPDATE_VERIFY", verify.to_string())
        .env("HOBO_UPDATE_RECOVER", recover.to_string())
        .args(["-NoProfile", "-NonInteractive", "-Command", r#"
            $ErrorActionPreference = 'Stop'
            try {
                $script = [scriptblock]::Create([Console]::In.ReadToEnd())
                & $script -RecoverOnly:($env:HOBO_UPDATE_RECOVER -eq 'true') -NoPath -Dir $env:HOBO_UPDATE_DIR -FromVersion $env:HOBO_UPDATE_FROM -AllowDowngrade:($env:HOBO_UPDATE_DOWN -eq 'true') -Verify:($env:HOBO_UPDATE_VERIFY -eq 'true')
            } catch {
                [Console]::Error.WriteLine($_.Exception.Message)
                exit 1
            }
        "#]);
    Ok(cmd)
}

fn run(mut cmd: Command, script: &str) -> Result<()> {
    // A Windows cleanup process can inherit stderr while waiting for us to
    // exit. A pipe would keep wait_with_output blocked on its own cleanup.
    let mut diagnostics = tempfile::tempfile()?;
    let mut child = cmd
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(diagnostics.try_clone()?)
        .spawn()
        .context("could not start the embedded installer")?;
    let sent = child.stdin.take().unwrap().write_all(script.as_bytes());
    if !child.wait()?.success() {
        // The final line carries the failure, after any installer progress.
        let start = diagnostics.metadata()?.len().saturating_sub(8192);
        diagnostics.seek(SeekFrom::Start(start))?;
        let mut message = Vec::new();
        diagnostics.take(8192).read_to_end(&mut message)?;
        let text = String::from_utf8_lossy(&message);
        let reason = text.lines().rev().map(str::trim)
            .find(|s| !s.is_empty() && !s.starts_with("Hobo v") && !s.starts_with("Another hobo is on PATH"))
            .unwrap_or("The installer stopped unexpectedly. Check network access and directory permissions.");
        anyhow::bail!("{}", crate::ui::clean(reason));
    }
    sent.context("could not send the embedded installer")
}
