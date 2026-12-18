//! Per-target SSH proxy supervisors. Agent sockets are only forwarded by connect.
use crate::{local, target};
use anyhow::{Context, Result, ensure};
use hobo_core::{Machine, slug};
use std::{
    fs::{self, File},
    net::TcpStream,
    path::PathBuf,
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};

fn lockfile(alias: &str, kind: &str) -> Result<File> {
    ensure!(slug(alias), "unsafe alias");
    let dir = local::dir()?.join("run").join(kind);
    fs::create_dir_all(&dir)?;
    Ok(File::options()
        .read(true)
        .write(true)
        .truncate(false)
        .create(true)
        .open(dir.join(format!("{alias}.lock")))?)
}
pub fn active(alias: &str) -> Result<bool> {
    in_use(alias, "")
}
fn in_use(alias: &str, kind: &str) -> Result<bool> {
    let f = lockfile(alias, kind)?;
    match f.try_lock() {
        Ok(()) => Ok(false),
        Err(std::fs::TryLockError::WouldBlock) => Ok(true),
        Err(e) => Err(e.into()),
    }
}
pub fn sessions(alias: &str) -> Result<(bool, bool)> {
    Ok((in_use(alias, "ssh")?, in_use(alias, "gpg")?))
}
fn grant(alias: &str, kind: &str, enabled: bool) -> Result<Option<File>> {
    if !enabled {
        return Ok(None);
    }
    let f = lockfile(alias, kind)?;
    f.try_lock_shared()
        .context("could not register authorization")?;
    Ok(Some(f))
}
fn backoff(current: u64, healthy: bool) -> u64 {
    if healthy {
        2
    } else {
        (current * 2).clamp(2, 15)
    }
}
fn dedicated(host: &str, bin: Option<&std::path::Path>) -> Result<()> {
    let out = target::ssh_with(host, bin, false)?
        .args(["-G", host])
        .output()?;
    ensure!(out.status.success(), "unable to inspect SSH configuration");
    let effective = String::from_utf8_lossy(&out.stdout);
    ensure!(
        !effective.lines().any(|line| matches!(
            line.split_whitespace().next(),
            Some("remoteforward" | "localforward" | "dynamicforward" | "remotecommand")
        ) || line == "clearallforwardings yes"),
        "use a dedicated SSH alias without existing forwards, RemoteCommand or ClearAllForwardings"
    );
    Ok(())
}
pub struct Tunnel {
    _lock: File,
    command: Command,
    child: Option<Child>,
    started: Instant,
    next: Instant,
    delay: u64,
    pub alias: String,
    pub host: String,
    pub remote: u16,
    pub local: u16,
}
impl Tunnel {
    pub fn new(alias: &str, m: &Machine, local: u16) -> Result<Self> {
        ensure!(m.state.active(), "target is paused or pending removal");
        ensure!(local > 0, "invalid local port");
        let remote = m.proxy.context("register a proxy port first")?;
        ensure!(remote > 0, "invalid remote port");
        dedicated(&m.host, None)?;
        let lock = lockfile(alias, "")?;
        lock.try_lock()
            .context("already supervised; check hobo status")?;
        let mut command = target::ssh(&m.host)?;
        command.args([
            "-T",
            "-o",
            "BatchMode=yes",
            "-o",
            "ExitOnForwardFailure=yes",
            "-R",
            &format!("127.0.0.1:{remote}:127.0.0.1:{local}"),
            &m.host,
            &target::probe_command("guard", remote),
        ]);
        command.stdin(Stdio::piped()).stdout(Stdio::null());
        Ok(Self {
            alias: alias.into(),
            host: m.host.clone(),
            remote,
            local,
            _lock: lock,
            command,
            child: None,
            started: Instant::now(),
            next: Instant::now(),
            delay: 0,
        })
    }
    pub fn tick(&mut self) -> Result<Option<String>> {
        if let Some(child) = self.child.as_mut() {
            if child.try_wait()?.is_none() {
                return Ok(None);
            }
            self.child = None;
            self.delay = backoff(self.delay, self.started.elapsed().as_secs() >= 15);
            self.next = Instant::now() + Duration::from_secs(self.delay);
            return Ok(Some(format!("SSH closed, retry in {}s", self.delay)));
        }
        if Instant::now() < self.next {
            return Ok(None);
        }
        if TcpStream::connect_timeout(
            &([127, 0, 0, 1], self.local).into(),
            Duration::from_millis(300),
        )
        .is_err()
        {
            self.next = Instant::now() + Duration::from_secs(5);
            return Ok(Some(format!("waiting for local proxy on {}", self.local)));
        }
        self.child = Some(self.command.spawn()?);
        self.started = Instant::now();
        Ok(Some(format!(
            "connecting {} -> local {}",
            self.remote, self.local
        )))
    }
}
impl Drop for Tunnel {
    fn drop(&mut self) {
        if let Some(c) = self.child.as_mut() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}
pub fn connect(
    alias: &str,
    m: &Machine,
    agent: bool,
    gpg: Option<String>,
    bin: Option<PathBuf>,
    ttl: Option<u64>,
) -> Result<()> {
    let mut cmd = target::ssh_with(&m.host, bin.as_deref(), agent)?;
    let _ssh = grant(alias, "ssh", agent)?;
    let _gpg = grant(alias, "gpg", gpg.is_some())?;
    cmd.arg("-tt");
    if let Some(path) = gpg {
        dedicated(&m.host, bin.as_deref())?;
        ensure!(
            path.starts_with('/')
                && path.ends_with("/S.gpg-agent.extra")
                && !path.contains([':', '\n', '\r']),
            "supply the GPG extra socket as a Unix path"
        );
        let output = target::ssh_with(&m.host, bin.as_deref(), false)?
            .args([
                "-T",
                "-o",
                "ClearAllForwardings=yes",
                &m.host,
                "umask 077; mktemp -d /tmp/hobo.XXXXXXXXXXXX",
            ])
            .output()?;
        let dir = std::str::from_utf8(&output.stdout)?.trim();
        let suffix = dir
            .strip_prefix("/tmp/hobo.")
            .context("failed to allocate remote socket directory")?;
        ensure!(
            output.status.success()
                && suffix.len() == 12
                && suffix.bytes().all(|b| b.is_ascii_alphanumeric()),
            "unexpected SSH response"
        );
        let script = include_str!("session.sh")
            .replace("\r\n", "\n")
            .replace('\'', "'\\''");
        cmd.args([
            "-o",
            "ExitOnForwardFailure=yes",
            "-R",
            &format!("{dir}/forward:{path}"),
            &m.host,
            &format!("bash -c '{script}' hobo {dir}"),
        ]);
    } else {
        cmd.args(["-o", "ClearAllForwardings=yes", &m.host]);
    }
    let mut child = cmd.spawn()?;
    let start = Instant::now();
    let status = if let Some(seconds) = ttl {
        loop {
            if let Some(status) = child.try_wait()? {
                break status;
            }
            if start.elapsed() >= Duration::from_secs(seconds) {
                let _ = child.kill();
                let _ = child.wait();
                anyhow::bail!("session time limit reached; SSH connection closed")
            }
            std::thread::sleep(Duration::from_millis(200));
        }
    } else {
        child.wait()?
    };
    ensure!(status.success(), "SSH session failed");
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn exited_child_is_reaped_and_replaced() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let mut cmd = Command::new(std::env::current_exe().unwrap());
        cmd.args(["--list"]).stdout(Stdio::null());
        let now = Instant::now();
        let mut t = Tunnel {
            _lock: tempfile::tempfile().unwrap(),
            command: cmd,
            child: None,
            started: now,
            next: now,
            delay: 0,
            alias: "test".into(),
            host: "test".into(),
            remote: 17897,
            local: listener.local_addr().unwrap().port(),
        };
        assert!(t.tick().unwrap().unwrap().contains("connecting"));
        t.child.as_mut().unwrap().wait().unwrap();
        assert!(t.tick().unwrap().unwrap().contains("retry"));
        assert!(t.child.is_none());
        assert!(t.tick().unwrap().is_none());
        t.next = Instant::now();
        t.tick().unwrap();
        assert!(t.child.is_some());
    }
    #[test]
    fn bounded_retry() {
        let mut wait = 0;
        for expected in [2, 4, 8, 15, 15] {
            wait = backoff(wait, false);
            assert_eq!(wait, expected)
        }
        assert_eq!(backoff(wait, true), 2)
    }
    #[test]
    fn no_agent_by_default() {
        let c = target::ssh("dev").unwrap();
        let args = c
            .get_args()
            .map(|s| s.to_string_lossy())
            .collect::<Vec<_>>();
        assert!(args.iter().any(|s| *s == "ForwardAgent=no"));
        assert!(!args.iter().any(|s| *s == "-A"));
    }
}
