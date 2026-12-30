//! Per-target SSH proxy supervisors. Agent sockets are only forwarded by connect.
use crate::{local, target};
use anyhow::{Context, Result, ensure};
use hobo_core::{Machine, slug};
use std::{
    fs::{self, File},
    net::TcpStream,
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
            &target::guard_command(remote),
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
fn session(
    alias: &str,
    m: &Machine,
    forward: &crate::agents::Forward,
    checking: bool,
) -> Result<Session> {
    let mut cmd = forward.ssh(&m.host, true)?;
    let ssh = grant(alias, "ssh", forward.agent)?;
    let gpg = grant(alias, "gpg", forward.extra.is_some())?;
    if checking {
        cmd.args(["-T", "-o", "BatchMode=yes"]);
    } else {
        cmd.arg("-tt");
    }
    let mut socket_dir = None;
    if let Some(path) = &forward.extra {
        dedicated(&m.host, forward.bin.as_deref())?;
        let mut setup = forward.ssh(&m.host, false)?;
        if checking {
            setup.args(["-o", "BatchMode=yes"]);
        }
        let output = setup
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
        cmd.args([
            "-o",
            "ExitOnForwardFailure=yes",
            "-R",
            &format!("{dir}/forward:{path}"),
            &m.host,
        ]);
        if checking {
            socket_dir = Some(dir.to_owned());
        } else {
            // Interactive shells need stdin for the user's terminal.
            let script = gpg_session(include_str!("interactive.sh")).replace('\'', "'\\''");
            cmd.arg(format!("bash -c '{script}' hobo {dir}"));
        }
    } else {
        cmd.args(["-o", "ClearAllForwardings=yes", &m.host]);
    }
    Ok(Session {
        cmd,
        socket_dir,
        _ssh: ssh,
        _gpg: gpg,
    })
}

struct Session {
    cmd: Command,
    socket_dir: Option<String>,
    _ssh: Option<File>,
    _gpg: Option<File>,
}

fn gpg_session(action: &str) -> String {
    [crate::gpg::ENV, include_str!("session.sh"), action]
        .join("\n")
        .replace("\r\n", "\n")
}

fn check_script(dir: Option<&str>, args: &str) -> (String, String) {
    // Git for Windows SSH can truncate long remote commands. Keep only the
    // validated positional arguments in argv and send the script over stdin.
    let command = format!("bash -s -- {} {args}", dir.unwrap_or("-"));
    let verify = include_str!("verify.sh");
    let script = if dir.is_some() {
        gpg_session(verify)
    } else {
        verify.replace("\r\n", "\n")
    };
    // Parse the whole block before execution. Nested SSH/Git processes must
    // never consume the remaining script as input.
    (command, format!("{{\n{script}\n}} </dev/null\n"))
}

pub enum Check {
    Agents,
    Signing { github: bool },
}
pub fn check(
    alias: &str,
    m: &Machine,
    id: &hobo_core::Identity,
    mode: Check,
) -> Result<serde_json::Value> {
    ensure!(m.state.active(), "target is paused or pending removal");
    id.validate()?;
    let ssh = crate::controller::fingerprint(id)?;
    let gpg = id
        .signing
        .as_ref()
        .map(|s| s.fingerprint.to_ascii_uppercase());
    let kind = match mode {
        Check::Agents => "agents",
        Check::Signing { github } => {
            ensure!(
                ssh.is_some() && gpg.is_some(),
                "test requires SSH and GPG public keys in the profile"
            );
            if github { "github" } else { "signing" }
        }
    };
    ensure!(
        ssh.is_some() || gpg.is_some(),
        "no public keys in the profile"
    );
    let forward = crate::agents::Forward::prepare(
        id,
        ssh.is_some(),
        gpg.as_ref().map(|_| "auto".to_owned()),
        None,
    )?;
    let args = format!(
        "{} {} {kind}",
        ssh.as_deref().unwrap_or("-"),
        gpg.as_deref().unwrap_or("-")
    );
    let mut session = session(alias, m, &forward, true)?;
    let (command, script) = check_script(session.socket_dir.as_deref(), &args);
    let out = crate::output_with_input(session.cmd.arg(command), script.as_bytes())
        .context("could not send agent check over SSH")?;
    ensure!(
        out.status.success(),
        "agent session failed; check SSH authentication and socket forwarding"
    );
    let mut data = check_result(&out.stdout)?;
    data["mode"] = if matches!(mode, Check::Agents) {
        "agents"
    } else {
        "signing"
    }
    .into();
    if let Some(fp) = gpg {
        data["fingerprint"] = fp.into();
    }
    Ok(data)
}
fn check_result(bytes: &[u8]) -> Result<serde_json::Value> {
    let mut data = serde_json::json!({});
    let mut rows = std::str::from_utf8(bytes)?.lines();
    for key in ["ssh", "gpg", "github", "commit", "tag"] {
        let status = rows.next().context("incomplete agent check")?;
        ensure!(
            matches!(status, "verified" | "failed" | "skipped"),
            "invalid agent check result"
        );
        data[key] = status.into();
    }
    ensure!(rows.next().is_none(), "unexpected agent check output");
    Ok(data)
}
pub fn connect(
    alias: &str,
    m: &Machine,
    forward: &crate::agents::Forward,
    ttl: Option<u64>,
) -> Result<()> {
    let mut session = session(alias, m, forward, false)?;
    let mut child = session.cmd.spawn()?;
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
    fn agent_checks_keep_scripts_out_of_ssh_arguments() {
        let dir = "/tmp/hobo.AbCdEf123456";
        for mode in ["agents", "signing", "github"] {
            let args = format!("SHA256:{} {} {mode}", "a".repeat(43), "B".repeat(64));
            let (command, input) = check_script(Some(dir), &args);
            assert_eq!(command, format!("bash -s -- {dir} {args}"));
            assert!(input.contains(crate::gpg::ENV.trim()));
            assert!(input.contains(include_str!("session.sh").trim()));
            assert!(input.contains(include_str!("verify.sh").trim()));
            assert!(!input.contains(include_str!("interactive.sh").trim()));
        }
        let (command, input) = check_script(None, "SHA256:abc - agents");
        assert_eq!(command, "bash -s -- - SHA256:abc - agents");
        assert!(!input.contains(crate::gpg::ENV.trim()));
        assert!(input.contains(include_str!("verify.sh").trim()));
    }

    #[cfg(unix)]
    #[test]
    fn long_check_reaches_the_end_of_stdin() {
        let (command, script) = check_script(None, "- - agents");
        let input = format!("#{}\n{script}", "x".repeat(32 * 1024));
        let out = crate::output_with_input(
            Command::new("bash").args(["-c", &command]),
            input.as_bytes(),
        )
        .unwrap();
        assert!(out.status.success());
        assert_eq!(out.stdout, b"skipped\nskipped\nskipped\nskipped\nskipped\n");
    }

    #[test]
    fn reject_partial_or_unrecognized_checks() {
        assert!(check_result(b"verified\nverified\n").is_err());
        assert!(check_result(b"other\nverified\nskipped\nskipped\nskipped\n").is_err());
        let result = check_result(b"failed\nverified\nskipped\nskipped\nskipped\n").unwrap();
        assert_eq!(result["ssh"], "failed");
    }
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
