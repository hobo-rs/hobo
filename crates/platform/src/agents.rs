//! Scope forwarding tools and environment to a single SSH child.
use crate::target;
use anyhow::{Context, Result, ensure};
use hobo_core::Identity;
use std::{
    path::{Path, PathBuf},
    process::Command,
};

pub struct Forward {
    pub(crate) agent: bool,
    pub(crate) extra: Option<String>,
    pub(crate) bin: Option<PathBuf>,
    #[cfg(windows)]
    isolated: Option<windows::Agent>,
}

fn extra_path(path: &str) -> Result<()> {
    ensure!(
        path.starts_with('/')
            && path.ends_with("/S.gpg-agent.extra")
            && !path.contains([':', '\n', '\r', '\0']),
        "supply the GPG extra socket as a Unix path"
    );
    Ok(())
}

fn discover(dir: Option<&Path>) -> Result<String> {
    let tool = |name: &str| Command::new(dir.map_or_else(|| PathBuf::from(name), |d| d.join(name)));
    ensure!(
        tool("gpgconf")
            .args(["--launch", "gpg-agent"])
            .status()?
            .success(),
        "could not start the local GPG agent"
    );
    let out = tool("gpgconf")
        .args(["--list-dirs", "agent-extra-socket"])
        .output()?;
    ensure!(out.status.success(), "cannot locate GPG extra socket");
    Ok(String::from_utf8(out.stdout)?.trim_end().to_owned())
}

impl Forward {
    pub fn prepare(
        _id: &Identity,
        agent: bool,
        gpg: Option<String>,
        bin: Option<PathBuf>,
    ) -> Result<Self> {
        let auto = gpg.as_deref() == Some("auto");
        #[cfg(windows)]
        let tools = if bin.is_none() && (agent || auto) {
            Some(windows::git_tools()?)
        } else {
            None
        };
        #[cfg(not(windows))]
        let tools: Option<PathBuf> = None;

        let extra = if auto {
            Some(
                discover(tools.as_deref())
                    .context("GPG discovery failed; check gpgconf and gpg-agent")?,
            )
        } else {
            gpg
        };
        if let Some(path) = &extra {
            extra_path(path)?;
        }
        #[cfg(windows)]
        let isolated = if agent && let Some(dir) = &tools {
            Some(windows::Agent::start(dir, _id)?)
        } else {
            None
        };
        Ok(Self {
            agent,
            extra,
            bin: bin.or_else(|| tools.map(|d| d.join("ssh.exe"))),
            #[cfg(windows)]
            isolated,
        })
    }
    pub(crate) fn ssh(&self, host: &str, forward: bool) -> Result<Command> {
        let command = target::ssh_with(host, self.bin.as_deref(), forward && self.agent)?;
        #[cfg(windows)]
        let command = if let Some(agent) = &self.isolated {
            agent.configure(command)
        } else {
            command
        };
        Ok(command)
    }
}

#[cfg(windows)]
mod windows {
    use super::*;
    use crate::{controller, local};
    use ssh_key::{HashAlg, PublicKey};
    use std::{
        env, fs,
        process::{Child, Stdio},
        thread,
        time::Duration,
    };
    pub(super) fn git_tools() -> Result<PathBuf> {
        [
            env::var_os("ProgramFiles").map(PathBuf::from),
            env::var_os("LOCALAPPDATA").map(|d| PathBuf::from(d).join("Programs")),
        ]
        .into_iter()
        .flatten()
        .map(|d| d.join("Git/usr/bin"))
        .find(|p| p.join("ssh.exe").is_file())
        .context("install Git for Windows or specify --ssh and an existing agent")
    }
    fn matching_key(root: &Path, fp: &str) -> Result<PathBuf> {
        for dir in [root.to_owned(), root.join("hobo")] {
            if dir.is_symlink() {
                continue;
            }
            let Ok(entries) = fs::read_dir(dir) else {
                continue;
            };
            for entry in entries.flatten() {
                let public = entry.path();
                if public.extension().is_none_or(|v| v != "pub")
                    || public.is_symlink()
                    || !public
                        .metadata()
                        .is_ok_and(|m| m.is_file() && m.len() < 65536)
                {
                    continue;
                }
                let key = public.with_extension("");
                if key.is_file()
                    && !key.is_symlink()
                    && PublicKey::read_openssh_file(&public)
                        .is_ok_and(|k| k.fingerprint(HashAlg::Sha256).to_string() == fp)
                {
                    return Ok(key);
                }
            }
        }
        anyhow::bail!(
            "no matching SSH key pair under .ssh or .ssh/hobo; check hobo diff or supply --ssh"
        )
    }

    pub(super) struct Agent {
        child: Child,
        socket: String,
        _dir: tempfile::TempDir,
    }
    impl Drop for Agent {
        fn drop(&mut self) {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
    impl Agent {
        pub(super) fn configure(&self, mut cmd: Command) -> Command {
            cmd.env("SSH_AUTH_SOCK", &self.socket)
                .env_remove("SSH_AGENT_PID");
            cmd
        }
        pub(super) fn start(tools: &Path, id: &Identity) -> Result<Self> {
            let fp = controller::fingerprint(id)?
                .context("select a public key with hobo collect --ssh-public first")?;
            let key = matching_key(&local::home()?.join(".ssh"), &fp)?;
            let dir = tempfile::tempdir()?;
            let socket = dir.path().join("agent");
            let convert = |path: &Path| -> Result<String> {
                let out = Command::new(tools.join("cygpath.exe"))
                    .arg("-u")
                    .arg(path)
                    .output()?;
                ensure!(out.status.success(), "cannot convert Git for Windows path");
                Ok(String::from_utf8(out.stdout)?.trim_end().to_owned())
            };
            let unix = convert(&socket)?;
            let child = Command::new(tools.join("ssh-agent.exe"))
                .args(["-D", "-a", &unix])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .spawn()?;
            let mut agent = Self {
                child,
                socket: unix,
                _dir: dir,
            };
            let add = || Command::new(tools.join("ssh-add.exe"));
            for _ in 0..100 {
                if socket.exists()
                    && agent.configure(add()).arg("-l").output()?.status.code() == Some(1)
                {
                    break;
                }
                ensure!(
                    agent.child.try_wait()?.is_none(),
                    "Git SSH agent stopped during startup"
                );
                thread::sleep(Duration::from_millis(30));
            }
            ensure!(
                socket.exists()
                    && agent
                        .configure(add())
                        .arg("-q")
                        .arg(convert(&key)?)
                        .status()?
                        .success(),
                "could not load the selected SSH key in the temporary agent"
            );
            let loaded = agent
                .configure(add())
                .args(["-E", "sha256", "-l"])
                .output()?;
            let list = String::from_utf8_lossy(&loaded.stdout);
            ensure!(
                loaded.status.success()
                    && list.lines().count() == 1
                    && list.split_whitespace().nth(1) == Some(&fp),
                "SSH key does not match the profile"
            );
            Ok(agent)
        }
    }
}
#[cfg(test)]
mod tests {
    #[test]
    fn only_forward_extra_socket() {
        assert!(super::extra_path("/tmp/home/S.gpg-agent.extra").is_ok());
        for bad in [
            "relative/S.gpg-agent.extra",
            "/tmp/S.gpg-agent",
            "/tmp/x:22/S.gpg-agent.extra",
        ] {
            assert!(super::extra_path(bad).is_err());
        }
    }
}
