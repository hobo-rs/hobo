//! Per-target background supervisors and optional login registration.
use super::{lookup, profile};
use anyhow::{Context, Result, bail, ensure};
use clap::{Args, Subcommand};
use hobo_core::slug;
use hobo_platform::{local, tunnels};
use serde_json::{Value, json};
use std::{
    fs,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::Duration,
};

#[derive(Args)]
pub struct Service {
    #[command(subcommand)]
    operation: Operation,
}
#[derive(Subcommand)]
enum Operation {
    /// Start an independent background proxy for this user
    Start {
        name: String,
        #[arg(long)]
        local_port: u16,
    },
    /// Stop supervision for this target only
    Stop { name: String },
    /// Register an explicit login startup entry (preview unless --apply)
    Install {
        name: String,
        #[arg(long)]
        local_port: u16,
        #[arg(long)]
        apply: bool,
    },
    /// Remove a registered login entry without affecting active sessions
    Uninstall {
        name: String,
        #[arg(long)]
        apply: bool,
    },
}
fn stop_path(name: &str) -> Result<PathBuf> {
    ensure!(slug(name), "invalid alias");
    Ok(local::dir()?.join("run").join(format!("{name}.stop")))
}
pub fn clear_stop(name: &str) -> Result<()> {
    let path = stop_path(name)?;
    if path.try_exists()? {
        fs::remove_file(path)?;
    }
    Ok(())
}
pub fn stopping(name: &str) -> Result<bool> {
    Ok(stop_path(name)?.try_exists()?)
}
pub fn stop(name: &str) -> Result<bool> {
    if !tunnels::active(name)? {
        return Ok(false);
    }
    local::write(&stop_path(name)?, b"stop")?;
    for _ in 0..100 {
        std::thread::sleep(Duration::from_millis(100));
        if !tunnels::active(name)? {
            return Ok(true);
        }
    }
    bail!("supervisor is still running; inspect hobo status")
}

fn start(name: &str, port: u16) -> Result<Value> {
    let p = profile()?;
    let m = lookup(&p, name)?;
    ensure!(
        m.state.active() && m.proxy.is_some() && port > 0,
        "target needs an active proxy policy"
    );
    ensure!(!tunnels::active(name)?, "supervisor already running");
    let mut command = Command::new(std::env::current_exe()?);
    command
        .args([
            "daemon",
            name,
            "--local-port",
            &port.to_string(),
            "--no-input",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        use windows_sys::Win32::{
            Foundation::{HANDLE_FLAG_INHERIT, INVALID_HANDLE_VALUE, SetHandleInformation},
            System::Console::{
                GetStdHandle, STD_ERROR_HANDLE, STD_INPUT_HANDLE, STD_OUTPUT_HANDLE,
            },
        };
        // A redirected launcher must reach EOF even while its child is alive.
        // SAFETY: these are borrowed process handles. Only the inheritance bit
        // changes, and the daemon receives independent null streams.
        for stream in [STD_INPUT_HANDLE, STD_OUTPUT_HANDLE, STD_ERROR_HANDLE] {
            unsafe {
                let h = GetStdHandle(stream);
                if !h.is_null()
                    && h != INVALID_HANDLE_VALUE
                    && SetHandleInformation(h, HANDLE_FLAG_INHERIT, 0) == 0
                {
                    return Err(std::io::Error::last_os_error().into());
                }
            }
        }
        command.creation_flags(0x08000000 | 0x00000200);
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        command.process_group(0);
    }
    let mut child = command.spawn()?;
    for _ in 0..100 {
        std::thread::sleep(Duration::from_millis(100));
        ensure!(
            child.try_wait()?.is_none(),
            "background startup failed; run daemon in the foreground for diagnostics"
        );
        if tunnels::active(name)? {
            std::thread::sleep(Duration::from_millis(200));
            if child.try_wait()?.is_none() && tunnels::active(name)? {
                return Ok(
                    json!({"supervised":name,"local_port":port,"check":format!("hobo doctor {name} --check-proxy")}),
                );
            }
            break;
        }
    }
    let _ = child.kill();
    let _ = child.wait();
    bail!("background startup failed; run daemon in the foreground for diagnostics")
}

fn startup_path(name: &str, home: &Path) -> Result<PathBuf> {
    ensure!(slug(name), "invalid alias");
    let path = match std::env::consts::OS {
        "windows" => PathBuf::from(std::env::var_os("APPDATA").context("missing APPDATA")?)
            .join("Microsoft/Windows/Start Menu/Programs/Startup")
            .join(format!("Hobo-{name}.lnk")),
        "linux" => home.join(format!(".config/systemd/user/hobo-{name}.service")),
        "macos" => home.join(format!("Library/LaunchAgents/rs.hobo.{name}.plist")),
        _ => bail!("unsupported login manager"),
    };
    Ok(path)
}
fn install_file(path: &Path, name: &str, port: u16, exe: &str) -> Result<()> {
    ensure!(
        !path.try_exists()? && !path.is_symlink(),
        "startup entry already exists"
    );
    fs::create_dir_all(path.parent().context("invalid startup path")?)?;
    ensure!(
        !exe.chars().any(char::is_control),
        "invalid executable path"
    );
    let mut contents = String::new();
    match std::env::consts::OS {
        "windows" => {
            let ok = Command::new("powershell.exe")
                .args([
                    "-NoProfile",
                    "-NonInteractive",
                    "-Command",
                    include_str!("shortcut.ps1"),
                ])
                .env("HOBO_SHORTCUT", path)
                .env("HOBO_BINARY", exe)
                .env(
                    "HOBO_ARGUMENTS",
                    format!("service start {name} --local-port {port} --no-input"),
                )
                .status()?;
            ensure!(
                ok.success() && path.is_file(),
                "startup shortcut creation failed"
            );
            return Ok(());
        }
        "linux" => {
            ensure!(
                !exe.contains(['"', '\\', '%', '$', '\x27']),
                "unsupported systemd path"
            );
            contents.push_str(&format!("[Unit]\nDescription=Hobo proxy for {name}\n[Service]\nExecStart=\"{exe}\" daemon {name} --local-port {port} --no-input\nRestart=on-failure\nRestartSec=10s\n[Install]\nWantedBy=default.target\n"));
        }
        "macos" => {
            let exe = exe
                .replace('&', "&amp;")
                .replace('<', "&lt;")
                .replace('>', "&gt;");
            contents.push_str(&format!(r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
<key>Label</key><string>rs.hobo.{name}</string>
<key>ProgramArguments</key><array><string>{exe}</string><string>daemon</string><string>{name}</string><string>--local-port</string><string>{port}</string><string>--no-input</string></array>
<key>RunAtLoad</key><true/>
</dict></plist>
"#));
        }
        _ => bail!("unsupported platform"),
    }
    use std::io::Write;
    fs::File::create_new(path)?.write_all(contents.as_bytes())?;
    Ok(())
}
fn systemd(name: &str, enabled: bool) -> Result<()> {
    if cfg!(target_os = "linux") {
        let action = if enabled { "enable" } else { "disable" };
        ensure!(
            Command::new("systemctl")
                .args(["--user", action, &format!("hobo-{name}.service")])
                .status()?
                .success(),
            "systemctl --user failed"
        )
    }
    Ok(())
}
fn receipt_path(name: &str) -> Result<PathBuf> {
    ensure!(slug(name), "invalid alias");
    Ok(local::dir()?.join("startup").join(format!("{name}.json")))
}

pub fn unregister_managed(name: &str, apply: bool) -> Result<Option<Value>> {
    // A custom profile cannot install or own a login entry.
    if std::env::var_os("HOBO_HOME").is_some() || !receipt_path(name)?.try_exists()? {
        return Ok(None);
    }
    registration(name, None, apply).map(Some)
}
fn registration(name: &str, port: Option<u16>, apply: bool) -> Result<Value> {
    ensure!(
        std::env::var_os("HOBO_HOME").is_none(),
        "login startup uses the default Hobo directory"
    );
    let path = startup_path(name, &local::home()?)?;
    let receipt = receipt_path(name)?;
    let exe = std::env::current_exe()?;
    if let Some(p) = port {
        let profile = profile()?;
        let machine = lookup(&profile, name)?;
        ensure!(
            machine.state.active() && machine.proxy.is_some() && p > 0,
            "target needs an active proxy policy"
        );
        if apply {
            ensure!(
                !receipt.try_exists()?,
                "remove the previous login entry first"
            );
            install_file(&path, name, p, exe.to_str().context("expected UTF-8 path")?)?;
            let hash = hobo_platform::vault::hash(&fs::read(&path)?);
            local::save(&receipt, &hash)?;
            systemd(name, true)?;
        }
    } else if apply {
        let hash: String = local::read(&receipt).context("no Hobo startup receipt")?;
        ensure!(
            !path.is_symlink() && hobo_platform::vault::hash(&fs::read(&path)?) == hash,
            "startup entry changed; inspect it manually"
        );
        systemd(name, false)?;
        fs::remove_file(&path)?;
        fs::remove_file(receipt)?;
    }
    Ok(
        json!({"operation":if port.is_some(){"install"}else{"uninstall"},"mode":if apply{"applied"}else{"preview"},"entry":path,"binary":exe,"local_port":port,"effective":"next login"}),
    )
}
pub fn run(service: Service) -> Result<Value> {
    match service.operation {
        Operation::Start { name, local_port } => start(&name, local_port),
        Operation::Stop { name } => Ok(json!({"target":name,"stopped":stop(&name)?})),
        Operation::Install {
            name,
            local_port,
            apply,
        } => registration(&name, Some(local_port), apply),
        Operation::Uninstall { name, apply } => registration(&name, None, apply),
    }
}
