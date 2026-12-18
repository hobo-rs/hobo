use anyhow::{Context, Result, bail, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use hobo_core::{Deployment, valid_host};
use serde_json::{Value, json};
use std::{
    io::Write,
    process::{Command, Stdio},
};

pub fn ssh(host: &str) -> Result<Command> {
    ssh_with(host, None, false)
}
pub fn ssh_with(host: &str, bin: Option<&std::path::Path>, agent: bool) -> Result<Command> {
    ensure!(valid_host(host), "invalid SSH destination");
    let mut cmd = Command::new(bin.unwrap_or_else(|| std::path::Path::new("ssh")));
    cmd.args([
        "-o",
        "PermitLocalCommand=no",
        "-o",
        "ForwardX11=no",
        "-o",
        if agent {
            "ForwardAgent=yes"
        } else {
            "ForwardAgent=no"
        },
        "-o",
        "ControlMaster=no",
        "-o",
        "ControlPath=none",
        "-o",
        "StrictHostKeyChecking=yes",
        "-o",
        "ServerAliveInterval=15",
        "-o",
        "ServerAliveCountMax=3",
        "-o",
        "ConnectTimeout=10",
    ]);
    Ok(cmd)
}
pub fn remote(host: &str, command: &str) -> Result<Command> {
    let mut c = ssh(host)?;
    c.args([
        "-T",
        "-o",
        "ClearAllForwardings=yes",
        "-o",
        "BatchMode=yes",
        host,
        command,
    ]);
    Ok(c)
}

pub fn probe_command(mode: &str, port: u16) -> String {
    let src = STANDARD.encode(include_bytes!("probe.py"));
    format!("python3 -I -c 'import base64;exec(base64.b64decode(\"{src}\"))' {mode} {port}")
}
pub fn probe(
    host: &str,
    port: Option<u16>,
    protocol: Option<hobo_core::ProxyKind>,
) -> Result<Value> {
    ensure!(
        protocol.is_none() || port.is_some(),
        "no proxy port configured"
    );
    let script = probe_command(protocol.map_or("probe", |v| v.scheme()), port.unwrap_or(0));
    let out = remote(host, &script)?.output()?;
    ensure!(
        out.status.success(),
        "SSH probe failed; check host key, login, Linux and Python 3"
    );
    let mut data: Value = serde_json::from_slice(&out.stdout)?;
    ensure!(
        data["system"] == "Linux" && data["tools"]["python3"] == true,
        "target requires Linux and Python 3.9+"
    );
    data["target"] = json!(host);
    Ok(data)
}
pub fn execute(
    host: Option<&str>,
    action: &str,
    profile: Option<&Deployment>,
    plan: Option<&str>,
    authorize: bool,
    alternate: bool,
) -> Result<Value> {
    if let Some(p) = profile {
        p.validate()?
    }
    let request = json!({"action":action,"profile":profile,"plan":plan,"authorize":authorize,"alternate":alternate});
    let body = format!(
        "{}\nimport base64\nentry(json.loads(base64.b64decode('{}')))\n",
        include_str!("target.py"),
        STANDARD.encode(serde_json::to_vec(&request)?)
    );
    let mut c = if let Some(h) = host {
        remote(h, "python3 -I -")?
    } else {
        ensure!(cfg!(target_os = "linux"), "local setup requires Linux");
        let mut c = Command::new("python3");
        c.args(["-I", "-"]);
        c
    };
    let mut child = c
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let sent = child
        .stdin
        .take()
        .context("stdin")?
        .write_all(body.as_bytes());
    let result = child.wait_with_output()?;
    sent.context("failed to send deployment")?;
    let response: Value = serde_json::from_slice(&result.stdout)
        .context("no valid target response; check SSH trust and Python 3")?;
    if let Some(error) = response["error"].as_str() {
        bail!("target: {error}")
    }
    ensure!(
        result.status.success() && response["changes"].is_array() && response["plan"].is_string(),
        "deployment failed"
    );
    Ok(response)
}
