use crate::signing::SigningDiagnostic;
use anyhow::{Context, Result, bail, ensure};

use hobo_core::{Deployment, valid_host};
use serde_json::{Value, json};
use std::{
    io::{BufRead, BufReader, Write},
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

fn shell(script: &str) -> String {
    format!("bash -c '{}' hobo", script.replace('\'', r#"'\''"#))
}
pub fn guard_command(port: u16) -> String {
    format!("{} guard {port}", shell(include_str!("probe.sh")))
}
fn diagnostic(
    bytes: &[u8],
    port: bool,
    verify: bool,
    signing: bool,
) -> Result<(Value, Option<SigningDiagnostic>)> {
    let mut fields = std::str::from_utf8(bytes)?.split_terminator('\0');
    let mut field = || fields.next().context("incomplete SSH probe");
    let mut data =
        json!({"system":"Linux","user":field()?,"arch":field()?,"shell":field()?,"tools":{}});
    for name in [
        "git",
        "gpg",
        "ssh-keygen",
        "bash",
        "gpgconf",
        "timeout",
        "sha256sum",
    ] {
        data["tools"][name] = json!(field()?.parse::<bool>()?);
    }
    for name in ["ssh_agent", "signing_profile"] {
        data[name] = json!(field()?.parse::<bool>()?);
    }
    if port {
        let mut listeners = vec![];
        for line in field()?.lines() {
            let columns = line.split_whitespace().collect::<Vec<_>>();
            ensure!(columns.len() == 3, "invalid TCP listener");
            listeners.push(
                json!({"scope":columns[0],"uid":columns[1].parse::<u32>()?,"family":columns[2]}),
            );
        }
        data["listeners"] = json!(listeners);
        data["loopback_owned"] = json!(field()?.parse::<bool>()?);
        data["tcp"] = json!(field()?.parse::<bool>()?);
    }
    if verify {
        data["tools"]["curl"] = json!(field()?.parse::<bool>()?);
        data["https"] = json!(field()?.parse::<bool>()?);
    }
    let signing = if signing {
        data["tools"]["gpg-connect-agent"] = json!(field()?.parse::<bool>()?);
        Some(SigningDiagnostic::parse(fields)?)
    } else {
        ensure!(fields.next().is_none(), "unexpected output from SSH probe");
        None
    };
    Ok((data, signing))
}
pub fn probe(
    host: &str,
    port: Option<u16>,
    protocol: Option<hobo_core::ProxyKind>,
) -> Result<Value> {
    doctor(host, port, protocol, None).map(|(probe, _)| probe)
}

pub fn doctor(
    host: &str,
    port: Option<u16>,
    protocol: Option<hobo_core::ProxyKind>,
    signing: Option<&str>,
) -> Result<(Value, Option<SigningDiagnostic>)> {
    ensure!(
        protocol.is_none() || port.is_some(),
        "no proxy port configured"
    );
    let mut body = include_str!("probe.sh").to_owned();
    let mut args = String::new();
    if let Some(fp) = signing {
        ensure!(
            matches!(fp.len(), 40 | 64) && fp.bytes().all(|c| c.is_ascii_hexdigit()),
            "invalid GPG fingerprint"
        );
        body.push_str(crate::gpg::ENV);
        body.push_str(include_str!("signing.sh"));
        args = format!(
            " {} {}",
            fp.to_ascii_uppercase(),
            crate::vault::hash(crate::gpg::WRAPPER.as_bytes())
        );
    }
    let script = format!(
        "{} {} {}{args}",
        shell(&body),
        protocol.map_or("probe", |p| p.scheme()),
        port.unwrap_or_default()
    );
    let out = remote(host, &script)?.output()?;
    ensure!(
        out.status.success(),
        "SSH probe failed; check host key, login, Linux, Bash and awk"
    );
    let (mut data, signing) = diagnostic(
        &out.stdout,
        port.is_some(),
        protocol.is_some(),
        signing.is_some(),
    )?;
    data["target"] = json!(host);
    Ok((data, signing))
}

fn helper(arch: &str) -> Result<&'static [u8]> {
    match arch {
        #[cfg(hobo_embedded)]
        "x86_64" => Ok(include_bytes!(env!("HOBO_x86_64"))),
        #[cfg(hobo_embedded)]
        "aarch64" | "arm64" => Ok(include_bytes!(env!("HOBO_aarch64"))),
        #[cfg(not(hobo_embedded))]
        "x86_64" | "aarch64" | "arm64" => {
            bail!("missing Linux helpers; build the complete CLI with cargo xtask build")
        }
        _ => bail!("expected x86_64 or aarch64 Linux"),
    }
}
fn send(cmd: &mut Command, request: &Value) -> Result<Value> {
    let mut child = cmd.stdin(Stdio::piped()).stdout(Stdio::piped()).spawn()?;
    let mut reader = BufReader::new(child.stdout.take().context("missing SSH output")?);
    let sent = (|| -> Result<()> {
        let mut input = child.stdin.take().context("missing SSH input")?;
        let mut arch = String::new();
        reader.read_line(&mut arch)?;
        ensure!(
            !arch.is_empty(),
            "cannot start target; check SSH trust and Linux"
        );
        let bytes = helper(arch.trim())?;
        writeln!(input, "{} {}", bytes.len(), crate::vault::hash(bytes))?;
        input.write_all(bytes)?;
        serde_json::to_writer(input, request)?;
        Ok(())
    })();
    if let Err(e) = sent {
        let _ = child.kill();
        let _ = child.wait();
        return Err(e);
    }
    let parsed = serde_json::from_reader(reader);
    let status = child.wait()?;
    let response:Value=parsed.context("invalid target response; check Linux architecture, coreutils and executable home permissions")?;
    if let Some(error) = response["error"].as_str() {
        bail!("target: {error}");
    }
    ensure!(status.success(), "target helper failed");
    Ok(response)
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
        p.validate()?;
    }
    let request = json!({"action":action,"profile":profile,"plan":plan,"authorize":authorize,"alternate":alternate});
    let response = if let Some(h) = host {
        send(
            &mut remote(h, &shell(include_str!("bootstrap.sh")))?,
            &request,
        )?
    } else {
        #[cfg(target_os = "linux")]
        {
            hobo_target::execute(request)?
        }
        #[cfg(not(target_os = "linux"))]
        bail!("local setup requires Linux")
    };
    ensure!(
        response["changes"].is_array() && response["plan"].is_string(),
        "invalid target response"
    );
    Ok(response)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn parse_probe() {
        let data = [
            "alice",
            "x86_64",
            "bash",
            "true",
            "false",
            "true",
            "true",
            "false",
            "true",
            "true",
            "false",
            "true",
            "loopback 123 tcp",
            "true",
            "true",
            "true",
            "false",
            "",
        ]
        .join("\0");
        let (d, signing) = diagnostic(data.as_bytes(), true, true, false).unwrap();
        assert!(signing.is_none());
        assert_eq!(d["listeners"][0]["uid"], 123);
        assert_eq!(d["tools"]["gpg"], false);
        assert_eq!(d["https"], false);
        let signing = [
            "true",
            "source=external",
            "agent=verified",
            "wrapper=current",
            "home=isolated",
            "socket=present",
            "git_config=verified",
            "agent_version=2.4.7-unknown",
            "mapping=linked",
            "signing_key=verified",
            "public_key=verified",
            "client_version=2.4.9",
            "default_keyboxd=enabled",
            "agent_error=none",
            "public_key_error=none",
            "signing_key_error=none",
            "",
        ]
        .join("\0");
        let full = format!("{data}{signing}");
        let (_, result) = diagnostic(full.as_bytes(), true, true, true).unwrap();
        let d = serde_json::to_value(result.unwrap()).unwrap();
        assert_eq!(d["agent_version"], "2.4.7-unknown");
        assert_eq!(d["mapping"], "linked");
        assert_eq!(d["signing_key"], "verified");
        for bad in [
            format!("{full}agent=failed\0"),
            full.replace("agent=verified", "agent=unknown"),
            full.replace("agent=verified", "agent=failed"),
        ] {
            assert!(diagnostic(bad.as_bytes(), true, true, true).is_err());
        }
        assert!(diagnostic(data.as_bytes(), true, true, true).is_err());
        assert!(diagnostic(b"banner", false, false, false).is_err());
        assert!(helper("other").is_err());
    }
}
