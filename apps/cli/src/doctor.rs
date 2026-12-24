//! Diagnose the existing environment before any opt-in forwarding test.
use super::{lookup, profile};
use anyhow::{Context, Result};
use hobo_platform::{
    signing::{Failure, GitConfig, Home, Mapping, SigningDiagnostic, Socket, Source, Wrapper},
    target, tunnels,
};
use serde_json::{Value, json};

fn signing_issues(d: &SigningDiagnostic, issues: &mut Vec<Value>) {
    let mut issue = |code: &str, next: &str| issues.push(json!({"code":code,"next":next}));
    if d.wrapper == Wrapper::Outdated {
        issue(
            "GPG_WRAPPER_OUTDATED",
            "Review and deploy the updated Git wrapper",
        );
    }
    if d.git_config == GitConfig::Mismatch {
        issue(
            "GPG_CONFIG_MISMATCH",
            "Check the Git signing program, fingerprint and signing defaults",
        );
    }
    if d.source == Source::Ambiguous {
        issue(
            "GPG_MULTIPLE_SESSIONS",
            "Keep one GPG session open or sign inside the intended session",
        );
    } else if d.home == Home::Invalid && d.wrapper == Wrapper::Current {
        issue(
            "GPG_HOME_INVALID",
            "Check the isolated GPG directory, permissions and configuration",
        );
    }
    // No grant is normal outside an authorized session.
    if d.socket == Socket::Invalid {
        issue(
            "GPG_SOCKET_INVALID",
            "Inspect the existing forwarding socket and its owner",
        );
    }
    match d.mapping {
        Mapping::Conflict => issue(
            "GPG_SOCKET_CONFLICT",
            "Inspect the foreign socket in the isolated GPG home",
        ),
        Mapping::Unsafe => issue(
            "GPG_SOCKET_UNSAFE",
            "Check the isolated GPG runtime directory",
        ),
        _ => {}
    }
    for (stage, reason) in [
        ("agent", d.agent_error),
        ("public_key", d.public_key_error),
        ("signing_key", d.signing_key_error),
    ] {
        if let Some(result) = check_issue(stage, reason) {
            issues.push(result);
        }
    }
}

fn check_issue(stage: &str, reason: Failure) -> Option<Value> {
    let (code, advice) = match reason {
        Failure::None => return None,
        Failure::Missing if stage == "public_key" => (
            "GPG_PUBLIC_KEY_MISSING",
            "Check the deployed signing.gpg and profile fingerprint",
        ),
        Failure::Missing => (
            "GPG_SIGNING_KEY_MISSING",
            "Check the signing key on the forwarding controller",
        ),
        Failure::Timeout => (
            "GPG_CHECK_TIMEOUT",
            "Check the forwarding connection and agent responsiveness",
        ),
        Failure::Dependency => (
            "GPG_TOOL_UNAVAILABLE",
            "Check the target's GnuPG tools and timeout command",
        ),
        Failure::Rejected => (
            "GPG_AGENT_REJECTED",
            "Check the forwarded agent permissions",
        ),
        Failure::Unreachable => (
            "GPG_FORWARD_BROKEN",
            "Check the controller's extra socket and reconnect the forwarding session",
        ),
        Failure::Protocol => (
            "GPG_AGENT_PROTOCOL",
            "Check that the forwarded socket belongs to a GPG agent",
        ),
        Failure::Command => (
            "GPG_CHECK_FAILED",
            "Inspect the GPG command and isolated keyring",
        ),
    };
    Some(json!({"code":code, "stage":stage, "next":advice}))
}

pub fn run(name: &str, check_proxy: bool, check_agents: bool, json_output: bool) -> Result<Value> {
    let p = profile()?;
    let m = lookup(&p, name)?;
    let (mut probe, signing) = target::doctor(
        &m.host,
        m.proxy,
        check_proxy.then_some(m.proxy_kind),
        p.identity.signing.as_ref().map(|s| s.fingerprint.as_str()),
    )?;
    if !json_output {
        probe["proxy"] = json!(m.proxy);
        probe["proxy_kind"] = json!(m.proxy_kind);
    }
    probe["supervised"] = json!(tunnels::active(name)?);
    let (ssh, gpg) = tunnels::sessions(name)?;
    probe["ssh_forward"] = json!(ssh);
    probe["gpg_forward"] = json!(gpg);
    if m.proxy.is_none() {
        probe["tcp"] = Value::Null
    }
    probe["target"] = json!(m.host);
    let mut issues = Vec::new();
    if let Some(signing) = signing {
        signing_issues(&signing, &mut issues);
        probe["signing"] = serde_json::to_value(signing)?;
    }
    if check_agents {
        match tunnels::check(name, m, &p.identity, tunnels::Check::Agents) {
            Ok(checks) => {
                for (k, code) in [("ssh", "SSH_AGENT_FAILED"), ("gpg", "GPG_AGENT_FAILED")] {
                    if checks[k] == "failed" {
                        issues.push(json!({"code":code}));
                    }
                }
                probe["checks"] = checks;
            }
            Err(e) => issues.push(json!({"code":"AGENT_SESSION_FAILED","error":e.to_string()})),
        }
    }
    for (tool, value) in probe["tools"].as_object().context("invalid probe")? {
        if value == false
            && (p.identity.signing.is_some() || !matches!(tool.as_str(), "gpg" | "gpgconf"))
        {
            issues.push(json!({"code":"MISSING_TOOL","tool":tool,"next":"Install the missing tool on the target"}));
        }
    }
    if probe["tcp"] == false {
        issues.push(json!({"code":"NO_LISTENER","next":["hobo","daemon",name,"--auto"]}));
    } else if probe["loopback_owned"] == false {
        issues.push(
            json!({"code":"UNSAFE_LISTENER","next":"Check the owner and GatewayPorts policy"}),
        );
    } else if probe["https"] == false {
        issues.push(json!({"code":"PROXY_OFFLINE","next":["hobo","proxy","--check"]}));
    }
    if !issues.is_empty() {
        probe["failed"] = json!(issues.len());
        probe["issues"] = json!(issues);
    }
    Ok(probe)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn a_failed_lookup_does_not_mean_a_missing_key() {
        for (reason, code) in [
            (Failure::Timeout, "GPG_CHECK_TIMEOUT"),
            (Failure::Dependency, "GPG_TOOL_UNAVAILABLE"),
            (Failure::Command, "GPG_CHECK_FAILED"),
            (Failure::Rejected, "GPG_AGENT_REJECTED"),
            (Failure::Missing, "GPG_SIGNING_KEY_MISSING"),
        ] {
            let d = check_issue("signing_key", reason).unwrap();
            assert_eq!(d["code"], code);
            assert_eq!(d["stage"], "signing_key");
        }
        assert!(check_issue("agent", Failure::None).is_none());
    }
}
