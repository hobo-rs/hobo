//! Discover only HTTP proxies compatible with the remote shell environment.
//! Addresses, authentication and probe results never enter a shared profile.
use anyhow::{Result, ensure};
use reqwest::{Proxy, blocking::Client, redirect::Policy};
use std::{collections::BTreeSet, time::Duration};

fn port(raw: &str) -> Option<u16> {
    let raw = raw.trim();
    let address = raw
        .strip_prefix("http://")
        .unwrap_or(raw)
        .trim_end_matches('/');
    let (host, number) = address.split_once(':')?;
    if !matches!(host, "127.0.0.1" | "localhost") || !number.bytes().all(|v| v.is_ascii_digit()) {
        return None;
    }
    number.parse::<u16>().ok().filter(|&v| v != 0)
}

#[cfg(windows)]
fn system() -> Option<String> {
    use std::process::Command;
    let path = std::env::var_os("SystemRoot")
        .map(std::path::PathBuf::from)?
        .join("System32/reg.exe");
    let read = |name: &str| {
        let out = Command::new(&path)
            .args([
                "query",
                r"HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings",
                "/v",
                name,
            ])
            .output()
            .ok()?;
        if !out.status.success() {
            return None;
        }
        let s = String::from_utf8_lossy(&out.stdout);
        let mut tokens = s.split_whitespace().skip_while(|s| *s != name);
        tokens.nth(2).map(String::from)
    };
    if read("ProxyEnable")? != "0x1" {
        return None;
    }
    let value = read("ProxyServer")?;
    if value.contains('=') {
        value
            .split(';')
            .find_map(|v| v.strip_prefix("http="))
            .map(String::from)
    } else {
        Some(value)
    }
}

pub fn candidates() -> BTreeSet<u16> {
    let env = [
        "HTTPS_PROXY",
        "https_proxy",
        "HTTP_PROXY",
        "http_proxy",
        "ALL_PROXY",
        "all_proxy",
    ]
    .into_iter()
    .filter_map(|name| std::env::var(name).ok());
    #[cfg(windows)]
    let env = env.chain(system());
    env.filter_map(|s| port(&s)).collect()
}

fn usable(port: u16) -> bool {
    let endpoint = format!("http://127.0.0.1:{port}");
    let Ok(proxy) = Proxy::all(&endpoint) else {
        return false;
    };
    let Ok(client) = Client::builder()
        .no_proxy()
        .proxy(proxy)
        .redirect(Policy::none())
        .timeout(Duration::from_secs(5))
        .build()
    else {
        return false;
    };
    client
        .head("https://github.com/")
        .send()
        .is_ok_and(|r| r.status().is_success())
}

pub fn discover() -> Result<u16> {
    let ports = candidates();
    ensure!(
        ports.len() == 1,
        "expected one local HTTP proxy candidate; select a trusted port with --local-port"
    );
    let value = *ports.first().unwrap();
    ensure!(
        usable(value),
        "HTTPS check through local proxy failed; check GitHub connectivity or specify --local-port"
    );
    Ok(value)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_loopback_http_without_credentials() {
        assert_eq!(port("http://localhost:7897/"), Some(7897));
        assert_eq!(port("127.0.0.1:8080"), Some(8080));
        for raw in [
            "socks5://127.0.0.1:1080",
            "https://localhost:123",
            "http://name:secret@localhost:123",
            "localhost:22@evil",
            "127.0.0.1:0",
            "0.0.0.0:8080",
            "localhost:70000",
            "localhost:8080/path",
        ] {
            assert_eq!(port(raw), None)
        }
    }
}
