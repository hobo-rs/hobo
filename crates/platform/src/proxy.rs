//! Discover loopback proxies compatible with the remote shell environment.
//! Addresses, authentication and probe results never enter a shared profile.
use hobo_core::ProxyKind;
use reqwest::{Proxy, blocking::Client, redirect::Policy};
use std::{collections::BTreeSet, time::Duration};

fn endpoint(raw: &str) -> Option<(ProxyKind, u16)> {
    let raw = raw.trim();
    let (scheme, address) = raw.split_once("://").unwrap_or(("http", raw));
    let kind = scheme.parse().ok()?;
    let address = address.trim_end_matches('/');
    let (host, number) = address.split_once(':')?;
    if !matches!(host, "127.0.0.1" | "localhost") || !number.bytes().all(|v| v.is_ascii_digit()) {
        return None;
    }
    number
        .parse::<u16>()
        .ok()
        .filter(|&v| v != 0)
        .map(|port| (kind, port))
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

pub fn candidates() -> BTreeSet<(ProxyKind, u16)> {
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
    env.filter_map(|s| endpoint(&s)).collect()
}

pub fn usable(kind: ProxyKind, port: u16) -> bool {
    let endpoint = format!("{}://127.0.0.1:{port}", kind.scheme());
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

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_loopback_without_credentials() {
        assert_eq!(
            endpoint("http://localhost:7897/"),
            Some((ProxyKind::Http, 7897))
        );
        assert_eq!(endpoint("127.0.0.1:8080"), Some((ProxyKind::Http, 8080)));
        assert_eq!(
            endpoint("socks5://127.0.0.1:1080"),
            Some((ProxyKind::Socks5, 1080))
        );
        assert_eq!(
            endpoint("https://localhost:123"),
            Some((ProxyKind::Https, 123))
        );
        for raw in [
            "ssh://localhost:22",
            "http://name:secret@localhost:123",
            "localhost:22@evil",
            "127.0.0.1:0",
            "0.0.0.0:8080",
            "localhost:70000",
            "localhost:8080/path",
        ] {
            assert_eq!(endpoint(raw), None)
        }
    }
}
