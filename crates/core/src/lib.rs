//! Data crossing the controller/target boundary. No platform or terminal I/O.
use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Identity {
    pub name: String,
    pub email: String,
    #[serde(default)]
    pub branch: Option<String>,
    #[serde(default)]
    pub ssh_public: Option<String>,
    #[serde(default)]
    pub signing: Option<Signing>,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Signing {
    pub fingerprint: String,
    pub public: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Machine {
    pub host: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub route: Option<Route>,
    #[serde(default)]
    pub proxy: Option<u16>,
    #[serde(default, skip_serializing_if = "ProxyKind::is_http")]
    pub proxy_kind: ProxyKind,
    #[serde(default)]
    pub authorize: bool,
    #[serde(default, skip_serializing_if = "Lifecycle::active")]
    pub state: Lifecycle,
}
/// Portable direct connection data only. No SSH commands or local paths.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Route {
    pub hostname: String,
    pub user: String,
    pub port: u16,
}
impl Route {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            slug(&self.hostname) && slug(&self.user) && self.port > 0,
            "invalid direct SSH route"
        );
        Ok(())
    }
}
#[derive(Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Debug, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ProxyKind {
    #[default]
    Http,
    Https,
    Socks5,
}
impl ProxyKind {
    pub fn is_http(&self) -> bool {
        matches!(self, Self::Http)
    }
    pub fn scheme(self) -> &'static str {
        match self {
            Self::Http => "http",
            Self::Https => "https",
            Self::Socks5 => "socks5h",
        }
    }
}
impl std::str::FromStr for ProxyKind {
    type Err = String;
    fn from_str(v: &str) -> std::result::Result<Self, Self::Err> {
        match v {
            "http" => Ok(Self::Http),
            "https" => Ok(Self::Https),
            "socks5" | "socks5h" => Ok(Self::Socks5),
            _ => Err("expected http, https or socks5".into()),
        }
    }
}
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Lifecycle {
    #[default]
    Active,
    Paused,
    PendingRemoval,
}
impl Lifecycle {
    pub fn active(&self) -> bool {
        matches!(self, Self::Active)
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Profile {
    pub schema: u8,
    pub identity: Identity,
    #[serde(default)]
    pub machines: BTreeMap<String, Machine>,
}
/// Explicit allowlist. Never serialize controller state to a target.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Deployment {
    pub schema: u8,
    pub identity: Identity,
    pub proxy: Option<u16>,
    #[serde(default, skip_serializing_if = "ProxyKind::is_http")]
    pub proxy_kind: ProxyKind,
}
pub fn slug(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && !s.starts_with(['.', '-'])
        && !s.contains("..")
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
}
pub fn valid_host(s: &str) -> bool {
    s.split('@').count() <= 2 && s.split('@').all(slug)
}
fn plain(s: &str) -> bool {
    s.trim() == s
        && !s.is_empty()
        && s.len() <= 256
        && !s
            .chars()
            .any(|c| c.is_control() || matches!(c,'\u{202a}'..='\u{202e}'|'\u{2066}'..='\u{2069}'))
}
impl Identity {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            plain(&self.name)
                && plain(&self.email)
                && self.email.contains('@')
                && !self.name.contains(['<', '>'])
                && !self.email.contains(['<', '>', ' ']),
            "invalid Git identity"
        );
        if let Some(b) = &self.branch {
            ensure!(b.split('/').all(slug), "invalid branch")
        }
        if let Some(s) = &self.ssh_public {
            let mut it = s.split_whitespace();
            ensure!(
                !s.chars().any(char::is_control)
                    && s.len() < 8192
                    && matches!(
                        it.next(),
                        Some(
                            "ssh-ed25519"
                                | "ssh-rsa"
                                | "ecdsa-sha2-nistp256"
                                | "sk-ssh-ed25519@openssh.com"
                        )
                    )
                    && it.next().is_some_and(|b| b
                        .bytes()
                        .all(|x| x.is_ascii_alphanumeric() || b"+/=".contains(&x)))
                    && it.next().is_none(),
                "expected SSH public key without options or comment"
            );
        }
        if let Some(g) = &self.signing {
            ensure!(
                matches!(g.fingerprint.len(), 40 | 64)
                    && g.fingerprint.bytes().all(|b| b.is_ascii_hexdigit()),
                "use a full GPG fingerprint"
            );
            ensure!(
                g.public.len() < 524288
                    && g.public.starts_with("-----BEGIN PGP PUBLIC KEY BLOCK-----")
                    && g.public
                        .trim_end()
                        .ends_with("-----END PGP PUBLIC KEY BLOCK-----")
                    && !g.public.contains("PRIVATE KEY")
                    && !g.public.contains('\0'),
                "expected an armored public key"
            );
        }
        Ok(())
    }
}
impl Profile {
    pub fn validate(&self) -> Result<()> {
        ensure!(self.schema == 1, "unsupported profile schema");
        self.identity.validate()?;
        for (alias, m) in &self.machines {
            if let Some(route) = &m.route {
                route.validate()?;
                ensure!(
                    slug(&m.host),
                    "portable SSH routes require a plain SSH alias"
                );
            }
            ensure!(
                slug(alias) && valid_host(&m.host) && m.proxy != Some(0),
                "invalid machine"
            );
        }
        Ok(())
    }
    pub fn target(&self, m: &Machine) -> Result<Deployment> {
        self.validate()?;
        ensure!(
            m.state != Lifecycle::PendingRemoval,
            "removal pending; retry remove when online"
        );
        let mut identity = self.identity.clone();
        if !m.authorize {
            identity.ssh_public = None
        } else {
            ensure!(identity.ssh_public.is_some(), "missing SSH public key")
        }
        let result = Deployment {
            schema: 1,
            identity,
            proxy: m.proxy,
            proxy_kind: m.proxy_kind,
        };
        result.validate()?;
        Ok(result)
    }
}
impl Deployment {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.schema == 1 && self.proxy != Some(0),
            "invalid deployment"
        );
        self.identity.validate()
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn destination_is_one_argument() {
        for bad in ["-oProxyCommand=x", "a\nb", "a@b@c", "a@", "../x", "root@-o"] {
            assert!(!valid_host(bad))
        }
        assert!(valid_host("me@dev-01"));
    }
    #[test]
    fn no_implicit_authorization() {
        let p:Profile=serde_json::from_str(r#"{"schema":1,"identity":{"name":"A","email":"a@example.org","ssh_public":"ssh-ed25519 abc"},"machines":{"dev":{"host":"dev"}}}"#).unwrap();
        let out = serde_json::to_string(&p.target(&p.machines["dev"]).unwrap()).unwrap();
        assert!(!out.contains("abc"));
        assert!(!out.contains("machines"));
    }
    #[test]
    fn reject_controller_fields_on_target() {
        assert!(
            serde_json::from_str::<Deployment>(
                r#"{"schema":1,"identity":{"name":"A","email":"a@b"},"token":"x"}"#
            )
            .is_err()
        );
    }
    #[test]
    fn reject_multiline() {
        let mut i = Identity {
            name: "A\nB".into(),
            email: "a@b".into(),
            branch: None,
            ssh_public: None,
            signing: None,
        };
        assert!(i.validate().is_err());
        i.name = "A".into();
        i.ssh_public = Some("ssh-ed25519 ab\nssh-rsa cd".into());
        assert!(i.validate().is_err());
    }
}
