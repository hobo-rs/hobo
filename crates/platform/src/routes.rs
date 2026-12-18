//! Only direct routes can be shared. The original SSH configuration stays local.
use crate::local;
use anyhow::{Context, Result, ensure};
use hobo_core::{Route, slug};
use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
    process::Command,
};
use zeroize::Zeroizing;

pub fn read(alias: &str) -> Result<Route> {
    effective(alias, None)
}

fn effective(alias: &str, file: Option<&Path>) -> Result<Route> {
    ensure!(slug(alias), "expected a plain SSH alias");
    let mut cmd = Command::new("ssh");
    cmd.args(["-G", "-o", "PermitLocalCommand=no"]);
    if let Some(path) = file {
        cmd.arg("-F").arg(path);
    }
    let output = cmd.arg(alias).output()?;
    ensure!(output.status.success(), "cannot inspect direct SSH route");
    let fields = String::from_utf8_lossy(&output.stdout);
    let value = |name: &str| {
        fields
            .lines()
            .filter_map(|l| l.split_once(' '))
            .find_map(|(k, v)| (k == name).then_some(v.trim()))
    };
    for key in ["proxycommand", "proxyjump", "remotecommand"] {
        ensure!(
            value(key).is_none_or(|v| v == "none"),
            "custom SSH commands and jumps must be configured separately"
        );
    }
    let result = Route {
        user: value("user").context("no SSH user")?.to_string(),
        hostname: value("hostname").context("no SSH address")?.to_string(),
        port: value("port").context("no SSH port")?.parse()?,
    };
    result.validate()?;
    Ok(result)
}

/// Keep original bytes in memory only, verify them again before committing.
pub struct Plan {
    file: PathBuf,
    original: Option<Zeroizing<Vec<u8>>>,
    alias: String,
    route: Route,
}
fn existing(path: &Path) -> Result<Option<Zeroizing<Vec<u8>>>> {
    ensure!(
        !path.is_symlink() && !path.parent().is_some_and(Path::is_symlink),
        "refusing redirected SSH configuration"
    );
    if !path.try_exists()? {
        return Ok(None);
    }
    ensure!(
        path.is_file() && path.metadata()?.len() <= 1024 * 1024,
        "unsafe SSH config"
    );
    Ok(Some(Zeroizing::new(fs::read(path)?)))
}

pub fn plan(alias: &str, route: &Route) -> Result<Option<Plan>> {
    route.validate()?;
    let file = local::home()?.join(".ssh/config");
    let original = existing(&file)?;
    let actual = read(alias)?;
    if actual == *route {
        return Ok(None);
    }
    ensure!(
        actual.hostname == alias,
        "conflicting SSH hostname; original rule preserved"
    );
    if let Some(contents) = &original {
        for line in std::str::from_utf8(contents)?.lines() {
            let mut fields = line
                .split(|c: char| c.is_whitespace() || c == '=')
                .filter(|s| !s.is_empty());
            if fields
                .next()
                .is_some_and(|s| s.eq_ignore_ascii_case("host"))
            {
                ensure!(
                    !fields.any(|s| s.eq_ignore_ascii_case(alias)),
                    "existing SSH alias preserved"
                )
            }
        }
    }
    Ok(Some(Plan {
        file,
        original,
        route: route.clone(),
        alias: alias.to_owned(),
    }))
}

impl Plan {
    pub fn apply(self) -> Result<()> {
        let root = self.file.parent().context("invalid SSH path")?;
        let mut dir = fs::DirBuilder::new();
        dir.recursive(false);
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            dir.mode(0o700);
        }
        if !root.try_exists()? {
            dir.create(root)?
        }
        ensure!(
            existing(&self.file)? == self.original,
            "SSH configuration changed after preview"
        );
        let mut candidate = tempfile::NamedTempFile::new_in(root)?;
        if let Some(bytes) = &self.original {
            candidate.write_all(bytes)?;
        }
        writeln!(
            candidate,
            "\n# Hobo direct route\nHost {}\n    HostName {}\n    User {}\n    Port {}",
            self.alias, self.route.hostname, self.route.user, self.route.port
        )?;
        candidate.as_file().sync_all()?;
        let candidate = candidate.into_temp_path();
        ensure!(
            effective(&self.alias, Some(&candidate))? == self.route,
            "existing rules override the new SSH route; original configuration preserved"
        );
        ensure!(
            existing(&self.file)? == self.original,
            "SSH configuration changed after preview"
        );
        if self.original.is_none() {
            candidate.persist_noclobber(self.file)?;
        } else {
            candidate.persist(self.file)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn reject_commands_and_newlines() {
        let bad = Route {
            hostname: "test\n  ProxyCommand whoami".into(),
            user: "test".into(),
            port: 22,
        };
        assert!(bad.validate().is_err());
        assert!(read("-F").is_err());
    }
    #[test]
    fn direct_alias_preserves_manual_entries() {
        let tmp = tempfile::tempdir().unwrap();
        let file = tmp.path().join("config");
        let original = b"# Existing configuration\nHost testbox\n  HostName server.example.org\n";
        let route = Route {
            hostname: "dev.example.org".into(),
            user: "developer".into(),
            port: 2222,
        };
        let plan = Plan {
            file: file.clone(),
            original: Some(Zeroizing::new(original.to_vec())),
            alias: "hobo-test".into(),
            route: route.clone(),
        };
        fs::write(&file, original).unwrap();
        plan.apply().unwrap();
        assert_eq!(effective("hobo-test", Some(&file)).unwrap(), route);
        assert!(fs::read(file).unwrap().starts_with(original));
    }
}
