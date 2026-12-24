//! Explicit updates and advisory, rate-limited checks. No identity data is sent.
mod checks;
mod install;
mod provenance;
pub use checks::{notify, refresh_in_background};
pub use provenance::verify_archive;

use crate::ui;
use anyhow::{Context, Result, ensure};
use clap::Args;
use reqwest::{blocking::Client, header::LOCATION, redirect::Policy};
use semver::Version;
use serde::Serialize;
use serde_json::Value;
use std::{cmp::Ordering, env, time::Duration};

const RELEASES: &str = "https://github.com/hobo-rs/hobo/releases";

#[derive(Args)]
pub struct Options {
    /// Look up the latest stable release without installing it
    #[arg(long, conflicts_with_all = ["version", "allow_downgrade", "verify", "yes"])]
    check: bool,
    /// Select an exact version, including a prerelease (e.g. v1.2.3-rc.1)
    #[arg(long, value_name = "TAG", value_parser = parse_version)]
    version: Option<Version>,
    /// Permit installation of an older version
    #[arg(long)]
    allow_downgrade: bool,
    /// Verify the archive against public GitHub build provenance (no gh or login required)
    #[arg(long)]
    verify: bool,
    /// Approve installation without prompting
    #[arg(long, short)]
    yes: bool,
}

fn parse_version(s: &str) -> Result<Version> {
    let version =
        Version::parse(s.strip_prefix('v').unwrap_or(s)).context("invalid release version")?;
    ensure!(
        version.build.is_empty() && s.len() <= 128,
        "invalid release version"
    );
    Ok(version)
}

fn current() -> Version {
    Version::parse(env!("CARGO_PKG_VERSION")).expect("Cargo package version")
}

fn stable_tag(tag: &str) -> Result<Version> {
    let v = parse_version(tag)?;
    ensure!(
        v.pre.is_empty() && tag == format!("v{v}"),
        "invalid stable release"
    );
    Ok(v)
}

fn latest() -> Result<Version> {
    // Read GitHub's stable-release redirect without following it or using API credentials.
    let response = Client::builder()
        .https_only(true)
        .redirect(Policy::none())
        .timeout(Duration::from_secs(10))
        .user_agent(concat!("hobo/", env!("CARGO_PKG_VERSION")))
        .build()?
        .get(format!("{RELEASES}/latest"))
        .send()
        .context("could not check GitHub Releases")?;
    ensure!(
        response.status().is_redirection(),
        "GitHub Releases returned {}",
        response.status()
    );
    let location = response
        .headers()
        .get(LOCATION)
        .and_then(|value| value.to_str().ok())
        .context("missing release location")?;
    release_location(location)
}

fn release_location(location: &str) -> Result<Version> {
    stable_tag(
        location
            .strip_prefix(&format!("{RELEASES}/tag/"))
            .context("unexpected release location")?,
    )
}

#[derive(Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
enum Plan {
    Available,
    Current,
    Ahead,
    #[serde(rename = "verified")]
    Verify,
    #[serde(rename = "updated")]
    Install,
}

fn plan(current: &Version, target: &Version, options: &Options) -> Result<Plan> {
    Ok(match target.cmp(current) {
        Ordering::Greater if options.check => Plan::Available,
        Ordering::Equal if options.verify => Plan::Verify,
        Ordering::Equal => Plan::Current,
        Ordering::Less if !options.allow_downgrade => {
            ensure!(
                options.version.is_none(),
                "downgrade requires --allow-downgrade"
            );
            ensure!(
                !options.verify,
                "installed version is newer; use --version v{current} --verify to verify it"
            );
            Plan::Ahead
        }
        _ => Plan::Install,
    })
}

#[derive(Serialize)]
struct Report {
    // Keep current as the version that started the command for existing clients.
    current: String,
    target: String,
    installed: String,
    available: bool,
    updated: bool,
    verified: bool,
    outcome: Plan,
}

pub fn run(options: Options, out: &ui::Output) -> Result<Value> {
    let current = current();
    if !options.check {
        install::recover(&env::current_exe()?, &current)?;
    }
    let target = match &options.version {
        Some(v) => v.clone(),
        None => out.run(Some("Checking GitHub Releases"), latest)?,
    };
    let action = plan(&current, &target, &options)?;
    let updated = action == Plan::Install;
    if updated || action == Plan::Verify {
        let exe = env::current_exe()?;
        let dir = install::managed_dir(&exe, &current)?;
        if updated && !options.yes {
            ensure!(
                out.interactive(),
                "updating requires approval; pass --yes to install"
            );
            ensure!(
                out.confirm(&format!(
                    "Replace Hobo v{current} with v{target} in {}?",
                    ui::clean(&dir.display().to_string())
                ))?,
                "cancelled"
            );
        }
        let verb = if updated { "Installing" } else { "Verifying" };
        out.run(Some(&format!("{verb} Hobo v{target}")), || {
            install::apply(dir, &target, options.allow_downgrade, options.verify)
        })?;
    }
    if options.version.is_none() {
        checks::acknowledge(&target);
    }
    Ok(serde_json::to_value(Report {
        current: format!("v{current}"),
        target: format!("v{target}"),
        installed: format!("v{}", if updated { &target } else { &current }),
        available: action == Plan::Available,
        updated,
        verified: options.verify,
        outcome: action,
    })?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions_are_canonical_and_safe_in_both_installer_templates() {
        assert!(parse_version("v0.10.0").unwrap() > parse_version("0.9.9").unwrap());
        assert!(parse_version("v1.0.0-rc.1").unwrap() < parse_version("v1.0.0").unwrap());
        for s in [
            "",
            "v01.2.3",
            "1.2",
            "v1.0.0+build",
            "v1.0.0/evil",
            "v1.0.0';exit",
            "v1.2.3\n",
        ] {
            assert!(parse_version(s).is_err(), "{s:?}");
        }
        assert_eq!(
            release_location(&format!("{RELEASES}/tag/v1.2.3")).unwrap(),
            Version::new(1, 2, 3)
        );
        for s in [
            "https://example.org/releases/tag/v1.2.3",
            "https://github.com/other/hobo/releases/tag/v1.2.3",
        ] {
            assert!(release_location(s).is_err());
        }
        for suffix in ["1.2.3", "v1.2.3-rc.1", "v1.2.3?foo", "v1.2.3/.."] {
            assert!(release_location(&format!("{RELEASES}/tag/{suffix}")).is_err());
        }
    }

    #[test]
    fn verification_is_never_silently_skipped() {
        let v = current();
        let older = Version::new(0, 0, 0);
        let mut opts = Options {
            check: false,
            version: None,
            allow_downgrade: false,
            verify: true,
            yes: false,
        };
        assert_eq!(plan(&v, &v, &opts).unwrap(), Plan::Verify);
        assert!(plan(&v, &older, &opts).is_err());
        opts.verify = false;
        assert_eq!(plan(&v, &v, &opts).unwrap(), Plan::Current);
        assert_eq!(plan(&v, &older, &opts).unwrap(), Plan::Ahead);
        opts.check = true;
        assert_eq!(
            plan(&v, &Version::new(v.major + 1, 0, 0), &opts).unwrap(),
            Plan::Available
        );
        opts.check = false;
        opts.version = Some(older.clone());
        assert!(plan(&v, &older, &opts).is_err());
        opts.allow_downgrade = true;
        assert_eq!(plan(&v, &older, &opts).unwrap(), Plan::Install);
    }
}
