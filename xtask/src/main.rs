//! Build both static Linux adapters before compiling the native controller.
use anyhow::{Context, Result, bail, ensure};
use std::{env, path::Path, process::Command};

mod installer;
mod package;
mod release;

const TAG: &str = concat!("v", env!("CARGO_PKG_VERSION"));

fn build(args: &[String]) -> Result<()> {
    let cargo = env::var_os("CARGO").context("run via cargo xtask")?;
    let out = env::current_dir()?.join("target");
    let status = Command::new(&cargo)
        .args([
            "build",
            "--locked",
            "--release",
            "-p",
            "hobo-target",
            "--target",
            "x86_64-unknown-linux-musl",
            "--target",
            "aarch64-unknown-linux-musl",
            "--target-dir",
        ])
        .arg(&out)
        .status()?;
    ensure!(
        status.success(),
        "install both Linux musl targets with rustup before building"
    );
    let status = Command::new(&cargo)
        .args(["build", "--locked", "--bin", "hobo"])
        .args(args)
        .env("HOBO_HELPERS", out)
        .status()?;
    ensure!(status.success(), "controller build failed");
    Ok(())
}
fn main() -> Result<()> {
    use package::*;
    let args: Vec<_> = env::args().skip(1).collect();
    let rest = args.get(1..).unwrap_or_default();
    let dist = Path::new("dist");
    match (args.first().map(String::as_str), rest) {
        (Some("build"), flags) => build(flags),
        (Some("candidate"), [binary, archive]) => {
            pack(dist, archive, Path::new(binary))?;
            installer::test(Some(&dist.join(archive)), None)
        }
        (Some("install-test"), [binary]) => installer::test(None, Some(Path::new(binary))),
        (Some("smoke"), []) => installer::test(None, None),
        (Some("assemble"), []) => {
            scripts(dist)?;
            inventory(dist, false)
        }
        (Some("verify"), []) => inventory(dist, true),
        (Some("gate" | "publish"), []) => release::run(&args[0]),
        _ => bail!(
            "cargo xtask build [--release] | candidate BIN ARCHIVE | install-test BIN | assemble | verify | smoke | gate | publish"
        ),
    }
}
