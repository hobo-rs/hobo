//! Boundaries for OS and network operations.
pub mod agents;
pub mod controller;
#[path = "../../target/src/gpg.rs"]
mod gpg;
pub mod local;
pub mod proxy;
pub mod routes;
pub mod signing;
pub mod target;
pub mod tunnels;
pub mod vault;

// Drain stdout while feeding stdin so neither pipe can block the other.
fn output_with_input(
    cmd: &mut std::process::Command,
    bytes: &[u8],
) -> anyhow::Result<std::process::Output> {
    use anyhow::Context;
    use std::{io::Write, process::Stdio};

    let mut child = cmd
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    let mut input = child.stdin.take().context("missing child stdin")?;
    std::thread::scope(|s| {
        let writer = s.spawn(move || input.write_all(bytes));
        let out = child.wait_with_output()?;
        writer
            .join()
            .map_err(|_| anyhow::anyhow!("stdin writer failed"))??;
        Ok(out)
    })
}
