//! Run both installers offline and isolate Windows user PATH changes.
use crate::{TAG, package::*};
use anyhow::{Context, Result, ensure};
use std::{fs, path::Path, process::Command};

fn corrupt(path: &Path) -> Result<()> {
    #[cfg(windows)]
    {
        // Mark the binary as a symlink in the ZIP central directory.
        let mut data = fs::read(path)?;
        let n = data
            .windows(54)
            .rposition(|w| w.starts_with(b"PK\x01\x02") && &w[46..] == b"hobo.exe")
            .context("missing ZIP entry")?;
        data[n + 5] = 3;
        data[n + 38..n + 42].copy_from_slice(&(0o120777u32 << 16).to_le_bytes());
        fs::write(path, data)?;
    }
    #[cfg(unix)]
    {
        let tmp = tempfile::tempdir()?;
        fs::write(tmp.path().join("LICENSE"), "test")?;
        std::os::unix::fs::symlink("LICENSE", tmp.path().join("hobo"))?;
        ensure!(
            Command::new("tar")
                .current_dir(tmp.path())
                .env("COPYFILE_DISABLE", "1")
                .arg("-czf")
                .arg(path)
                .args(["LICENSE", "hobo"])
                .status()?
                .success(),
            "bad archive fixture"
        );
    }
    Ok(())
}

fn check_windows_path(shell: &str, file: &Path, dir: &Path, dest: &Path) -> Result<()> {
    let result = Command::new(shell)
        .env_remove("PSModulePath")
        .env("FIXTURE", dir)
        .env("INSTALLER", file)
        .env("DEST", dest)
        .args(["-NoProfile", "-NonInteractive", "-Command", r#"
            $ErrorActionPreference = 'Stop'
            $env:HOBO_TEST_USER_PATH = 'C:\UserBin'
            $env:Path = "$env:SystemRoot\System32;$env:SystemRoot"
            $start = $env:Path
            & $env:INSTALLER -Dir $env:DEST -DryRun
            & $env:INSTALLER -Dir $env:DEST -NoPath
            if ($env:Path -ne $start -or $env:HOBO_TEST_USER_PATH -ne 'C:\UserBin') { throw 'Unexpected PATH change' }
            # The runner's TEMP may use an 8.3 alias. The installer stores the full path.
            $expectedDir = [IO.Path]::GetFullPath($env:DEST)
            foreach ($scenario in 'first', 'repeat', 'stale session') {
                if ($scenario -eq 'stale session') { $env:Path = $start }
                & $env:INSTALLER -Dir $env:DEST
                if ($env:Path -ne "$start;$expectedDir") { throw "Bad session PATH on $scenario" }
                if ($env:HOBO_TEST_USER_PATH -ne "C:\UserBin;$expectedDir") { throw "Bad user PATH on $scenario" }
                hobo --version
                if ($LASTEXITCODE) { throw 'Cannot run hobo in this session' }
            }
        "#])
        .output()?;
    ensure!(
        result.status.success(),
        "{shell} PATH test failed: {}",
        String::from_utf8_lossy(&result.stderr)
    );
    Ok(())
}

fn exercise(base: &Path, dir: &Path, archive: &str, shell: &str) -> Result<()> {
    let dest = base.join("Hobo home 测试");
    let windows = cfg!(windows);
    let script = if windows { "install.ps1" } else { "install.sh" };
    let file = base.join(script);
    let mut data = fs::read_to_string(dir.join(script))?;
    let mut cmd = Command::new(shell);
    let (start, end, replacement, dry, version, down) = if windows {
        cmd.args(["-NoProfile", "-NonInteractive", "-File"])
            .arg(&file)
            .args(["-NoPath", "-Dir"])
            .arg(&dest);
        (
            "    function Get-Asset",
            "    if ($env:OS",
            "    function Get-Asset([string]$Name) { [IO.File]::Copy((Join-Path $env:FIXTURE $Name),(Join-Path $work $Name)) }\n",
            "-DryRun",
            "-Version",
            "-AllowDowngrade",
        )
    } else {
        cmd.arg(&file).args(["--no-path", "--dir"]).arg(&dest);
        (
            "    download()",
            "    download SHA256SUMS",
            "    download() { cp \"$FIXTURE/$1\" \"$work/$1\"; }\n",
            "--dry-run",
            "--version",
            "--allow-downgrade",
        )
    };
    let offset = data.find(start).context("missing download function")?;
    let stop = offset + data[offset..].find(end).context("missing download call")?;
    data.replace_range(offset..stop, replacement);
    if windows {
        // Redirect the persistent PATH store to a separate, process-only variable.
        data = data
            .replace("('Path',", "('HOBO_TEST_USER_PATH',")
            .replace(",'User')", ",'Process')");
        ensure!(
            !data.contains("'User'"),
            "unexpected user environment access"
        );
    }
    fs::write(&file, data)?;
    let run = |args: &[&str], ok: bool| -> Result<String> {
        let mut runner = Command::new(shell);
        // PowerShell 5 must discover its own inbox modules when started from pwsh.
        if windows {
            runner.env_remove("PSModulePath");
        }
        let result = runner
            .args(cmd.get_args())
            .args(args)
            .env("FIXTURE", dir)
            .output()?;
        ensure!(
            result.status.success() == ok,
            "::error::{shell} {args:?} unexpected exit {} {}",
            result.status,
            String::from_utf8_lossy(&result.stderr).replace(['\r', '\n'], " ")
        );
        Ok(String::from_utf8_lossy(&result.stderr).into_owned())
    };
    run(&[dry], true)?;
    ensure!(!dest.exists(), "dry run changed the destination");
    if windows {
        // Exercise path normalization even on hosts without short file names.
        check_windows_path(shell, &file, dir, &base.join(".").join("PATH 测试"))?;
    }
    run(&[version, "v00.1.0"], false)?;
    run(&[version, "v99.3.7"], false)?;
    run(&[version, TAG], true)?;
    let binary = dest.join(if windows { "hobo.exe" } else { "hobo" });
    let original = fs::read(&binary)?;
    let stamp = binary.metadata()?.modified()?;
    run(&[], true)?;
    ensure!(
        binary.metadata()?.modified()? == stamp,
        "reinstalled unchanged version"
    );
    {
        let mut options = fs::OpenOptions::new();
        options.write(true);
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            options.share_mode(0);
        }
        let lock = options.open(dest.join(".hobo-update.lock"))?;
        #[cfg(unix)]
        lock.try_lock()?;
        let error = run(&[], false)?;
        ensure!(
            error.to_lowercase().contains("another update"),
            "lock not honored: {error}"
        );
        drop(lock);
    }
    if windows {
        let marker = dest.join(format!(".hobo-{}.previous.sha256", "a".repeat(32)));
        let image = marker.with_extension("");
        fs::write(&image, b"retired")?;
        fs::write(&marker, hash(b"unknown"))?;
        run(&[], true)?;
        ensure!(image.exists(), "removed an unrecognized image");
        fs::write(&marker, hash(b"retired"))?;
        run(&[], true)?;
        ensure!(
            !image.exists() && !marker.exists(),
            "old image not cleaned up"
        );
    }
    // Force a failure after both files have been replaced, then verify that
    // the executable and receipt were restored together.
    let receipt = dest.join(".hobo-install");
    let previous = b"previous installation";
    let installed = format!("v99999.7.1 {}\n", hash(previous));
    fs::write(&binary, previous)?;
    fs::write(&receipt, &installed)?;
    let (from, check, fail) = if windows {
        (
            "-FromVersion",
            "        Test-Version $binary",
            "        throw 'post-install failure'",
        )
    } else {
        (
            "--from-version",
            "    check_version \"$binary\"",
            "    die 'post-install failure'",
        )
    };
    run(&[], false)?;
    run(&[down, from, "v0.0.1"], false)?;
    let script = fs::read_to_string(&file)?;
    ensure!(
        script.matches(check).count() == 1,
        "missing post-install check"
    );
    fs::write(&file, script.replace(check, fail))?;
    let error = run(&[down, from, "v99999.7.1"], false)?;
    ensure!(
        error.contains("post-install failure"),
        "wrong failure stage: {error}"
    );
    ensure!(
        fs::read(&binary)? == previous && fs::read_to_string(&receipt)? == installed,
        "failed update did not roll back"
    );
    let timeout = if windows {
        r#"        Invoke-Bounded (Join-Path $PSHOME 'powershell.exe') '-NoProfile -Command "Start-Sleep 60"' 1"#
            .replace("powershell.exe", if shell=="pwsh" {"pwsh.exe"} else {"powershell.exe"})
    } else {
        "    bounded 1 sleep 60 || die 'Verification timed out'".to_string()
    };
    fs::write(&file, script.replace(check, &timeout))?;
    let error = run(&[down, from, "v99999.7.1"], false)?;
    ensure!(
        error.contains("Verification timed out")
            && fs::read(&binary)? == previous
            && fs::read_to_string(&receipt)? == installed,
        "timeout did not roll back: {error}"
    );
    fs::write(&file, &script)?;

    // Recreate an interruption between binary and receipt replacement.
    let txn = dest.join(".hobo-transaction");
    fs::create_dir(&txn)?;
    fs::write(txn.join("receipt"), &installed)?;
    fs::write(txn.join("next"), format!("{TAG} {}\n", hash(&original)))?;
    fs::write(&binary, &original)?;
    fs::write(txn.join("previous"), "unknown")?;
    let recover = if windows {
        "-RecoverOnly"
    } else {
        "--recover-only"
    };
    run(&[recover], false)?;
    ensure!(
        fs::read(&binary)? == original && txn.exists(),
        "unsafe recovery"
    );
    fs::write(txn.join("previous"), previous)?;
    run(&[recover], true)?;
    ensure!(
        !txn.exists()
            && fs::read(&binary)? == previous
            && fs::read_to_string(&receipt)? == installed,
        "interrupted update not restored"
    );
    run(&[down, from, "v99999.7.1"], true)?;
    ensure!(fs::read(&binary)? == original, "update failed");

    let sums = dir.join(SUMS);
    let good = fs::read_to_string(&sums)?;
    for invalid in [
        String::new(),
        good.repeat(2),
        "not-a-digest  bogus\n".into(),
        good.replace(archive, "unexpected"),
        format!("{}  {archive}\n", "0".repeat(64)),
    ] {
        fs::write(&sums, invalid)?;
        run(&[], false)?;
        ensure!(
            fs::read(&binary)? == original,
            "bad checksum replaced binary"
        );
    }
    let path = dir.join(archive);
    let pristine = fs::read(&path)?;
    corrupt(&path)?;
    fs::write(&sums, format!("{}  {archive}\n", hash(&fs::read(&path)?)))?;
    run(&[], false)?;
    ensure!(fs::read(&binary)? == original, "unsafe archive installed");
    fs::remove_file(&path)?;
    run(&[], false)?;
    ensure!(
        fs::read(&binary)? == original,
        "failed download damaged installation"
    );
    fs::write(path, pristine)?;
    fs::write(sums, good)?;
    fs::write(&binary, "unmanaged")?;
    run(&[], false)?;
    ensure!(
        fs::read(binary)? == b"unmanaged",
        "unmanaged binary overwritten"
    );
    println!("Passed installer regression: {archive} {shell}");
    Ok(())
}

pub fn test(candidate: Option<&Path>, binary: Option<&Path>) -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let dir = tmp.path().join("release");
    fs::create_dir(&dir)?;
    let cpu = if cfg!(target_arch = "aarch64") {
        "arm64"
    } else {
        "x64"
    };
    let ext = if cfg!(windows) { "zip" } else { "tar.gz" };
    let name = format!("hobo-{}-{cpu}.{ext}", std::env::consts::OS);
    let mut shells = vec!["sh"];
    if cfg!(windows) {
        shells = vec!["pwsh", "powershell"];
    }
    if candidate.is_none() && binary.is_none() {
        let dist = Path::new("dist");
        inventory(dist, true)?;
        for file in assets(dist)?.keys() {
            fs::copy(dist.join(file), dir.join(file))?;
        }
    } else {
        if let Some(archive) = candidate {
            ensure!(
                archive.file_name() == Some(name.as_ref()),
                "native archive mismatch"
            );
            fs::copy(archive, dir.join(&name))?;
        } else {
            pack(&dir, &name, binary.unwrap())?;
        }
        scripts(&dir)?;
        fs::write(dir.join(SUMS), manifest(&assets(&dir)?))?;
    }
    let before = assets(&dir)?;
    for shell in shells {
        let base = tmp.path().join(shell);
        fs::create_dir(&base)?;
        exercise(&base, &dir, &name, shell)?;
    }
    ensure!(assets(&dir)? == before, "test modified release");
    Ok(())
}
