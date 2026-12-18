use crate::TAG;
use anyhow::{Context, Result, ensure};
use sha2::{Digest, Sha256};
use std::{collections::BTreeMap, fs, path::Path, process::Command};

pub const ARCHIVES: [&str; 6] = [
    "hobo-linux-x64.tar.gz",
    "hobo-linux-arm64.tar.gz",
    "hobo-macos-x64.tar.gz",
    "hobo-macos-arm64.tar.gz",
    "hobo-windows-x64.zip",
    "hobo-windows-arm64.zip",
];
pub const SCRIPTS: [&str; 2] = ["install.sh", "install.ps1"];
pub const SUMS: &str = "SHA256SUMS";
pub fn hash(data: &[u8]) -> String {
    format!("{:x}", Sha256::digest(data))
}

pub fn scripts(dest: &Path) -> Result<()> {
    ensure!(crate::release::version(TAG).is_some(), "invalid version");
    fs::create_dir_all(dest)?;
    for name in SCRIPTS {
        let source = fs::read_to_string(name)?;
        ensure!(
            source.matches("@HOBO_TAG@").count() == 1,
            "missing release marker"
        );
        let path = dest.join(name);
        ensure!(
            !path.try_exists()? && !path.is_symlink(),
            "existing installer"
        );
        fs::write(path, source.replace("@HOBO_TAG@", TAG))?;
    }
    Ok(())
}
pub fn pack(dest: &Path, archive: &str, binary: &Path) -> Result<()> {
    ensure!(ARCHIVES.contains(&archive), "unexpected target");
    let zip = archive.ends_with(".zip");
    let name = if zip { "hobo.exe" } else { "hobo" };
    ensure!(
        binary.file_name() == Some(name.as_ref()) && binary.is_file() && !binary.is_symlink(),
        "invalid input"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        ensure!(
            binary.metadata()?.permissions().mode() & 0o111 != 0,
            "missing executable bit"
        );
    }
    let stage = tempfile::tempdir()?;
    fs::copy(binary, stage.path().join(name))?;
    fs::copy("LICENSE", stage.path().join("LICENSE"))?;
    fs::create_dir_all(dest)?;
    let path = dest.canonicalize()?.join(archive);
    ensure!(
        !path.try_exists()? && !path.is_symlink(),
        "existing archive"
    );
    // Windows ships bsdtar. Use the native tool rather than the Git Bash shim.
    let mut cmd = if cfg!(windows) {
        Command::new(
            Path::new(&std::env::var_os("SystemRoot").context("missing SystemRoot")?)
                .join("System32/tar.exe"),
        )
    } else {
        Command::new("tar")
    };
    let ok = cmd
        .current_dir(stage.path())
        .env("COPYFILE_DISABLE", "1")
        .arg(if zip { "-acf" } else { "-czf" })
        .arg(path)
        .args([name, "LICENSE"])
        .status()?;
    ensure!(ok.success(), "archive creation failed");
    Ok(())
}
pub fn assets(dir: &Path) -> Result<BTreeMap<String, String>> {
    let mut result = BTreeMap::new();
    for file in fs::read_dir(dir)? {
        let entry = file?;
        ensure!(entry.file_type()?.is_file(), "unexpected release entry");
        let name = entry
            .file_name()
            .into_string()
            .ok()
            .context("invalid asset name")?;
        result.insert(name, hash(&fs::read(entry.path())?));
    }
    Ok(result)
}
pub fn manifest(entries: &BTreeMap<String, String>) -> String {
    entries
        .iter()
        .map(|(name, hash)| format!("{hash}  {name}\n"))
        .collect()
}
pub fn inventory(dir: &Path, verify: bool) -> Result<()> {
    let mut data = assets(dir)?;
    let sum = data.remove(SUMS);
    ensure!(
        sum.is_some() == verify
            && data.len() == 8
            && ARCHIVES
                .into_iter()
                .chain(SCRIPTS)
                .all(|n| data.contains_key(n)),
        "unexpected release inventory"
    );
    let expected = manifest(&data);
    if verify {
        ensure!(
            fs::read(dir.join(SUMS))? == expected.as_bytes(),
            "checksum mismatch"
        );
    } else {
        fs::write(dir.join(SUMS), expected)?;
    }
    Ok(())
}

#[test]
fn strict_inventory() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    for name in SCRIPTS {
        fs::write(dir.join(name), name).unwrap();
    }
    assert!(inventory(dir, false).is_err());
    for name in ARCHIVES {
        fs::write(dir.join(name), name).unwrap();
    }
    inventory(dir, false).unwrap();
    inventory(dir, true).unwrap();
    fs::write(dir.join(ARCHIVES[0]), b"modified").unwrap();
    assert!(inventory(dir, true).is_err());
}
