//! Signature gate and resumable draft publication, executed only on release tags.
use crate::{TAG, package::*};
use anyhow::{Context, Result, bail, ensure};
use serde_json::Value;
use std::{collections::BTreeMap, env, fs, path::Path, process::Command};

const REPO: &str = "hobo-rs/hobo";
pub fn version(tag: &str) -> Option<semver::Version> {
    let v = semver::Version::parse(tag.strip_prefix('v')?).ok()?;
    v.build.is_empty().then_some(v)
}
fn promote(tag: &str, releases: &[Value]) -> bool {
    let Some(current) = version(tag).filter(|v| v.pre.is_empty()) else {
        return false;
    };
    releases
        .iter()
        .filter(|r| r["draft"] == false && r["prerelease"] == false)
        .filter_map(|r| version(r["tag_name"].as_str()?))
        .filter(|v| v.pre.is_empty())
        .all(|v| v < current)
}
fn output(cmd: &mut Command) -> Result<Vec<u8>> {
    let out = cmd.output()?;
    ensure!(
        out.status.success(),
        "{} failed: {}",
        cmd.get_program().to_string_lossy(),
        String::from_utf8_lossy(&out.stderr)
    );
    Ok(out.stdout)
}
fn git(args: &[&str]) -> Result<String> {
    Ok(String::from_utf8(output(Command::new("git").args(args))?)?
        .trim()
        .to_owned())
}
fn signature(log: &str, fp: &str) -> Result<()> {
    let mut valid = vec![];
    for line in log.lines() {
        let mut fields = line.split_whitespace();
        if fields.next() != Some("[GNUPG:]") {
            continue;
        }
        match fields.next() {
            Some("VALIDSIG") => valid.push(fields.next().context("missing fingerprint")?),
            Some("BADSIG" | "EXPSIG" | "EXPKEYSIG" | "REVKEYSIG" | "ERRSIG") => {
                bail!("invalid or expired release signature")
            }
            _ => {}
        }
    }
    ensure!(valid == [fp], "untrusted release signer");
    Ok(())
}
fn gate(sha: &str) -> Result<()> {
    let name = format!("refs/tags/{TAG}");
    ensure!(
        git(&["cat-file", "-t", &name])? == "tag",
        "missing annotated tag"
    );
    ensure!(
        git(&["rev-parse", &format!("{name}^{{commit}}")])? == sha
            && git(&["rev-parse", "HEAD"])? == sha,
        "wrong commit"
    );
    let body = git(&["cat-file", "tag", &name])?;
    let head = body.split_once("\n\n").context("invalid tag")?.0;
    for header in [
        format!("object {sha}"),
        format!("tag {TAG}"),
        "type commit".into(),
    ] {
        ensure!(
            head.lines().any(|s| s == header),
            "invalid signed tag header"
        );
    }
    git(&["merge-base", "--is-ancestor", sha, "origin/main"])?;
    let fp = env::var("RELEASE_FINGERPRINT")?.trim().to_ascii_uppercase();
    ensure!(
        matches!(fp.len(), 40 | 64) && fp.bytes().all(|b| b.is_ascii_hexdigit()),
        "invalid fingerprint"
    );
    let key = env::var("RELEASE_PUBLIC_KEY")?;
    ensure!(
        key.trim()
            .starts_with("-----BEGIN PGP PUBLIC KEY BLOCK-----")
            && !key.contains("PRIVATE KEY"),
        "expected public key"
    );
    let home = tempfile::tempdir()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(home.path(), fs::Permissions::from_mode(0o700))?;
    }
    let path = home.path().join("public.asc");
    fs::write(&path, key)?;
    output(
        Command::new("gpg")
            .env("GNUPGHOME", home.path())
            .args(["--batch", "--no-autostart", "--import"])
            .arg(path),
    )?;
    for (cmd, id) in [("verify-commit", sha), ("verify-tag", name.as_str())] {
        let out = Command::new("git")
            .args([cmd, "--raw", id])
            .env("GNUPGHOME", home.path())
            .output()?;
        ensure!(out.status.success(), "failed {cmd}");
        signature(&String::from_utf8(out.stderr)?, &fp)?;
    }
    Ok(())
}
fn api(endpoint: &str) -> Result<Value> {
    Ok(serde_json::from_slice(&output(
        Command::new("gh").args(["api", &format!("repos/{REPO}/{endpoint}")]),
    )?)?)
}
fn check_ref(sha: &str) -> Result<()> {
    let tag = api(&format!("git/ref/tags/{TAG}"))?;
    ensure!(tag["object"]["type"] == "tag", "missing signed tag");
    let id = tag["object"]["sha"].as_str().context("missing tag id")?;
    let obj = api(&format!("git/tags/{id}"))?;
    ensure!(
        obj["object"]["type"] == "commit" && obj["object"]["sha"] == sha,
        "tag changed"
    );
    Ok(())
}
fn missing(
    release: &Value,
    expected: &BTreeMap<String, String>,
    download: impl Fn(u64) -> Result<Vec<u8>>,
) -> Result<Vec<String>> {
    let mut remaining = expected.clone();
    for asset in release["assets"].as_array().context("missing assets")? {
        let name = asset["name"].as_str().context("missing asset name")?;
        let checksum = remaining
            .remove(name)
            .context("unexpected or duplicate asset")?;
        ensure!(
            asset["state"] == "uploaded"
                && hash(&download(
                    asset["id"].as_u64().context("missing asset ID")?
                )?) == checksum,
            "asset conflict: {name}"
        );
    }
    Ok(remaining.into_keys().collect())
}
fn verify_download(path: &str, expected: &str) -> Result<()> {
    let data = output(Command::new("curl").args([
        "-q",
        "--proto",
        "=https",
        "--proto-redir",
        "=https",
        "-fsSL",
        "--retry",
        "3",
        "--retry-all-errors",
        "--max-time",
        "60",
        &format!("https://github.com/{REPO}/releases/{path}"),
    ]))?;
    ensure!(hash(&data) == expected, "published asset mismatch: {path}");
    Ok(())
}

fn publish(sha: &str) -> Result<()> {
    let dist = Path::new("dist");
    inventory(dist, true)?;
    let expected = assets(dist)?;
    check_ref(sha)?;
    let list = || -> Result<Vec<Value>> {
        let pages: Vec<Vec<Value>> = serde_json::from_slice(&output(Command::new("gh").args([
            "api",
            "--paginate",
            "--slurp",
            &format!("repos/{REPO}/releases?per_page=100"),
        ]))?)?;
        Ok(pages.into_iter().flatten().collect())
    };
    let mut releases = list()?;
    let prerelease = TAG.contains('-');
    let mut latest = promote(TAG, &releases);
    if !releases.iter().any(|r| r["tag_name"] == TAG) {
        let mut cmd = Command::new("gh");
        cmd.args(["release","create",TAG,"--repo",REPO,"--draft","--target",sha,"--verify-tag","--generate-notes",
            "--notes",&format!("Commit {sha}. Native x64 and ARM64 binaries for Windows, macOS and Linux (glibc).\nDownload install.sh or install.ps1. Verify with SHA256SUMS and gh attestation verify. No Authenticode signing or macOS notarization."),
            "--title",&format!("Hobo {TAG}")]);
        if prerelease {
            cmd.arg("--prerelease");
        }
        output(&mut cmd)?;
        releases = list()?;
    }
    let matches: Vec<_> = releases.iter().filter(|r| r["tag_name"] == TAG).collect();
    ensure!(matches.len() == 1, "missing or ambiguous release");
    let endpoint = format!(
        "releases/{}",
        matches[0]["id"].as_u64().context("invalid release ID")?
    );
    let release = api(&endpoint)?;
    ensure!(
        release["tag_name"] == TAG && release["prerelease"] == prerelease,
        "unexpected metadata"
    );
    let download = |id| {
        output(Command::new("gh").args([
            "api",
            "-H",
            "Accept: application/octet-stream",
            &format!("repos/{REPO}/releases/assets/{id}"),
        ]))
    };
    let files = missing(&release, &expected, download)?;
    if release["draft"] == true {
        ensure!(release["target_commitish"] == sha, "draft target mismatch");
        if !files.is_empty() {
            output(
                Command::new("gh")
                    .args(["release", "upload", TAG, "--repo", REPO])
                    .args(files.iter().map(|n| dist.join(n))),
            )?;
        }
        let final_draft = api(&endpoint)?;
        ensure!(
            final_draft["draft"] == true
                && final_draft["target_commitish"] == sha
                && final_draft["tag_name"] == TAG
                && missing(&final_draft, &expected, download)?.is_empty(),
            "incomplete or changed draft"
        );
        check_ref(sha)?;
        output(Command::new("gh").args([
            "api",
            &format!("repos/{REPO}/{endpoint}"),
            "--method",
            "PATCH",
            "-F",
            "draft=false",
            "-F",
            &format!("prerelease={prerelease}"),
            "-f",
            &format!("make_latest={latest}"),
        ]))?;
    } else {
        ensure!(files.is_empty(), "incomplete published release");
        latest = !prerelease && api("releases/latest")?["tag_name"] == TAG;
    }
    for (name, digest) in expected {
        verify_download(&format!("download/{TAG}/{name}"), &digest)?;
        if latest && (SCRIPTS.contains(&name.as_str()) || name == SUMS) {
            verify_download(&format!("latest/download/{name}"), &digest)?;
        }
    }
    Ok(())
}
pub fn run(task: &str) -> Result<()> {
    ensure!(
        env::var("GITHUB_REPOSITORY")? == REPO && env::var("GITHUB_REF_TYPE")? == "tag",
        "only original repository tags"
    );
    let sha = env::var("GITHUB_SHA")?;
    ensure!(
        env::var("GITHUB_REF_NAME")? == TAG
            && version(TAG).is_some()
            && sha.len() == 40
            && sha
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()),
        "invalid version or commit"
    );
    match task {
        "gate" => gate(&sha),
        "publish" => publish(&sha),
        _ => bail!("unknown operation"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    #[test]
    fn versions() {
        for tag in ["v0.1.0", "v1.2.3-rc.1", "v9.10.1-alpha.0"] {
            assert!(version(tag).is_some());
        }
        for tag in [
            "v1.2.3+meta",
            "v01.0.0",
            "v0.1.0-01",
            "v0.0.1/x",
            "v1",
            "1.2.3",
            "v1.0.0-",
        ] {
            assert!(version(tag).is_none());
        }
        let releases = [json!({"tag_name":"v1.9.3","draft":false,"prerelease":false})];
        assert!(promote("v1.10.0", &releases));
        assert!(!promote("v2.0.0-rc.2", &releases));
        assert!(!promote("v1.8.0", &releases));
    }
    #[test]
    fn never_overwrite() {
        let release = json!({"assets":[{"id":1,"name":"one","state":"uploaded"}]});
        let expected = BTreeMap::from([("one".into(), hash(b"old")), ("two".into(), hash(b"2"))]);
        assert_eq!(
            missing(&release, &expected, |_| Ok(b"old".to_vec())).unwrap(),
            ["two"]
        );
        assert!(missing(&release, &expected, |_| Ok(b"new".to_vec())).is_err());
    }
    #[test]
    fn reject_untrusted_signer() {
        let valid = "[GNUPG:] VALIDSIG FINGERPRINT 123";
        signature(valid, "FINGERPRINT").unwrap();
        assert!(signature(valid, "DIFFERENT").is_err());
        assert!(
            signature(
                &format!("{valid}\n[GNUPG:] EXPKEYSIG FINGERPRINT"),
                "FINGERPRINT"
            )
            .is_err()
        );
    }
}
