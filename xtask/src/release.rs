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
        String::from_utf8_lossy(&out.stderr).trim_end()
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
fn create_draft(sha: &str) -> Result<Value> {
    let body = format!(
        "Commit {sha}. Native x64 and ARM64 binaries for Windows, macOS and Linux (glibc).\nDownload install.sh or install.ps1. Verify with SHA256SUMS and gh attestation verify. No Authenticode signing or macOS notarization."
    );
    let data = output(Command::new("gh").args([
        "api",
        "--method",
        "POST",
        &format!("repos/{REPO}/releases"),
        "-f",
        &format!("tag_name={TAG}"),
        "-f",
        &format!("target_commitish={sha}"),
        "-f",
        &format!("name=Hobo {TAG}"),
        "-f",
        &format!("body={body}"),
        "-F",
        "draft=true",
        "-F",
        &format!("prerelease={}", TAG.contains('-')),
        "-F",
        "generate_release_notes=true",
    ]))?;
    Ok(serde_json::from_slice(&data)?)
}

#[derive(Debug, PartialEq)]
struct Release {
    id: u64,
    draft: bool,
}

impl Release {
    fn parse(data: &Value, sha: &str) -> Result<Self> {
        let id = data["id"]
            .as_u64()
            .filter(|&id| id != 0)
            .context("invalid release ID")?;
        let draft = data["draft"].as_bool().context("missing draft status")?;
        ensure!(
            data["tag_name"] == TAG && data["prerelease"] == TAG.contains('-'),
            "release {id} metadata mismatch for {TAG}"
        );
        ensure!(
            !draft || data["target_commitish"] == sha,
            "draft {id} target mismatch"
        );
        Ok(Self { id, draft })
    }

    fn select(
        releases: &[Value],
        sha: &str,
        create: impl FnOnce() -> Result<Value>,
    ) -> Result<Self> {
        let mut matches = releases.iter().filter(|r| r["tag_name"] == TAG);
        if let Some(existing) = matches.next() {
            ensure!(
                matches.next().is_none(),
                "multiple releases for {TAG}, inspect drafts before retrying"
            );
            return Self::parse(existing, sha);
        }
        // The list may lag behind a successful POST. Never repeat the write or
        // rediscover the new draft by tag.
        let data = create().context("draft creation failed, inspect GitHub before retrying")?;
        let release = Self::parse(&data, sha)?;
        ensure!(release.draft, "expected a new draft for {TAG}");
        Ok(release)
    }

    fn read(
        &self,
        sha: &str,
        mut fetch: impl FnMut(u64) -> Result<Value>,
        ready: impl Fn(&Value) -> Result<bool>,
        mut sleep: impl FnMut(std::time::Duration),
    ) -> Result<Value> {
        let id = self.id;
        let mut delays = [1, 2, 4, 8].into_iter();
        loop {
            let error = match fetch(id) {
                Ok(data) => {
                    ensure!(Self::parse(&data, sha)? == *self, "release {id} changed");
                    if ready(&data)? {
                        return Ok(data);
                    }
                    anyhow::anyhow!("uploaded assets are not all visible")
                }
                Err(error) => error,
            };
            let Some(delay) = delays.next() else {
                return Err(error).with_context(|| format!("release {id} not ready after 5 reads"));
            };
            eprintln!("Release {id}: {error}, retrying read in {delay}s");
            sleep(std::time::Duration::from_secs(delay));
        }
    }
}

fn upload(id: u64, dist: &Path, name: &str) -> Result<()> {
    // Only the fixed inventory names are accepted, never a URL from the response.
    ensure!(
        ARCHIVES.contains(&name) || SCRIPTS.contains(&name) || name == SUMS,
        "unexpected asset name"
    );
    let url = format!("https://uploads.github.com/repos/{REPO}/releases/{id}/assets?name={name}");
    let data = output(
        Command::new("gh")
            .args([
                "api",
                "--method",
                "POST",
                &url,
                "-H",
                "Content-Type: application/octet-stream",
                "--input",
            ])
            .arg(dist.join(name)),
    )
    .with_context(|| format!("uploading {name} to draft {id}"))?;
    let asset: Value = serde_json::from_slice(&data)?;
    ensure!(
        asset["name"] == name && asset["state"] == "uploaded",
        "unexpected upload response for {name}"
    );
    Ok(())
}

fn asset_ids<'a>(
    release: &'a Value,
    expected: &BTreeMap<String, String>,
) -> Result<BTreeMap<&'a str, u64>> {
    let mut ids = BTreeMap::new();
    for asset in release["assets"].as_array().context("missing assets")? {
        let name = asset["name"].as_str().context("missing asset name")?;
        let id = asset["id"].as_u64().context("missing asset ID")?;
        ensure!(
            expected.contains_key(name) && ids.insert(name, id).is_none(),
            "unexpected or duplicate asset: {name}"
        );
        ensure!(asset["state"] == "uploaded", "asset not uploaded: {name}");
    }
    Ok(ids)
}

fn missing(
    release: &Value,
    expected: &BTreeMap<String, String>,
    download: impl Fn(u64) -> Result<Vec<u8>>,
) -> Result<Vec<String>> {
    let ids = asset_ids(release, expected)?;
    for (&name, &id) in &ids {
        ensure!(
            hash(&download(id)?) == expected[name],
            "asset conflict: {name}"
        );
    }
    Ok(expected
        .keys()
        .filter(|name| !ids.contains_key(name.as_str()))
        .cloned()
        .collect())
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
    let pages: Vec<Vec<Value>> = serde_json::from_slice(&output(Command::new("gh").args([
        "api",
        "--paginate",
        "--slurp",
        &format!("repos/{REPO}/releases?per_page=100"),
    ]))?)?;
    let releases = pages.into_iter().flatten().collect::<Vec<_>>();
    let prerelease = TAG.contains('-');
    let mut latest = promote(TAG, &releases);
    let release = Release::select(&releases, sha, || create_draft(sha))?;
    let fetch = |id| api(&format!("releases/{id}"));
    let data = release.read(sha, fetch, |_| Ok(true), std::thread::sleep)?;
    let download = |id| {
        output(Command::new("gh").args([
            "api",
            "-H",
            "Accept: application/octet-stream",
            &format!("repos/{REPO}/releases/assets/{id}"),
        ]))
    };
    let files = missing(&data, &expected, download)?;
    if release.draft {
        for name in files {
            upload(release.id, dist, &name)?;
        }
        let final_draft = release.read(
            sha,
            fetch,
            |data| Ok(asset_ids(data, &expected)?.len() == expected.len()),
            std::thread::sleep,
        )?;
        ensure!(
            missing(&final_draft, &expected, download)?.is_empty(),
            "incomplete draft"
        );
        check_ref(sha)?;
        let published = output(Command::new("gh").args([
            "api",
            &format!("repos/{REPO}/releases/{}", release.id),
            "--method",
            "PATCH",
            "-F",
            "draft=false",
            "-F",
            &format!("prerelease={prerelease}"),
            "-f",
            &format!("make_latest={latest}"),
        ]))?;
        let result = Release::parse(&serde_json::from_slice(&published)?, sha)?;
        ensure!(
            result.id == release.id && !result.draft,
            "unexpected publication response"
        );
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
    fn draft() -> Value {
        json!({"id":42, "draft":true, "tag_name":TAG, "prerelease":TAG.contains('-'),
            "target_commitish":"sha", "assets":[]})
    }

    #[test]
    fn stale_list_and_delayed_assets() {
        let release = Release::select(&[], "sha", || Ok(draft())).unwrap();
        let expected = BTreeMap::from([("one".into(), hash(b"1"))]);
        let mut complete = draft();
        complete["assets"] = json!([{"name":"one","id":7,"state":"uploaded"}]);
        let mut responses = [
            Err(anyhow::anyhow!("HTTP 404")),
            Ok(draft()),
            Ok(complete.clone()),
        ]
        .into_iter();
        let mut waits = vec![];
        let data = release
            .read(
                "sha",
                |id| {
                    assert_eq!(id, 42);
                    responses.next().unwrap()
                },
                |data| Ok(asset_ids(data, &expected)?.len() == expected.len()),
                |d| waits.push(d.as_secs()),
            )
            .unwrap();
        assert_eq!(data, complete);
        assert_eq!(waits, [1, 2]);
    }

    #[test]
    fn read_has_a_limit_and_rejects_changed_drafts_immediately() {
        let release = Release::parse(&draft(), "sha").unwrap();
        let mut attempts = 0;
        assert!(
            release
                .read(
                    "sha",
                    |_| {
                        attempts += 1;
                        bail!("unavailable")
                    },
                    |_| Ok(true),
                    |_| {}
                )
                .is_err()
        );
        assert_eq!(attempts, 5);
        for (key, value) in [
            ("id", json!(43)),
            ("draft", json!(false)),
            ("target_commitish", json!("wrong")),
            ("tag_name", json!("wrong")),
            ("prerelease", json!(!TAG.contains('-'))),
        ] {
            let mut changed = draft();
            changed[key] = value;
            assert!(
                release
                    .read(
                        "sha",
                        |_| Ok(changed.clone()),
                        |_| Ok(true),
                        |_| panic!("unexpected retry")
                    )
                    .is_err()
            );
        }
    }

    #[test]
    fn resume_only_unambiguous_releases() {
        let never_create = || panic!("unexpected create");
        let existing = draft();
        assert!(
            Release::select(std::slice::from_ref(&existing), "sha", never_create)
                .unwrap()
                .draft
        );
        assert!(Release::select(&[draft(), draft()], "sha", never_create).is_err());
        assert!(Release::select(&[draft()], "wrong", never_create).is_err());
        let mut published = draft();
        published["draft"] = json!(false);
        assert!(
            !Release::select(std::slice::from_ref(&published), "sha", never_create)
                .unwrap()
                .draft
        );
        assert!(Release::select(&[], "sha", || Ok(published)).is_err());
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
        let item = &release["assets"][0];
        let duplicate = json!({"assets":[item,item]});
        assert!(asset_ids(&duplicate, &expected).is_err());
        assert!(asset_ids(&release, &BTreeMap::new()).is_err());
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
