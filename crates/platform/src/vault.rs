//! Encrypted controller transport. Only ciphertext crosses the repository boundary.
use crate::local;
use age::{Decryptor, Encryptor, secrecy::SecretString};
use anyhow::{Context, Result, bail, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use hobo_core::{Profile, slug};
use reqwest::{StatusCode, blocking::Client, redirect::Policy};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::{Read, Write},
    path::{Path, PathBuf},
    time::Duration,
};
use zeroize::Zeroizing;

const LIMIT: usize = 900_000;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Snapshot {
    pub profile: Profile,
    // User-supplied, explicitly selected backups only. Not part of Deployment.
    #[serde(default)]
    pub ssh_backup: Option<String>,
    #[serde(default)]
    pub gpg_backup: Option<String>,
}
impl Drop for Snapshot {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.ssh_backup.zeroize();
        self.gpg_backup.zeroize();
    }
}
impl Snapshot {
    pub fn new(profile: Profile) -> Self {
        Self {
            profile,
            ssh_backup: None,
            gpg_backup: None,
        }
    }
    pub fn seal(&self, pass: &str) -> Result<Vec<u8>> {
        self.profile.validate()?;
        ensure!(!pass.is_empty(), "empty passphrase");
        let plain = Zeroizing::new(serde_json::to_vec(self)?);
        let mut recipient = age::scrypt::Recipient::new(SecretString::from(pass.to_owned()));
        recipient.set_work_factor(if cfg!(test) { 12 } else { 17 });
        let encryptor = Encryptor::with_recipients(std::iter::once(&recipient as _))?;
        let mut bytes = Vec::new();
        let mut writer = encryptor.wrap_output(&mut bytes)?;
        writer.write_all(&plain)?;
        writer.finish()?;
        ensure!(bytes.len() <= LIMIT, "vault exceeds size limit");
        Ok(bytes)
    }
    pub fn open(cipher: &[u8], pass: &str) -> Result<Self> {
        ensure!(
            !cipher.is_empty() && cipher.len() <= LIMIT,
            "invalid vault size"
        );
        let mut identity = age::scrypt::Identity::new(SecretString::from(pass.to_owned()));
        identity.set_max_work_factor(18);
        let mut plaintext = Zeroizing::new(Vec::new());
        let error = "cannot unlock vault; check password and archive integrity";
        let mut reader = Decryptor::new(cipher)
            .context(error)?
            .decrypt(std::iter::once(&identity as _))
            .context(error)?;
        reader.read_to_end(&mut plaintext).context(error)?;
        let snapshot: Self =
            serde_json::from_slice(&plaintext).context("invalid vault contents")?;
        snapshot.profile.validate()?;
        Ok(snapshot)
    }
    pub fn attach(&mut self, path: &Path, gpg: bool) -> Result<()> {
        ensure!(
            path.is_file() && path.metadata()?.len() <= LIMIT as u64,
            "invalid backup file"
        );
        let data = Zeroizing::new(fs::read(path)?);
        if gpg {
            ensure!(
                data.starts_with(b"-----BEGIN PGP PRIVATE KEY BLOCK-----"),
                "use an armored GPG backup"
            );
            self.gpg_backup = Some(STANDARD.encode(&*data));
        } else {
            ensure!(
                data.starts_with(b"-----BEGIN OPENSSH PRIVATE KEY-----"),
                "expected OpenSSH key file"
            );
            self.ssh_backup = Some(STANDARD.encode(&*data));
        }
        Ok(())
    }
    pub fn recover(&self, dir: &Path) -> Result<()> {
        ensure!(
            self.ssh_backup.is_some() || self.gpg_backup.is_some(),
            "no backups in this vault"
        );
        let mut builder = fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder
            .recursive(false)
            .create(dir)
            .context("use a new directory under your private home")?;
        for (name, data) in [
            ("id_openssh", &self.ssh_backup),
            ("gpg-backup.asc", &self.gpg_backup),
        ] {
            if let Some(data) = data {
                let bytes = Zeroizing::new(STANDARD.decode(data)?);
                local::write(&dir.join(name), &bytes)?;
            }
        }
        Ok(())
    }
}

pub fn hash(data: &[u8]) -> String {
    format!("{:x}", Sha256::digest(data))
}
pub fn fingerprint(p: &Profile) -> Result<String> {
    Ok(hash(&serde_json::to_vec(p)?))
}

pub enum Store {
    File(PathBuf),
    GitHub {
        url: String,
        client: Client,
        token: Zeroizing<String>,
    },
}
impl Store {
    pub fn new(source: &str, token: Zeroizing<String>) -> Result<Self> {
        if let Some(path) = source.strip_prefix("file:") {
            let path = PathBuf::from(path);
            ensure!(
                path.is_absolute() && path.extension().is_some_and(|x| x == "age"),
                "use file:<absolute path>.age"
            );
            return Ok(Self::File(path));
        }
        let (owner, repo) = source
            .strip_prefix("gh:")
            .and_then(|s| s.split_once('/'))
            .context("expected gh:owner/repository")?;
        ensure!(
            slug(owner) && slug(repo) && !token.is_empty(),
            "invalid repository or missing token"
        );
        let client = Client::builder()
            .redirect(Policy::none())
            .timeout(Duration::from_secs(30))
            .user_agent(concat!("hobo/", env!("CARGO_PKG_VERSION")))
            .build()?;
        let base = format!("https://api.github.com/repos/{owner}/{repo}");
        let info: Value = client
            .get(&base)
            .bearer_auth(&*token)
            .send()?
            .error_for_status()?
            .json()?;
        ensure!(info["private"] == true, "use a private GitHub repository");
        Ok(Self::GitHub {
            url: format!("{base}/contents/identity.age"),
            client,
            token,
        })
    }
    pub fn read(&self) -> Result<Option<(String, Vec<u8>)>> {
        match self {
            Self::File(path) => {
                if !path.try_exists()? {
                    return Ok(None);
                }
                ensure!(path.metadata()?.len() <= LIMIT as u64, "oversized vault");
                let bytes = fs::read(path)?;
                Ok(Some((hash(&bytes), bytes)))
            }
            Self::GitHub { url, client, token } => {
                let response = client.get(url).bearer_auth(&**token).send()?;
                if response.status() == StatusCode::NOT_FOUND {
                    return Ok(None);
                }
                let file: Value = response.error_for_status()?.json()?;
                ensure!(
                    file["type"] == "file"
                        && file["encoding"] == "base64"
                        && file["path"] == "identity.age"
                        && file["size"]
                            .as_u64()
                            .is_some_and(|size| size <= LIMIT as u64),
                    "expected regular identity.age file"
                );
                let sha = file["sha"]
                    .as_str()
                    .context("missing blob SHA")?
                    .to_string();
                let data = STANDARD.decode(
                    file["content"]
                        .as_str()
                        .context("missing content")?
                        .replace('\n', ""),
                )?;
                Ok(Some((sha, data)))
            }
        }
    }
    pub fn put(&self, expected: Option<&str>, bytes: &[u8]) -> Result<String> {
        match self {
            Self::File(path) => {
                let lock = path.with_extension("age.lock");
                let mut handle = fs::File::options()
                    .read(true)
                    .write(true)
                    .create(true)
                    .truncate(false)
                    .open(lock)?;
                handle.try_lock().context("vault busy")?;
                ensure!(
                    self.read()?.as_ref().map(|v| v.0.as_str()) == expected,
                    "vault changed; pull first"
                );
                handle.flush()?;
                local::write(path, bytes)?;
                Ok(hash(bytes))
            }
            Self::GitHub { url, client, token } => {
                let mut body = json!({"message":"sync encrypted Hobo identity","content":STANDARD.encode(bytes)});
                if let Some(sha) = expected {
                    body["sha"] = json!(sha)
                }
                let response = client.put(url).bearer_auth(&**token).json(&body).send()?;
                if response.status() == StatusCode::CONFLICT {
                    bail!("concurrent change; pull first")
                }
                let result: Value = response.error_for_status()?.json()?;
                Ok(result["content"]["sha"]
                    .as_str()
                    .context("missing new SHA")?
                    .into())
            }
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn authenticated_roundtrip() {
        let p =
            serde_json::from_str(r#"{"schema":1,"identity":{"name":"A","email":"a@example.org"}}"#)
                .unwrap();
        let mut snapshot = Snapshot::new(p);
        snapshot.ssh_backup = Some(STANDARD.encode("SYNTHETIC"));
        let mut buf = snapshot.seal("testing").unwrap();
        assert!(!String::from_utf8_lossy(&buf).contains("example.org"));
        assert!(Snapshot::open(&buf, "wrong").is_err());
        let unpacked = Snapshot::open(&buf, "testing").unwrap();
        assert_eq!(unpacked.profile, snapshot.profile);
        let tmp = tempfile::tempdir().unwrap();
        let out = tmp.path().join("restored");
        unpacked.recover(&out).unwrap();
        assert!(unpacked.recover(&out).is_err());
        assert_eq!(fs::read(out.join("id_openssh")).unwrap(), b"SYNTHETIC");
        buf.pop();
        assert!(Snapshot::open(&buf, "testing").is_err());
    }
    #[test]
    fn stale_write() {
        let d = tempfile::tempdir().unwrap();
        let s = Store::File(d.path().join("v.age"));
        let a = s.put(None, b"v1").unwrap();
        s.put(Some(&a), b"v2").unwrap();
        assert!(s.put(Some(&a), b"v3").is_err());
        assert_eq!(s.read().unwrap().unwrap().1, b"v2");
    }
}
