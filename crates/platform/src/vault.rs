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

fn with_write_lock(handle: fs::File, write: impl FnOnce() -> Result<()>) -> Result<()> {
    handle.try_lock().context("vault busy")?;
    // A duplicated or inherited descriptor can outlive this update. Release the
    // lock even when checking the revision or replacing the file failed.
    let result = write();
    let unlocked = handle.unlock().context("cannot unlock vault");
    result.and(unlocked)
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
        Self::github(client, token, &base)
    }
    fn github(client: Client, token: Zeroizing<String>, base: &str) -> Result<Self> {
        check_private(&client, base, &token)?;
        Ok(Self::GitHub {
            url: format!("{base}/contents/identity.age"),
            client,
            token,
        })
    }
    pub fn read(&self) -> Result<Option<(String, Vec<u8>)>> {
        match self {
            Self::File(path) => {
                ensure!(!path.is_symlink(), "refusing a symlinked vault");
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
                let file = read_response(response)?;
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
                    .filter(|s| valid_sha(s))
                    .context("missing blob SHA")?
                    .to_string();
                let data = STANDARD.decode(
                    file["content"]
                        .as_str()
                        .context("missing content")?
                        .replace('\n', ""),
                )?;
                ensure!(
                    file["size"] == data.len() && !data.is_empty(),
                    "incomplete vault response"
                );
                Ok(Some((sha, data)))
            }
        }
    }
    pub fn put(&self, expected: Option<&str>, bytes: &[u8]) -> Result<String> {
        ensure!(
            !bytes.is_empty() && bytes.len() <= LIMIT,
            "invalid vault size"
        );
        match self {
            Self::File(path) => {
                let lock = path.with_extension("age.lock");
                let handle = fs::File::options()
                    .read(true)
                    .write(true)
                    .create(true)
                    .truncate(false)
                    .open(lock)?;
                with_write_lock(handle, || {
                    ensure!(
                        self.read()?.as_ref().map(|v| v.0.as_str()) == expected,
                        "vault changed; pull first"
                    );
                    local::write(path, bytes)
                })?;
                Ok(hash(bytes))
            }
            Self::GitHub { url, client, token } => {
                let base = url
                    .strip_suffix("/contents/identity.age")
                    .context("invalid vault location")?;
                check_private(client, base, token)?;
                ensure!(
                    bytes.starts_with(b"age-encryption.org/v1\n"),
                    "refusing plaintext upload"
                );
                let mut body = json!({"message":"sync encrypted Hobo identity","content":STANDARD.encode(bytes)});
                if let Some(sha) = expected {
                    ensure!(valid_sha(sha), "invalid vault revision");
                    body["sha"] = json!(sha)
                }
                let response = client.put(url).bearer_auth(&**token).json(&body).send()?;
                if response.status() == StatusCode::CONFLICT {
                    bail!("concurrent change; pull first")
                }
                let result = read_response(response)?;
                ensure!(
                    result["content"]["path"] == "identity.age",
                    "unexpected upload response"
                );
                Ok(result["content"]["sha"]
                    .as_str()
                    .filter(|s| valid_sha(s))
                    .context("missing new SHA")?
                    .into())
            }
        }
    }
}
fn valid_sha(s: &str) -> bool {
    matches!(s.len(), 40 | 64) && s.bytes().all(|b| b.is_ascii_hexdigit())
}
fn read_response(response: reqwest::blocking::Response) -> Result<Value> {
    let status = response.status();
    ensure!(
        status.is_success(),
        "GitHub request failed ({status}); check repository access"
    );
    let mut buf = Vec::new();
    response
        .take((2 * LIMIT + 1) as u64)
        .read_to_end(&mut buf)?;
    ensure!(buf.len() <= 2 * LIMIT, "oversized GitHub response");
    Ok(serde_json::from_slice(&buf)?)
}
fn check_private(client: &Client, url: &str, token: &str) -> Result<()> {
    let info = read_response(client.get(url).bearer_auth(token).send()?)?;
    ensure!(info["private"] == true, "use a private GitHub repository");
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        io::{BufRead, BufReader},
        net::TcpListener,
        thread,
    };
    fn fixture(responses: Vec<(u16, Value)>) -> (Result<Store>, thread::JoinHandle<Vec<Vec<u8>>>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!(
            "http://{}/repos/demo/private",
            listener.local_addr().unwrap()
        );
        let handle = thread::spawn(move || {
            let mut requests = vec![];
            for (code, data) in responses {
                let (mut stream, _) = listener.accept().unwrap();
                stream
                    .set_read_timeout(Some(Duration::from_secs(3)))
                    .unwrap();
                let mut input = BufReader::new(&stream);
                let mut size = 0;
                let mut auth = false;
                loop {
                    let mut line = String::new();
                    assert!(input.read_line(&mut line).unwrap() > 0);
                    if line == "\r\n" {
                        break;
                    }
                    let line = line.to_ascii_lowercase();
                    if line.trim() == "authorization: bearer fixture" {
                        auth = true
                    }
                    if let Some(value) = line.strip_prefix("content-length:") {
                        size = value.trim().parse().unwrap()
                    }
                }
                assert!(auth);
                let mut body = vec![0; size];
                input.read_exact(&mut body).unwrap();
                requests.push(body);
                let result = data.to_string();
                write!(&mut stream,"HTTP/1.1 {code} Response\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{result}",result.len()).unwrap();
            }
            requests
        });
        let client = Client::builder()
            .no_proxy()
            .redirect(Policy::none())
            .timeout(Duration::from_secs(4))
            .build()
            .unwrap();
        (
            Store::github(client, Zeroizing::new("fixture".into()), &url),
            handle,
        )
    }
    #[test]
    fn github_upload_is_encrypted_and_conditional() {
        let p = serde_json::from_str(
            r#"{"schema":1,"identity":{"name":"Demo","email":"demo@example.org"}}"#,
        )
        .unwrap();
        let data = Snapshot::new(p).seal("synthetic passphrase").unwrap();
        let private = (200, json!({"private":true}));
        let sha = "a".repeat(40);
        let file = json!({"path":"identity.age","type":"file","encoding":"base64","size":data.len(),"sha":sha,"content":STANDARD.encode(&data)});
        let (store, server) = fixture(vec![
            private.clone(),
            (200, file.clone()),
            private.clone(),
            (200, json!({"content":file})),
            private,
            (409, json!({})),
        ]);
        let store = store.unwrap();
        let (rev, bytes) = store.read().unwrap().unwrap();
        assert_eq!(rev, sha);
        assert_eq!(data, bytes);
        assert_eq!(store.put(Some(&rev), &bytes).unwrap(), sha);
        assert!(store.put(Some(&rev), &bytes).is_err());
        let sent = server.join().unwrap();
        let request: Value = serde_json::from_slice(&sent[3]).unwrap();
        assert_eq!(request["sha"], sha);
        let cipher = STANDARD
            .decode(request["content"].as_str().unwrap())
            .unwrap();
        assert_eq!(cipher, data);
        assert!(!String::from_utf8_lossy(&cipher).contains("demo@example.org"));
    }
    #[test]
    fn public_repo_and_unreadable_vault_fail_closed() {
        let public = (200, json!({"private":false}));
        let private = (200, json!({"private":true}));
        let (store, server) = fixture(vec![public.clone()]);
        assert!(store.is_err());
        server.join().unwrap();
        let (store, server) = fixture(vec![private, (403, json!({})), public]);
        let store = store.unwrap();
        assert!(store.read().is_err());
        assert!(store.put(None, b"age-encryption.org/v1\n").is_err());
        assert_eq!(server.join().unwrap().len(), 3);
    }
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
        let b = s.put(Some(&a), b"v2").unwrap();
        let err = s.put(Some(&a), b"v3").unwrap_err();
        assert_eq!(err.to_string(), "vault changed; pull first");
        assert_eq!(s.read().unwrap().unwrap().1, b"v2");
        s.put(Some(&b), b"v4").unwrap();
    }

    #[test]
    fn write_lock_lifetime_is_the_update_not_the_last_handle() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("v.age");
        let store = Store::File(path.clone());
        let lock = fs::File::create(path.with_extension("age.lock")).unwrap();
        let retained = lock.try_clone().unwrap();
        with_write_lock(lock, || {
            let err = store.put(None, b"busy").unwrap_err();
            assert_eq!(err.to_string(), "vault busy");
            assert!(!path.exists());
            Ok(())
        })
        .unwrap();
        let revision = store.put(None, b"first").unwrap();
        let err =
            with_write_lock(retained.try_clone().unwrap(), || bail!("write failed")).unwrap_err();
        assert_eq!(err.to_string(), "write failed");
        store.put(Some(&revision), b"second").unwrap();
        drop(retained);
    }
}
