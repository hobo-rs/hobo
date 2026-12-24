//! Linux account changes. Only public deployment data crosses the SSH boundary.
#![cfg(target_os = "linux")]
mod conflicts;
use anyhow::{Context, Result, bail, ensure};
use hobo_core::Deployment;
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs::{self, File, Permissions},
    io::Write,
    os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt},
    path::Path,
    process::{Command, Stdio},
};
const AUTH: &str = ".ssh/authorized_keys";
const GIT: &str = ".gitconfig";
const RC: &str = ".bashrc";
const RING: &str = ".config/hobo/signing.gpg";
const WRAPPER: &str = ".config/hobo/git-gpg";
const GPG_HOME: &str = ".config/hobo/gnupg";
const COMMON_CONF: &str = ".config/hobo/gnupg/common.conf";
const GPG_CONF: &str = ".config/hobo/gnupg/gpg.conf";
const STATE: &str = ".config/hobo/deployment.json";
const PATHS: [&str; 8] = [RING, COMMON_CONF, GPG_CONF, WRAPPER, GIT, RC, AUTH, STATE];
const BEGIN: &[u8] = b"# >>> hobo managed >>>\n";
const END: &[u8] = b"# <<< hobo managed <<<\n";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    action: String,
    profile: Option<Deployment>,
    plan: Option<String>,
    #[serde(default)]
    authorize: bool,
    #[serde(default)]
    alternate: bool,
}
type Parts = BTreeMap<&'static str, Vec<u8>>;
fn hash(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

#[derive(PartialEq, Clone)]
struct Snapshot {
    bytes: Option<Vec<u8>>,
    mode: u32,
}
impl Snapshot {
    fn read(home: &Path, name: &str) -> Result<Self> {
        let path = home.join(name);
        for parent in Path::new(name).ancestors() {
            ensure!(!home.join(parent).is_symlink(), "refusing symlink: {name}");
        }
        let metadata = match path.symlink_metadata() {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Ok(Self {
                    bytes: None,
                    mode: if name == WRAPPER { 0o700 } else { 0o600 },
                });
            }
            Err(e) => return Err(e.into()),
        };
        // SAFETY: getuid takes no arguments and has no preconditions.
        ensure!(
            metadata.is_file()
                && metadata.uid() == unsafe { libc::getuid() }
                && metadata.nlink() == 1
                && metadata.len() <= 4 * 1024 * 1024,
            "unsafe or oversized file: {name}"
        );
        Ok(Self {
            bytes: Some(fs::read(path)?),
            mode: metadata.mode() & 0o777,
        })
    }
    fn write(&self, path: &Path) -> Result<()> {
        if let Some(data) = &self.bytes {
            let parent = path.parent().context("missing parent")?;
            fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(parent)?;
            let mut f = tempfile::NamedTempFile::new_in(parent)?;
            f.write_all(data)?;
            f.as_file()
                .set_permissions(Permissions::from_mode(self.mode))?;
            f.as_file().sync_all()?;
            f.persist(path)?;
        } else {
            fs::remove_file(path)?;
        }
        Ok(())
    }
}
fn command(tool: &str, args: &[&str], input: &[u8]) -> Result<Vec<u8>> {
    let mut child = Command::new("timeout")
        .args(["-k", "2", "15", tool])
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    let sent = child
        .stdin
        .take()
        .context("missing stdin")?
        .write_all(input);
    let out = child.wait_with_output()?;
    ensure!(out.status.success(), "{tool} validation failed");
    sent?;
    Ok(out.stdout)
}
fn desired(home: &Path, profile: &Deployment) -> Result<Parts> {
    profile.validate()?;
    let mut parts = Parts::new();
    let id = &profile.identity;
    let tmp = tempfile::Builder::new()
        .permissions(Permissions::from_mode(0o700))
        .tempdir()?;
    let dir = tmp.path().to_str().context("invalid temporary path")?;
    let git_path = tmp.path().join("git");
    let config = |key: &str, val: &str| -> Result<()> {
        command(
            "git",
            &["config", "--file", git_path.to_str().unwrap(), key, val],
            &[],
        )?;
        Ok(())
    };
    config("user.name", &id.name)?;
    config("user.email", &id.email)?;
    config("core.autocrlf", "input")?;
    if let Some(branch) = &id.branch {
        config("init.defaultBranch", branch)?;
    }
    if let Some(key) = &id.ssh_public {
        let fp = String::from_utf8(command(
            "ssh-keygen",
            &["-lf", "-"],
            format!("{key}\n").as_bytes(),
        )?)?;
        let fp = fp.split_whitespace().nth(1).context("invalid SSH key")?;
        parts.insert(AUTH, format!("{key} hobo:{fp}\n").into_bytes());
    }
    if let Some(s) = &id.signing {
        let fp = s.fingerprint.to_ascii_uppercase();
        let home = home.to_str().context("invalid home")?;
        ensure!(
            home.bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"/._-".contains(&c)),
            "unsupported signing home"
        );
        fs::write(tmp.path().join("common.conf"), b"")?;
        command(
            "gpg",
            &["--batch", "--homedir", dir, "--no-autostart", "--import"],
            s.public.as_bytes(),
        )?;
        let public = command(
            "gpg",
            &[
                "--batch",
                "--homedir",
                dir,
                "--no-autostart",
                "--export",
                &fp,
            ],
            &[],
        )?;
        ensure!(!public.is_empty(), "GPG fingerprint mismatch");
        parts.insert(RING, public);
        parts.insert(COMMON_CONF, Vec::new());
        parts.insert(GPG_CONF, b"no-autostart\n".to_vec());
        parts.insert(WRAPPER, include_bytes!("git-gpg.sh").to_vec());
        let wrapper = format!("{home}/{WRAPPER}");
        config("gpg.format", "openpgp")?;
        config("gpg.program", &wrapper)?;
        config("gpg.openpgp.program", &wrapper)?;
        config("user.signingkey", &fp)?;
        config("commit.gpgsign", "true")?;
        config("tag.gpgsign", "true")?;
    }
    parts.insert(GIT, fs::read(git_path)?);
    if let Some(port) = profile.proxy {
        let endpoint = format!("{}://127.0.0.1:{port}", profile.proxy_kind.scheme());
        let mut body = format!("export HTTP_PROXY={endpoint} HTTPS_PROXY={endpoint}\n");
        body.push_str(include_str!("proxy.sh"));
        parts.insert(RC, body.into_bytes());
    }
    Ok(parts)
}

fn marker(data: &[u8], needle: &[u8]) -> Option<usize> {
    data.windows(needle.len()).position(|v| v == needle)
}
fn contains_key(data: &[u8], key: &str) -> bool {
    data.split(u8::is_ascii_whitespace)
        .any(|k| k == key.as_bytes())
}
fn managed(data: &[u8], record: &Value, path: &str) -> Result<std::ops::Range<usize>> {
    let unique = |needle: &[u8]| -> Result<usize> {
        let start = marker(data, needle).with_context(|| format!("missing block: {path}"))?;
        ensure!(
            marker(&data[start + needle.len()..], needle).is_none(),
            "duplicated block: {path}"
        );
        Ok(start)
    };
    let mut start = unique(BEGIN)?;
    let stop = unique(END)? + END.len();
    if record["newline"] == true {
        ensure!(
            start > 0 && data[start - 1] == b'\n',
            "edited boundary: {path}"
        );
        start -= 1;
    }
    ensure!(
        start < stop && hash(&data[start..stop]) == record["hash"],
        "manual edit in {path}"
    );
    Ok(start..stop)
}
fn fingerprint(line: &str) -> Result<&str> {
    Ok(line
        .rsplit_once("hobo:")
        .context("invalid login record")?
        .1
        .trim())
}
fn key(line: &str) -> Result<&str> {
    line.split_whitespace().nth(1).context("invalid public key")
}
fn rotate(
    old: &[u8],
    record: &Value,
    parts: &mut Parts,
    retire: bool,
) -> Result<(Vec<String>, Vec<String>)> {
    let mut current = old.to_vec();
    let mut previous = vec![];
    let mut keys = vec![];
    if !record.is_null() {
        let range = managed(old, record, AUTH)?;
        let block = std::str::from_utf8(&old[range.clone()])?
            .trim_start_matches('\n')
            .strip_prefix(std::str::from_utf8(BEGIN)?)
            .and_then(|s| s.strip_suffix("# <<< hobo managed <<<\n"))
            .context("invalid login block")?;
        for line in block.split_inclusive('\n') {
            previous.push(fingerprint(line)?.to_owned());
            keys.push(line);
        }
        current.drain(range);
    }
    if let Some(candidate) = parts.remove(AUTH) {
        let line = std::str::from_utf8(&candidate)?;
        if !contains_key(&current, key(line)?) {
            let mut next = String::new();
            if !retire || !keys.contains(&line) {
                for k in keys {
                    if k != line && !contains_key(&current, key(k)?) {
                        next.push_str(k);
                    }
                }
            }
            next.push_str(line);
            parts.insert(AUTH, next.into_bytes());
        }
    }
    let dropped = previous
        .iter()
        .filter(|fp| {
            !parts
                .get(AUTH)
                .is_some_and(|v| marker(v, fp.as_bytes()).is_some())
        })
        .cloned()
        .collect();
    Ok((previous, dropped))
}

fn merge(
    name: &str,
    old: &Snapshot,
    record: &Value,
    part: Option<&Vec<u8>>,
    restore: bool,
) -> Result<(Option<Vec<u8>>, Value)> {
    let tracked = !record.is_null();
    if tracked {
        ensure!(
            record["mode"] == old.mode,
            "manual permission change: {name}"
        );
    }
    if matches!(name, RING | WRAPPER | COMMON_CONF | GPG_CONF) {
        if tracked {
            ensure!(
                old.bytes
                    .as_deref()
                    .is_some_and(|v| hash(v) == record["hash"]),
                "manual edit: {name}"
            );
        } else if part.is_none() {
            return Ok((old.bytes.clone(), Value::Null));
        } else {
            ensure!(old.bytes.is_none(), "unmanaged file: {name}");
        }
        return Ok((
            part.cloned(),
            part.map_or(Value::Null, |v| json!({"hash":hash(v),"mode":old.mode})),
        ));
    }
    let mut data = old.bytes.clone().unwrap_or_default();
    if tracked {
        data.drain(managed(&data, record, name)?);
    } else {
        ensure!(
            marker(&data, BEGIN).is_none() && marker(&data, END).is_none(),
            "untracked Hobo block: {name}"
        );
        if part.is_none() {
            return Ok((old.bytes.clone(), Value::Null));
        }
    }
    let existed = if tracked {
        record["existed"]
            .as_bool()
            .context("invalid deployment baseline")?
    } else {
        old.bytes.is_some()
    };
    let Some(part) = part else {
        let remove = data.is_empty() && !existed && (restore || name != AUTH);
        return Ok(((!remove).then_some(data), Value::Null));
    };
    let newline = !data.is_empty() && name != RC && !data.ends_with(b"\n");
    let mut block = Vec::new();
    if newline {
        block.push(b'\n');
    }
    block.extend(BEGIN);
    block.extend(part);
    block.extend(END);
    let digest = hash(&block);
    if tracked && record["hash"] == digest {
        return Ok((old.bytes.clone(), record.clone()));
    }
    if name == RC {
        block.extend(data);
        data = block;
    } else {
        data.extend(block);
    }
    Ok((
        Some(data),
        json!({"hash":digest,"mode":old.mode,"newline":newline,"existed":existed}),
    ))
}

// Verification can leave GnuPG's trust database behind after restore. Never
// adopt other files or delete the database on behalf of the account.
fn check_signing_home(home: &Path, managed: bool) -> Result<()> {
    let dir = home.join(GPG_HOME);
    if !dir.try_exists()? {
        return Ok(());
    }
    let meta = dir.symlink_metadata()?;
    // SAFETY: getuid reads the calling account without dereferencing pointers.
    let uid = unsafe { libc::getuid() };
    ensure!(
        meta.is_dir() && meta.uid() == uid && meta.mode() & 0o777 == 0o700,
        "expected a private directory: {GPG_HOME}"
    );
    if !managed {
        for entry in fs::read_dir(dir)? {
            let entry = entry?;
            ensure!(
                entry.file_name() == "trustdb.gpg" && entry.file_type()?.is_file(),
                "unmanaged GPG home: {GPG_HOME}"
            );
        }
    }
    Ok(())
}

fn remove_forward_link(home: &Path) {
    let dir = home.join(GPG_HOME);
    let Ok(output) = Command::new("timeout")
        .args(["5", "gpgconf", "--list-dirs", "agent-socket"])
        .env("GNUPGHOME", &dir)
        .output()
    else {
        return;
    };
    let path = String::from_utf8_lossy(&output.stdout);
    let socket = Path::new(path.trim_end());
    let Some(parent) = socket.parent() else {
        return;
    };
    // SAFETY: getuid takes no arguments and only reads the calling UID.
    let uid = unsafe { libc::getuid() };
    let isolated = parent
        .file_name()
        .is_some_and(|s| s.as_encoded_bytes().starts_with(b"d."))
        && [
            format!("/run/user/{uid}/gnupg"),
            format!("/run/gnupg/user/{uid}"),
        ]
        .iter()
        .any(|p| parent.parent() == Some(Path::new(p)));
    if !output.status.success()
        || (parent != dir && !isolated)
        || socket.file_name().is_none_or(|s| s != "S.gpg-agent")
        || !parent
            .symlink_metadata()
            .is_ok_and(|m| m.is_dir() && m.uid() == uid && m.mode() & 0o777 == 0o700)
        || !fs::read_link(socket).is_ok_and(|p| p == home.join(".ssh/dev-gpg.sock"))
    {
        return;
    }
    let _ = fs::remove_file(socket);
    if parent != dir {
        let _ = fs::remove_dir(parent);
    }
}

pub fn execute(request: Value) -> Result<Value> {
    let req: Request = serde_json::from_value(request)?;
    let home = std::env::home_dir()
        .context("home unavailable")?
        .canonicalize()?;
    let lock = File::open(&home)?;
    lock.try_lock()
        .context("another operation is in progress")?;
    ensure!(
        matches!(req.action.as_str(), "deploy" | "clean" | "restore"),
        "unknown action"
    );
    let mut before = BTreeMap::new();
    for name in PATHS {
        before.insert(name, Snapshot::read(&home, name)?);
    }
    let old_state = before[STATE].bytes.as_deref();
    let records: Value = serde_json::from_slice(old_state.unwrap_or(b"{}"))?;
    // SAFETY: getuid reads the calling account without dereferencing pointers.
    let owner = json!([unsafe { libc::getuid() }, home]);
    ensure!(
        records.is_object() && (old_state.is_none() || records["owner"] == owner),
        "deployment belongs to another account"
    );
    let restore = req.action == "restore";
    ensure!(!restore || old_state.is_some(), "no deployment baseline");
    let mut parts = if req.action == "deploy" {
        ensure!(
            before[GIT].bytes.is_some() || !home.join(".config/git/config").try_exists()?,
            "existing XDG gitconfig; refusing to shadow"
        );
        desired(&home, &req.profile.context("missing deployment")?)?
    } else {
        Parts::new()
    };
    if parts.contains_key(GPG_CONF) || !records[GPG_CONF].is_null() {
        check_signing_home(&home, !records[GPG_CONF].is_null())?;
    }
    let (previous, dropped) = rotate(
        before[AUTH].bytes.as_deref().unwrap_or_default(),
        &records[AUTH],
        &mut parts,
        req.alternate,
    )?;
    let mut after = before.clone();
    let mut manifest = json!({});
    for name in PATHS.into_iter().filter(|&p| p != STATE) {
        let (bytes, entry) = merge(
            name,
            &before[name],
            &records[name],
            parts.get(name),
            restore,
        )?;
        if !entry.is_null() {
            manifest[name] = entry;
        }
        after.get_mut(name).unwrap().bytes = bytes;
    }
    if manifest != json!({}) {
        manifest["owner"] = owner;
    }
    after.get_mut(STATE).unwrap().bytes = if manifest == json!({}) {
        None
    } else if manifest == records {
        old_state.map(<[u8]>::to_vec)
    } else {
        Some(serde_json::to_vec(&manifest)?)
    };
    let mut files = json!({});
    let mut changes = vec![];
    let mut hashes = vec![];
    for name in PATHS {
        let a = &before[name];
        let b = &after[name];
        ensure!(
            b.bytes.as_ref().is_none_or(|v| v.len() <= 4 * 1024 * 1024),
            "oversized result: {name}"
        );
        hashes.push((
            name,
            a.mode,
            a.bytes.as_deref().map(hash),
            b.bytes.as_deref().map(hash),
        ));
        if a != b {
            changes.push(name);
            files[name] = json!(if b.bytes.is_none() {
                "remove"
            } else if a.bytes.is_none() {
                "add"
            } else {
                "update"
            });
        }
    }
    let conflicts = if req.action == "deploy" {
        conflicts::detect(&home, &before, &records, &parts)?
    } else {
        vec![]
    };
    let token = hash(&serde_json::to_vec(&(&hashes, &conflicts))?);
    let signing_change = [RING, WRAPPER, COMMON_CONF, GPG_CONF]
        .iter()
        .any(|p| changes.contains(p));
    let mut result = json!({"changes":changes,"files":files,"plan":token,"previous_logins":previous,
        "retiring_logins":dropped,"login_change":changes.contains(&AUTH),"signing_change":signing_change});
    if !conflicts.is_empty() {
        result["conflicts"] = json!(conflicts);
    }
    if let Some(data) = parts.get(AUTH) {
        result["login_fingerprint"] = json!(fingerprint(std::str::from_utf8(data)?)?);
    }
    if let Some(plan) = req.plan {
        ensure!(plan == token, "configuration changed after preview");
        if changes.contains(&AUTH) {
            ensure!(
                req.authorize,
                "login key change requires explicit authorization"
            );
            ensure!(
                dropped.is_empty() || req.alternate,
                "verify alternate login before removing old access"
            );
        }
        let mut done = Vec::new();
        let commit = (|| -> Result<()> {
            for &name in &changes {
                ensure!(
                    Snapshot::read(&home, name)? == before[name],
                    "concurrent edit: {name}"
                );
                after[name].write(&home.join(name))?;
                done.push(name);
            }
            for name in PATHS {
                ensure!(
                    Snapshot::read(&home, name)? == after[name],
                    "verification failed: {name}"
                );
            }
            Ok(())
        })();
        if let Err(error) = commit {
            let mut conflicts = vec![];
            for name in done.into_iter().rev() {
                if Snapshot::read(&home, name).ok().as_ref() != Some(&after[name])
                    || before[name].write(&home.join(name)).is_err()
                {
                    conflicts.push(name);
                }
            }
            if !conflicts.is_empty() {
                bail!("{error}; check rollback of {}", conflicts.join(", "));
            }
            return Err(error);
        }
        if changes.contains(&GPG_CONF) && !parts.contains_key(GPG_CONF) {
            remove_forward_link(&home);
        }
    }
    Ok(result)
}
