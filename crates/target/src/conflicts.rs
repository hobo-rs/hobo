//! Look only at unmanaged settings. Never source startup scripts or return their values.
use super::*;
use std::collections::BTreeSet;

fn external(file: &Snapshot, record: &Value, name: &str) -> Result<Vec<u8>> {
    let mut data = file.bytes.clone().unwrap_or_default();
    if !record.is_null() {
        data.drain(managed(&data, record, name)?);
    }
    Ok(data)
}
fn names(data: &[u8]) -> Result<BTreeSet<String>> {
    if data.is_empty() {
        return Ok(BTreeSet::new());
    }
    let raw = command(
        "git",
        &[
            "config",
            "--file",
            "-",
            "--no-includes",
            "-z",
            "--name-only",
            "--list",
        ],
        data,
    )?;
    Ok(String::from_utf8_lossy(&raw)
        .split('\0')
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect())
}
fn assigns(line: &str, var: &str) -> bool {
    let code = line.split('#').next().unwrap_or_default();
    let mut words = code.split(|c: char| c.is_whitespace() || c == ';');
    words.any(|word| word.strip_prefix(var).is_some_and(|s| s.starts_with('=')))
        || code.split(';').any(|part| {
            part.trim()
                .strip_prefix("unset ")
                .is_some_and(|s| s.split_whitespace().any(|k| k == var))
        })
}
pub(super) fn detect(
    home: &Path,
    before: &BTreeMap<&str, Snapshot>,
    records: &Value,
    parts: &Parts,
) -> Result<Vec<String>> {
    let mut issues = vec![];
    let git = names(&external(&before[GIT], &records[GIT], GIT)?)?;
    if !git.is_empty() {
        let desired = names(&parts[GIT])?;
        let duplicates = git.intersection(&desired).cloned().collect::<Vec<_>>();
        if !duplicates.is_empty() {
            issues.push(format!(".gitconfig already sets {}", duplicates.join(", ")));
        }
    }
    for name in [
        ".zshenv",
        ".zprofile",
        ".zshrc",
        ".profile",
        ".bash_profile",
        ".bash_login",
        RC,
    ] {
        let data = if name == RC {
            external(&before[RC], &records[RC], RC)?
        } else {
            match Snapshot::read(home, name) {
                Ok(s) => s.bytes.unwrap_or_default(),
                Err(_) => {
                    issues.push(format!("{name} could not be inspected safely"));
                    continue;
                }
            }
        };
        let text = String::from_utf8_lossy(&data);
        for var in ["SSH_AUTH_SOCK", "GNUPGHOME"] {
            if (var == "SSH_AUTH_SOCK" || parts.contains_key(RING))
                && let Some(n) = text.lines().position(|line| assigns(line, var))
            {
                issues.push(format!("{name}:{} may override {var}", n + 1));
            }
        }
    }
    Ok(issues)
}
