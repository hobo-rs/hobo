//! Advisory only. A short lock protects each cache transaction, never a network request.
use super::{current, latest, stable_tag};
use anyhow::Result;
use hobo_platform::local;
use semver::Version;
use serde::{Deserialize, Serialize};
use std::{
    env, fs,
    path::Path,
    process::{Command, Stdio},
    time::{SystemTime, UNIX_EPOCH},
};

const DAY: u64 = 24 * 60 * 60;

#[derive(Default, Serialize, Deserialize)]
#[serde(default)]
struct Check {
    checked_at: u64,
    // Accept pending notifications written by older builds.
    #[serde(alias = "pending")]
    latest_version: Option<String>,
    notified_version: Option<String>,
    fetching: bool,
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn transaction<T>(
    dir: &Path,
    wait: bool,
    change: impl FnOnce(&mut Check) -> (T, bool),
) -> Result<T> {
    fs::create_dir_all(dir)?;
    let lock = fs::File::options()
        .write(true)
        .create(true)
        .truncate(false)
        .open(dir.join("update-check.lock"))?;
    if wait {
        // Only the detached worker can wait for a concurrent notice to finish.
        lock.lock()?;
    } else {
        lock.try_lock()?;
    }
    let path = dir.join("update.json");
    let mut state = local::read(&path).unwrap_or_default();
    let (result, dirty) = change(&mut state);
    if dirty {
        local::save(&path, &state)?;
    }
    Ok(result)
}

impl Check {
    fn due(&self, time: u64) -> bool {
        self.checked_at == 0
            || time
                .checked_sub(self.checked_at)
                .is_none_or(|age| age >= DAY)
    }
}

fn enabled_dir() -> Option<std::path::PathBuf> {
    if env::var_os("HOBO_NO_UPDATE_CHECK").is_some() {
        return None;
    }
    local::dir().ok()
}

pub(super) fn acknowledge(target: &Version) {
    if let Some(dir) = enabled_dir() {
        let _ = acknowledge_in(&dir, target, now());
    }
}

fn acknowledge_in(dir: &Path, target: &Version, time: u64) -> Result<()> {
    transaction(dir, false, |s| {
        let tag = format!("v{target}");
        *s = Check {
            checked_at: time,
            latest_version: Some(tag.clone()),
            notified_version: Some(tag),
            fetching: false,
        };
        ((), true)
    })
}

fn refresh(dir: &Path, time: u64, fetch: impl FnOnce() -> Result<Version>) -> Result<()> {
    // Reserve today's request before doing network I/O. Failures also back off.
    let claimed = transaction(dir, false, |s| {
        let due = s.due(time);
        if due {
            s.checked_at = time;
            s.fetching = true;
        }
        (due, due)
    })?;
    if claimed {
        let result = fetch().ok();
        transaction(dir, true, |s| {
            // A successful manual check supersedes this worker, even in the same second.
            if !s.fetching || s.checked_at != time {
                return ((), false);
            }
            s.fetching = false;
            if let Some(v) = result {
                s.latest_version = Some(format!("v{v}"));
            }
            ((), true)
        })?;
    }
    Ok(())
}

pub fn refresh_in_background() {
    if let Some(dir) = enabled_dir() {
        let _ = refresh(&dir, now(), latest);
    }
}

fn take_notice(dir: &Path, time: u64) -> Result<(Option<Version>, bool)> {
    transaction(dir, false, |s| {
        let version = s
            .latest_version
            .as_deref()
            .filter(|tag| Some(*tag) != s.notified_version.as_deref())
            .and_then(|tag| stable_tag(tag).ok())
            .filter(|v| v > &current());
        let dirty = version.is_some();
        if dirty {
            s.notified_version.clone_from(&s.latest_version);
        }
        ((version, s.due(time)), dirty)
    })
}

pub fn notify() {
    let Some(dir) = enabled_dir() else { return };
    let Ok((notice, due)) = take_notice(&dir, now()) else {
        return;
    };
    if let Some(v) = notice {
        eprintln!("Hobo v{v} is available. Run 'hobo update' to install it.");
    }
    if !due {
        return;
    }
    // Short-lived CLI invocations cannot rely on a thread surviving process exit.
    let Ok(exe) = env::current_exe() else { return };
    let mut worker = Command::new(exe);
    worker
        .arg("__check-update")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        worker.creation_flags(0x08000000 | 0x00000200);
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        worker.process_group(0);
    }
    let _ = worker.spawn();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn notice_survives_expiry_and_is_deduplicated_across_refreshes() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        let v = Version::new(current().major + 1, 0, 0);
        fs::write(
            dir.join("update.json"),
            format!(r#"{{"checked_at":1,"pending":"v{v}"}}"#),
        )
        .unwrap();
        assert_eq!(take_notice(dir, DAY + 1).unwrap(), (Some(v.clone()), true));
        refresh(dir, DAY + 1, || Ok(v)).unwrap();
        assert_eq!(take_notice(dir, DAY + 2).unwrap(), (None, false));
        assert_eq!(take_notice(dir, 1).unwrap(), (None, true));
        for tag in ["v1.0.0\nerror", "v9999.0.0-rc.1", "v0.0.0"] {
            transaction(dir, false, |s| {
                s.latest_version = Some(tag.into());
                ((), true)
            })
            .unwrap();
            assert_eq!(take_notice(dir, DAY + 2).unwrap().0, None);
        }
    }

    #[test]
    fn a_late_background_response_cannot_overwrite_a_manual_check() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        refresh(dir, 1, || {
            acknowledge_in(dir, &current(), 1)?;
            Ok(Version::new(current().major + 1, 0, 0))
        })
        .unwrap();
        assert_eq!(take_notice(dir, 2).unwrap(), (None, false));
    }

    #[test]
    fn failed_checks_back_off_and_parallel_checks_share_one_request() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        fs::write(dir.join("update.json"), "invalid").unwrap();
        refresh(dir, 1, || {
            refresh(dir, 2, || panic!("duplicate request"))?;
            anyhow::bail!("offline")
        })
        .unwrap();
        refresh(dir, DAY, || panic!("retried offline request")).unwrap();
        refresh(dir, DAY + 1, || Ok(Version::new(current().major + 1, 0, 0))).unwrap();
        std::thread::scope(|scope| {
            let handles: Vec<_> = (0..8)
                .map(|_| scope.spawn(|| take_notice(dir, DAY + 2).ok().and_then(|r| r.0)))
                .collect();
            assert_eq!(
                handles
                    .into_iter()
                    .filter_map(|h| h.join().unwrap())
                    .count(),
                1
            );
        });
    }
}
