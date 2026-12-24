//! Two isolated controllers, with a real terminal and an offline encrypted vault.
#![cfg(target_os = "linux")]
use std::{
    fs,
    io::{Read, Write},
    path::Path,
    process::{Command, Stdio},
    thread,
    time::Duration,
};

fn command(home: &Path, name: &str) -> Command {
    let mut cmd = Command::new(name);
    cmd.env_clear()
        .current_dir(home)
        .env("HOME", home)
        .env("PATH", "/usr/bin:/bin")
        .env("TERM", "xterm-256color")
        .env("HOBO_NO_UPDATE_CHECK", "1")
        .env("LANG", "C.UTF-8")
        .env("GIT_CONFIG_NOSYSTEM", "1");
    cmd
}

fn conversation(
    home: &Path,
    args: &[&str],
    events: &[(&str, &str)],
    status: i32,
    plain: bool,
    secrets: &[&str],
) {
    let mut cmd = command(home, "timeout");
    let mut script = String::from("stty rows 30 cols 90; exec \"$BIN\"");
    if plain {
        script.push_str(" --plain");
    }
    for arg in args {
        script.push_str(&format!(" '{}'", arg.replace('\'', r#"'\''"#)));
    }
    let mut child = cmd
        .env("BIN", env!("CARGO_BIN_EXE_hobo"))
        .args(["60", "script", "-qefc", &script, "/dev/null"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut input = child.stdin.take().unwrap();
    let mut terminal = child.stdout.take().unwrap();
    let mut buf = [0; 4096];
    let mut transcript = Vec::new();
    let (mut cursor, mut index) = (0, 0);
    loop {
        let n = terminal.read(&mut buf).unwrap();
        if n == 0 {
            break;
        }
        transcript.extend_from_slice(&buf[..n]);
        if let Some(&(prompt, answer)) = events.get(index)
            && let Some(offset) = transcript[cursor..]
                .windows(prompt.len())
                .position(|s| s == prompt.as_bytes())
        {
            cursor += offset + prompt.len();
            index += 1;
            thread::sleep(Duration::from_millis(90));
            if answer == "\r" {
                input.write_all(b"\r").unwrap();
            } else {
                writeln!(input, "{answer}").unwrap();
            }
        }
    }
    let code = child.wait().unwrap().code();
    assert_eq!(
        index,
        events.len(),
        "{} prompt {index} exit {code:?}",
        args[0]
    );
    assert_eq!(code, Some(status), "{}", args[0]);
    let text = String::from_utf8_lossy(&transcript);
    assert!(secrets.iter().all(|&s| !text.contains(s)));
    assert!(!text.contains("BEGIN OPENSSH PRIVATE KEY"));
    assert!(!plain || !text.contains('\x1b'));
}

#[test]
#[ignore = "requires Linux util-linux script and a full terminal"]
fn rotate_controllers() {
    let tmp = tempfile::tempdir().unwrap();
    let base = tmp.path();
    let vault = base.join("identity.age");
    let origin = format!("file:{}", vault.display());
    let a = base.join("a");
    let b = base.join("b");
    fs::create_dir(&a).unwrap();
    fs::create_dir(&b).unwrap();
    for key in ["first", "next"] {
        assert!(
            command(&a, "ssh-keygen")
                .args(["-q", "-t", "ed25519", "-f", key, "-N", ""])
                .status()
                .unwrap()
                .success()
        );
    }
    for (key, value) in [("user.name", "Example"), ("user.email", "demo@example.org")] {
        assert!(
            command(&a, "git")
                .args(["config", "--global", key, value])
                .status()
                .unwrap()
                .success()
        );
    }
    let password = "temporary-test-vault-passphrase";
    let updated = "replacement-test-vault-passphrase";
    let secrets = [password, updated];
    let run = |home: &Path, args: &[&str], events: &[(&str, &str)], code| {
        conversation(home, args, events, code, true, &secrets)
    };
    let remember = ("Select 1-3", "3");
    let unlock = ("Vault password:", password);
    let yes = ("[y/N]", "y");
    let no = ("[y/N]", "n");
    run(&a, &["collect", "--ssh-public", "first.pub"], &[], 0);
    run(
        &a,
        &["init", &origin, "--create", "--ssh-backup", "first"],
        &[
            yes,
            yes,
            ("blank cancels", password),
            ("Repeat password:", password),
            remember,
        ],
        0,
    );
    assert!(!String::from_utf8_lossy(&fs::read(&vault).unwrap()).contains("demo@example.org"));
    let profile = b.join(".hobo/profile.json");
    run(&b, &["init", &origin], &[("Vault password:", "wrong")], 1);
    assert!(!profile.exists());
    run(
        &b,
        &["init", &origin],
        &[unlock, yes, yes, no, yes, remember],
        0,
    );
    assert!(
        fs::read_to_string(b.join(".gitconfig"))
            .unwrap()
            .contains("demo@example.org")
    );
    let keys = b.join(".ssh/hobo");
    let before: Vec<_> = fs::read_dir(&keys)
        .unwrap()
        .map(|e| {
            let p = e.unwrap().path();
            let bytes = fs::read(&p).unwrap();
            (p, bytes)
        })
        .collect();
    assert_eq!(before.len(), 2);
    run(&a, &["collect", "--ssh-public", "next.pub"], &[], 0);
    run(
        &a,
        &["push", "--ssh-backup", "next"],
        &[unlock, yes, yes],
        0,
    );
    run(&b, &["pull"], &[unlock, yes, yes, no], 0);
    for (p, bytes) in before {
        assert!(fs::read(p).unwrap() == bytes);
    }
    assert_eq!(fs::read_dir(keys).unwrap().count(), 4);
    let stamp = || profile.metadata().unwrap().modified().unwrap();
    let original = stamp();
    run(&b, &["pull"], &[unlock, no], 0);
    assert_eq!(stamp(), original);
    run(
        &a,
        &["passwd"],
        &[
            unlock,
            ("blank cancels", updated),
            ("Repeat password:", updated),
            remember,
        ],
        0,
    );
    run(&b, &["pull"], &[unlock], 1);
    assert_eq!(stamp(), original);
    run(&b, &["lock"], &[], 0);
    conversation(
        &b,
        &["pull"],
        &[("Vault password:", updated), no, ("Esc cancel", "\r")],
        0,
        false,
        &secrets,
    );
    assert!(
        fs::read_to_string(b.join(".hobo/link.json"))
            .unwrap()
            .contains("\"process\"")
    );
    run(&b, &["init"], &[], 1);
}
