use hobo_core::Profile;
use hobo_platform::{controller, vault::Snapshot};
use std::{fs, process::Command};

fn example() -> Snapshot {
    let profile: Profile = serde_json::from_str(
        r#"{"schema":1,"identity":{"name":"Example","email":"test@example.org"}}"#,
    )
    .unwrap();
    Snapshot::new(profile)
}

#[test]
fn rotation_keeps_existing_key_and_rejects_mismatch() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("private");
    let mut snap = example();
    let mut files = vec![];
    for name in ["a", "b"] {
        let path = tmp.path().join(name);
        let fixture = if name == "a" { "" } else { "fixture" };
        assert!(
            Command::new("ssh-keygen")
                .args(["-q", "-t", "ed25519", "-N", fixture, "-f"])
                .arg(&path)
                .status()
                .unwrap()
                .success()
        );
        let public = fs::read_to_string(path.with_extension("pub"))
            .unwrap()
            .split_whitespace()
            .take(2)
            .collect::<Vec<_>>()
            .join(" ");
        snap.profile.identity.ssh_public = Some(public);
        if snap.ssh_backup.is_some() {
            assert!(controller::validate(&snap).is_err());
        }
        snap.attach(&path, false).unwrap();
        controller::validate(&snap).unwrap();
        let recovered = controller::install_ssh(&snap, &root).unwrap();
        assert_eq!(recovered, controller::install_ssh(&snap, &root).unwrap());
        files.push((path, recovered));
    }
    assert_ne!(files[0].1, files[1].1);
    for (source, dest) in &files {
        assert_eq!(fs::read(source).unwrap(), fs::read(dest).unwrap());
    }
    fs::write(&files[1].1, b"manual").unwrap();
    assert!(controller::install_ssh(&snap, &root).is_err());
    assert_eq!(fs::read(&files[1].1).unwrap(), b"manual");
}

#[test]
#[cfg(target_os = "linux")]
fn verify_openpgp_pair_without_importing() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let run = |args: &[&str]| {
        let result = Command::new("gpg")
            .env("GNUPGHOME", dir.path())
            .args([
                "--no-options",
                "--batch",
                "--pinentry-mode",
                "loopback",
                "--passphrase",
                "",
            ])
            .args(args)
            .output()
            .unwrap();
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
        String::from_utf8(result.stdout).unwrap()
    };
    run(&[
        "--quick-generate-key",
        "Test <test@example.org>",
        "ed25519",
        "sign",
        "1d",
    ]);
    let listing = run(&["--with-colons", "--list-keys"]);
    let fingerprint = listing
        .lines()
        .find(|s| s.starts_with("fpr:"))
        .unwrap()
        .split(':')
        .nth(9)
        .unwrap()
        .to_owned();
    let public = run(&["--armor", "--export", &fingerprint]);
    let file = dir.path().join("backup");
    fs::write(
        &file,
        run(&["--armor", "--export-secret-keys", &fingerprint]),
    )
    .unwrap();
    let mut snap = example();
    snap.profile.identity.signing = Some(hobo_core::Signing {
        fingerprint,
        public,
    });
    snap.attach(&file, true).unwrap();
    controller::validate(&snap).unwrap();
    snap.profile.identity.signing.as_mut().unwrap().fingerprint = "0".repeat(40);
    assert!(controller::validate(&snap).is_err());
}
