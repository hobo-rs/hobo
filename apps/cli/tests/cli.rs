use serde_json::Value;
use std::process::Command;

fn invoke(args: &[&str]) -> (bool, Value) {
    let dir = tempfile::tempdir().unwrap();
    let result = Command::new(env!("CARGO_BIN_EXE_hobo"))
        .env("HOBO_HOME", dir.path())
        .args(["--json", "--no-input"])
        .args(args)
        .output()
        .unwrap();
    let json: Value = serde_json::from_slice(&result.stdout).unwrap();
    assert_eq!(
        Some(json["exitCode"].as_i64().unwrap() as i32),
        result.status.code()
    );
    (result.status.success(), json)
}

#[test]
fn update_is_explicit_and_machine_readable() {
    let tag = concat!("v", env!("CARGO_PKG_VERSION"));
    let (ok, status) = invoke(&["update", "--version", tag]);
    assert!(ok);
    assert_eq!(status["result"]["current"], tag);
    assert_eq!(status["result"]["updated"], false);
    assert_eq!(status["result"]["installed"], tag);
    assert_eq!(status["result"]["verified"], false);
    // Explicit verification must reach the installer preflight even at the current version.
    let (ok, result) = invoke(&["update", "--version", tag, "--verify"]);
    assert!(!ok);
    assert!(
        result["result"]["error"]
            .as_str()
            .unwrap()
            .contains("unmanaged installation")
    );
    for args in [
        &["update", "--version", "v0.0.0", "--yes"][..],
        &["update", "--version", "v990.0.0", "--yes"],
        &["update", "--check", "--yes"],
        &["update", "--version", "v1.2.3/../other"],
    ] {
        let (ok, data) = invoke(args);
        assert!(!ok);
        assert_eq!(data["status"], "error");
    }
}

#[test]
fn update_requires_approval_in_scripts() {
    let tmp = tempfile::tempdir().unwrap();
    let binary = tmp
        .path()
        .join(if cfg!(windows) { "hobo.exe" } else { "hobo" });
    std::fs::copy(env!("CARGO_BIN_EXE_hobo"), &binary).unwrap();
    let receipt = format!(
        "v{} {}",
        env!("CARGO_PKG_VERSION"),
        hobo_platform::vault::hash(&std::fs::read(&binary).unwrap())
    );
    std::fs::write(tmp.path().join(".hobo-install"), &receipt).unwrap();
    let output = Command::new(&binary)
        .args(["--json", "update", "--version", "v990.0.0"])
        .output()
        .unwrap();
    assert!(!output.status.success() && output.stderr.is_empty());
    let data: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert!(data["result"]["error"].as_str().unwrap().contains("--yes"));
    assert_eq!(
        std::fs::read_to_string(tmp.path().join(".hobo-install")).unwrap(),
        receipt
    );
}
#[test]
fn verify_rejects_modified_installs_before_network_or_gh_and_hides_shell_traces() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let binary = dir.join(if cfg!(windows) { "hobo.exe" } else { "hobo" });
    std::fs::copy(env!("CARGO_BIN_EXE_hobo"), &binary).unwrap();
    let tag = concat!("v", env!("CARGO_PKG_VERSION"));
    let receipt = format!("{tag} {}\n", "0".repeat(64));
    std::fs::write(dir.join(".hobo-install"), &receipt).unwrap();
    let result = Command::new(&binary)
        .env("HOBO_HOME", dir)
        .args(["--json", "update", "--version", tag, "--verify"])
        .output()
        .unwrap();
    assert!(!result.status.success() && result.stderr.is_empty());
    let data: Value = serde_json::from_slice(&result.stdout).unwrap();
    let reason = data["result"]["error"].as_str().unwrap();
    assert!(
        matches!(
            reason,
            "Existing file modified" | "Existing binary was modified"
        ),
        "{reason}"
    );
    assert_eq!(
        std::fs::read_to_string(dir.join(".hobo-install")).unwrap(),
        receipt
    );
}

#[test]
fn running_cli_recovers_an_interrupted_replacement_before_version_comparison() {
    use hobo_platform::vault::hash;
    use std::fs;
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let binary = dir.join(if cfg!(windows) { "hobo.exe" } else { "hobo" });
    fs::copy(env!("CARGO_BIN_EXE_hobo"), &binary).unwrap();
    let tag = concat!("v", env!("CARGO_PKG_VERSION"));
    let txn = dir.join(".hobo-transaction");
    fs::create_dir(&txn).unwrap();
    let previous = b"older binary";
    let old = format!("v0.0.1 {}\n", hash(previous));
    fs::write(dir.join(".hobo-install"), &old).unwrap();
    fs::write(txn.join("receipt"), &old).unwrap();
    fs::write(
        txn.join("next"),
        format!("{tag} {}\n", hash(&fs::read(&binary).unwrap())),
    )
    .unwrap();
    fs::write(txn.join("previous"), previous).unwrap();
    let result = Command::new(&binary)
        .env("HOBO_HOME", dir)
        .args(["--json", "update", "--version", tag, "--yes"])
        .output()
        .unwrap();
    let json: Value = serde_json::from_slice(&result.stdout).unwrap();
    assert!(!result.status.success());
    assert!(
        json["result"]["error"]
            .as_str()
            .unwrap()
            .contains("interrupted update recovered"),
        "{json}"
    );
    assert_eq!(fs::read(&binary).unwrap(), previous);
    assert_eq!(fs::read_to_string(dir.join(".hobo-install")).unwrap(), old);
    assert!(!txn.exists());
}

#[test]
fn summaries_keep_diagnostics_and_machine_output_separate() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("profile.json"),
        r#"{"schema":1,"identity":{"name":"Example","email":"x@example.org"},"machines":{"demo":{"host":"example.invalid","proxy":17897}}}"#).unwrap();
    let run = |args: &[&str]| {
        let output = Command::new(env!("CARGO_BIN_EXE_hobo"))
            .env("HOBO_HOME", dir.path())
            .args(args)
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        assert!(output.stderr.is_empty());
        let text = String::from_utf8(output.stdout).unwrap();
        assert!(!text.contains('\x1b'));
        text
    };
    let summary = run(&["--plain", "status"]);
    assert_eq!(summary, run(&["status"]));
    assert!(
        summary.contains("Local status") && summary.contains("demo") && summary.contains("17897")
    );
    assert!(!summary.contains("ssh_forward") && !summary.contains("false"));
    let details = run(&["--verbose", "status"]);
    assert!(details.contains("ssh_forward") && details.contains("false"));
    let path = dir.path().join("bundle.json");
    let exported = run(&["export", "demo", "-o", path.to_str().unwrap()]);
    assert!(
        exported.contains("demo  /  Public bundle exported") && exported.contains("bundle.json")
    );
    let json: Value = serde_json::from_str(&run(&["--json", "diff"])).unwrap();
    assert_eq!(
        json,
        serde_json::json!({
            "schema":1, "command":"diff", "status":"ok", "exitCode":0,
            "result":{"git":"Example","email":"x@example.org","machines":["demo"],"fingerprint":null,"unsynced":null}
        })
    );
}

#[test]
fn signing_tests_require_approval_before_ssh() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("profile.json"),
        r#"{"schema":1,"identity":{"name":"Example","email":"x@example.org"},"machines":{"demo":{"host":"example.invalid"}}}"#).unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_hobo"))
        .env("HOBO_HOME", dir.path())
        .env("PATH", dir.path())
        .args(["--json", "test", "demo", "--github"])
        .output()
        .unwrap();
    assert!(!output.status.success());
    let result: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert!(
        result["result"]["error"]
            .as_str()
            .unwrap()
            .contains("requires approval")
    );
}

#[test]
fn no_secret_prompt_on_pipe() {
    let (ok, value) = invoke(&["init", "gh:example/test"]);
    assert!(!ok);
    assert!(
        value["result"]["error"]
            .as_str()
            .unwrap()
            .contains("interactive")
    );
}
#[test]
fn nothing_to_restore() {
    let (ok, value) = invoke(&["restore", "unknown"]);
    assert!(!ok);
    assert_eq!(value["status"], "error");
}

#[test]
fn offline_removal_suspends_batch_sync() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("profile.json"),
        r#"{"schema":1,"identity":{"name":"X","email":"x@example.org"},"machines":{"dev":{"host":"dev"},"test":{"host":"test","state":"paused"}}}"#).unwrap();
    let run = |args: &[&str]| {
        let output = Command::new(env!("CARGO_BIN_EXE_hobo"))
            .env("HOBO_HOME", dir.path())
            .env("PATH", dir.path())
            .arg("--json")
            .args(args)
            .output()
            .unwrap();
        serde_json::from_slice::<Value>(&output.stdout).unwrap()
    };
    assert!(
        run(&["remove", "dev", "--apply"])["result"]["error"]
            .as_str()
            .unwrap()
            .contains("removal pending")
    );
    let result = run(&["sync", "--all", "--apply"]);
    assert_eq!(result["result"]["targets"][0]["skipped"], "pending_removal");
    assert_eq!(result["result"]["targets"][1]["skipped"], "paused");
    assert_eq!(run(&["deploy", "dev"])["status"], "error");
}

#[test]
fn supervisor_is_independent_and_exclusive() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("profile.json"),
        r#"{"schema":1,"identity":{"name":"X","email":"x@example.org"},"machines":{"demo":{"host":"example.invalid","proxy":17897}}}"#).unwrap();
    let run = |args: &[&str]| {
        let out = Command::new(env!("CARGO_BIN_EXE_hobo"))
            .env("HOBO_HOME", dir.path())
            .arg("--json")
            .args(args)
            .output()
            .unwrap();
        serde_json::from_slice::<Value>(&out.stdout).unwrap()
    };
    let start = ["service", "start", "demo", "--local-port", "1"];
    let result = run(&start);
    let status = run(&["status"]);
    let second = run(&start);
    let stopped = run(&["service", "stop", "demo"]);
    assert_eq!(result["exitCode"], 0, "{result}");
    assert_eq!(status["result"]["machines"][0]["supervised"], true);
    assert_eq!(second["exitCode"], 1);
    assert_eq!(stopped["result"]["stopped"], true);
    assert_eq!(
        run(&["status"])["result"]["machines"][0]["supervised"],
        false
    );
}
#[test]
fn reject_malicious_destination() {
    let (ok, _) = invoke(&["add", "evil;echo"]);
    assert!(!ok);
}
use std::process::Output;

fn hobo(args: &[&str]) -> Output {
    let home = tempfile::tempdir().unwrap();
    Command::new(env!("CARGO_BIN_EXE_hobo"))
        .env("HOBO_HOME", home.path())
        .args(args)
        .output()
        .unwrap()
}

#[test]
fn json_errors_are_single_documents() {
    for (args, code) in [
        (vec!["--json", "status"], 1),
        (vec!["deploy", "--json"], 2),
        (vec!["--json", "--quiet", "--verbose", "status"], 2),
    ] {
        let out = hobo(&args);
        assert_eq!(out.status.code(), Some(code));
        assert!(out.stderr.is_empty());
        let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(v["exitCode"], code);
        assert_eq!(v["status"], "error");
        assert!(v["result"]["error"].is_string());
    }
}

#[test]
fn redirected_output_does_not_prompt_or_animate() {
    let out = hobo(&["--color=always", "connect", "dev"]);
    assert!(!out.status.success());
    assert!(out.stdout.is_empty());
    let err = String::from_utf8(out.stderr).unwrap();
    assert!(err.contains("interactive terminal"));
    assert!(!err.contains(['\r', '\x1b']));
}

#[cfg(unix)]
#[test]
fn remove_only_unregisters_unchanged_owned_startup_entries() {
    use std::fs;
    use std::os::unix::fs::PermissionsExt;

    let home = tempfile::tempdir().unwrap();
    let config = home.path().join(".hobo");
    fs::create_dir(&config).unwrap();
    let ctl = home.path().join("systemctl");
    fs::write(&ctl, "#!/bin/sh\necho \"$@\" >> \"$HOME/actions\"\n").unwrap();
    fs::set_permissions(ctl, fs::Permissions::from_mode(0o700)).unwrap();
    fs::write(config.join("profile.json"),
        r#"{"schema":1,"identity":{"name":"X","email":"x@example.org"},"machines":{"demo":{"host":"example.invalid","proxy":17897}}}"#).unwrap();
    let run = |args: &[&str]| {
        let output = Command::new(env!("CARGO_BIN_EXE_hobo"))
            .env_remove("HOBO_HOME")
            .env("HOME", home.path())
            .env("PATH", home.path())
            .arg("--json")
            .args(args)
            .output()
            .unwrap();
        serde_json::from_slice::<Value>(&output.stdout).unwrap()
    };
    let install = ["service", "install", "demo", "--local-port", "7897"];
    let preview = run(&install);
    let entry = std::path::Path::new(preview["result"]["entry"].as_str().unwrap());
    assert!(entry.starts_with(home.path()) && !entry.exists());
    assert_eq!(run(&[&install[..], &["--apply"]].concat())["exitCode"], 0);
    let receipt = config.join("startup/demo.json");
    let original = fs::read(entry).unwrap();
    assert!(receipt.is_file());
    fs::write(entry, "manually edited").unwrap();
    let remove = ["remove", "demo", "--apply"];
    let error = run(&remove);
    assert!(
        error["result"]["error"]
            .as_str()
            .unwrap()
            .contains("entry changed"),
        "{error}"
    );
    assert_eq!(fs::read_to_string(entry).unwrap(), "manually edited");
    assert!(receipt.exists());
    fs::write(entry, original).unwrap();
    let pending = run(&remove);
    assert!(
        pending["result"]["error"]
            .as_str()
            .unwrap()
            .contains("removal pending"),
        "{pending}"
    );
    assert!(!receipt.exists() && !entry.exists());
    // A replacement file without a receipt is not ours, even on retry.
    fs::write(entry, "user owned").unwrap();
    assert_eq!(run(&remove)["exitCode"], 1);
    assert_eq!(fs::read_to_string(entry).unwrap(), "user owned");
    #[cfg(target_os = "linux")]
    assert_eq!(
        fs::read_to_string(home.path().join("actions")).unwrap(),
        "--user enable hobo-demo.service\n--user disable hobo-demo.service\n"
    );
}
