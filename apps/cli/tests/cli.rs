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
