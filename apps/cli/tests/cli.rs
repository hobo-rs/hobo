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
