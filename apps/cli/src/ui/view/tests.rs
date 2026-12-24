use super::*;
use serde_json::json;

fn show(cmd: &str, data: &Value) -> String {
    Screen::new(true, false, 80)
        .summary(cmd, Some("fedora"), data, "ok")
        .unwrap()
}
fn probe() -> Value {
    json!({"user":"root","target":"fedora","system":"Linux","shell":"bash","arch":"x86_64","tools":{"curl":true,"git":true},
        "proxy":17897,"tcp":true,"loopback_owned":true,"signing_profile":false,"ssh_agent":true,
        "listeners":[{"family":"tcp","scope":"loopback","uid":0}]})
}

#[test]
fn checks_report_only_measured_results() {
    let mut d = json!({"target":"fedora","failed":0,"checks":{"mode":"signing","ssh":"verified","gpg":"verified","github":"skipped","commit":"verified","tag":"verified","fingerprint":"ABC"}});
    let text = show("test", &d);
    assert!(text.contains("Checks passed") && text.contains("ABC") && !text.contains("GitHub"));
    d["checks"]["commit"] = json!("failed");
    d["checks"]["tag"] = json!("skipped");
    d["failed"] = json!(2);
    let text = show("test", &d);
    assert!(
        text.contains("Check required")
            && text.contains("Skipped")
            && !text.contains("matches the profile key")
    );
}
#[test]
fn distinguish_tcp_https_and_agent_access() {
    let mut d = probe();
    assert_eq!(
        show("add", &json!({"registered":"fedora","probe":d})),
        "✓  root@fedora  /  Registered\n│  System    Linux x86_64  /  bash\n│  Proxy     HTTP 127.0.0.1:17897  TCP reachable\n└  hobo doctor fedora --check-proxy"
    );
    d["https"] = json!(true);
    assert_eq!(
        show("doctor", &d),
        "✓  root@fedora  /  SSH connected\n│  System    Linux x86_64  /  bash\n│  Proxy     HTTP 127.0.0.1:17897  HTTPS verified\n│  Signing   No Hobo signing key deployed\n└  hobo diff fedora"
    );
    d["ssh_forward"] = json!(true);
    assert!(show("doctor", &d).contains("Session   SSH"));
}
#[test]
fn existing_forward_is_distinct_from_temporary_test() {
    let mut d = probe();
    d["signing_profile"] = json!(true);
    d["signing"] = json!({"wrapper":"current","home":"isolated","git_config":"verified",
        "source":"external","socket":"present","agent":"verified","mapping":"missing",
        "public_key":"verified","signing_key":"skipped","default_keyboxd":"enabled"});
    d["checks"] = json!({"mode":"agents","gpg":"verified"});
    let text = show("doctor", &d);
    assert!(text.contains("~/.ssh/dev-gpg.sock") && text.contains("keyboxd"));
    assert!(text.contains("create the missing link") && text.contains("Separate temporary"));
    assert!(!text.contains("no Hobo GPG session"));
}

#[test]
fn actionable_issues() {
    let mut d = probe();
    d["https"] = json!(false);
    d["issues"] = json!([{"code":"MISSING_TOOL","tool":"curl"},{"code":"PROXY_OFFLINE","next":["hobo","proxy","--check"]}]);
    let text = show("doctor", &d);
    assert!(
        text.contains("Install on fedora  curl")
            && text.contains("HTTPS failed")
            && text.ends_with("hobo proxy --check")
    );
    d["loopback_owned"] = json!(false);
    d["issues"] = json!([{"code":"UNSAFE_LISTENER"}]);
    let text = show("doctor", &d);
    assert!(
        text.contains("Unsafe listener")
            && !text.contains("reachable")
            && !text.contains("hobo daemon")
    );
}
#[test]
fn preview_preserves_authorization_and_action_boundaries() {
    let fp = "ABCDEF0123456789ABCDEF0123456789ABCDEF01";
    let d = json!({"mode":"preview","target":"dev@host","changes":[".gitconfig",".ssh/authorized_keys"],
        "files":{".gitconfig":"update",".ssh/authorized_keys":"add"},"signer":fp,"signing_change":true,
        "login_change":true,"login_fingerprint":"SHA256:full","retiring_logins":["SHA256:previous"]});
    for width in [40, 64, 80, 120] {
        let text = Screen::new(false, true, width)
            .summary("diff", Some("fedora"), &d, "ok")
            .unwrap();
        for s in [
            fp,
            "fedora (dev@host)",
            "SHA256:full",
            "SHA256:previous",
            "~  .gitconfig",
            "+  .ssh/authorized_keys",
            "Verify another login",
        ] {
            assert!(text.contains(s), "{text}");
        }
        assert!(text.is_ascii() && !text.contains('\x1b') && !text.contains("--apply"));
    }
    let d = json!({"target":"fedora","changes":[],"mode":"preview"});
    assert_eq!(show("diff", &d), "✓  fedora  /  No changes");
    assert!(show("remove", &d).contains("remove this registration"));
}
#[test]
fn conflicts_are_visible_even_without_managed_changes() {
    let mut d = json!({"mode":"preview","target":"fedora","changes":[],"conflicts":[".zshenv:6 may override SSH_AUTH_SOCK"]});
    for files in [json!([]), json!([".bashrc"])] {
        d["changes"] = files;
        let text = show("diff", &d);
        assert!(
            text.contains(".zshenv:6") && !text.contains("--apply") && !text.contains("No changes")
        );
    }
}
#[test]
fn alias_in_commands_and_no_second_apply_during_review() {
    let d = json!({"target":"dev@host","changes":[".bashrc"],"mode":"preview","proxy":17897,"proxy_kind":"socks5"});
    let text = show("diff", &d);
    assert!(text.contains("SOCKS5") && text.ends_with("hobo deploy fedora --apply"));
    let review = Screen::new(true, true, 80)
        .summary("deploy", Some("fedora"), &d, "review")
        .unwrap();
    assert!(!review.contains("--apply") && review.contains("\x1b[36m"));
}

#[test]
fn status_adapts_without_inventing_connectivity() {
    let mut machines = json!({"machines":[{"alias":"fedora","state":"active","proxy":17897,"ssh_forward":false,"gpg_forward":false}]});
    let local = show("status", &machines);
    assert!(
        local.contains("17897")
            && local.ends_with("hobo status --live")
            && !local.contains("Online")
    );
    let m = &mut machines["machines"][0];
    m["ssh"] = json!("online");
    m["tcp"] = json!(true);
    m["loopback_owned"] = json!(true);
    m["configuration"] = json!("changes");
    for size in [40, 64, 80, 120] {
        let text = Screen::new(true, false, size)
            .summary("status", None, &machines, "ok")
            .unwrap();
        assert!(text.lines().all(|s| s.width() < size), "{text}");
        assert!(text.contains("TCP open") && !text.contains("HTTPS") && text.contains("Changes"));
        assert_eq!(text.contains("Target"), size >= 60);
    }
    assert!(show("status", &json!({"machines":[]})).contains("No machines"));
}
#[test]
fn sync_keeps_partial_failures_and_hides_routine_fields() {
    let d = json!({"targets":[{"target":"a","changes":[],"signer":"irrelevant"},
        {"target":"b","error":"host unavailable"},{"target":"c","skipped":"pending_removal"},
        {"target":"d","mode":"preview","changes":[".gitconfig"]}]});
    let output = show("sync", &d);
    assert!(output.contains("1 failed  /  1 skipped  /  1 pending  /  1 current"));
    assert!(output.contains("hobo doctor b") && output.contains("Removal pending"));
    assert!(!output.contains("irrelevant"));
    assert!(show("sync", &json!({"target":"x","skipped":"paused"})).contains("Paused"));
}
#[test]
fn hide_opaque_revision_not_storage_policy() {
    let d = json!({"storage":"system","vault":"gh:demo/vault","revision":"opaque"});
    let text = show("init", &d);
    assert!(text.contains("System keychain") && !text.contains("opaque"));
    assert!(show("diff", &json!({"unsynced":false,"machines":[]})).contains("matches last sync"));
    assert!(show("diff", &json!({"unsynced":null})).contains("No vault linked"));
}
