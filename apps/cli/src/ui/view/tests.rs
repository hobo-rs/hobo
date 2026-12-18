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
    assert!(show("doctor", &d).contains("Forward   SSH"));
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
fn alias_in_commands_and_no_second_apply_during_review() {
    let d = json!({"target":"dev@host","changes":[".bashrc"],"mode":"preview","proxy":17897,"proxy_kind":"socks5"});
    let text = show("diff", &d);
    assert!(text.contains("SOCKS5") && text.ends_with("hobo deploy fedora --apply"));
    let review = Screen::new(true, true, 80)
        .summary("deploy", Some("fedora"), &d, "review")
        .unwrap();
    assert!(!review.contains("--apply") && review.contains("\x1b[36m"));
}
