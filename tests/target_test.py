"""Run with python3 tests/target_test.py from the workspace root."""
import os
import tempfile
import unittest
from pathlib import Path
import subprocess
import json

if "adapter" not in globals():
    adapter = Path("crates/platform/src/target.py").read_text()
if "session" not in globals():
    session = Path("crates/platform/src/session.sh").read_text()


class AccountTest(unittest.TestCase):
    def setUp(self):
        box = tempfile.TemporaryDirectory()
        self.addCleanup(box.cleanup)
        self.home = Path(box.name)
        self.env = {"PATH": "/usr/bin:/bin", "HOME": box.name, "GIT_CONFIG_NOSYSTEM": "1"}
        self.identity = {"name": "Example", "email": "dev@example.org"}
        self.target = {"schema": 1, "identity": self.identity, "proxy": 17897}

    def run_tool(self, *args):
        return subprocess.check_output(args, env=self.env, cwd=self.home, text=True)

    def request(self, action="deploy", plan=None, expected=0, **kwargs):
        request = dict(action=action, plan=plan, profile=self.target, **kwargs)
        script = adapter + "\nentry(json.loads(" + repr(json.dumps(request)) + "))\n"
        p = subprocess.run(["python3", "-I", "-"], input=script, capture_output=True,
                           text=True, cwd=self.home, env=self.env)
        self.assertEqual(p.returncode, expected, p.stderr + p.stdout)
        return json.loads(p.stdout)

    def apply(self, action="deploy", **kwargs):
        return self.request(action, self.request(action)["plan"], **kwargs)

    def test_restore_and_drift(self):
        rc = self.home / ".bashrc"
        rc.write_text("# before\n")
        self.apply()
        self.assertEqual(self.request()["changes"], [])
        rc.write_text(rc.read_text() + "# after\n")
        self.apply("restore")
        self.assertEqual(rc.read_text(), "# before\n# after\n")
        self.assertFalse((self.home / ".gitconfig").exists())

    def test_changed_after_preview(self):
        plan = self.request()["plan"]
        (self.home / ".bashrc").write_text("# manual")
        self.request(plan=plan, expected=1)
        self.assertFalse((self.home / ".gitconfig").exists())

    def test_proxy_protocol(self):
        for kind, scheme in (("socks5", "socks5h"), ("https", "https"), ("http", "http")):
            self.target["proxy_kind"] = kind
            self.apply()
            self.assertIn(f"{scheme}://127.0.0.1:17897", (self.home / ".bashrc").read_text())
        self.target["proxy_kind"] = "invalid"
        self.request(expected=1)
        self.assertIn("http://127.0.0.1:17897", (self.home / ".bashrc").read_text())

    def test_fail_closed(self):
        self.apply()
        rc = self.home / ".bashrc"
        rc.write_text(rc.read_text().replace("17897", "12345"))
        self.request("restore", expected=1)
        self.assertIn("12345", rc.read_text())

    def test_login(self):
        self.run_tool("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", "id")
        key = " ".join((self.home/"id.pub").read_text().split()[:2])
        self.identity["ssh_public"] = key
        auth = self.home / ".ssh/authorized_keys"
        auth.parent.mkdir()
        auth.write_text("# manual")
        self.apply(expected=1)
        self.apply(authorize=True)
        self.assertIn(key, auth.read_text())
        self.apply("clean", authorize=True, expected=1)
        self.apply("clean", authorize=True, alternate=True)
        self.assertEqual(auth.read_text(), "# manual")
        auth.write_text("restrict " + key + "\n")
        self.apply()
        self.assertEqual(auth.read_text(), "restrict " + key + "\n")

    def test_sign(self):
        self.addCleanup(self.run_tool, "gpgconf", "--kill", "gpg-agent")
        self.run_tool("gpg", "--batch", "--passphrase", "", "--quick-generate-key",
                      "Test <dev@example.org>", "ed25519", "sign", "1d")
        info = self.run_tool("gpg","--with-colons","--list-keys")
        fp = next(s.split(":")[9] for s in info.splitlines() if s.startswith("fpr:"))
        self.identity["signing"] = {"fingerprint":fp, "public":self.run_tool("gpg","--armor","--export",fp)}
        self.apply()
        self.assertEqual(self.request()["changes"], [])
        self.run_tool("git","init","-q")
        self.run_tool("git","commit","--allow-empty","-qm","test")
        self.run_tool("git","tag","-m","test","test")
        for cmd, ref in [("verify-commit","HEAD"),("verify-tag","test")]:
            self.run_tool("git",cmd,ref)
        self.assertIn(fp, self.run_tool("git","log","-1","--format=%GF"))

        # Stand in for SSH's Unix socket relay using the disposable agent only.
        # The session must sign via its extra socket with an empty GNUPGHOME.
        extra = self.run_tool("gpgconf", "--list-dirs", "agent-extra-socket").strip()
        directory = self.home / "session"
        directory.mkdir(mode=0o700)
        (directory / "forward").symlink_to(extra)
        shell = self.home / "shell"
        shell.write_text("""#!/bin/bash
set -eu
test "$GNUPGHOME" = "$HOME/session/gnupg"
git commit --allow-empty -qm forwarded
git tag -m forwarded forwarded
git verify-commit HEAD
git verify-tag forwarded
test ! -d "$GNUPGHOME/private-keys-v1.d"
""")
        shell.chmod(0o700)
        out = subprocess.run(["bash", "-c", session, "hobo", directory],
                             env={**self.env, "SHELL": str(shell)}, cwd=self.home,
                             text=True, capture_output=True, timeout=20)
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertFalse(directory.exists())
        self.assertEqual(fp, self.run_tool("git","log","-1","--format=%GF").strip())

    def test_key_rotation(self):
        auth = self.home / ".ssh/authorized_keys"
        def key(name):
            self.run_tool("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", name)
            return " ".join((self.home / (name + ".pub")).read_text().split()[:2])
        first, second = key("one"), key("two")
        self.identity["ssh_public"] = first
        self.apply(authorize=True)
        self.identity["ssh_public"] = second
        self.apply(authorize=True)
        self.assertIn(first, auth.read_text())
        self.assertIn(second, auth.read_text())
        self.assertFalse(self.request()["changes"])
        preview = self.request(alternate=True)
        self.assertEqual(len(preview["retiring_logins"]), 1)
        self.request(plan=preview["plan"], authorize=True, alternate=True)
        self.assertNotIn(first, auth.read_text())
        self.assertIn(second, auth.read_text())

    def test_baseline_binding(self):
        rc = self.home / ".bashrc"
        rc.write_text("original")
        rc.chmod(0o640)
        plan = self.request()["plan"]
        rc.chmod(0o600)
        self.request(plan=plan, expected=1)
        self.apply()
        self.target["proxy"] = 18181
        self.apply()
        state = self.home / ".config/hobo/deployment.json"
        manifest = json.loads(state.read_bytes())
        self.assertEqual(manifest[".bashrc"]["mode"], 0o600)
        manifest["owner"] = [0, "/other"]
        state.write_text(json.dumps(manifest))
        self.request("restore", expected=1)

    def test_symlink(self):
        (self.home/".bashrc").symlink_to("/dev/null")
        self.request(expected=1)

    def test_missing_baseline_never_reports_cleanup(self):
        self.apply()
        (self.home / ".config/hobo/deployment.json").unlink()
        self.request("clean", expected=1)
        self.request("restore", expected=1)
        self.assertIn("17897", (self.home / ".bashrc").read_text())


if __name__ == "__main__":
    unittest.main()
