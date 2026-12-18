"""Run with python3 tests/target_test.py from the workspace root."""
import os
import tempfile
import unittest
from pathlib import Path
import subprocess
import json

if "adapter" not in globals():
    adapter = Path("crates/platform/src/target.py").read_text()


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

    def test_symlink(self):
        (self.home/".bashrc").symlink_to("/dev/null")
        self.request(expected=1)


if __name__ == "__main__":
    unittest.main()
