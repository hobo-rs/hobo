"""Release policy tests. No credentials or external calls."""
import sys
import tempfile
from pathlib import Path
from unittest import TestCase, main
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from package import TAG, ARCHIVES, scripts, inventory
from release import should_promote, verify_assets, digest, signature


class ReleaseTest(TestCase):
    def test_semver(self):
        for valid in ("v0.1.0", "v1.2.3-rc.1", "v9.10.1-alpha.0"):
            self.assertTrue(TAG.fullmatch(valid))
        for bad in ("v1.2.3+meta", "v01.0.0", "v0.1.0-01", "v0.0.1/x", "v1", "1.2.3", "v1.0.0-"):
            self.assertFalse(TAG.fullmatch(bad))
        releases = [dict(draft=False, prerelease=False, tag_name="v1.9.3")]
        self.assertTrue(should_promote("v1.10.0", releases))
        self.assertFalse(should_promote("v2.0.0-rc.2", releases))
        self.assertFalse(should_promote("v1.8.0", releases))

    def test_inventory(self):
        with tempfile.TemporaryDirectory() as folder:
            dest = Path(folder)
            scripts(dest, "v0.1.0")
            with self.assertRaises(ValueError):
                inventory(dest)
            for name in ARCHIVES:
                (dest / name).write_bytes(name.encode())
            inventory(dest)
            self.assertEqual(len((dest / "SHA256SUMS").read_text().splitlines()), 8)
            inventory(dest, True)
            (dest / ARCHIVES[1]).write_bytes(b"modified")
            with self.assertRaises(ValueError):
                inventory(dest, True)

    @patch("release.subprocess.check_output", return_value=b"old")
    def test_no_clobber(self, _):
        draft = {"assets": [dict(name="one", state="uploaded", id=1)]}
        self.assertEqual(verify_assets(draft, {"one": digest(b"old"), "two": digest(b"2")}), {"two"})
        with self.assertRaises(ValueError):
            verify_assets(draft, {"one": digest(b"new")})

    @patch("release.subprocess.run")
    def test_untrusted_signer(self, run):
        run.return_value.stderr = "[GNUPG:] VALIDSIG FINGERPRINT 123"
        signature("tag", "example", "FINGERPRINT")
        with self.assertRaises(ValueError):
            signature("tag", "example", "DIFFERENT")
        run.return_value.stderr += "\n[GNUPG:] EXPKEYSIG FINGERPRINT"
        with self.assertRaises(ValueError):
            signature("tag", "example", "FINGERPRINT")


if __name__ == "__main__":
    main()
