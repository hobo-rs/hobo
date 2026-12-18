"""Tag gate and publication of the byte-for-byte tested files only."""
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time
import tomllib
import urllib.request

from package import TAG, inventory, require

REPO = "hobo-rs/hobo"
API = f"repos/{REPO}"
DIST = Path("dist")


def run(*args):
    return subprocess.check_output(args, text=True).strip()


def api(path, data=None):
    cmd = ["gh", "api", f"{API}/{path}"]
    if data is None:
        return json.loads(run(*cmd))
    return json.loads(subprocess.check_output(cmd + ["--method", "PATCH", "--input", "-"],
                                              input=json.dumps(data), text=True))


def signature(kind, ref, fingerprint):
    result = subprocess.run(["git", "verify-" + kind, "--raw", ref],
                            check=True, text=True, capture_output=True)
    valid = []
    for line in result.stderr.splitlines():
        fields = line.split()
        if len(fields) < 2 or fields[0] != "[GNUPG:]":
            continue
        require(fields[1] not in {"BADSIG", "EXPSIG", "EXPKEYSIG", "REVKEYSIG", "ERRSIG"},
                "invalid or expired release signature")
        if fields[1] == "VALIDSIG":
            valid.append(fields[2])
    require(valid == [fingerprint], f"untrusted {kind} signer")


def gate(tag, sha):
    ref = "refs/tags/" + tag
    require(run("git", "cat-file", "-t", ref) == "tag", "need an annotated tag")
    require(run("git", "rev-parse", ref + "^{commit}") == sha == run("git", "rev-parse", "HEAD"),
            "tag and checked out commit differ")
    headers = run("git", "cat-file", "tag", ref).partition("\n\n")[0].splitlines()
    require("tag " + tag in headers and "object " + sha in headers and "type commit" in headers,
            "invalid signed tag header")
    subprocess.run(["git", "merge-base", "--is-ancestor", sha, "origin/main"], check=True)
    version = tomllib.loads(Path("Cargo.toml").read_text())["workspace"]["package"]["version"]
    require(tag == "v" + version, "workspace version mismatch")
    fp = os.environ["RELEASE_FINGERPRINT"].strip().upper()
    require(re.fullmatch(r"[A-F0-9]{40}(?:[A-F0-9]{24})?", fp), "missing signing fingerprint")
    key = os.environ["RELEASE_PUBLIC_KEY"].strip()
    require(key.startswith("-----BEGIN PGP PUBLIC KEY BLOCK-----") and "PRIVATE KEY" not in key,
            "configure the maintainer public key")
    with tempfile.TemporaryDirectory() as home:
        os.environ["GNUPGHOME"] = home
        subprocess.run(["gpg", "--batch", "--no-autostart", "--import"], input=key,
                       text=True, check=True)
        signature("commit", sha, fp)
        signature("tag", ref, fp)


def check_ref(tag, sha):
    ref = api("git/ref/tags/" + tag)["object"]
    require(ref["type"] == "tag", "missing signed tag")
    obj = api("git/tags/" + ref["sha"])["object"]
    require(obj["type"]=="commit" and obj["sha"]==sha, "tag has changed")


def stable_version(tag):
    if TAG.fullmatch(tag) and "-" not in tag:
        return tuple(map(int, tag[1:].split(".")))
    return ()


def should_promote(tag, releases):
    return bool(stable_version(tag)) and all(
        stable_version(r["tag_name"]) < stable_version(tag)
        for r in releases if not r["draft"] and not r["prerelease"]
    )


def digest(data):
    return hashlib.sha256(data).hexdigest()


def verify_assets(release, expected):
    known = set()
    for asset in release["assets"]:
        name = asset["name"]
        require(name in expected and name not in known and asset["state"] == "uploaded",
                "unexpected, duplicate or incomplete asset")
        known.add(name)
        content = subprocess.check_output(["gh", "api", "-H", "Accept: application/octet-stream",
                                           f"{API}/releases/assets/{asset['id']}"])
        require(digest(content) == expected[name], f"asset conflict: {name}")
    return expected.keys() - known


def check_download(path, expected):
    for attempt in range(4):
        try:
            with urllib.request.urlopen(f"https://github.com/{REPO}/releases/{path}", timeout=60) as r:
                require(r.geturl().startswith("https://") and digest(r.read()) == expected,
                        f"published asset mismatch: {path}")
            return
        except OSError:
            if attempt == 3:
                raise
            time.sleep(4)


def publish(tag, sha):
    inventory(DIST, verify=True)
    expected = {p.name: digest(p.read_bytes()) for p in DIST.iterdir()}
    check_ref(tag, sha)
    pages = json.loads(run("gh", "api", "--paginate", "--slurp", API + "/releases?per_page=100"))
    releases = [item for page in pages for item in page]
    matches = [r for r in releases if r["tag_name"] == tag]
    require(len(matches) <= 1, "ambiguous drafts")
    prerelease = "-" in tag
    promote = should_promote(tag, releases)
    if not matches:
        notes = (f"Commit {sha}. Native x64 and ARM64 binaries for Windows, macOS and Linux (glibc).\n"
                 "Download install.sh or install.ps1 from this release. Verify with SHA256SUMS "
                 "and gh attestation verify before running. No Authenticode signing or macOS notarization.")
        cmd = ["gh", "release", "create", tag, "--repo", REPO, "--draft", "--target", sha,
               "--verify-tag", "--generate-notes", "--notes", notes, "--title", "Hobo " + tag]
        if prerelease:
            cmd.append("--prerelease")
        subprocess.run(cmd, check=True)
        drafts=[r for r in api("releases?per_page=100") if r["tag_name"]==tag and r["draft"]]
        require(len(drafts)==1,"cannot resolve the new draft")
        release_id=str(drafts[0]["id"])
    else:
        release_id = str(matches[0]["id"])
    endpoint = "releases/" + release_id
    release = api(endpoint)
    require(release["tag_name"] == tag and release["prerelease"] == prerelease,
            "unexpected release metadata")
    missing = verify_assets(release, expected)
    if release["draft"]:
        require(release["target_commitish"] == sha, "draft target mismatch")
        if missing:
            subprocess.run(["gh", "release", "upload", tag, "--repo", REPO,
                            *[str(DIST / n) for n in sorted(missing)]], check=True)
        require(not verify_assets(api(endpoint), expected), "missing assets")
        check_ref(tag, sha)
        api(endpoint, {"draft": False, "prerelease": prerelease,
                       "make_latest": "true" if promote else "false"})
    else:
        require(not missing, "incomplete published release")
        promote = not prerelease and api("releases/latest")["tag_name"] == tag
    for name, checksum in expected.items():
        check_download(f"download/{tag}/{name}", checksum)
        if promote and name in ("install.sh", "install.ps1", "SHA256SUMS"):
            check_download("latest/download/" + name, checksum)


if __name__ == "__main__":
    tag = os.environ["GITHUB_REF_NAME"]
    sha = os.environ["GITHUB_SHA"]
    require(os.environ["GITHUB_REPOSITORY"] == REPO and os.environ["GITHUB_REF_TYPE"] == "tag",
            "only release tags in the original repository")
    require(TAG.fullmatch(tag) and re.fullmatch("[a-f0-9]{40}", sha), "invalid release reference")
    {"gate": gate, "publish": publish}[sys.argv[1]](tag, sha)
