"""Embedded, isolated Linux account adapter. Only the controller supplies code."""
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

os.umask(0o077)
home = Path.home().resolve()
os.chdir(home)
root = Path(".config/hobo")
state_file = root / "deployment.json"
git_file = Path(".gitconfig")
rc = Path(".bashrc")
auth = Path(".ssh/authorized_keys")
ring = root / "signing.gpg"
wrapper = root / "git-gpg"
paths = [ring, wrapper, git_file, rc, auth]
begin = b"# >>> hobo managed >>>\n"
end = b"# <<< hobo managed <<<\n"


def check(ok, message):
    if not ok:
        raise ValueError(message)


def read(path):
    for p in [path, *path.parents]:
        check(not p.is_symlink(), f"refusing symlink: {p}")
    if not path.exists():
        return None
    st = path.stat()
    check(path.is_file() and st.st_uid == os.getuid() and st.st_nlink == 1
          and st.st_size <= 4*1024*1024, f"unsafe or oversized file: {path}")
    return path.read_bytes()


def replace(path, data, mode):
    if data is None:
        path.unlink(missing_ok=True)
        return
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as f:
        tmp = Path(f.name)
        try:
            os.fchmod(f.fileno(), mode)
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
            f.close()
            os.replace(tmp, path)
        finally:
            tmp.unlink(missing_ok=True)


def command(args, data=None):
    result = subprocess.run(args, input=data or b"", capture_output=True, timeout=15)
    check(result.returncode == 0, f"{args[0]} validation failed")
    return result.stdout


def desired(profile):
    identity = profile["identity"]
    git = {"user.name": identity["name"], "user.email": identity["email"],
           "core.autocrlf": "input"}
    if identity.get("branch"):
        git["init.defaultBranch"] = identity["branch"]
    parts = {}
    with tempfile.TemporaryDirectory() as d:
        tmp = Path(d)
        if identity.get("ssh_public"):
            key = identity["ssh_public"].encode("ascii")
            fp = command(["ssh-keygen", "-lf", "-"], key + b"\n").split()[1]
            parts[auth] = key + b" hobo:" + fp + b"\n"
        if identity.get("signing"):
            signing = identity["signing"]
            fp = signing["fingerprint"].upper()
            gpg = ["gpg", "--batch", "--homedir", d, "--no-autostart"]
            command(gpg + ["--import"], signing["public"].encode())
            public = command(gpg + ["--export", fp])
            check(public, "GPG fingerprint mismatch")
            parts[ring] = public
            parts[wrapper] = (b'#!/bin/sh\nexec gpg --no-autostart --no-default-keyring '
                              b'--keyring "$HOME/.config/hobo/signing.gpg" "$@"\n')
            check(re.fullmatch(r"/[a-zA-Z0-9_./-]+", str(home)), "unsupported signing home")
            git.update({"gpg.format": "openpgp", "gpg.program": str(home / wrapper),
                        "gpg.openpgp.program": str(home / wrapper),
                        "user.signingkey": fp, "commit.gpgsign": "true", "tag.gpgsign": "true"})
        for key, value in git.items():
            command(["git", "config", "--file", str(tmp / "git"), key, value])
        parts[git_file] = (tmp / "git").read_bytes()
    if profile.get("proxy"):
        port = int(profile["proxy"])
        check(0 < port < 65536, "invalid port")
        kind = profile.get("proxy_kind", "http")
        check(kind in ("http","https","socks5"), "invalid proxy protocol")
        scheme = "socks5h" if kind == "socks5" else kind
        endpoint = f"{scheme}://127.0.0.1:{port}"
        parts[rc] = (f"export HTTP_PROXY={endpoint} HTTPS_PROXY={endpoint}\n"
                     'export http_proxy="$HTTP_PROXY" https_proxy="$HTTPS_PROXY"\n'
                     'export ALL_PROXY="$HTTP_PROXY" all_proxy="$HTTP_PROXY"\n'
                     'export NO_PROXY="${NO_PROXY:-localhost,127.0.0.1,::1}"\n'
                     'export no_proxy="$NO_PROXY"\n').encode()
    return parts


def digest(data):
    return hashlib.sha256(data).hexdigest()


def managed(current, record, path):
    check(current.count(begin) == current.count(end) == 1, f"missing or duplicated block: {path}")
    start = current.index(begin)
    stop = current.index(end) + len(end)
    if record["newline"]:
        check(start > 0 and current[start-1:start] == b"\n", f"edited boundary: {path}")
        start -= 1
    check(digest(current[start:stop]) == record["hash"], f"manual edit in {path}")
    return start, stop


def rotate(old, record, parts, retire):
    """A replacement is staged alongside previous keys before any retirement."""
    if not record:
        return [], []
    check(old, "managed login file missing")
    start, stop = managed(old, record, auth)
    keys = old[start:stop].split(begin)[1].split(end)[0].splitlines(keepends=True)
    candidate = parts.get(auth)
    current = (old[:start] + old[stop:]).split()
    if candidate and candidate.split()[1] in current:
        # An existing restricted grant must not be broadened.
        parts.pop(auth)
        candidate = None
    if candidate and (not retire or candidate not in keys):
        retained = [line for line in keys if line != candidate and line.split()[1] not in current]
        parts[auth] = b"".join(retained + [candidate])
    previous = [k.split(b"hobo:")[-1].strip().decode() for k in keys]
    dropped = [fp for fp in previous if fp.encode() not in parts.get(auth, b"")]
    return previous, dropped


def merge(path, old, record, part, restore):
    """Only touch exact managed blocks. Never store or restore unrelated secrets."""
    current = old or b""
    if path in (ring, wrapper):
        if record:
            check(old is not None and digest(old) == record["hash"], f"manual edit: {path}")
        else:
            check(old is None or part is None, f"unmanaged file: {path}")
        if not record and part is None:
            return old, None
        return part, {"hash": digest(part)} if part else None
    if record:
        start, stop = managed(current, record, path)
        current = current[:start] + current[stop:]
    elif part:
        check(begin not in current and end not in current, f"untracked Hobo block: {path}")
    else:
        return old, None
    existed = record["existed"] if record else old is not None
    if part and path == auth and part.split()[1] in current.split():
        # Preserve any restricted or previously installed authorization.
        part = None
    if not part:
        if not current and not existed and (restore or path != auth):
            return None, None
        return current, None
    newline = bool(current and path != rc and not current.endswith(b"\n"))
    block = (b"\n" if newline else b"") + begin + part + end
    if record and digest(block) == record["hash"]:
        return old, record
    return (block + current if path == rc else current + block), {
        "hash": digest(block), "newline": newline, "existed": existed}


def main(request):
    action = request["action"]
    check(action in ("deploy", "restore", "clean"), "unknown action")
    lock = os.open(home, os.O_RDONLY)
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        return transaction(request, action)
    finally:
        os.close(lock)


def transaction(request, action):
    if action == "deploy" and not git_file.exists():
        check(not Path(".config/git/config").exists(), "existing XDG gitconfig; refusing to shadow")
    before = {p: read(p) for p in paths + [state_file]}
    modes = {p: p.stat().st_mode & 0o777 if data is not None else
             (0o700 if p == wrapper else 0o600) for p, data in before.items()}
    records = json.loads(before[state_file] or b"{}")
    owner = [os.getuid(), str(home)]
    check(isinstance(records, dict) and records.get("owner", owner) == owner,
          "deployment belongs to another account")
    if action == "restore":
        check(before[state_file] is not None, "no deployment baseline")
    parts = desired(request["profile"]) if action == "deploy" else {}
    previous, dropped = rotate(before[auth], records.get(str(auth)), parts, request.get("alternate"))
    after, manifest = {}, {}
    for path in paths:
        baseline = records.get(str(path), {})
        if not baseline and path in (auth, rc, git_file):
            check(begin not in (before[path] or b"") and end not in (before[path] or b""),
                  f"untracked Hobo block: {path}")
        if "mode" in baseline:
            check(baseline["mode"] == modes[path], f"manual permission change: {path}")
        value, record = merge(path, before[path], records.get(str(path)),
                              parts.get(path), action == "restore")
        after[path] = value
        if record:
            record["mode"] = modes[path]
            manifest[str(path)] = record
    if manifest:
        manifest["owner"] = owner
    after[state_file] = json.dumps(manifest, sort_keys=True).encode() if manifest else None
    changed = [p for p in after if before[p] != after[p]]
    token = digest(json.dumps([(str(p), modes[p], digest(v) if v is not None else None,
                                digest(after[p]) if after[p] is not None else None)
                               for p, v in before.items()]).encode())
    result = {"changes": [str(p) for p in changed], "plan": token,
              "files": {str(p): "remove" if after[p] is None else
                        ("add" if before[p] is None else "update") for p in changed},
              "previous_logins": previous, "retiring_logins": dropped,
              "login_change": auth in changed, "signing_change": ring in changed}
    if auth in parts:
        result["login_fingerprint"] = parts[auth].decode().split("hobo:")[-1].strip()
    if not request.get("plan"):
        return result
    check(request["plan"] == token, "configuration changed after preview")
    if auth in changed:
        check(request.get("authorize"), "login key change requires explicit authorization")
        if dropped:
            check(request.get("alternate"), "verify alternate login before removing old access")
    done = []
    try:
        for p in changed:
            check(read(p) == before[p], f"concurrent edit: {p}")
            if before[p] is not None:
                check(p.stat().st_mode & 0o777 == modes[p], f"permission change: {p}")
            replace(p, after[p], modes[p])
            done.append(p)
        for p in changed:
            check(read(p) == after[p], f"verification failed: {p}")
    except Exception:
        for p in reversed(done):
            if read(p) == after[p]:
                replace(p, before[p], modes[p])
        raise
    return result


def entry(request):
    try:
        print(json.dumps(main(request)))
    except (OSError, ValueError, subprocess.SubprocessError, KeyError) as e:
        print(json.dumps({"error": str(e) if isinstance(e, ValueError) else type(e).__name__}))
        sys.exit(1)
