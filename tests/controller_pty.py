"""Exercise the real CLI in two isolated controller homes, using a private local vault."""
import errno
import fcntl
import os
from pathlib import Path
import pty
import secrets
import select
import signal
import struct
import subprocess
import tempfile
import termios
import time

BIN = Path("target/debug/hobo").resolve()
password = secrets.token_hex(20)
updated = secrets.token_hex(20)


def env(home):
    return dict(HOME=str(home), PATH="/usr/bin:/bin", TERM="xterm-256color",
                GIT_CONFIG_NOSYSTEM="1", LANG="C.UTF-8")


def conversation(home, args, events, status=0, plain=True):
    pid, terminal = pty.fork()
    if pid == 0:
        os.chdir(home)
        fcntl.ioctl(0, termios.TIOCSWINSZ, struct.pack("HHHH", 30, 90, 0, 0))
        os.execve(BIN, ["hobo"] + (["--plain"] if plain else []) + args, env(home))
    queue = list(events)
    output = b""
    cursor = 0
    start = time.monotonic()
    try:
        while True:
            if time.monotonic() - start > 55:
                raise TimeoutError("interactive CLI")
            if not select.select([terminal], [], [], 1)[0]:
                continue
            try:
                part = os.read(terminal, 4096)
            except OSError as exc:
                if exc.errno == errno.EIO:
                    break
                raise
            if not part:
                break
            output += part
            if queue:
                prompt, response = queue[0]
                at = output.find(prompt.encode(), cursor)
                if at >= 0:
                    cursor = at + len(prompt)
                    queue.pop(0)
                    time.sleep(.08)
                    os.write(terminal, response if isinstance(response, bytes) else (response + "\n").encode())
        code = os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1])
        pid = None
        assert not queue and code == status, f"unexpected status {code}"
        assert password.encode() not in output and updated.encode() not in output
        assert b"BEGIN OPENSSH PRIVATE KEY" not in output
        if plain:
            assert b"\x1b" not in output
    except Exception:
        step = queue[0][0] if queue else "exit"
        print(f"::error::Controller PTY failed on {args[0]} while waiting for {step}")
        raise
    finally:
        os.close(terminal)
        if pid:
            os.kill(pid, signal.SIGKILL)
            os.waitpid(pid, 0)


def run():
    with tempfile.TemporaryDirectory() as folder:
        base = Path(folder)
        vault = base / "identity.age"
        origin = f"file:{vault}"
        a, b = base / "a", base / "b"
        for home in a, b:
            home.mkdir()
        for name in ("first", "next"):
            subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-f", name, "-N", ""],
                           cwd=a, env=env(a), check=True)
        for key, value in [("user.email", "demo@example.org"), ("user.name", "Example")]:
            subprocess.run(["git", "config", "--global", key, value], cwd=a, env=env(a), check=True)
        conversation(a, ["collect", "--ssh-public", "first.pub"], [])
        remember = ("Select 1-3", "3")
        unlock = ("Vault password:", password)
        approve = ("[y/N]", "y")
        deny = ("[y/N]", "n")
        conversation(a, ["init", origin, "--create", "--ssh-backup", "first"], [
            approve, approve, ("blank cancels", password), ("Repeat password:", password), remember])
        assert b"demo@example.org" not in vault.read_bytes()
        conversation(b, ["init", origin], [("Vault password:", "wrong")], status=1)
        assert not (b / ".hobo/profile.json").exists()
        conversation(b, ["init", origin], [unlock, approve, approve, deny, approve, remember])
        assert "demo@example.org" in (b / ".gitconfig").read_text()
        keys = b / ".ssh/hobo"
        before = {p: p.read_bytes() for p in keys.iterdir()}
        assert len(before) == 2
        conversation(a, ["collect", "--ssh-public", "next.pub"], [])
        conversation(a, ["push", "--ssh-backup", "next"], [unlock, approve, approve])
        conversation(b, ["pull"], [unlock, approve, approve, deny])
        assert all(path.read_bytes() == value for path, value in before.items())
        assert len(list(keys.iterdir())) == 4
        profile = b / ".hobo/profile.json"
        baseline = profile.stat().st_mtime_ns
        conversation(b, ["pull"], [unlock, deny])
        assert profile.stat().st_mtime_ns == baseline
        conversation(a, ["passwd"], [unlock, ("blank cancels", updated), ("Repeat password:", updated), remember])
        conversation(b, ["pull"], [unlock], status=1)
        assert profile.stat().st_mtime_ns == baseline
        conversation(b, ["lock"], [])
        conversation(b, ["pull"], [("Vault password:", updated), deny, ("Esc cancel", b"\r")], plain=False)
        assert (b / ".hobo/link.json").read_text().find('"process"') != -1
        conversation(b, ["init"], [], status=1)
        print("Controller rotation, password change, storage selection and terminal restoration passed")


if __name__ == "__main__":
    run()
