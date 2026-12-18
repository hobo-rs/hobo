"""Linux CI only. A disposable loopback sshd, two agent identities and a local bare repo."""
import getpass
import json
import os
from pathlib import Path
import shlex
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
from contextlib import ExitStack, closing

BIN = Path("target/debug/hobo").resolve()
assert os.environ.get("GITHUB_ACTIONS") == "true" and os.getuid() != 0


def port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def wait_for(test, seconds=20):
    start = time.monotonic()
    while time.monotonic() - start < seconds:
        if test():
            return
        time.sleep(0.2)
    raise RuntimeError(f"timeout waiting for {test.__name__}")


def echo(server):
    try:
        while True:
            conn, _ = server.accept()
            with conn:
                conn.settimeout(2)
                data = conn.recv(32)
                if data:
                    conn.sendall(b"proxy:" + data)
    except OSError:
        return


def available(number):
    try:
        with socket.create_connection(("127.0.0.1", number), timeout=1) as sock:
            sock.sendall(b"fixture")
            return sock.recv(32) == b"proxy:fixture"
    except OSError:
        return False


def check():
    with ExitStack() as stack:
        base = Path(stack.enter_context(tempfile.TemporaryDirectory(dir=Path.home())))
        controller, remote, tools = base / "controller", base / "target", base / "tools"
        for p in (controller, remote, tools):
            p.mkdir(mode=0o700)
        env = dict(PATH=str(tools) + ":/usr/bin:/bin", HOME=str(controller),
                   HOBO_HOME=str(controller / "hobo"), SSH_AUTH_SOCK=os.environ["SSH_AUTH_SOCK"],
                   GIT_CONFIG_NOSYSTEM="1", LANG="C.UTF-8")
        assert not list(controller.iterdir())

        def run(*args, ok=True, interactive=False):
            r = subprocess.run(args, env=env, cwd=controller, capture_output=True, timeout=50,
                               stdin=subprocess.DEVNULL, text=True)
            if (r.returncode == 0) != ok:
                if interactive:
                    print(r.stdout[-1600:], file=sys.stderr)
                detail = (r.stderr + " " + r.stdout)[-300:].replace("\n", " ")
                raise RuntimeError(f"{Path(args[0]).name} {args[1]} failed {detail}")
            return r.stdout

        def hobo(*args, ok=True):
            return json.loads(run(BIN, "--json", *args, ok=ok))["result"]

        for key in ("host", "login", "git"):
            run("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", key)
        run("ssh-add", "git")
        # Only the login key is available as a file in the controller config.
        # The Git host uses an agent with the public selector in the target home.
        auth = base / "authorized_keys"
        auth.write_text((controller / "login.pub").read_text() + (controller / "git.pub").read_text())
        (remote / "git.pub").write_text((controller / "git.pub").read_text())
        ssh_port = port()
        known = base / "known"
        known.write_text(f"[127.0.0.1]:{ssh_port} " + (controller / "host.pub").read_text())
        config = base / "config"
        config.write_text(f"""Host demo second
  IdentityFile {controller}/login
Host fixture-git
  IdentityFile {remote}/git.pub
Host *
  HostName 127.0.0.1
  Port {ssh_port}
  User {getpass.getuser()}
  IdentitiesOnly yes
  BatchMode yes
  StrictHostKeyChecking yes
  UserKnownHostsFile {known}
""")
        wrapper = tools / "ssh"
        wrapper.write_text(f'#!/bin/sh\nexec /usr/bin/ssh -F {config} "$@"\n')
        wrapper.chmod(0o700)
        command = base / "session"
        command.write_text(f"""#!/bin/bash
set -eu
export HOME={remote} SHELL=/bin/bash
cd "$HOME"
unset GNUPGHOME
exec /bin/bash -c "$SSH_ORIGINAL_COMMAND"
""")
        command.chmod(0o700)
        sshd_config = base / "sshd_config"
        sshd_config.write_text(f"""ListenAddress 127.0.0.1
Port {ssh_port}
HostKey {controller}/host
PidFile {base}/sshd.pid
AuthorizedKeysFile {auth}
PasswordAuthentication no
KbdInteractiveAuthentication no
AuthenticationMethods publickey
StrictModes yes
AllowUsers {getpass.getuser()}
GatewayPorts no
AllowAgentForwarding yes
AllowTcpForwarding remote
AllowStreamLocalForwarding remote
ForceCommand {command}
""")
        daemon = subprocess.Popen(["/usr/sbin/sshd", "-D", "-e", "-f", sshd_config],
                                  env={"PATH": "/usr/bin:/bin"}, cwd=base)
        stack.callback(daemon.wait, timeout=10)
        stack.callback(daemon.terminate)
        wait_for(lambda: (base / "sshd.pid").exists())
        run("ssh", "demo", "true")
        run("git", "init", "-q", "--bare", str(base / "fixture.git"))
        run("git", "config", "--global", "user.name", "Hobo CI")
        run("git", "config", "--global", "user.email", "demo@example.org")
        run("gpg", "--batch", "--pinentry-mode", "loopback", "--passphrase", "",
            "--quick-generate-key", "Hobo CI <demo@example.org>", "ed25519", "sign", "1d")
        stack.callback(run, "gpgconf", "--kill", "gpg-agent")
        fpr = next(l.split(":")[9] for l in run("gpg", "--with-colons", "--list-keys").splitlines()
                   if l.startswith("fpr:"))
        run("git", "config", "--global", "user.signingkey", fpr)
        extra = run("gpgconf", "--list-dirs", "agent-extra-socket").strip()
        server = stack.enter_context(closing(socket.socket()))
        server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server.bind(("127.0.0.1", 0))
        server.listen()
        threading.Thread(target=echo, args=(server,), daemon=True).start()
        reverse = port()
        hobo("collect", "--ssh-public", "git.pub")
        hobo("add", "demo", "--proxy", str(reverse), "--share-route")
        bundle = controller / "bundle.json"
        hobo("export", "demo", "-o", str(bundle))
        public = json.loads(bundle.read_bytes())
        assert "route" not in public and "machines" not in public
        stored = json.loads((controller / "hobo/profile.json").read_bytes())["machines"]["demo"]
        assert stored["route"] == {"hostname": "127.0.0.1", "port": ssh_port,
                                   "user": getpass.getuser()}
        (remote / ".bashrc").write_text(f"""case "$-" in *i*) ;; *) return;; esac
set -eu
export GIT_SSH_COMMAND="/usr/bin/ssh -F {config}"
test -S "$SSH_AUTH_SOCK"
ssh-add -l > agent-check
git init -q repo
cd repo
git commit --allow-empty -qm test
git tag -m test test
git verify-commit HEAD
git verify-tag test
test "$(git log -1 --format=%GF)" = "{fpr}"
git push -q fixture-git:{base}/fixture.git HEAD:refs/heads/e2e
git ls-remote --exit-code fixture-git:{base}/fixture.git refs/heads/e2e
printf '%s' "$SSH_AUTH_SOCK" > ../forwarded-path
exit 0
""")
        assert hobo("deploy", "demo")["mode"] == "preview"
        hobo("deploy", "demo", "--apply", "--accept-signing")
        assert not hobo("diff", "demo")["changes"]
        hobo("service", "start", "demo", "--local-port", str(server.getsockname()[1]))
        stack.callback(hobo, "service", "stop", "demo")
        wait_for(lambda: available(reverse))
        hobo("service", "start", "demo", "--local-port", str(server.getsockname()[1]), ok=False)
        assert hobo("doctor", "demo")["loopback_owned"]
        # Allocate a PTY so connect exercises the normal interactive CLI path.
        cmd = shlex.join([str(BIN), "connect", "demo", "--agent", "--gpg", extra, "--ttl", "40"])
        run("script", "-qefc", cmd, "/dev/null", interactive=True)
        forwarded = Path((remote / "forwarded-path").read_text())
        wait_for(lambda: not forwarded.exists())
        session = hobo("status", "--live")["machines"][0]
        assert session["configuration"] == "current" and session["tcp"]
        assert not session["ssh_forward"] and not session["gpg_forward"]
        assert available(reverse)
        assert not list(remote.rglob("*.key"))
        assert not (remote / ".gnupg").exists()
        # Establish a second target after recording the first tunnel's sshd sessions.
        sessions = Path(f"/proc/{daemon.pid}/task/{daemon.pid}/children").read_text().split()
        assert sessions
        second = port()
        hobo("add", "second", "--proxy", str(second))
        hobo("service", "start", "second", "--local-port", str(server.getsockname()[1]))
        stack.callback(hobo, "service", "stop", "second")
        wait_for(lambda: available(second))
        for pid in sessions:
            try:
                os.kill(int(pid), signal.SIGTERM)
            except ProcessLookupError:
                pass
        wait_for(lambda: not available(reverse))
        assert available(second)
        wait_for(lambda: available(reverse))
        assert available(second)
        # Restart the upstream without restarting the tunnel.
        upstream = server.getsockname()
        server.shutdown(socket.SHUT_RDWR)
        server.close()
        wait_for(lambda: not available(reverse))
        replacement = stack.enter_context(closing(socket.socket()))
        replacement.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        replacement.bind(upstream)
        replacement.listen()
        threading.Thread(target=echo, args=(replacement,), daemon=True).start()
        wait_for(lambda: available(reverse))
        wait_for(lambda: available(second))
        hobo("service", "stop", "demo")
        wait_for(lambda: not available(reverse))
        assert available(second)
        hobo("service", "stop", "second")
        wait_for(lambda: not available(second))
        hobo("restore", "demo", "--apply", "--accept-signing")
        assert not (remote / ".gitconfig").exists()
        assert hobo("sync", "--all")["targets"][0]["skipped"] == "paused"
        assert not (remote / ".gitconfig").exists()


if __name__ == "__main__":
    try:
        check()
    except Exception as exc:
        import traceback
        line = traceback.extract_tb(exc.__traceback__)[-1].lineno
        print(f"::error::Loopback integration failed at {line}: {str(exc)[:320]}")
        raise
