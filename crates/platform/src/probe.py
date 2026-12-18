"""Read-only SSH diagnostics. Never return environment values or child output."""
import getpass
import json
import os
import platform
import shutil
import socket
import subprocess
import sys


def listeners(port):
    result = []
    for version in ("tcp", "tcp6"):
        try:
            with open("/proc/net/" + version, encoding="ascii") as table:
                next(table)
                for line in table:
                    fields = line.split()
                    addr, number = fields[1].split(":")
                    if fields[3] == "0A" and int(number, 16) == port:
                        result.append({"scope": "loopback" if addr in (
                            "0100007F", "00000000000000000000000001000000") else "other",
                                       "uid": int(fields[7]), "family": version})
        except FileNotFoundError:
            if version == "tcp":
                raise
    return result


def is_local(items):
    return bool(items) and all(s["scope"] == "loopback" and s["uid"] == os.getuid()
                               for s in items)


def diagnostic(port, verify):
    tools = {k: bool(shutil.which(k)) for k in ("git", "gpg", "ssh-keygen", "bash", "gpgconf")}
    tools["python3"] = sys.version_info >= (3, 9)
    data = dict(user=getpass.getuser(), system=platform.system(), arch=platform.machine(),
                shell=os.path.basename(os.environ.get("SHELL", "")), tools=tools,
                python=platform.python_version(), ssh_agent=bool(os.getenv("SSH_AUTH_SOCK")),
                signing_profile=os.path.isfile(".config/hobo/signing.gpg"))
    if port:
        items = listeners(port)
        data.update(listeners=items, loopback_owned=is_local(items), tcp=False)
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=2):
                data["tcp"] = True
        except OSError:
            pass
        if verify in ("http", "https", "socks5h"):
            data["https"] = False
            if data["tcp"] and is_local(items) and verify != "http":
                data["tools"]["curl"] = bool(shutil.which("curl"))
                if data["tools"]["curl"]:
                    response = subprocess.run(["curl", "-q", "--noproxy", "", "--proxy",
                                               f"{verify}://127.0.0.1:{port}", "-fsSI",
                                               "--max-time", "8", "https://github.com/"],
                                              capture_output=True, timeout=10)
                    data["https"] = response.returncode == 0
            elif data["tcp"] and is_local(items):
                import http.client
                # Explicit tunnel; never fall back to a direct connection.
                c = http.client.HTTPSConnection("127.0.0.1", port, timeout=6)
                c.set_tunnel("github.com", 443)
                try:
                    c.request("HEAD", "/")
                    data["https"] = 200 <= c.getresponse().status < 400
                except (OSError, http.client.HTTPException):
                    pass
                finally:
                    c.close()
    return data


if __name__ == "__main__":
    mode, number = sys.argv[1:]
    port = int(number)
    if mode == "guard":
        # The supervisor owns stdin. EOF also closes the tunnel on parent failure.
        if not is_local(listeners(port)):
            sys.exit("Hobo requires a loopback-only SSH listener owned by this account")
        sys.stdin.buffer.read(1)
    else:
        print(json.dumps(diagnostic(port, mode)))
