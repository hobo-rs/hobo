"""Offline. Exercise the candidate installers with a synthetic transport."""
import argparse
import hashlib
import os
from pathlib import Path
import platform
import shutil
import subprocess
import sys
import tarfile
import zipfile
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from package import package, scripts, manifest

windows = os.name == "nt"
system = {"Linux": "linux", "Darwin": "macos", "Windows": "windows"}[platform.system()]
arch = "arm64" if platform.machine().lower() in ("arm64", "aarch64") else "x64"
asset = f"hobo-{system}-{arch}." + ("zip" if windows else "tar.gz")
name = "hobo.exe" if windows else "hobo"
installer = "install.ps1" if windows else "install.sh"


def exercise(tmp, release, tag, shell):
    file = tmp / installer
    destination = tmp / "Hobo home 测试"
    data = (release / installer).read_text()
    checksums = release / "SHA256SUMS"
    good = checksums.read_bytes()
    env = dict(os.environ, FIXTURE=str(release))
    if windows:
        a = data.index("    function Get-Asset")
        b = data.index("    if ($env:OS", a)
        data = data[:a] + """
    function Get-Asset([string]$Name) {
        [IO.File]::Copy((Join-Path $env:FIXTURE $Name),(Join-Path $work $Name))
    }
""" + data[b:]
        cmd = [shell, "-NoProfile", "-NonInteractive", "-File", file, "-NoPath", "-Dir", destination]
        dry, version, downgrade = "-DryRun", "-Version", "-AllowDowngrade"
    else:
        a = data.index("    download()")
        b = data.index("    download SHA256SUMS", a)
        data = data[:a] + '    download() { cp "$FIXTURE/$1" "$work/$1"; }\n' + data[b:]
        cmd = ["sh", file, "--no-path", "--dir", destination]
        dry, version, downgrade = "--dry-run", "--version", "--allow-downgrade"
    file.write_bytes(data.encode("utf-8"))

    def run(*args, ok=True):
        result = subprocess.run(cmd + list(args), env=env, capture_output=True, timeout=60)
        if (result.returncode == 0) != ok:
            detail=result.stderr.decode(errors="replace").replace("\n"," ").replace("\r"," ")
            print(f"::error::{shell} {args} exit {result.returncode} {detail[-550:]}", file=sys.stderr)
            raise RuntimeError(f"{shell} unexpected exit {result.returncode} for {args}")

    run(dry)
    assert not destination.exists()
    run(version, "v00.1.0", ok=False)
    run(version, "v99.3.7", ok=False)
    run(version, tag)
    binary = destination / name
    receipt = destination / ".hobo-install"
    original = binary.read_bytes()
    stamp = binary.stat().st_mtime_ns
    run()
    assert binary.stat().st_mtime_ns == stamp
    digest = hashlib.sha256(original).hexdigest()
    receipt.write_bytes(f"v99999.7.1 {digest}\n".encode())
    run(ok=False)
    run(downgrade)
    try:
        for invalid in (b"", good + good, b"not-a-digest  bogus\n", good.replace(asset.encode(), b"unexpected"),
                        b"0"*64 + b"  " + asset.encode() + b"\n"):
            checksums.write_bytes(invalid)
            run(ok=False)
            assert binary.read_bytes() == original
    finally:
        checksums.write_bytes(good)
    # The hash matches, but the archive contains a symlink instead of a binary.
    archive = release / asset
    pristine = archive.read_bytes()
    try:
        if windows:
            with zipfile.ZipFile(archive, "w") as z:
                z.writestr("LICENSE", b"data")
                link = zipfile.ZipInfo("hobo.exe")
                link.create_system = 3
                link.external_attr = 0o120777 << 16
                z.writestr(link, b"LICENSE")
        else:
            with tarfile.open(archive, "w:gz") as t:
                t.addfile(tarfile.TarInfo("LICENSE"))
                link = tarfile.TarInfo("hobo")
                link.type = tarfile.SYMTYPE
                link.linkname = "LICENSE"
                t.addfile(link)
        checksums.write_bytes(manifest(release, [asset]))
        run(ok=False)
        assert binary.read_bytes() == original
        archive.unlink()
        run(ok=False)
        assert binary.read_bytes() == original
    finally:
        archive.write_bytes(pristine)
        checksums.write_bytes(good)
    binary.write_bytes(b"unmanaged")
    run(ok=False)
    assert binary.read_bytes() == b"unmanaged"
    print("Passed offline installer regression", asset, shell)


if __name__ == "__main__":
    def report(kind, exc, tb):
        if os.environ.get("GITHUB_ACTIONS"):
            print("::error::Installer test " + str(exc).splitlines()[0][:350], file=sys.stderr)
        sys.__excepthook__(kind,exc,tb)
    sys.excepthook=report
    cli = argparse.ArgumentParser()
    cli.add_argument("binary", type=Path,nargs="?")
    cli.add_argument("--archive",type=Path)
    cli.add_argument("--tag")
    cli.add_argument("--release", type=Path)
    args = cli.parse_args()
    if args.release:
        tag=(args.release/"install.sh").read_text().split("tag='",1)[1].split("'",1)[0]
    else:
        tag = args.tag or "v" + subprocess.check_output([args.binary, "--version"], text=True).strip().split()[1]
    with tempfile.TemporaryDirectory() as d:
        base = Path(d)
        dest = base / "release"
        if args.release:
            shutil.copytree(args.release, dest)
        else:
            if args.archive:
                dest.mkdir()
                asset=args.archive.name
                shutil.copy2(args.archive,dest/asset)
            else:
                package(dest, asset, args.binary)
            scripts(dest, tag)
            (dest / "SHA256SUMS").write_bytes(manifest(dest, [asset, "install.sh", "install.ps1"]))
        for shell in (["pwsh", "powershell"] if windows else ["sh"]):
            tmp = base / shell
            tmp.mkdir()
            exercise(tmp, dest, tag, shell)
        if args.archive:
            assert dest.joinpath(asset).read_bytes() == args.archive.read_bytes()
