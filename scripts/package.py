"""Build exact release archives and validate the inventory before publishing."""
import argparse
import hashlib
import os
from pathlib import Path
import re
import tarfile
import zipfile

ARCHIVES = [f"hobo-{system}-{cpu}." + ("zip" if system == "windows" else "tar.gz")
            for system in ("windows", "linux", "macos") for cpu in ("x64", "arm64")]
SCRIPTS = ["install.sh", "install.ps1"]
NUMBER = r"(?:0|[1-9][0-9]*)"
PART = rf"(?:{NUMBER}|[a-zA-Z0-9-]*[a-zA-Z-][a-zA-Z0-9-]*)"
TAG = re.compile(rf"v{NUMBER}\.{NUMBER}\.{NUMBER}(?:-{PART}(?:\.{PART})*)?")


def require(condition, message):
    if not condition:
        raise ValueError(message)


def scripts(dest, tag):
    require(TAG.fullmatch(tag), "invalid version")
    dest.mkdir(parents=True, exist_ok=True)
    for name in SCRIPTS:
        source = Path(name).read_text(encoding="utf8")
        require(source.count("@HOBO_TAG@") == 1, "missing release marker")
        (dest / name).write_bytes(source.replace("@HOBO_TAG@", tag).encode("utf8"))


def package(dest, archive, binary):
    require(archive in ARCHIVES, "unexpected target")
    dest.mkdir(parents=True, exist_ok=True)
    filename = dest / archive
    binary_name = "hobo.exe" if archive.endswith("zip") else "hobo"
    require(binary.name == binary_name and binary.is_file() and not binary.is_symlink(), "invalid input")
    if archive.endswith("zip"):
        with zipfile.ZipFile(filename, "x", zipfile.ZIP_DEFLATED) as z:
            z.write(binary, binary_name)
            z.write("LICENSE")
    else:
        require(os.access(binary, os.X_OK), "missing executable bit")
        with tarfile.open(filename, "x:gz", format=tarfile.USTAR_FORMAT) as t:
            t.add(binary, arcname=binary_name)
            t.add("LICENSE")


def manifest(dest, names):
    entries = []
    for name in sorted(names):
        path = dest / name
        require(path.is_file() and not path.is_symlink(), f"missing {name}")
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        entries.append(f"{digest}  {name}\n")
    return "".join(entries).encode("ascii")


def inventory(dest, verify=False):
    files = set(ARCHIVES + SCRIPTS)
    expected = files | ({"SHA256SUMS"} if verify else set())
    require({p.name for p in dest.iterdir()} == expected, "unexpected release inventory")
    data = manifest(dest, files)
    path = dest / "SHA256SUMS"
    if verify:
        require(not path.is_symlink() and path.read_bytes() == data, "checksum mismatch")
    else:
        path.write_bytes(data)


if __name__ == "__main__":
    cli = argparse.ArgumentParser()
    cli.add_argument("operation", choices=["pack", "assemble", "verify"])
    cli.add_argument("directory", type=Path)
    cli.add_argument("--archive")
    cli.add_argument("--binary", type=Path)
    cli.add_argument("--tag")
    args = cli.parse_args()
    if args.operation == "pack":
        package(args.directory, args.archive, args.binary)
    elif args.operation == "assemble":
        scripts(args.directory, args.tag)
        inventory(args.directory)
    else:
        inventory(args.directory, verify=True)
