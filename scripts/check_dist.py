"""Fail before upload if the release is incomplete or incorrectly tagged."""
import os
import tomllib
from email.parser import BytesParser
from pathlib import Path
from zipfile import ZipFile

from packaging.utils import parse_wheel_filename

version = tomllib.loads(Path("pyproject.toml").read_text())["project"]["version"]
if os.getenv("GITHUB_EVENT_NAME") == "release" and os.environ["GITHUB_REF_NAME"] != f"v{version}":
    raise SystemExit(f"Release tag must match v{version}")

platforms = {("manylinux", "x86_64"), ("manylinux", "aarch64"), ("macosx", "x86_64"),
             ("macosx", "arm64"), ("win", "amd64")}
dist = Path("dist")
if sorted(dist.glob("*.tar.gz")) != [dist / f"pygmssl-{version}.tar.gz"]:
    raise SystemExit("Expected exactly one matching source archive")

for path in sorted(dist.glob("*.whl")):
    name, release, _, tags = parse_wheel_filename(path.name)
    if name != "pygmssl" or str(release) != version or any(
        (t.interpreter, t.abi) != ("cp311", "abi3") for t in tags
    ):
        raise SystemExit(f"Unexpected wheel name, version or ABI: {path}")
    matches = [(os_name, arch) for os_name, arch in platforms
               if all(t.platform.startswith(os_name) and t.platform.endswith("_" + arch) for t in tags)]
    if len(matches) != 1:
        raise SystemExit(f"Duplicate or unexpected platform: {path}")
    platforms.remove(matches[0])
    with ZipFile(path) as wheel:
        files = wheel.namelist()
        extensions = [f for f in files if f.startswith("pygmssl/_native") and f.endswith((".so", ".pyd"))]
        if len(extensions) != 1 or not wheel.read("pygmssl/LICENSE.GmSSL") or wheel.testzip():
            raise SystemExit(f"Invalid wheel contents: {path}")
        metadata = BytesParser().parsebytes(wheel.read(f"pygmssl-{version}.dist-info/METADATA"))
        if metadata["Version"] != version or metadata["Name"] != name:
            raise SystemExit(f"Unexpected package metadata: {path}")
    print(f"Checked {path.name}")

if platforms:
    raise SystemExit(f"Missing wheels: {platforms}")
