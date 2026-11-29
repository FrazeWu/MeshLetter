#!/usr/bin/env python3
"""Download a pinned official macOS SDK and verify its release-manifest hash."""
import hashlib
import json
import os
from pathlib import Path
import platform
import subprocess
import sys
import urllib.request

VERSION = "3.44.7"
REVISION = "84fc5cbb223bc12f83d65b647ff8a56caf779ffd"
ORIGIN = "https://storage.googleapis.com/flutter_infra_release/releases"
ARCH = {"arm64": "arm64", "x86_64": "x64"}

def main():
    machine = platform.machine()
    if platform.system() != "Darwin" or machine not in ARCH:
        raise SystemExit("Use a macOS build runner")
    with urllib.request.urlopen(ORIGIN + "/releases_macos.json", timeout=60) as response:
        catalog = json.load(response)
    matches = [v for v in catalog["releases"] if v["channel"] == "stable" and v["version"] == VERSION and v["hash"] == REVISION and v.get("dart_sdk_arch", "x64") == ARCH[machine]]
    if len(matches) != 1:
        raise SystemExit("Pinned SDK missing from official release manifest")
    release = matches[0]
    archive = release["archive"]
    if not archive.startswith("stable/macos/") or ".." in archive or not archive.endswith(".zip"):
        raise SystemExit("Unexpected SDK archive")
    expected = release["sha256"]
    if len(expected) != 64:
        raise SystemExit("Missing SDK SHA-256")
    if "--check" in sys.argv:
        print("Verified official manifest entry", VERSION, REVISION, archive)
        return
    base = Path(os.environ["RUNNER_TEMP"]) / "meshletter-sdk"
    base.mkdir()
    zipfile = base / "flutter.zip"
    subprocess.run(["curl", "--fail", "--location", "--retry", "3", "--proto", "=https", "-o", str(zipfile), ORIGIN + "/" + archive], check=True)
    with zipfile.open("rb") as f:
        actual = hashlib.file_digest(f, "sha256").hexdigest()
    if actual != expected:
        raise SystemExit("SDK hash mismatch")
    subprocess.run(["unzip", "-q", str(zipfile), "-d", str(base)], check=True)
    zipfile.unlink()
    with open(os.environ["GITHUB_PATH"], "a") as f:
        f.write(str(base / "flutter/bin") + "\n")

if __name__ == "__main__":
    main()
