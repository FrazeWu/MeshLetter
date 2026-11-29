#!/usr/bin/env python3
"""Collect exact dependency notices and build inventory. Not legal approval."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import urllib.parse
import zlib

CLIENT = Path(__file__).resolve().parent.parent
ROOT = CLIENT.parent.parent
NOTICE = re.compile(r"^(license|licence|copying|notice|copyright|unlicense|patents|authors|contributors|third[-_ ]party[-_ ](license|notice)|legal)(?:$|[._ -])", re.I)
COPyleft = re.compile(r"GNU (?:GENERAL|LESSER|AFFERO) PUBLIC LICENSE|Mozilla Public License|Eclipse Public License|Common Development and Distribution License|Business Source License|Server Side Public License", re.I)

def run(*args, cwd=CLIENT):
    return subprocess.check_output(args, cwd=cwd, text=True)

def json_stream(raw):
    dec = json.JSONDecoder()
    while raw.strip():
        raw = raw.lstrip()
        item, size = dec.raw_decode(raw)
        yield item
        raw = raw[size:]

def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()

def notices(directory, target, recursive):
    files = directory.rglob("*") if recursive else directory.iterdir()
    found = []
    for file in files:
        if file.is_symlink() or not file.is_file() or not NOTICE.match(file.name):
            continue
        relative = file.relative_to(directory)
        if ".git" in relative.parts or file.stat().st_size > 16 * 1024 * 1024:
            continue
        dest = target / relative
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(file, dest)
        text = file.read_bytes()[:65536].decode(errors="replace")
        found.append({"file": str(relative), "sha256": digest(dest), "review_flag": bool(COPyleft.search(text))})
    return sorted(found, key=lambda v: v["file"])

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--app", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    app = args.app.resolve()
    out = args.output.resolve()
    out.mkdir(parents=True, exist_ok=False)
    helper = app / "Contents/MacOS/p2pchat-go-core"
    raw = run("go", "version", "-m", str(helper))
    (out / "go-build-info.txt").write_text(raw.replace(str(helper), "p2pchat-go-core"))
    deps = {}
    for line in raw.splitlines():
        fields = line.split()
        if fields and fields[0] == "dep":
            if len(fields) < 4:
                raise RuntimeError("unversioned Go build dependency")
            deps[fields[1]] = (fields[2], fields[3])
        elif fields and fields[0] == "=>":
            raise RuntimeError("replacement module requires individual review")
    modules = {m["Path"]:m for m in json_stream(run("go", "list", "-m", "-json", "all", cwd=ROOT/"go-core"))}
    inventory = {"go": [], "dart": [], "toolchain": [], "review_required": True, "missing_notices": []}
    for i, (name, (version, checksum)) in enumerate(sorted(deps.items())):
        m = modules[name]
        if m["Version"] != version or m.get("Replace") or not m.get("Dir"):
            raise RuntimeError("dependency mismatch: " + name)
        folder = f"go/{i:03d}-{name.replace('/', '_')}"
        found = notices(Path(m["Dir"]), out/folder, True)
        inventory["go"].append({"module":name,"version":version,"sum":checksum,"folder":folder,"notices":found})
        if not found:
            inventory["missing_notices"].append(name)
    package_config = json.loads((CLIENT/".dart_tool/package_config.json").read_text())
    packages = {p["name"]:p for p in package_config["packages"]}
    pub = json.loads(run("flutter","pub","deps","--json"))
    graph = {p["name"]:p for p in pub["packages"]}
    pending = list(graph[pub["root"]]["directDependencies"])
    runtime = set()
    while pending:
        name = pending.pop()
        if name in runtime:
            continue
        runtime.add(name)
        pending.extend(graph[name].get("dependencies", []))
    # SDK licenses also cover SDK packages without separate license files.
    flutter = Path(shutil.which("flutter")).resolve().parent.parent
    for name in sorted(runtime):
        entry = packages[name]
        uri = urllib.parse.urlsplit(entry["rootUri"])
        if uri.scheme == "file":
            directory = Path(urllib.parse.unquote(uri.path))
        elif not uri.scheme:
            directory = (CLIENT/".dart_tool"/urllib.parse.unquote(uri.path)).resolve()
        else:
            raise RuntimeError("unexpected Dart package URI")
        folder = f"dart/{name}"
        found = notices(directory,out/folder,True)
        if not found and graph[name]["source"] == "sdk" and (flutter/"LICENSE").is_file():
            (out/folder).mkdir(parents=True,exist_ok=True)
            shutil.copyfile(flutter/"LICENSE",out/folder/"SDK-LICENSE")
            found = [{"file":"SDK-LICENSE","sha256":digest(out/folder/"SDK-LICENSE"),"review_flag":False}]
        inventory["dart"].append({"package":name,"version":graph[name]["version"],"source":graph[name]["source"],"folder":folder,"notices":found})
        if not found:
            inventory["missing_notices"].append(name)
    goroot = Path(run("go","env","GOROOT").strip())
    for name, directory in [("go-sdk",goroot),("flutter-sdk",flutter),("dart-sdk",flutter/"bin/cache/dart-sdk")]:
        folder = f"toolchain/{name}"
        found = notices(directory,out/folder,False)
        inventory["toolchain"].append({"name":name,"folder":folder,"notices":found})
        if not found:
            inventory["missing_notices"].append(name)
    compressed = app/"Contents/Frameworks/App.framework/Resources/flutter_assets/NOTICES.Z"
    if not compressed.is_file():
        raise RuntimeError("Flutter bundled NOTICES.Z missing")
    shutil.copyfile(compressed,out/"flutter-NOTICES.Z")
    (out/"flutter-NOTICES.txt").write_bytes(zlib.decompress(compressed.read_bytes(), wbits=47))
    # Keep source license and exact dependency/build manifests.
    for source, name in [(ROOT/"LICENSE","MeshLetter-AGPL-3.0.txt"),(ROOT/"THIRD_PARTY.md","THIRD_PARTY.md"),(ROOT/"go-core/go.mod","go.mod"),(ROOT/"go-core/go.sum","go.sum"),(CLIENT/"pubspec.lock","pubspec.lock")]:
        shutil.copyfile(source,out/name)
    (out/"flutter-version.json").write_text(run("flutter","--version","--machine"))
    (out/"DEPENDENCIES.json").write_text(json.dumps(inventory,indent=2,ensure_ascii=False)+"\n")
    flagged=[x["module"] for x in inventory["go"] if any(n["review_flag"] for n in x["notices"])]
    flagged += [x["package"] for x in inventory["dart"] if any(n["review_flag"] for n in x["notices"])]
    (out/"REVIEW-REQUIRED.txt").write_text(
        "LOCAL CANDIDATE ONLY. This inventory collects notices, not a legal determination.\n"
        "Verify redistribution terms, source availability obligations, native bundled assets,\n"
        "license attribution and signing/notarization before any public binary release.\n"
        "Modules/packages with license text requiring individual review (heuristic):\n"
        +"\n".join(flagged)+"\n"
    )
    if inventory["missing_notices"]:
        raise RuntimeError("Missing notices: " + ", ".join(inventory["missing_notices"]))
    print(f"NOTICE_INVENTORY_PASS: {len(inventory['go'])} Go modules, {len(inventory['dart'])} Dart runtime packages; legal review still required")
if __name__ == "__main__":
    main()
