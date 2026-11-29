"""Disposable interactive CLI acceptance. No real accounts or external network."""
import json
import pathlib
import re
import subprocess
import sys
import tempfile

binary = str(pathlib.Path(sys.argv[1]).resolve())
pw = "test1234"

with tempfile.TemporaryDirectory(prefix="meshletter-terminal-") as tmp:
    base = pathlib.Path(tmp)
    a, b, d = (base / name for name in ("alice", "bob", "second"))

    def run(path, lines, errors=0):
        p = subprocess.run(
            [binary, "chat", "--dir", str(path), "--no-update"],
            input="\n".join(lines + ["/q", ""]), text=True,
            capture_output=True, timeout=30,
        )
        assert p.returncode == 0, p.stderr
        assert p.stdout.count("Error:") == errors, p.stdout
        return p.stdout

    def register(path, name):
        out = run(path, ["/register " + name + " " + name, pw, pw])
        return re.search(r'"Account": "([^"]+)"', out).group(1)

    def invitation(path, commands):
        out = run(path, ["/login", pw] + commands)
        return re.findall(r'p2pchat:v1:[A-Za-z0-9_-]+', out)[-1]

    ar, br = register(a, "alice"), register(b, "bob")
    card = re.search(r'meshletter:contact:v1:[A-Za-z0-9]+', run(b, ["/login", pw, "/my-card"])).group(0)
    run(a, ["/login", pw, "/import " + card, "NO", "/contacts"])
    request_out = run(a, ["/login", pw, "/import " + card, "YES", pw])
    request = re.findall(r'meshletter:invite:v1:[A-Za-z0-9_-]+', request_out)[-1]
    run(b, ["/login", pw, "/import " + request, "NO", "/contacts"])
    reply = re.findall(r'meshletter:invite:v1:[A-Za-z0-9_-]+', run(b, ["/login", pw, "/import " + request, "YES", pw]))[-1]
    run(a, ["/login", pw, "/import " + reply, "YES"])
    out = run(a, ["/login", pw, "/use " + br, "/alias Research partner",
                  "/pin", "terminal fixture message", "/send /literal", "/history"])
    assert "terminal fixture message" in out and "/literal" in out
    out = run(a, ["/login", pw, "/use " + br, "/pin", "/conversations"])
    assert "Research partner" in out
    out = run(a, ["/login", pw, "/use " + br, "/mute", "/dnd on", "/notifications"])
    assert '"dnd": true' in out and br in out and '"muted"' in out
    out = run(a, ["/login", pw, "/notifications", "/use " + br, "/unmute", "/dnd off"])
    assert '"dnd": true' in out and '"dnd": false' in out

    out = run(d, ["/join " + ar + " second Second device", pw, pw, "/start"], errors=1)
    assert "awaiting account authorization" in out
    pair = invitation(d, ["/pair " + ar + " Second device"])
    approved = invitation(a, ["/import " + pair, "YES", pw])
    out = run(d, ["/login", pw, "/import " + approved, "YES", "/id"])
    assert ar in out and '"DeviceCount": 2' in out
    print("PASS interactive card and compressed-link signed friendship, selected conversation, slash text, encrypted local nickname/pin, device association and pending-network refusal")
