"""Bounded private-network DHT lab. No persistent services or public listeners."""
import argparse
import ipaddress
import json
import os
import pathlib
import subprocess
import time

from dht_smoke import BIN, run, wait_for, stop, read_log

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--ip", required=True)
    parser.add_argument("--allow", required=True)
    parser.add_argument("--state-dir", required=True)
    parser.add_argument("--duration", type=int, default=180)
    args = parser.parse_args()
    ip = ipaddress.IPv4Address(args.ip)
    assert any(ip in ipaddress.IPv4Network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"))
    assert 15 <= args.duration <= 300
    os.umask(0o077)
    root = pathlib.Path(args.state_dir)
    root.mkdir(mode=0o700, parents=False, exist_ok=False)
    procs = []
    started = time.monotonic()
    status = {}
    def publish():
        temp = root / "status.tmp"
        temp.write_text(json.dumps(status, indent=2))
        temp.replace(root / "status.json")
    def start(name, *extra):
        key = root / f"{name}.key"
        log_path = root / f"{name}.log"
        peer = run(key, "id").stdout.strip()
        with log_path.open("w") as log:
            p = subprocess.Popen([BIN, "--identity", str(key), "dht-serve",
                                  "--lab-ip", args.ip, "--listen", f"/ip4/{args.ip}/tcp/0", *extra],
                                 stdout=log, stderr=subprocess.STDOUT)
        procs.append(p)
        content = wait_for(p, log_path, lambda s: "LISTEN " in s)
        addr = next(line.removeprefix("LISTEN ") for line in content.splitlines() if line.startswith("LISTEN "))
        assert addr.endswith("/p2p/" + peer), addr
        return p, log_path, addr, peer
    try:
        b1, l1, a1, _ = start("boot1")
        b2, l2, a2, _ = start("boot2")
        bob, boblog, _, bobid = start("bob", "--bootstrap", a1, "--bootstrap", a2, "--allow", args.allow)
        wait_for(b1, l1, lambda s: f"ROUTE {bobid} " in s)
        wait_for(b2, l2, lambda s: f"ROUTE {bobid} " in s)
        # Do not publish Bob's address: the remote client must discover it.
        status = {"state": "ready", "bootstrap1": a1, "bootstrap2": a2, "recipient": bobid,
                  "primary_stopped": False, "received": 0}
        publish()
        print("READY", json.dumps(status), flush=True)
        while time.monotonic() - started < args.duration:
            if (root / "stop-primary").exists() and not status["primary_stopped"]:
                stop(b1)
                status["primary_stopped"] = True
                print("PRIMARY_STOPPED", flush=True)
            status["received"] = sum(line.startswith("RECEIVED ") for line in read_log(boblog).splitlines())
            publish()
            if (root / "finish").exists():
                break
            time.sleep(.2)
        status["state"] = "finished"
        publish()
        print("FINISHED", json.dumps(status), flush=True)
    finally:
        for p in reversed(procs):
            stop(p)

if __name__ == "__main__":
    main()
