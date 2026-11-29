"""M1: independent processes, loopback TCP, explicit bootstrap failover."""
import pathlib
import subprocess
import tempfile
import time

BIN = str(pathlib.Path("target/debug/p2pchat").resolve())

def run(key, *args, check=True, timeout=30):
    return subprocess.run([BIN, "--identity", str(key), *args],
                          text=True, capture_output=True, check=check, timeout=timeout)

def read_log(path):
    return path.read_text(errors="replace")

def wait_for(proc, path, predicate, timeout=12):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        content = read_log(path)
        if predicate(content):
            return content
        if proc.poll() is not None:
            raise AssertionError(f"node exited {proc.returncode}: {content}")
        time.sleep(.05)
    raise AssertionError(f"timed out waiting for node: {read_log(path)}")

def stop(proc):
    if proc.poll() is None:
        proc.terminate()
        proc.wait(timeout=5)

def main():
    with tempfile.TemporaryDirectory(prefix="p2pchat-dht-") as tmp:
        root = pathlib.Path(tmp)
        keys = {name: root / f"{name}.key" for name in ("alice", "bob", "boot1", "boot2", "unknown")}
        ids = {name: run(key, "id").stdout.strip() for name, key in keys.items()}
        procs = []
        def start(name, *args):
            path = root / f"{name}.log"
            with path.open("w") as log:
                proc = subprocess.Popen([BIN, "--identity", str(keys[name]), "dht-serve", *args],
                                        stdout=log, stderr=subprocess.STDOUT)
            procs.append(proc)
            content = wait_for(proc, path, lambda s: "LISTEN " in s)
            addr = next(line.removeprefix("LISTEN ") for line in content.splitlines() if line.startswith("LISTEN "))
            assert addr.endswith("/p2p/" + ids[name]), addr
            return proc, path, addr
        try:
            b1, b1log, a1 = start("boot1")
            b2, b2log, a2 = start("boot2")
            bob, boblog, bobaddr = start("bob", "--bootstrap", a1, "--bootstrap", a2, "--allow", ids["alice"])
            wait_for(b1, b1log, lambda s: f"ROUTE {ids['bob']} " in s)
            wait_for(b2, b2log, lambda s: f"ROUTE {ids['bob']} " in s)
            print("PASS recipient registered with two independent routing nodes", flush=True)
            # The sender receives only the target's identity, never bobaddr.
            lookup = run(keys["alice"], "find-peer", "--peer", ids["bob"], "--bootstrap", a1)
            assert f"FOUND peer={ids['bob']} addr={bobaddr}" in lookup.stdout, lookup.stdout
            print("PASS exact authenticated PeerID lookup", lookup.stdout.strip(), flush=True)
            delivery = run(keys["alice"], "send-peer", "--peer", ids["bob"], "--bootstrap", a1, "--text", "first-discovered-message")
            assert "DELIVERED 1/1" in delivery.stdout, delivery.stdout
            wait_for(bob, boblog, lambda s: 'first-discovered-message' in s)
            assert "RECEIVED " not in read_log(b1log)
            assert "first-discovered-message" not in read_log(b1log)
            print("PASS recipient-only direct delivery; bootstrap has no message body", flush=True)
            stop(b1)
            delivery = run(keys["alice"], "send-peer", "--peer", ids["bob"], "--bootstrap", a1, "--bootstrap", a2,
                           "--text", "after-primary-outage")
            assert "DELIVERED 1/1" in delivery.stdout, delivery.stdout
            wait_for(bob, boblog, lambda s: 'after-primary-outage' in s)
            assert "after-primary-outage" not in read_log(b2log)
            print("PASS fresh sender process after primary shutdown; alternate bootstrap", delivery.stdout.strip(), flush=True)
            rejected = run(keys["unknown"], "send-peer", "--peer", ids["bob"], "--bootstrap", a2,
                           "--text", "unauthorized-message", check=False)
            assert rejected.returncode != 0 and "rejected" in rejected.stderr, rejected
            assert "unauthorized-message" not in read_log(boblog)
            print("PASS discovery does not grant message authorization", flush=True)
            # A restarted routing node keeps its key but loses its in-memory DHT.
            b1_restart, b1_restart_log, restarted_addr = start("boot1", "--listen", a1.rsplit("/p2p/", 1)[0])
            assert restarted_addr == a1
            wait_for(b1_restart, b1_restart_log, lambda s: f"ROUTE {ids['bob']} " in s, timeout=20)
            after_restart = run(keys["alice"], "send-peer", "--peer", ids["bob"],
                                "--bootstrap", a1, "--text", "after-bootstrap-restart")
            assert "DELIVERED 1/1" in after_restart.stdout, after_restart.stdout
            wait_for(bob, boblog, lambda s: "after-bootstrap-restart" in s)
            print("PASS recipient re-registers after bootstrap restart (lost in-memory routes)", flush=True)
            stop(b1_restart)
            absent = run(keys["alice"], "find-peer", "--peer", ids["unknown"], "--bootstrap", a2, check=False)
            assert absent.returncode != 0 and "FOUND " not in absent.stdout, absent
            print("PASS unknown peer fails closed", flush=True)
            forbidden = f"/ip4/192.168.1.1/tcp/1234/p2p/{ids['boot2']}"
            invalid = run(keys["alice"], "find-peer", "--peer", ids["bob"], "--bootstrap", forbidden, check=False)
            assert invalid.returncode != 0 and "loopback" in invalid.stderr, invalid
            print("PASS non-loopback bootstrap rejected before dial", flush=True)
            stop(b2)
            no_seed = run(keys["alice"], "find-peer", "--peer", ids["bob"], "--bootstrap", a1, "--bootstrap", a2, check=False)
            assert no_seed.returncode != 0 and "FOUND " not in no_seed.stdout, no_seed
            print("PASS cold join fails cleanly when both known seeds are unavailable", flush=True)
        finally:
            for proc in reversed(procs):
                stop(proc)

if __name__ == "__main__":
    main()
