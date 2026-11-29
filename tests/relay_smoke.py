"""M2 controlled relay tests. All addresses loopback; no public services."""
import pathlib
import subprocess
import tempfile
import time
from dht_smoke import BIN, run, wait_for, stop, read_log

def main():
    with tempfile.TemporaryDirectory(prefix="p2pchat-relay-") as tmp:
        root = pathlib.Path(tmp)
        keys = {n: root / f"{n}.key" for n in ("alice", "bob", "relay1", "relay2", "stranger")}
        ids = {n: run(key, "id").stdout.strip() for n, key in keys.items()}
        procs = []
        def start(name, cmd, *args, ready):
            path = root / f"{name}-{len(procs)}.log"
            with path.open("w") as log:
                proc = subprocess.Popen([BIN, "--identity", str(keys[name]), cmd, *args],
                                        stdout=log, stderr=subprocess.STDOUT)
            procs.append(proc)
            content = wait_for(proc, path, ready)
            return proc, path, content
        def addr(content, label):
            return next(l.split(" ",1)[1] for l in content.splitlines() if l.startswith(label+" "))
        def send(*args, key="alice", check=True):
            return run(keys[key], "relay-send", "--peer", ids["bob"], *args, check=check, timeout=35)
        try:
            allow = ["--allow", ids["alice"], "--allow", ids["bob"]]
            r1, l1, c1 = start("relay1", "relay-serve", *allow, ready=lambda s:"RELAY_LISTEN " in s)
            r2, l2, c2 = start("relay2", "relay-serve", *allow, ready=lambda s:"RELAY_LISTEN " in s)
            a1, a2 = addr(c1,"RELAY_LISTEN"), addr(c2,"RELAY_LISTEN")
            bob, bl, _ = start("bob", "relay-receive", "--relay", a1, "--relay", a2, "--allow", ids["alice"],
                               ready=lambda s:s.count("RELAY_READY ") >= 2)
            assert "DIRECT_READY " not in read_log(bl)
            print("PASS recipient has two reservations and no direct listener", flush=True)
            res = send("--relay", a1, "--text", "relay-only-one", "--text", "relay-only-two")
            assert "SELECTED_PATH relay" in res.stdout and "DELIVERED 2/2" in res.stdout, res
            wait_for(bob,bl,lambda s:"relay-only-two" in s)
            wait_for(r1,l1,lambda s:"CIRCUIT_ACCEPTED" in s)
            assert "relay-only-one" not in read_log(l1) and "RECEIVED " not in read_log(l1)
            print("PASS relay-only encrypted messaging; relay circuit observed", res.stdout.strip(), flush=True)
            denied = send("--relay", a1, "--text", "stranger-not-allowed", key="stranger", check=False)
            assert denied.returncode != 0 and "DELIVERED " not in denied.stdout
            assert "stranger-not-allowed" not in read_log(bl)
            print("PASS unauthorized peer rejected",flush=True)
            stop(r1)
            res = send("--relay", a1, "--relay", a2, "--text", "after-relay-outage")
            assert "ROUTE_FAILED " in res.stderr and "DELIVERED 1/1" in res.stdout, res
            wait_for(bob,bl,lambda s:"after-relay-outage" in s)
            wait_for(r2,l2,lambda s:"CIRCUIT_ACCEPTED" in s)
            print("PASS fresh session fails over to second relay after first stops",res.stdout.strip(),flush=True)
            # Restart primary using same identity/listen address, then wait for reservation renewal.
            r1b, l1b, c1b = start("relay1","relay-serve", "--listen", a1.rsplit("/p2p/",1)[0],
                                  *allow, ready=lambda s:"RELAY_LISTEN " in s)
            assert addr(c1b,"RELAY_LISTEN")==a1
            wait_for(r1b,l1b,lambda s:"RESERVATION_ACCEPTED" in s,timeout=18)
            res = send("--relay",a1,"--text","after-relay-restart")
            assert "DELIVERED 1/1" in res.stdout,res
            print("PASS reservation recreated after primary restart",flush=True)
            stop(bob)
            bob, bl, _ = start("bob","relay-receive","--listen","/ip4/127.0.0.1/tcp/0",
                              "--relay",a1,"--relay",a2,"--allow",ids["alice"],
                              ready=lambda s:"DIRECT_READY " in s and s.count("RELAY_READY ")>=2)
            direct=addr(read_log(bl),"DIRECT_READY")
            res=send("--direct",direct,"--relay",a2,"--text","direct-preferred")
            assert "SELECTED_PATH direct" in res.stdout and "DELIVERED 1/1" in res.stdout,res
            print("PASS direct path preferred when available",flush=True)
            # Bind a temporary local port then release it to obtain an unavailable route.
            import socket
            with socket.socket() as s:
                s.bind(("127.0.0.1",0)); port=s.getsockname()[1]
            failed=f"/ip4/127.0.0.1/tcp/{port}/p2p/{ids['bob']}"
            res=send("--direct",failed,"--relay",a2,"--text","fallback-after-direct-failure")
            assert "ROUTE_FAILED " in res.stderr and "SELECTED_PATH relay" in res.stdout and "DELIVERED 1/1" in res.stdout,res
            print("PASS failed direct route falls back to relay",flush=True)
            stop(r1b); stop(r2)
            res=send("--relay",a1,"--relay",a2,"--text","both-down",check=False)
            assert res.returncode!=0 and "DELIVERED " not in res.stdout,res
            print("PASS all relays down returns failure without falsely acknowledging",flush=True)
        finally:
            for p in reversed(procs):
                stop(p)

if __name__=="__main__":
    main()
