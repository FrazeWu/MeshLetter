"""Direct protocol smoke tests. Run from the repository after cargo build."""
import subprocess
import tempfile
import pathlib
import select

BIN = str(pathlib.Path("target/debug/p2pchat").resolve())
def run(key, *args, check=True):
    return subprocess.run([BIN, "--identity", str(key), *args],
                          text=True, capture_output=True, check=check, timeout=25)
with tempfile.TemporaryDirectory(prefix="p2pchat-smoke-") as d:
    d = pathlib.Path(d)
    alice, bob, stranger = [d / (name + ".key") for name in ("alice", "bob", "stranger")]
    aid = run(alice, "id").stdout.strip()
    bid = run(bob, "id").stdout.strip()
    assert aid == run(alice, "id").stdout.strip() and aid != bid
    for transport in ("tcp/0", "udp/0/quic-v1"):
        with subprocess.Popen([BIN, "--identity", str(bob), "serve",
                               "--listen", "/ip4/127.0.0.1/" + transport, "--allow", aid],
                              text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as server:
            try:
                assert select.select([server.stdout], [], [], 10)[0], "no listener"
                address = server.stdout.readline().strip().removeprefix("LISTEN ")
                assert address.endswith("/p2p/" + bid), address
                good = run(alice, "send", "--to", address, "--text", "hello P2P")
                assert "ACK" in good.stdout, good
                assert select.select([server.stdout], [], [], 5)[0], "no receive log"
                assert "hello P2P" in server.stdout.readline()
                bad = run(stranger, "send", "--to", address, "--text", "not allowed", check=False)
                assert bad.returncode != 0 and "rejected" in bad.stderr, bad
                batch_args = [arg for i in range(20) for arg in ("--text", f"batch-{i}")]
                batch = run(alice, "send", "--to", address, *batch_args)
                lines = batch.stdout.splitlines()
                assert sum(line.startswith("CONNECTED ") for line in lines) == 1, batch
                assert sum(line.startswith("ACK ") for line in lines) == 20, batch
                assert "DELIVERED 20/20" in lines, batch
                print(f"PASS {transport}: stable identities, authorized ACK, unauthorized rejection, 20 ACKs on one connection")
            finally:
                server.terminate()
                server.wait(timeout=5)
