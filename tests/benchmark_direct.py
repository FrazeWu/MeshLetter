"""Measure fresh-process, fresh-connection direct message delivery; not steady-state throughput."""
import argparse
import concurrent.futures
import pathlib
import select
import statistics
import subprocess
import tempfile
import time

BIN = str(pathlib.Path("target/debug/p2pchat").resolve())

def identity(key):
    return subprocess.check_output([BIN, "--identity", str(key), "id"], text=True, timeout=5).strip()

def measure(key, address, n):
    start = time.perf_counter()
    result = subprocess.run([BIN, "--identity", str(key), "send", "--to", address,
                             "--text", f"bench-{n}"], capture_output=True, text=True, timeout=25)
    return (time.perf_counter() - start) * 1000, result.returncode == 0 and "ACK" in result.stdout

def percentile(values, q):
    return sorted(values)[max(0, int(len(values)*q + 0.999999)-1)]

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--count", type=int, default=50)
    parser.add_argument("--workers", type=int, default=4)
    args = parser.parse_args()
    assert 1 <= args.count <= 1000 and 1 <= args.workers <= 16
    with tempfile.TemporaryDirectory(prefix="p2pchat-bench-") as d:
        root = pathlib.Path(d)
        keys = [root / f"sender{i}.key" for i in range(args.workers)]
        ids = [identity(k) for k in keys]
        receiver = root / "receiver.key"
        identity(receiver)
        for transport in ("tcp/0", "udp/0/quic-v1"):
            cmd = [BIN, "--identity", str(receiver), "serve", "--listen", f"/ip4/127.0.0.1/{transport}"]
            for peer in ids:
                cmd += ["--allow", peer]
            with tempfile.TemporaryFile(mode="w+") as log:
                with subprocess.Popen(cmd, stdout=log, stderr=subprocess.STDOUT, text=True) as server:
                    try:
                        end = time.monotonic() + 10
                        address = ""
                        while time.monotonic() < end:
                            log.seek(0)
                            for line in log:
                                if line.startswith("LISTEN "):
                                    address = line.strip().removeprefix("LISTEN ")
                                    break
                            if address or server.poll() is not None:
                                break
                            time.sleep(0.05)
                        assert address, "receiver failed to bind"
                        # One sequential stream per sender identity, avoid concurrent reuse of one key.
                        def lane(i):
                            return [measure(keys[i], address, n) for n in range(i, args.count, args.workers)]
                        start = time.perf_counter()
                        with concurrent.futures.ThreadPoolExecutor(max_workers=args.workers) as pool:
                            results = [item for group in pool.map(lane, range(args.workers)) for item in group]
                        elapsed = time.perf_counter() - start
                        good = [ms for ms, ok in results if ok]
                        print(f"{transport}: {len(good)}/{len(results)} ACK, {elapsed:.2f}s, {len(good)/elapsed:.1f} ACK/s")
                        if good:
                            print(f"  median={statistics.median(good):.1f}ms p95={percentile(good,.95):.1f}ms p99={percentile(good,.99):.1f}ms")
                        assert len(good) == args.count
                    finally:
                        server.terminate()
                        server.wait(timeout=5)

if __name__ == "__main__":
    main()
