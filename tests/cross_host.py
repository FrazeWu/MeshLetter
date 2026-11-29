"""Send an explicitly authorized test batch to a known remote peer.
Only test owned nodes; this is not a sustained-session benchmark."""
import argparse
import pathlib
import statistics
import subprocess
import time

p = argparse.ArgumentParser()
p.add_argument("--to", required=True)
p.add_argument("--identity", required=True)
p.add_argument("--count", type=int, default=20)
p.add_argument("--timeout", type=int, default=25)
args = p.parse_args()
assert 1 <= args.count <= 100
assert 1 <= args.timeout <= 30
binary = str(pathlib.Path("target/debug/p2pchat").resolve())
good, bad = [], []
start = time.monotonic()
for n in range(args.count):
    t = time.perf_counter()
    try:
        r = subprocess.run([binary, "--identity", args.identity, "send",
                            "--to", args.to, "--text", f"cross-host-test-{n}"],
                           capture_output=True, text=True, timeout=args.timeout)
        ms = (time.perf_counter() - t) * 1000
        if r.returncode == 0 and "ACK" in r.stdout:
            good.append(ms)
        else:
            bad.append(r.stderr.strip())
            print("FAIL", n, r.stderr.strip(), flush=True)
            if len(good) == 0: break
    except subprocess.TimeoutExpired:
        bad.append("timeout")
        print("FAIL", n, "timeout", flush=True)
        if len(good) == 0: break
print(f"ACK {len(good)}/{args.count}; attempted={len(good)+len(bad)}; elapsed={time.monotonic()-start:.2f}s")
if good:
    s = sorted(good)
    p95 = s[max(0, int(len(s)*.95+.999999)-1)]
    print(f"P50={statistics.median(s):.1f}ms P95={p95:.1f}ms")
if bad or len(good) != args.count:
    raise SystemExit(1)
