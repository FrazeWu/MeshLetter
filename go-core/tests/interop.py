import pathlib, subprocess, tempfile, sys, select
go, rust = map(lambda x: str(pathlib.Path(x).resolve()), sys.argv[1:])
def run(binary, key, *args):
    return subprocess.check_output([binary, "--identity", str(key), *args], text=True, timeout=30).strip()
with tempfile.TemporaryDirectory() as tmp:
    root = pathlib.Path(tmp)
    for sender, receiver in [(go,rust),(rust,go)]:
        a,b = root/"a",root/"b"
        aid=run(sender,a,"id")
        assert aid==run(receiver,a,"id")
        bid=run(receiver,b,"id")
        assert bid==run(sender,b,"id")
        p=subprocess.Popen([receiver,"--identity",str(b),"serve","--allow",aid],stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True)
        try:
            if not select.select([p.stdout],[],[],20)[0]: raise RuntimeError("listen timeout")
            line=p.stdout.readline().strip()
            assert line.startswith("LISTEN "),line
            print(run(sender,a,"send","--to",line.split()[1],"--text","interop test"))
            print("PASS",sender,"->",receiver,flush=True)
        finally:
            p.terminate()
            try: p.wait(timeout=5)
            except subprocess.TimeoutExpired: p.kill();p.wait()
