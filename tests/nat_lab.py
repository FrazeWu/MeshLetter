"""AutoNAT dial-back and DCUtR upgrade in an explicitly scoped loopback lab."""
import pathlib
import subprocess
import tempfile
from dht_smoke import BIN, run, wait_for, stop, read_log

def main():
    with tempfile.TemporaryDirectory(prefix="p2pchat-nat-") as tmp:
        root=pathlib.Path(tmp)
        keys={n:root/f"{n}.key" for n in ("alice","bob","relay")}
        ids={n:run(k,"id").stdout.strip() for n,k in keys.items()}
        procs=[]
        def start(name,cmd,*args,ready):
            log=root/f"{name}.log"
            with log.open("w") as file:
                proc=subprocess.Popen([BIN,"--identity",str(keys[name]),cmd,*args],
                                      stdout=file,stderr=subprocess.STDOUT)
            procs.append(proc)
            return proc,log,wait_for(proc,log,ready)
        try:
            relay,rl,c=start("relay","relay-serve","--allow",ids["alice"],"--allow",ids["bob"],
                             "--nat-probe",ready=lambda s:"RELAY_LISTEN " in s)
            addr=next(line.split(" ",1)[1] for line in c.splitlines() if line.startswith("RELAY_LISTEN "))
            bob,bl,c=start("bob","relay-receive","--listen","/ip4/127.0.0.1/tcp/0",
                           "--relay",addr,"--allow",ids["alice"],"--nat-probe","--punch",
                           ready=lambda s:"DIRECT_READY " in s and "RELAY_READY " in s)
            c=wait_for(bob,bl,lambda s:"StatusChanged" in s and "Public(" in s,timeout=20)
            print("PASS local AutoNAT dial-back",*[l for l in c.splitlines() if "AUTONAT" in l],sep="\n",flush=True)
            res=run(keys["alice"],"relay-send","--peer",ids["bob"],"--relay",addr,
                    "--punch","--text","dcutr-lab",timeout=20)
            assert "DELIVERED 1/1" in res.stdout,res
            wait_for(bob,bl,lambda s:"dcutr-lab" in s)
            print(res.stdout.strip(),flush=True)
            assert "DIRECT_UPGRADE" in res.stdout and "SELECTED_PATH direct" in res.stdout, res
            print("PASS DCUtR negotiated authenticated direct path before data transmission",flush=True)
        finally:
            for p in reversed(procs): stop(p)
if __name__=="__main__": main()
