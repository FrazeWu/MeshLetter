"""M2.1: signed DHT route records, live reservations and discovered delivery."""
import pathlib
import subprocess
import tempfile
from dht_smoke import BIN, run, wait_for, stop, read_log

def main():
    with tempfile.TemporaryDirectory(prefix="p2pchat-discovered-") as tmp:
        root=pathlib.Path(tmp)
        names=("alice","bob","boot1","boot2","relay1","relay2","stranger")
        keys={n:root/f"{n}.key" for n in names}
        ids={n:run(k,"id").stdout.strip() for n,k in keys.items()}
        procs=[]
        def start(name,cmd,*args,ready):
            log=root/f"{name}-{len(procs)}.log"
            with log.open("w") as f:
                p=subprocess.Popen([BIN,"--identity",str(keys[name]),cmd,*args],
                                   stdout=f,stderr=subprocess.STDOUT)
            procs.append(p)
            return p,log,wait_for(p,log,ready)
        def address(c,label):
            return next(l.split(" ",1)[1] for l in c.splitlines() if l.startswith(label+" "))
        def latest(c,relay_count,direct=False):
            lines=[l for l in c.splitlines() if l.startswith(f"ROUTE_STORED peer={ids['bob']} ")]
            return bool(lines) and lines[-1].endswith(f"relays={relay_count} direct={str(direct).lower()}")
        def send(*boots,text="test-message",sender="alice",check=True,target="bob"):
            args=["send-discovered","--peer",ids[target],"--text",text]
            for b in boots: args+=["--bootstrap",b]
            return run(keys[sender],*args,check=check,timeout=40)
        try:
            b1,l1,c1=start("boot1","dht-serve",ready=lambda s:"LISTEN " in s)
            b2,l2,c2=start("boot2","dht-serve",ready=lambda s:"LISTEN " in s)
            a1,a2=address(c1,"LISTEN"),address(c2,"LISTEN")
            allow=["--allow",ids["alice"],"--allow",ids["bob"]]
            r1,rl1,c1=start("relay1","relay-serve",*allow,ready=lambda s:"RELAY_LISTEN " in s)
            r2,rl2,c2=start("relay2","relay-serve",*allow,ready=lambda s:"RELAY_LISTEN " in s)
            ra1,ra2=address(c1,"RELAY_LISTEN"),address(c2,"RELAY_LISTEN")
            bob,bl,c=start("bob","relay-receive","--relay",ra1,"--relay",ra2,
                           "--bootstrap",a1,"--bootstrap",a2,"--allow",ids["alice"],
                           ready=lambda s:s.count("RELAY_READY ")>=2)
            assert "DIRECT_READY " not in c
            wait_for(b1,l1,lambda s:latest(s,2),timeout=15)
            wait_for(b2,l2,lambda s:latest(s,2),timeout=15)
            print("PASS signed route metadata replicated to both DHT nodes",flush=True)
            result=send(a1,text="discovered-relay-only")
            assert "direct=false relays=2" in result.stdout and "SELECTED_PATH relay" in result.stdout and "DELIVERED 1/1" in result.stdout,result
            wait_for(bob,bl,lambda s:"discovered-relay-only" in s)
            wait_for(r1,rl1,lambda s:"CIRCUIT_ACCEPTED" in s)
            print("PASS no recipient IP or relay address provided to sender",result.stdout.strip(),flush=True)
            assert "discovered-relay-only" not in read_log(l1)
            assert "discovered-relay-only" not in read_log(rl1)
            stop(r1)
            wait_for(b1,l1,lambda s:latest(s,1),timeout=20)
            wait_for(b2,l2,lambda s:latest(s,1),timeout=20)
            print("PASS closed reservation removed from published route",flush=True)
            stop(b1)
            result=send(a1,a2,text="double-failover")
            assert "direct=false relays=1" in result.stdout and "DELIVERED 1/1" in result.stdout,result
            wait_for(bob,bl,lambda s:"double-failover" in s)
            wait_for(r2,rl2,lambda s:"CIRCUIT_ACCEPTED" in s)
            print("PASS primary DHT and primary relay both down, fresh send succeeds",result.stdout.strip(),flush=True)
            rejected=send(a2,text="unknown-sender",sender="stranger",check=False)
            assert rejected.returncode!=0 and "DELIVERED " not in rejected.stdout,rejected
            assert "unknown-sender" not in read_log(bl)
            missing=send(a2,target="stranger",check=False)
            assert missing.returncode!=0 and "No valid signed route record" in missing.stderr,missing
            print("PASS unauthorized sender and unknown recipient fail closed",flush=True)
            stop(r2)
            wait_for(b2,l2,lambda s:latest(s,0),timeout=20)
            withdrawn=send(a2,text="must-not-send",check=False)
            assert withdrawn.returncode!=0 and "withdrew all routes" in withdrawn.stderr,withdrawn
            print("PASS signed withdrawal after all relay reservations lost",flush=True)
            b1b,l1b,c1b=start("boot1","dht-serve","--listen",a1.rsplit("/p2p/",1)[0],
                               ready=lambda s:"LISTEN " in s)
            assert address(c1b,"LISTEN")==a1
            r1b,rl1b,c1b=start("relay1","relay-serve","--listen",ra1.rsplit("/p2p/",1)[0],
                               *allow,ready=lambda s:"RELAY_LISTEN " in s)
            assert address(c1b,"RELAY_LISTEN")==ra1
            wait_for(b1b,l1b,lambda s:latest(s,1),timeout=25)
            result=send(a1,text="after-restart")
            assert "DELIVERED 1/1" in result.stdout,result
            print("PASS DHT and relay restart restore routes automatically",flush=True)
            stop(bob)
            bob,bl,c=start("bob","relay-receive","--listen","/ip4/127.0.0.1/tcp/0",
                           "--relay",ra1,"--bootstrap",a1,"--bootstrap",a2,"--allow",ids["alice"],
                           ready=lambda s:"DIRECT_READY " in s and "RELAY_READY " in s)
            wait_for(b1b,l1b,lambda s:latest(s,1,True),timeout=20)
            result=send(a1,text="discovered-direct")
            assert "direct=true relays=1" in result.stdout and "SELECTED_PATH direct" in result.stdout and "DELIVERED 1/1" in result.stdout,result
            print("PASS signed discovered direct route preferred over relay",flush=True)
        finally:
            for p in reversed(procs): stop(p)
if __name__=="__main__": main()
