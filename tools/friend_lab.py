"""Two independent, explicitly authorized social nodes for the existing private lab."""
import argparse
import fcntl
import ipaddress
import json
import os
import pathlib
import signal
import subprocess
import time

def atomic(path, data):
    temp=path.with_suffix(".tmp")
    temp.write_text(json.dumps(data,indent=2)+"\n")
    temp.replace(path)

def main():
    p=argparse.ArgumentParser()
    p.add_argument("action",choices=["plan","serve"])
    p.add_argument("--root",required=True,type=pathlib.Path)
    p.add_argument("--bin",required=True,type=pathlib.Path)
    p.add_argument("--duration",type=int,default=14400)
    a=p.parse_args()
    os.umask(0o077)
    binary=a.bin.resolve()
    root=a.root.resolve()
    lab=json.loads((root/"nodes/network.json").read_text())
    ip=ipaddress.IPv4Address(lab["bind"])
    assert any(ip in ipaddress.IPv4Network(n) for n in ("10.0.0.0/8","172.16.0.0/12","192.168.0.0/16"))
    peers=lab["peers"]
    assert 2<=len(set(peers))==len(peers)<=8
    state=root/"friend-nodes"
    state.mkdir(mode=0o700,exist_ok=True)
    assert state.stat().st_mode&0o077==0
    cfg_path=state/"network.json"
    with (state/"service.lock").open("a") as lock:
        try:fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BlockingIOError:raise SystemExit("Friend nodes already running.")
        if a.action=="plan":
            assert not cfg_path.exists(),"Plan already exists"
            base=int(lab["addresses"]["boot1"].split("/tcp/")[1].split("/")[0])+5
            assert 1024<=base<=65534
            nodes=[]
            for i in range(2):
                key=state/f"social{i+1}.key"
                owner=subprocess.check_output([str(binary),"--identity",str(key),"id"],text=True).strip()
                nodes.append(f"/ip4/{ip}/tcp/{base+i}/p2p/{owner}")
            atomic(cfg_path,{"bind":str(ip),"peers":peers,"nodes":nodes})
            print(json.dumps({"nodes":nodes}))
            return
        cfg=json.loads(cfg_path.read_text())
        assert cfg["bind"]==str(ip) and cfg["peers"]==peers
        assert 30<=a.duration<=86400 and len(cfg["nodes"])==2
        procs=[]
        stopped=False
        def finish(*_):
            nonlocal stopped
            stopped=True
        signal.signal(signal.SIGINT,finish)
        signal.signal(signal.SIGTERM,finish)
        stop=state/"stop"
        stop.unlink(missing_ok=True)
        status=state/"status.json"
        atomic(status,{"state":"starting"})
        try:
            for i,address in enumerate(cfg["nodes"],1):
                assert address.startswith(f"/ip4/{ip}/tcp/")
                log=state/f"social{i}.log"
                with log.open("w") as f:
                    cmd=[str(binary),"--identity",str(state/f"social{i}.key"),"social-serve",
                        "--lab-ip",str(ip),"--listen",address.rsplit("/p2p/",1)[0],"--db",str(state/f"social{i}.db")]
                    for peer in peers:cmd+=["--allow",peer]
                    proc=subprocess.Popen(cmd,stdout=f,stderr=subprocess.STDOUT)
                procs.append(proc)
                deadline=time.monotonic()+20
                while time.monotonic()<deadline:
                    if stopped or proc.poll() is not None:raise RuntimeError("Friend node exited")
                    if f"SOCIAL_LISTEN {address}" in log.read_text():break
                    time.sleep(.1)
                else:raise RuntimeError("Friend node readiness deadline")
            start=int(time.time())
            atomic(status,{"state":"ready","started_epoch":start,"expires_epoch":start+a.duration})
            print("FRIEND_NODES_READY",json.dumps(cfg["nodes"]),flush=True)
            deadline=time.monotonic()+a.duration
            while not stopped and not stop.exists() and time.monotonic()<deadline:
                if any(proc.poll() is not None for proc in procs):raise RuntimeError("Friend node exited")
                time.sleep(.25)
        finally:
            for proc in reversed(procs):
                if proc.poll() is None:proc.terminate()
            for proc in reversed(procs):
                try:proc.wait(timeout=5)
                except subprocess.TimeoutExpired:proc.kill();proc.wait()
            atomic(status,{"state":"stopped"})
            print("FRIEND_NODES_STOPPED",flush=True)
if __name__=="__main__":main()
