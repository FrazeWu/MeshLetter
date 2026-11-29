"""Explicitly scoped temporary terminal lab. Only public PeerIDs/addresses in config."""
import argparse
import fcntl
import ipaddress
import json
import os
import pathlib
import signal
import subprocess
import time

def write_json(path, data):
    tmp=path.with_suffix(".tmp")
    tmp.write_text(json.dumps(data,indent=2)+"\n")
    tmp.replace(path)

def main():
    p=argparse.ArgumentParser()
    p.add_argument("action",choices=["plan","serve"])
    p.add_argument("--root",required=True,type=pathlib.Path)
    p.add_argument("--bin",required=True,type=pathlib.Path)
    p.add_argument("--bind")
    p.add_argument("--base-port",type=int,default=39181)
    p.add_argument("--peer",action="append",default=[])
    p.add_argument("--duration",type=int,default=14400)
    a=p.parse_args()
    os.umask(0o077)
    root=a.root.resolve()
    binary=a.bin.resolve()
    root.mkdir(mode=0o700,parents=True,exist_ok=True)
    assert not (root.stat().st_mode&0o077),"Lab root must be private"
    config=root/"network.json"
    names=("boot1","boot2","relay","mail1","mail2")
    with (root/"service.lock").open("a") as lock:
        try:fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BlockingIOError:raise SystemExit("Lab is already running; open another terminal for chat.")
        if a.action=="plan":
            assert not config.exists(),"Plan already exists; refusing to overwrite"
            ip=ipaddress.IPv4Address(a.bind)
            assert any(ip in ipaddress.IPv4Network(n) for n in ("10.0.0.0/8","172.16.0.0/12","192.168.0.0/16"))
            assert 1024<=a.base_port<=65531 and 2<=len(set(a.peer))<=8
            assert len(set(a.peer))==len(a.peer)
            addresses={}
            for i,name in enumerate(names):
                id=subprocess.check_output([str(binary),"--identity",str(root/f"{name}.key"),"id"],text=True).strip()
                addresses[name]=f"/ip4/{ip}/tcp/{a.base_port+i}/p2p/{id}"
            cfg={"bind":str(ip),"peers":a.peer,"addresses":addresses}
            write_json(config,cfg)
            print(json.dumps(cfg))
            return
        cfg=json.loads(config.read_text())
        ip=ipaddress.IPv4Address(cfg["bind"])
        assert any(ip in ipaddress.IPv4Network(n) for n in ("10.0.0.0/8","172.16.0.0/12","192.168.0.0/16"))
        assert 30<=a.duration<=86400
        peers=cfg["peers"]
        assert 2<=len(set(peers))<=8
        procs=[]
        stopped=False
        def finish(*_):
            nonlocal stopped
            stopped=True
        signal.signal(signal.SIGINT,finish)
        signal.signal(signal.SIGTERM,finish)
        stop=root/"stop"
        stop.unlink(missing_ok=True)
        status=root/"status.json"
        write_json(status,{"state":"starting"})
        try:
            for name in names:
                addr=cfg["addresses"][name]
                assert addr.startswith(f"/ip4/{ip}/tcp/")
                listen=addr.rsplit("/p2p/",1)[0]
                cmd="dht-serve" if name.startswith("boot") else "relay-serve" if name=="relay" else "mailbox-serve"
                args=[str(binary),"--identity",str(root/f"{name}.key"),cmd,"--lab-ip",str(ip),"--listen",listen]
                if name=="relay" or name.startswith("mail"):
                    for peer in peers:args+=["--allow",peer]
                if name.startswith("mail"):
                    args+=["--db",str(root/f"{name}.db")]
                    for peer in peers:args+=["--recipient",peer]
                log=root/f"{name}.log"
                with log.open("w") as f:
                    proc=subprocess.Popen(args,stdout=f,stderr=subprocess.STDOUT)
                procs.append(proc)
                label="LISTEN" if name.startswith("boot") else "RELAY_LISTEN" if name=="relay" else "MAILBOX_LISTEN"
                deadline=time.monotonic()+20
                while time.monotonic()<deadline:
                    if stopped or proc.poll() is not None:raise RuntimeError(f"{name} stopped: {log.read_text()[-1000:]}")
                    if f"{label} {addr}" in log.read_text():break
                    time.sleep(.1)
                else:raise RuntimeError(f"{name} not ready: {log.read_text()[-1000:]}")
            started=int(time.time())
            write_json(status,{"state":"ready","started_epoch":started,"expires_epoch":started+a.duration})
            print("LAB_READY",json.dumps(cfg),flush=True)
            deadline=time.monotonic()+a.duration
            while not stopped and not stop.exists() and time.monotonic()<deadline:
                if any(proc.poll() is not None for proc in procs):
                    raise RuntimeError("A lab service exited unexpectedly")
                time.sleep(.25)
        finally:
            for proc in reversed(procs):
                if proc.poll() is None:proc.terminate()
            for proc in reversed(procs):
                try:proc.wait(timeout=5)
                except subprocess.TimeoutExpired:proc.kill();proc.wait()
            write_json(status,{"state":"stopped"})
            print("LAB_STOPPED",flush=True)
if __name__=="__main__":main()
