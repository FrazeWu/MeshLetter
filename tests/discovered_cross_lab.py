"""Bounded cross-host experiment: only DHT seeds and recipient ID are exported."""
import argparse
import ipaddress
import json
import os
import pathlib
import subprocess
import time
from dht_smoke import BIN, run, wait_for, stop, read_log

def main():
    p=argparse.ArgumentParser()
    p.add_argument("--ip",required=True)
    p.add_argument("--allow",required=True)
    p.add_argument("--state-dir",required=True)
    p.add_argument("--duration",type=int,default=180)
    a=p.parse_args()
    ip=ipaddress.IPv4Address(a.ip)
    assert any(ip in ipaddress.IPv4Network(n) for n in ("10.0.0.0/8","172.16.0.0/12","192.168.0.0/16"))
    assert 15<=a.duration<=300
    os.umask(0o077)
    root=pathlib.Path(a.state_dir)
    root.mkdir(mode=0o700,exist_ok=False)
    names=("boot1","boot2","relay1","relay2","bob")
    keys={n:root/f"{n}.key" for n in names}
    ids={n:run(k,"id").stdout.strip() for n,k in keys.items()}
    procs=[]
    begin=time.monotonic()
    status={}
    def publish():
        tmp=root/"status.tmp"
        tmp.write_text(json.dumps(status,indent=2))
        tmp.replace(root/"status.json")
    def start(name,cmd,*args,ready):
        log=root/f"{name}.log"
        with log.open("w") as f:
            proc=subprocess.Popen([BIN,"--identity",str(keys[name]),cmd,"--lab-ip",a.ip,*args],
                                   stdout=f,stderr=subprocess.STDOUT)
        procs.append(proc)
        return proc,log,wait_for(proc,log,ready)
    def address(c,label):
        return next(l.split(" ",1)[1] for l in c.splitlines() if l.startswith(label+" "))
    def latest(c,count):
        lines=[l for l in c.splitlines() if l.startswith(f"ROUTE_STORED peer={ids['bob']} ")]
        return bool(lines) and lines[-1].endswith(f"relays={count} direct=false")
    try:
        listen=["--listen",f"/ip4/{a.ip}/tcp/0"]
        b1,l1,c1=start("boot1","dht-serve",*listen,ready=lambda s:"LISTEN " in s)
        b2,l2,c2=start("boot2","dht-serve",*listen,ready=lambda s:"LISTEN " in s)
        a1,a2=address(c1,"LISTEN"),address(c2,"LISTEN")
        allow=["--allow",a.allow,"--allow",ids["bob"]]
        r1,rl1,c1=start("relay1","relay-serve",*listen,*allow,ready=lambda s:"RELAY_LISTEN " in s)
        r2,rl2,c2=start("relay2","relay-serve",*listen,*allow,ready=lambda s:"RELAY_LISTEN " in s)
        ra1,ra2=address(c1,"RELAY_LISTEN"),address(c2,"RELAY_LISTEN")
        bob,bl,c=start("bob","relay-receive","--relay",ra1,"--relay",ra2,
                       "--bootstrap",a1,"--bootstrap",a2,"--allow",a.allow,
                       ready=lambda s:s.count("RELAY_READY ")>=2)
        assert "DIRECT_READY " not in c
        wait_for(b1,l1,lambda s:latest(s,2),timeout=20)
        wait_for(b2,l2,lambda s:latest(s,2),timeout=20)
        status={"state":"ready","bootstrap1":a1,"bootstrap2":a2,"recipient":ids["bob"],
                "primary_stopped":False,"received":0,"direct_listener":False,
                "active_routes":2}
        publish()
        print("READY",json.dumps(status),flush=True)
        while time.monotonic()-begin<a.duration:
            if (root/"stop-primary").exists() and not status["primary_stopped"]:
                stop(r1); stop(b1)
                wait_for(b2,l2,lambda s:latest(s,1),timeout=25)
                status["primary_stopped"]=True
                status["active_routes"]=1
                print("PRIMARY_DHT_AND_RELAY_STOPPED",flush=True)
            status["received"]=sum(l.startswith("RECEIVED ") for l in read_log(bl).splitlines())
            status["primary_circuits"]=read_log(rl1).count("CIRCUIT_ACCEPTED ")
            status["alternate_circuits"]=read_log(rl2).count("CIRCUIT_ACCEPTED ")
            publish()
            if (root/"finish").exists(): break
            time.sleep(.2)
        status["state"]="finished"
        publish()
        print("FINISHED",json.dumps(status),flush=True)
    finally:
        for proc in reversed(procs): stop(proc)
if __name__=="__main__": main()
