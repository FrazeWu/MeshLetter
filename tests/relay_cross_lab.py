"""Bounded private lab with two relays and a recipient with no TCP listener."""
import argparse
import ipaddress
import json
import os
import pathlib
import subprocess
import time
from dht_smoke import BIN, run, wait_for, stop, read_log

def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("--ip", required=True)
    parser.add_argument("--allow", required=True)
    parser.add_argument("--state-dir", required=True)
    parser.add_argument("--duration", type=int, default=180)
    a=parser.parse_args()
    ip=ipaddress.IPv4Address(a.ip)
    assert any(ip in ipaddress.IPv4Network(n) for n in ("10.0.0.0/8","172.16.0.0/12","192.168.0.0/16"))
    assert 15<=a.duration<=300
    os.umask(0o077)
    root=pathlib.Path(a.state_dir)
    root.mkdir(mode=0o700, exist_ok=False)
    keys={n:root/f"{n}.key" for n in ("relay1","relay2","bob")}
    ids={n:run(k,"id").stdout.strip() for n,k in keys.items()}
    procs=[]
    start_time=time.monotonic()
    status={}
    def publish():
        tmp=root/"status.tmp"
        tmp.write_text(json.dumps(status,indent=2))
        tmp.replace(root/"status.json")
    def start(name,cmd,*args,ready):
        log=root/f"{name}.log"
        with log.open("w") as f:
            p=subprocess.Popen([BIN,"--identity",str(keys[name]),cmd,"--lab-ip",a.ip,*args],
                               stdout=f,stderr=subprocess.STDOUT)
        procs.append(p)
        return p,log,wait_for(p,log,ready)
    def address(log):
        return next(l.split(" ",1)[1] for l in log.splitlines() if l.startswith("RELAY_LISTEN "))
    try:
        allow=["--allow",a.allow,"--allow",ids["bob"]]
        r1,l1,c1=start("relay1","relay-serve","--listen",f"/ip4/{a.ip}/tcp/0",*allow,
                      ready=lambda s:"RELAY_LISTEN " in s)
        r2,l2,c2=start("relay2","relay-serve","--listen",f"/ip4/{a.ip}/tcp/0",*allow,
                      ready=lambda s:"RELAY_LISTEN " in s)
        a1,a2=address(c1),address(c2)
        bob,bl,c=start("bob","relay-receive","--relay",a1,"--relay",a2,"--allow",a.allow,
                       ready=lambda s:s.count("RELAY_READY ")>=2)
        assert "DIRECT_READY " not in c
        status={"state":"ready","relay1":a1,"relay2":a2,"recipient":ids["bob"],
                "primary_stopped":False,"received":0,"direct_listener":False}
        publish()
        print("READY",json.dumps(status),flush=True)
        while time.monotonic()-start_time<a.duration:
            if (root/"stop-primary").exists() and not status["primary_stopped"]:
                stop(r1)
                status["primary_stopped"]=True
                print("PRIMARY_STOPPED",flush=True)
            status["received"]=sum(l.startswith("RECEIVED ") for l in read_log(bl).splitlines())
            status["primary_circuits"]=read_log(l1).count("CIRCUIT_ACCEPTED ")
            status["alternate_circuits"]=read_log(l2).count("CIRCUIT_ACCEPTED ")
            publish()
            if (root/"finish").exists(): break
            time.sleep(.2)
        status["state"]="finished"
        publish()
        print("FINISHED",json.dumps(status),flush=True)
    finally:
        for p in reversed(procs): stop(p)
if __name__=="__main__": main()
