"""Full-duplex interactive workspace, durable offline queue, automatic retry.
All profiles are disposable. No root process or helper remains online."""
import json
import os
import pathlib
import re
import tempfile
import subprocess
import time
from vault_terminal_smoke import Tty,invoke,PASSWORD,BIN
from dht_smoke import wait_for,stop as stop_process
from device_chat_smoke import call
from direct_device_smoke import pair,protect,grant,P,UNLOCK

def command(t,line):
    for c in line+"\r":
        os.write(t.fd,c.encode())
        time.sleep(.005)
def start(dev,listen="/ip4/127.0.0.1/tcp/0",bootstrap=None):
    t=Tty(P+["direct-chat","--dir",dev,"--listen",listen]+(["--bootstrap",bootstrap] if bootstrap else []))
    try:
        t.wait("Unlock P2PChat");t.send(PASSWORD)
        t.wait("DIRECT_CHAT_READY")
        t.wait("\x1b[K> ")
        return t
    except BaseException:
        t.close();raise
def stop(t):
    command(t,"/lock")
    t.wait("DIRECT_CHAT_STOPPED")
    t.finish(timeout=20)
    t.close()
def export(t,path):
    command(t,"/route "+str(path))
    t.wait("DIRECT_ROUTE_EXPORTED")
    deadline=time.monotonic()+5
    while not path.is_file() and time.monotonic()<deadline:time.sleep(.05)
    return json.loads(path.read_text())["body"]["address"]
def queued(t,text):
    offset=len(t.output)
    command(t,text)
    deadline=time.monotonic()+15
    while time.monotonic()<deadline:
        t.wait("DIRECT_QUEUED",timeout=5)
        m=re.search(rb"DIRECT_QUEUED ([0-9a-f-]{36})",t.output[offset:])
        if m:return m.group(1).decode()
        # Drain after an earlier marker in the PTY buffer.
        import select
        if select.select([t.fd],[],[],.1)[0]:t.output.extend(os.read(t.fd,8192))
    raise AssertionError("Missing new queued message")
def main():
    with tempfile.TemporaryDirectory(prefix="p2pchat-direct-workspace-") as tmp:
        base=pathlib.Path(tmp);ar=base/"alice";br=base/"bob"
        a=invoke("terminal","id","--data-dir",ar);b=invoke("terminal","id","--data-dir",br)
        mb=invoke("--identity",base/"unused-mail.key","id");addr=f"/ip4/127.0.0.1/tcp/9/p2p/{mb}"
        ac=invoke("terminal","share","--data-dir",ar,"--mailbox",addr,"--allow",b)
        bc=invoke("terminal","share","--data-dir",br,"--mailbox",addr,"--allow",a)
        invoke("terminal","add","--data-dir",ar,"--peer",b,input=bc);invoke("terminal","add","--data-dir",br,"--peer",a,input=ac)
        protect(ar);protect(br)
        ad,ap,_=pair(base,ar,a,"alice");bd,bp,_=pair(base,br,b,"bob")
        ag=base/"a-grant.json";bg=base/"b-grant.json"
        grant(ar,ap,b,ag);grant(br,bp,a,bg)
        call(P+["configure-peer","--dir",ad,"--grant",ag,"--remote-grant",bg],UNLOCK,"DIRECT_PEER_CONFIGURED "+bp)
        call(P+["configure-peer","--dir",bd,"--grant",bg,"--remote-grant",ag],UNLOCK,"DIRECT_PEER_CONFIGURED "+ap)
        at=None;bt=None
        try:
            at=start(ad)
            aroute=base/"a-route.json";export(at,aroute)
            one=queued(at,"workspace-pending-before-friend-online")
            # B is not running: A can commit a pending message without a route.
            at.wait("ME "+one+" pending")
            call(P+["configure-route","--dir",bd,"--route",aroute],UNLOCK,"DIRECT_ROUTE_CONFIGURED "+ap)
            bt=start(bd)
            broute=base/"b-route.json";baddress=export(bt,broute)
            command(at,"/import-route "+str(broute));at.wait("DIRECT_ROUTE_CONFIGURED "+bp)
            bt.wait("PEER "+one+" received",timeout=35);at.wait("ME "+one+" delivered",timeout=35)
            two=queued(bt,"workspace-reply-without-role-switch")
            at.wait("PEER "+two+" received",timeout=35);bt.wait("ME "+two+" delivered",timeout=35)
            stop(bt);bt=None
            three=queued(at,"workspace-automatic-retry-after-restart")
            at.wait("ME "+three+" pending")
            # Restart with the same fixed listener address; saved route is valid.
            bt=start(bd,baddress.rsplit("/p2p/",1)[0])
            bt.wait("PEER "+three+" received",timeout=40);at.wait("ME "+three+" delivered",timeout=40)
            stop(bt);bt=None
            stop(at);at=None
            ah=call(P+["direct-history","--dir",ad,"--friend",b],UNLOCK,None)
            bh=call(P+["direct-history","--dir",bd,"--friend",a],UNLOCK,None)
            for i in (one,two,three):
                assert ah.count('"id":"'+i+'"')==1 and bh.count('"id":"'+i+'"')==1
            for p in (ad/"direct-device-v1.sealed",bd/"direct-device-v1.sealed"):
                assert b"workspace-automatic-retry-after-restart" not in p.read_bytes()
            print("PASS actual full-duplex CLI: persistent peers, live route import, offline queue, auto retry on recipient restart, signed receipts, no duplicate history",flush=True)
            # Reset only the disposable route configuration, not history.
            for dev,peer,own,other in [(ad,bp,ag,bg),(bd,ap,bg,ag)]:
                call(P+["forget-peer","--dir",dev,"--peer",peer],[*UNLOCK,("Type YES","YES")],"DIRECT_PEER_FORGOTTEN")
                call(P+["configure-peer","--dir",dev,"--grant",own,"--remote-grant",other],UNLOCK,"DIRECT_PEER_CONFIGURED "+peer)
            logfile=base/"dht.log"
            with logfile.open("w") as log:
                node=subprocess.Popen([BIN,"--identity",str(base/"dht.key"),"dht-serve"],stdout=log,stderr=subprocess.STDOUT)
            try:
                ready=wait_for(node,logfile,lambda s:"LISTEN " in s,timeout=15)
                seed=next(l.split(" ",1)[1] for l in ready.splitlines() if l.startswith("LISTEN "))
                at=start(ad,bootstrap=seed);bt=start(bd,bootstrap=seed)
                # No route file is exported/imported in this test.
                four=queued(at,"workspace-discovered-without-address-file")
                bt.wait("PEER "+four+" received",timeout=60);at.wait("ME "+four+" delivered",timeout=60)
                stop(bt);bt=None
                five=queued(at,"workspace-discovered-after-new-port")
                bt=start(bd,bootstrap=seed)
                bt.wait("PEER "+five+" received",timeout=60);at.wait("ME "+five+" delivered",timeout=60)
                assert "workspace-discovered-without-address-file" not in logfile.read_text()
                stop(bt);bt=None;stop(at);at=None
                print("PASS optional signed DHT route discovery, no address exchange, automatic recovery after changed recipient port; DHT sees no message text",flush=True)
            finally:
                stop_process(node)
        finally:
            if bt:stop(bt)
            if at:stop(at)
if __name__=="__main__":main()
