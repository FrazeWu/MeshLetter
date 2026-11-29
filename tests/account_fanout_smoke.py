"""Actual four independently encrypted devices, account roster and fanout.
Both roots offline during chat, two optional DHT replicas. Disposable only."""
import json,pathlib,subprocess,tempfile,time
from vault_terminal_smoke import Tty,invoke,PASSWORD,BIN
from device_chat_smoke import call
from direct_device_smoke import pair,protect,P,UNLOCK
from direct_workspace_smoke import command,queued,stop
from dht_smoke import wait_for,stop as stop_process

def bundle(root,friend,out):
    call(P+["account-bundle","--root",root,"--friend",friend,"--output",out],[*UNLOCK,("Type YES","YES")],"ACCOUNT_BUNDLE_CREATED")
def configure(dev,own,remote,friend):
    call(P+["configure-account","--dir",dev,"--own",own,"--remote",remote],UNLOCK,"ACCOUNT_CONFIGURED "+friend)
def start(dev,seeds,account,registry=True):
    args=P+["direct-chat","--dir",dev]
    for seed in seeds:args.extend(["--bootstrap",seed])
    if registry:args.append("--registry-discovery")
    t=Tty(args)
    try:
        t.wait("Unlock P2PChat");t.send(PASSWORD)
        t.wait("DIRECT_CHAT_READY");t.wait("\x1b[K> ")
        command(t,"/account "+account);t.wait("ACCOUNT_SELECTED "+account)
        return t
    except BaseException:
        t.close();raise
def publish(root,seeds,seq):
    args=P+["publish-registry","--root",root]
    for s in seeds:args.extend(["--bootstrap",s])
    call(args,[*UNLOCK,("Type YES","YES")],"REGISTRY_PUBLISHED "+str(seq),timeout=35)
def history(dev,friend):
    out=call(P+["account-history","--dir",dev,"--friend",friend],UNLOCK,None)
    return json.loads(next(l for l in out.splitlines() if l.startswith("[")))
def main():
    with tempfile.TemporaryDirectory(prefix="p2pchat-account-fanout-") as tmp:
        base=pathlib.Path(tmp);ar=base/"alice";br=base/"bob"
        a=invoke("terminal","id","--data-dir",ar);b=invoke("terminal","id","--data-dir",br)
        mb=invoke("--identity",base/"unused-mail.key","id");addr=f"/ip4/127.0.0.1/tcp/9/p2p/{mb}"
        ac=invoke("terminal","share","--data-dir",ar,"--mailbox",addr,"--allow",b)
        bc=invoke("terminal","share","--data-dir",br,"--mailbox",addr,"--allow",a)
        invoke("terminal","add","--data-dir",ar,"--peer",b,input=bc);invoke("terminal","add","--data-dir",br,"--peer",a,input=ac)
        protect(ar);protect(br)
        a1,ap1,_=pair(base,ar,a,"alice1");a2,ap2,_=pair(base,ar,a,"alice2")
        b1,bp1,_=pair(base,br,b,"bob1");b2,bp2,_=pair(base,br,b,"bob2")
        ag=base/"alice-bundle.json";bg=base/"bob-bundle.json"
        bundle(ar,b,ag);bundle(br,a,bg)
        assert len(json.loads(ag.read_text())["body"]["grants"])==2
        bad=base/"bad-bundle.json";d=json.loads(bg.read_text());d["body"]["grants"].pop();bad.write_text(json.dumps(d))
        call(P+["configure-account","--dir",a1,"--own",ag,"--remote",bad],UNLOCK,None,expected=1)
        for dev in (a1,a2):configure(dev,ag,bg,b)
        for dev in (b1,b2):configure(dev,bg,ag,a)
        nodes=[];seeds=[];sessions={}
        def open_chat(name,dev,friend,registry=True):
            sessions[name]=start(dev,seeds,friend,registry)
            return sessions[name]
        def close_chat(name):
            t=sessions.pop(name,None)
            if t:stop(t)
        try:
            for i in range(2):
                logpath=base/f"dht{i}.log"
                with logpath.open("w") as log:
                    proc=subprocess.Popen([BIN,"--identity",str(base/f"dht{i}.key"),"dht-serve"],stdout=log,stderr=subprocess.STDOUT)
                nodes.append(proc)
                out=wait_for(proc,logpath,lambda s:"LISTEN " in s,timeout=15)
                seeds.append(next(l.split(" ",1)[1] for l in out.splitlines() if l.startswith("LISTEN ")))
            publish(ar,seeds,2);publish(br,seeds,2)
            at=open_chat("a1",a1,b);bt=open_chat("b1",b1,a)
            mid=queued(at,"one logical message for both recipient devices")
            at.wait("ACCOUNT_MSG ME "+mid+" delivered_partial 1/2",timeout=80)
            bt.wait("ACCOUNT_MSG PEER "+mid+" received",timeout=80)
            bt2=open_chat("b2",b2,a)
            at.wait("ACCOUNT_MSG ME "+mid+" delivered_all 2/2",timeout=80)
            bt2.wait("ACCOUNT_MSG PEER "+mid+" received",timeout=80)
            at2=open_chat("a2",a2,b)
            reply=queued(bt,"one logical reply for both sender-account devices")
            bt.wait("ACCOUNT_MSG ME "+reply+" delivered_all 2/2",timeout=80)
            at.wait("ACCOUNT_MSG PEER "+reply+" received",timeout=80)
            at2.wait("ACCOUNT_MSG PEER "+reply+" received",timeout=80)
            for name in list(sessions):close_chat(name)
            ah=history(a1,b)
            row=next(m for m in ah if m["id"]==mid)
            assert row["total"]==2 and row["delivered"]==2 and row["state"]=="delivered_all"
            assert sum(m["id"]==mid for m in ah)==1
            for dev in (b1,b2):
                assert sum(m["id"]==mid for m in history(dev,a))==1
            print("PASS 4 independent devices, truncated bundle rejected, one logical ID, partial/full delivery, reciprocal fanout and grouped history",flush=True)
            # Keep one replica available; an opt-in polling workspace must
            # acquire the new registry and stop accepting old grants.
            at=open_chat("a1",a1,b)
            revoked=base/"revoked.json"
            call(P+["revoke","--root",br,"--device",bp2,"--output",revoked],[("Type YES","YES"),*UNLOCK],"DEVICE_REVOKED")
            publish(br,seeds,3)
            stop_process(nodes[0])
            # Force one remaining replica for explicit catch-up on the revoked
            # device, even when its own root is offline.
            call(P+["sync-registry","--dir",b2,"--bootstrap",seeds[1]],UNLOCK,"REGISTRY_SYNC changed=true",timeout=35)
            call(P+["account-history","--dir",b2,"--friend",a],UNLOCK,None,expected=1)
            # Live A workspace automatically polls pinned B's registry.
            # Wait for the change by querying status repeatedly, not assuming
            # a particular DHT query schedule.
            deadline=time.monotonic()+75
            while time.monotonic()<deadline:
                command(at,"/status")
                try:at.wait("authorization_required",timeout=4);break
                except AssertionError:pass
            else:raise AssertionError("Live registry update did not invalidate stale grants")
            close_chat("a1")
            call(P+["configure-account","--dir",a1,"--own",ag,"--remote",bg],UNLOCK,None,expected=1)
            bg2=base/"bob-bundle2.json";bundle(br,a,bg2)
            configure(a1,ag,bg2,b);configure(b1,bg2,ag,a)
            at=open_chat("a1",a1,b);bt=open_chat("b1",b1,a)
            fresh=queued(at,"after revocation only remaining recipient")
            at.wait("ACCOUNT_MSG ME "+fresh+" delivered_all 1/1",timeout=80)
            bt.wait("ACCOUNT_MSG PEER "+fresh+" received",timeout=80)
            print("PASS signed registry replication, one replica down, live monotonic revocation discovery, stale bundle rejection and renewed single-recipient fanout",flush=True)
        finally:
            for name in list(sessions):
                try:close_chat(name)
                except Exception:pass
            for node in nodes:stop_process(node)
if __name__=="__main__":main()
