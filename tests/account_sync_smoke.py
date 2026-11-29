"""Two account siblings sync root-signed config and actual history over Noise.
A third device is enrolled but initially unconfigured. All fixtures disposable."""
import json,pathlib,subprocess,tempfile,time,select,os
from vault_terminal_smoke import Tty,invoke,PASSWORD,BIN
from device_chat_smoke import call
from direct_device_smoke import pair,protect,P,UNLOCK
from direct_workspace_smoke import queued,stop,command
from account_fanout_smoke import bundle,configure,publish,history
from dht_smoke import wait_for,stop as stop_process
def start(dev,seeds,account=None,sync=True):
    args=P+["direct-chat","--dir",dev]
    for seed in seeds:args+=["--bootstrap",seed]
    if sync:args+=["--account-sync"]
    t=Tty(args)
    try:
        t.wait("Unlock P2PChat");t.send(PASSWORD)
        t.wait("DIRECT_CHAT_READY");t.wait("\x1b[K> ")
        if account:
            command(t,"/account "+account);t.wait("ACCOUNT_SELECTED "+account)
        return t
    except BaseException:t.close();raise
def drain_for(t,seconds):
    end=time.monotonic()+seconds
    while time.monotonic()<end:
        if select.select([t.fd],[],[],.15)[0]:
            data=os.read(t.fd,8192)
            assert data
            t.output.extend(data)
def main():
    with tempfile.TemporaryDirectory(prefix="p2pchat-account-sync-") as tmp:
        base=pathlib.Path(tmp);ar=base/"alice";br=base/"bob"
        a=invoke("terminal","id","--data-dir",ar);b=invoke("terminal","id","--data-dir",br)
        mb=invoke("--identity",base/"mail.key","id");addr=f"/ip4/127.0.0.1/tcp/9/p2p/{mb}"
        ac=invoke("terminal","share","--data-dir",ar,"--mailbox",addr,"--allow",b)
        bc=invoke("terminal","share","--data-dir",br,"--mailbox",addr,"--allow",a)
        invoke("terminal","add","--data-dir",ar,"--peer",b,input=bc);invoke("terminal","add","--data-dir",br,"--peer",a,input=ac)
        protect(ar);protect(br)
        a1,ap1,_=pair(base,ar,a,"alice1");a2,ap2,areg=pair(base,ar,a,"alice2")
        b1,bp1,_=pair(base,br,b,"bob1")
        ag=base/"alice-bundle.json";bg=base/"bob-bundle.json"
        bundle(ar,b,ag);bundle(br,a,bg)
        configure(a1,ag,bg,b);configure(b1,bg,ag,a)
        call(P+["import","--dir",a2,"--registry",areg],UNLOCK,"\"state\":\"authorized\"")
        node=None;sessions={}
        def open_chat(name,dev,friend=None,sync=True):
            sessions[name]=start(dev,seeds,friend,sync);return sessions[name]
        def close_chat(name):
            t=sessions.pop(name,None)
            if t:
                # Drain accumulated external-printer output before stopping.
                drain_for(t,1.0)
                stop(t)
        try:
            logpath=base/"dht.log"
            with logpath.open("w") as log:
                node=subprocess.Popen([BIN,"--identity",str(base/"dht.key"),"dht-serve"],stdout=log,stderr=subprocess.STDOUT)
            out=wait_for(node,logpath,lambda s:"LISTEN " in s,timeout=15)
            seeds=[next(l.split(" ",1)[1] for l in out.splitlines() if l.startswith("LISTEN "))]
            publish(ar,seeds,2);publish(br,seeds,1)
            at=open_chat("a1",a1,b);bt=open_chat("b1",b1,a,False)
            # >8 records forces a paginated snapshot. Queue before sibling comes online.
            ids=[]
            for i in range(10):
                ids.append(queued(at,f"account synchronization fixture {i}"))
            at.wait("ACCOUNT_MSG ME "+ids[-1]+" delivered_all 1/1",timeout=100)
            at2=open_chat("a2",a2)
            deadline=time.monotonic()+100
            while time.monotonic()<deadline:
                command(at2,"/status");drain_for(at2,2)
                if ("ACCOUNT "+b+" devices=1").encode() in at2.output:break
            else:raise AssertionError("Sibling did not receive signed account bundle")
            command(at2,"/account "+b);at2.wait("ACCOUNT_SELECTED "+b)
            at2.wait("ACCOUNT_MSG ME "+ids[-1]+" delivered_all",timeout=120)
            for mid in ids:at2.wait("ACCOUNT_MSG ME "+mid+" delivered_all",timeout=25)
            # An automatically configured sibling may send with its own key.
            second=queued(at2,"sibling configured without importing friend bundles")
            at2.wait("ACCOUNT_MSG ME "+second+" delivered_all 1/1",timeout=70)
            at.wait("ACCOUNT_MSG ME "+second+" delivered_all 1/1",timeout=70)
            bt.wait("ACCOUNT_MSG PEER "+second+" received",timeout=30)
            close_chat("a2");close_chat("a1");close_chat("b1")
            for d in [a1,a2]:
                rows=history(d,b)
                for mid in ids+[second]:assert sum(r["id"]==mid for r in rows)==1
                assert b"account synchronization fixture" not in (d/"direct-device-v1.sealed").read_bytes()
            # Restore and re-run sync: no duplicate records, cursors survive.
            at=open_chat("a1",a1,b);at2=open_chat("a2",a2,b)
            drain_for(at2,10)
            close_chat("a2");close_chat("a1")
            assert len(history(a2,b))==11
            assert "account synchronization fixture" not in logpath.read_text()
            print("PASS 3 independent devices, paginated same-account history, restart dedup, private signed-bundle import and actual sibling-originated send",flush=True)
        finally:
            for name in list(sessions):
                try:close_chat(name)
                except Exception:pass
            if node:stop_process(node)
if __name__=="__main__":main()
