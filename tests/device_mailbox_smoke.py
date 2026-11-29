"""Two independent mailbox replicas, 3 devices, disjoint sender/receiver uptime."""
import json,os,pathlib,select,sqlite3,subprocess,tempfile,time
from vault_terminal_smoke import Tty,invoke,PASSWORD,BIN
from device_chat_smoke import call
from direct_device_smoke import pair,protect,P,UNLOCK
from direct_workspace_smoke import queued,stop
from account_fanout_smoke import bundle,configure,start,history
from dht_smoke import wait_for,stop as stop_process

def count(db,sql):
    with sqlite3.connect(db,timeout=2) as c:return c.execute(sql).fetchone()[0]
def wait_count(db,sql,n,timeout=45):
    until=time.monotonic()+timeout
    while time.monotonic()<until:
        if count(db,sql)==n:return
        time.sleep(.2)
    raise AssertionError("Mailbox durable state not reached")
def main():
    with tempfile.TemporaryDirectory(prefix="p2pchat-device-mailbox-") as tmp:
        base=pathlib.Path(tmp);ar=base/"alice";br=base/"bob"
        a=invoke("terminal","id","--data-dir",ar);b=invoke("terminal","id","--data-dir",br)
        mb=invoke("--identity",base/"unused-mail.key","id");addr=f"/ip4/127.0.0.1/tcp/9/p2p/{mb}"
        ac=invoke("terminal","share","--data-dir",ar,"--mailbox",addr,"--allow",b)
        bc=invoke("terminal","share","--data-dir",br,"--mailbox",addr,"--allow",a)
        invoke("terminal","add","--data-dir",ar,"--peer",b,input=bc);invoke("terminal","add","--data-dir",br,"--peer",a,input=ac)
        protect(ar);protect(br)
        a1,ap,_=pair(base,ar,a,"alice1");b1,bp1,_=pair(base,br,b,"bob1");b2,bp2,_=pair(base,br,b,"bob2")
        ag=base/"alice-bundle.json";bg=base/"bob-bundle.json"
        bundle(ar,b,ag);bundle(br,a,bg)
        configure(a1,ag,bg,b)
        for d in [b1,b2]:configure(d,bg,ag,a)
        nodes=[];addresses=[];dbs=[];session=None
        try:
            for i in range(2):
                db=base/f"mail{i}.db";dbs.append(db);logpath=base/f"mail{i}.log"
                with logpath.open("w") as log:
                    proc=subprocess.Popen([BIN,"--identity",str(base/f"mail{i}.key"),"mailbox-serve","--db",str(db),"--recipient",bp1,"--recipient",bp2,"--allow",ap,"--allow",bp1,"--allow",bp2],stdout=log,stderr=subprocess.STDOUT)
                nodes.append(proc);out=wait_for(proc,logpath,lambda s:"MAILBOX_LISTEN " in s,timeout=20)
                addresses.append(next(l.split(" ",1)[1] for l in out.splitlines() if l.startswith("MAILBOX_LISTEN ")))
            for i,d in enumerate([b1,b2]):
                path=base/f"contact{i}.json";args=P+["mailbox-export","--dir",d,"--output",path]
                for addr in addresses:args+=["--mailbox",addr]
                call(args,[*UNLOCK,("Type YES","YES")],"DEVICE_MAILBOX_EXPORTED")
                call(P+["mailbox-import","--dir",a1,"--descriptor",path],UNLOCK,"DEVICE_MAILBOX_IMPORTED")
            message="account fanout while both recipients are offline"
            session=start(a1,[],b,False);mid=queued(session,message)
            session.wait("ACCOUNT_MSG ME "+mid+" stored_all 0/2",timeout=70)
            for db in dbs:
                wait_count(db,"SELECT COUNT(*) FROM mailbox WHERE packet IS NOT NULL",2)
                assert message.encode() not in db.read_bytes()
                assert count(db,"SELECT COUNT(*) FROM mailbox_receipts")==0
            stop(session);session=None
            # Sender stays stopped. One of the two replicas fails before
            # either recipient starts. The other replica still delivers.
            stop_process(nodes[0])
            for d in [b1,b2]:
                session=start(d,[],a,False)
                session.wait("ACCOUNT_MSG PEER "+mid+" received",timeout=60)
                until=time.monotonic()+30
                expected=1 if d==b1 else 2
                wait_count(dbs[1],"SELECT COUNT(*) FROM mailbox_receipts",expected)
                stop(session);session=None
                rows=history(d,a)
                assert sum(m["id"]==mid for m in rows)==1 and any(m["text"]==message for m in rows)
            # Both recipients stop. Sender obtains their actual signatures
            # from the remaining replica, rather than a storage ACK.
            session=start(a1,[],b,False)
            session.wait("ACCOUNT_MSG ME "+mid+" delivered_all 2/2",timeout=100)
            stop(session);session=None
            rows=history(a1,b);row=next(m for m in rows if m["id"]==mid)
            assert row["delivered"]==2 and row["total"]==2
            for d in [a1,b1,b2]:assert message.encode() not in (d/"direct-device-v1.sealed").read_bytes()
            assert count(dbs[1],"SELECT COUNT(*) FROM mailbox WHERE packet IS NOT NULL")==0
            print("PASS encrypted multi-device offline fanout: sender/recipients never simultaneously online, two replicas, one down, actual durable signed receipt and dedup",flush=True)
            # Store another message before sender revocation. A receiver that
            # learns the updated registry must not accept/ack old ciphertext.
            session=start(a1,[],b,False)
            blocked=queued(session,"revoked sender offline fixture")
            session.wait("ACCOUNT_MSG ME "+blocked+" stored_all 0/2",timeout=80)
            stop(session);session=None
            revoked=base/"revoked-sender.json"
            call(P+["revoke","--root",ar,"--device",ap,"--output",revoked],[("Type YES","YES"),*UNLOCK],"DEVICE_REVOKED")
            for dev in [b1,b2]:
                call(P+["direct-update","--dir",dev,"--account",a,"--registry",revoked],UNLOCK,"DIRECT_REGISTRY_UPDATED")
            session=start(b1,[],a,False)
            # Check the workspace remains alive and authorization fails closed.
            # Startup already lists the authorization_required state.
            # Keep draining PTY output so rustyline's external printer cannot
            # block while the mailbox worker attempts to fetch the old packet.
            session.wait("authorization_required")
            until=time.monotonic()+12
            while time.monotonic()<until:
                if select.select([session.fd],[],[],.15)[0]:
                    chunk=os.read(session.fd,8192)
                    assert chunk, "Receiver exited before revocation check"
                    session.output.extend(chunk)
            stop(session);session=None
            assert not any(m["id"]==blocked for m in history(b1,a))
            assert count(dbs[1],"SELECT COUNT(*) FROM mailbox_receipts")==2
            print("PASS ciphertext queued before sender revocation remains unacknowledged after recipient imports newer registry",flush=True)
        finally:
            if session:
                try:stop(session)
                except Exception:pass
            for node in nodes:stop_process(node)
if __name__=="__main__":main()
